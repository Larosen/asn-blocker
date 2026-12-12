//! [`Db`]: the database file of a DATA_DIR, migrated when it is opened. One writer connection behind a mutex, a pool
//! of read connections; the async calls run on tokio's blocking pool. [`Db::close`] writes the WAL back and closes
//! them all.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};

use crate::StoreError;
use crate::migrate::{self, MigrationReport};

const DB_FILE: &str = "asn-blocker.db";
const READERS: usize = 4;
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// The open, migrated database. Cloning is cheap; clones share the connections.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Inner>,
}

struct Inner {
    file: PathBuf,
    report: MigrationReport,
    /// `None` once closed.
    writer: Mutex<Option<Connection>>,
    readers: Mutex<Readers>,
    /// Signalled when a read connection comes back and when the pool closes.
    reader_returned: Condvar,
}

struct Readers {
    idle: Vec<Connection>,
    /// On loan to a call in progress.
    leased: usize,
    closed: bool,
}

impl Db {
    /// Opens `<data_dir>/asn-blocker.db` (creating the directory and the file if needed), switches it to WAL, brings
    /// it to [`migrate::LATEST`] (backup first), restricts the files to mode 0600 and imports a prototype
    /// `config.json`. Fails on a database from a newer release ([`StoreError::NewerSchema`]).
    pub fn open(data_dir: &Path) -> Result<Db, StoreError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(data_dir)
            .map_err(StoreError::io(data_dir))?;
        let file = data_dir.join(DB_FILE);
        // Created 0600 before SQLite sees it: SQLite gives the -wal and -shm files it creates the database's mode.
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&file)
            .map_err(StoreError::io(&file))?;
        let mut notes = Vec::new();
        restrict(&file, &mut notes); // a file from an older release may be readable by others

        let mut writer = connect(&file)?;
        let mode: String = writer.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            notes.push(format!("{}: journal mode is {mode}, not WAL", file.display()));
        }
        let mut report = migrate::run(&mut writer, &file, migrate::LATEST)?;
        for suffix in ["-wal", "-shm"] {
            // the database itself was restricted above (migrations change it in place)
            let mut path = file.clone().into_os_string();
            path.push(suffix);
            let path = PathBuf::from(path);
            if path.exists() {
                restrict(&path, &mut notes);
            }
        }
        report.notes.append(&mut notes);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        report
            .notes
            .extend(migrate::import_prototype(&mut writer, data_dir, now)?);

        let readers = (0..READERS)
            .map(|_| connect_reader(&file))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Db {
            inner: Arc::new(Inner {
                file,
                report,
                writer: Mutex::new(Some(writer)),
                readers: Mutex::new(Readers {
                    idle: readers,
                    leased: 0,
                    closed: false,
                }),
                reader_returned: Condvar::new(),
            }),
        })
    }

    /// What opening did to the schema, and the notes for the operator (including the prototype import's).
    pub fn migration_report(&self) -> &MigrationReport {
        &self.inner.report
    }

    /// Runs `f` on one of the read connections (they cannot write).
    pub async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.read(f)).await
    }

    /// Runs `f` in a `BEGIN IMMEDIATE` transaction on the writer connection: committed if `f` returns `Ok`, rolled
    /// back otherwise.
    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let inner = Arc::clone(&self.inner);
        blocking(move || inner.write(f)).await
    }

    /// [`Db::write`] for code without an async runtime (the CLI).
    pub fn blocking_write<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.inner.write(f)
    }

    /// Waits for the calls in progress, writes the WAL back into the database file (`wal_checkpoint(TRUNCATE)`) and
    /// closes every connection. Afterwards no `-wal` content is left that SQLite would replay over a backup restored
    /// later. Closes the connections of every clone: their later calls fail with [`StoreError::Closed`]; closing again
    /// does nothing. Blocks: async code calls it on the blocking pool. Fails if another process kept the WAL from
    /// being written back completely (SQLite finishes that on the next open).
    pub fn close(self) -> Result<(), StoreError> {
        self.inner.close()
    }
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("file", &self.inner.file)
            .field("report", &self.inner.report)
            .finish_non_exhaustive()
    }
}

impl Inner {
    fn write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>) -> Result<T, StoreError> {
        // A closure that panicked poisons the mutex, but its transaction was rolled back while unwinding.
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(conn) = writer.as_mut() else {
            return Err(StoreError::Closed);
        };
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?; // on Err the dropped transaction rolls back
        tx.commit()?;
        Ok(out)
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T, StoreError>) -> Result<T, StoreError> {
        let lease = self.lease()?;
        match lease.conn.as_ref() {
            Some(conn) => f(conn),
            None => Err(StoreError::Invalid("no read connection".to_owned())),
        }
    }

    /// Waits for an idle read connection; fails once the pool is closed.
    fn lease(&self) -> Result<Lease<'_>, StoreError> {
        let mut pool = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if pool.closed {
                return Err(StoreError::Closed);
            }
            if let Some(conn) = pool.idle.pop() {
                pool.leased += 1;
                return Ok(Lease {
                    inner: self,
                    conn: Some(conn),
                });
            }
            pool = self.reader_returned.wait(pool).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn close(&self) -> Result<(), StoreError> {
        let readers = {
            let mut pool = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
            pool.closed = true;
            self.reader_returned.notify_all(); // callers waiting for a connection give up
            while pool.leased > 0 {
                pool = self.reader_returned.wait(pool).unwrap_or_else(PoisonError::into_inner);
            }
            std::mem::take(&mut pool.idle)
        };
        let mut first_error = None;
        for conn in readers {
            if let Err((_, e)) = conn.close() {
                first_error.get_or_insert(StoreError::Sqlite(e));
            }
        }
        // Waits for a write in progress. Readers are closed first: an open read would hold the checkpoint back.
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(conn) = writer {
            let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0));
            if let Err((_, e)) = conn.close() {
                first_error.get_or_insert(StoreError::Sqlite(e));
            }
            match busy {
                Ok(0) => {}
                Ok(_) => {
                    first_error.get_or_insert(StoreError::Invalid(format!(
                        "{}: another process kept the write-ahead log from being written back completely; SQLite \
                         finishes it when the database is opened next",
                        self.file.display()
                    )));
                }
                Err(e) => {
                    first_error.get_or_insert(StoreError::Sqlite(e));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// A read connection on loan; returned to the pool when dropped, also when the closure panicked.
struct Lease<'a> {
    inner: &'a Inner,
    conn: Option<Connection>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK"); // a transaction the closure left open would pin a snapshot
            }
            let mut pool = self.inner.readers.lock().unwrap_or_else(PoisonError::into_inner);
            pool.idle.push(conn);
            pool.leased -= 1;
            // a waiting reader and a waiting close() share the condition variable
            self.inner.reader_returned.notify_all();
        }
    }
}

/// `f` on tokio's blocking pool, or right here when there is no tokio runtime.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime.spawn_blocking(f).await?,
        Err(_) => f(),
    }
}

fn connect(file: &Path) -> Result<Connection, StoreError> {
    // No SQLITE_OPEN_CREATE: the file exists (created 0600), SQLite never creates it with its own mode. No URI
    // filenames: a DATA_DIR that starts with "file:" stays a path.
    let conn = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "foreign_keys", true)?; // as in Python, though no table has a foreign key (S-8.32)
    Ok(conn)
}

fn connect_reader(file: &Path) -> Result<Connection, StoreError> {
    let conn = connect(file)?;
    conn.pragma_update(None, "query_only", true)?;
    Ok(conn)
}

/// chmod 0600; a failure is a note, as Python ignored it (the file may belong to another user).
fn restrict(path: &Path, notes: &mut Vec<String>) {
    if let Err(e) = fs::set_permissions(path, Permissions::from_mode(0o600)) {
        notes.push(format!("could not set mode 0600 on {}: {e}", path.display()));
    }
}
