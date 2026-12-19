//! The local copy of the global routing table: which prefixes each ASN announces, and which ASN announces an IP.
//!
//! It lives in its own SQLite file, `DATA_DIR/routes.db`, so the main database stays small and a load never holds its
//! write lock. [`RoutesBuilder`] writes `routes.db.new` and swaps it in with one atomic rename; [`Routes`] notices the
//! swap on its next query. Whether the table is fresh and plausible is the engine's business, not this module's.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use asnb_net::{IpNet, unmap};
use rusqlite::{Connection, OpenFlags, params, params_from_iter};

use crate::StoreError;

const FILE: &str = "routes.db";
const NEW_FILE: &str = "routes.db.new";
/// Rows per commit while building: bounds the journal-less write set without a commit per row.
const BATCH: u32 = 50_000;
/// ASNs per query in [`Routes::prefixes_many`], below SQLite's limit of bound parameters.
const CHUNK: usize = 500;
/// Shortest prefix looked up: /8 for IPv4, /16 for IPv6.
const MIN_V4: u8 = 8;
const MIN_V6: u8 = 16;

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Builds a new routing table next to the current one and replaces it atomically.
pub struct RoutesBuilder {
    conn: Option<Connection>,
    new: PathBuf,
    target: PathBuf,
    pending: u32,
}

impl RoutesBuilder {
    /// Creates `routes.db.new` (a leftover one is replaced) with journal and sync off: if anything fails the file is
    /// simply thrown away.
    pub fn begin(data_dir: &Path) -> Result<Self, StoreError> {
        let new = data_dir.join(NEW_FILE);
        match fs::remove_file(&new) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&new)(e)),
        }
        let conn = Connection::open(&new).map_err(|source| StoreError::Database {
            path: new.clone(),
            source,
        })?;
        // from here on `Drop` removes the file, whatever fails
        let b = RoutesBuilder {
            conn: Some(conn),
            new,
            target: data_dir.join(FILE),
            pending: 0,
        };
        let c = b.conn()?;
        c.pragma_update(None, "journal_mode", "OFF")?;
        c.pragma_update(None, "synchronous", "OFF")?;
        c.execute_batch(
            "CREATE TABLE routes (prefix TEXT NOT NULL, asn INTEGER NOT NULL, PRIMARY KEY (prefix, asn)) WITHOUT ROWID; \
             BEGIN",
        )?;
        Ok(b)
    }

    fn conn(&self) -> Result<&Connection, StoreError> {
        self.conn
            .as_ref()
            .ok_or_else(|| StoreError::Invalid("the routing table builder is closed".to_owned()))
    }

    /// Adds one prefix announced by `asn`; a pair that is already there is ignored.
    pub fn insert(&mut self, prefix: &IpNet, asn: u32) -> Result<(), StoreError> {
        let c = self.conn()?;
        c.prepare_cached("INSERT OR IGNORE INTO routes VALUES(?,?)")?
            .execute(params![prefix.to_string(), asn])?;
        self.pending += 1;
        if self.pending >= BATCH {
            self.conn()?.execute_batch("COMMIT; BEGIN")?;
            self.pending = 0;
        }
        Ok(())
    }

    /// Builds the index and counts the **unique** IPv4 and IPv6 prefixes. `plausible(v4, v6)` decides whether the
    /// table is complete; on `Err(msg)` the new file is removed and the result is `StoreError::Invalid(msg)`.
    /// Otherwise the file gets mode 0600, replaces `routes.db` atomically and the counts are returned.
    pub fn finish(mut self, plausible: impl FnOnce(u64, u64) -> Result<(), String>) -> Result<(u64, u64), StoreError> {
        let c = self.conn()?;
        c.execute_batch("COMMIT")?;
        c.execute_batch("CREATE INDEX routes_asn ON routes(asn)")?;
        let count = |like: &str| -> Result<u64, StoreError> {
            let n: i64 = c.query_row(
                &format!("SELECT count(DISTINCT prefix) FROM routes WHERE prefix {like} '%:%'"),
                [],
                |r| r.get(0),
            )?;
            Ok(u64::try_from(n).unwrap_or(0))
        };
        let (v4, v6) = (count("NOT LIKE")?, count("LIKE")?);
        if let Err(msg) = plausible(v4, v6) {
            return Err(StoreError::Invalid(msg)); // Drop removes the file
        }
        if let Some(c) = self.conn.take() {
            c.close().map_err(|(_, source)| StoreError::Database {
                path: self.new.clone(),
                source,
            })?;
        }
        fs::set_permissions(&self.new, fs::Permissions::from_mode(0o600)).map_err(io_err(&self.new))?;
        // flush the file's data before the rename makes it the live table, then the rename itself
        fs::File::open(&self.new)
            .and_then(|f| f.sync_all())
            .map_err(io_err(&self.new))?;
        fs::rename(&self.new, &self.target).map_err(io_err(&self.target))?;
        if let Some(dir) = self.target.parent() {
            fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io_err(dir))?;
        }
        Ok((v4, v6))
    }
}

impl Drop for RoutesBuilder {
    fn drop(&mut self) {
        drop(self.conn.take());
        // after a successful rename there is nothing left to remove
        let _ = fs::remove_file(&self.new);
    }
}

/// What announces an IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHit {
    /// Every ASN announcing the most specific matching prefix, sorted; empty when nothing matches.
    pub asns: Vec<u32>,
    /// That prefix; `None` when nothing matches.
    pub prefix: Option<IpNet>,
}

struct Open {
    ident: (u64, i64),
    conn: Connection,
}

/// Read access to `routes.db`. Its methods block: call them on the blocking pool.
pub struct Routes {
    path: PathBuf,
    open: Mutex<Option<Open>>,
}

impl Routes {
    /// Remembers where the file is. A missing file is fine: queries then answer `None` until one appears.
    pub fn open(data_dir: &Path) -> Routes {
        Routes {
            path: data_dir.join(FILE),
            open: Mutex::new(None),
        }
    }

    /// The directory that holds `routes.db`.
    pub fn data_dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Runs `f` on a read-only connection to the current file, reopened when the file was replaced; `None` when there
    /// is no file.
    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T, StoreError>) -> Result<Option<T>, StoreError> {
        let mut guard = self.open.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *guard = None;
                return Ok(None);
            }
            Err(e) => return Err(io_err(&self.path)(e)),
        };
        let ident = (meta.ino(), meta.mtime_nsec() + meta.mtime() * 1_000_000_000);
        if guard.as_ref().is_none_or(|o| o.ident != ident) {
            *guard = None;
            let conn = Connection::open_with_flags(
                &self.path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|source| StoreError::Database {
                path: self.path.clone(),
                source,
            })?;
            *guard = Some(Open { ident, conn });
        }
        match guard.as_ref() {
            Some(o) => f(&o.conn).map(Some),
            None => Ok(None),
        }
    }

    /// The prefixes `asn` announces, sorted; `None` when there is no table.
    pub fn prefixes(&self, asn: u32) -> Result<Option<Vec<String>>, StoreError> {
        self.with(|c| {
            let mut st = c.prepare_cached("SELECT prefix FROM routes WHERE asn=?")?;
            let mut v: Vec<String> = st.query_map([asn], |r| r.get(0))?.collect::<Result<_, _>>()?;
            v.sort();
            Ok(v)
        })
    }

    /// The prefixes of many ASNs (every asked ASN is a key), each sorted; `None` when there is no table.
    pub fn prefixes_many(&self, asns: &[u32]) -> Result<Option<BTreeMap<u32, Vec<String>>>, StoreError> {
        self.with(|c| {
            let mut out: BTreeMap<u32, Vec<String>> = asns.iter().map(|a| (*a, Vec::new())).collect();
            let keys: Vec<u32> = out.keys().copied().collect();
            for chunk in keys.chunks(CHUNK) {
                let marks = vec!["?"; chunk.len()].join(",");
                let mut st = c.prepare(&format!("SELECT prefix, asn FROM routes WHERE asn IN ({marks})"))?;
                let rows = st.query_map(params_from_iter(chunk), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
                })?;
                for row in rows {
                    let (prefix, asn) = row?;
                    out.entry(asn).or_default().push(prefix);
                }
            }
            out.values_mut().for_each(|v| v.sort());
            Ok(out)
        })
    }

    /// The most specific announced prefix containing `ip` (an IPv4-mapped address counts as IPv4) and every ASN that
    /// announces it. `Ok(None)` means there is no table; a table without a match gives an empty hit.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<RouteHit>, StoreError> {
        let ip = unmap(ip);
        let (max, min) = if ip.is_ipv4() { (32, MIN_V4) } else { (128, MIN_V6) };
        let candidates: Vec<IpNet> = (min..=max)
            .rev()
            .filter_map(|len| IpNet::new(ip, len).ok().map(|n| n.trunc()))
            .collect();
        self.with(|c| {
            let marks = vec!["?"; candidates.len()].join(",");
            let mut st = c.prepare_cached(&format!("SELECT prefix, asn FROM routes WHERE prefix IN ({marks})"))?;
            let rows = st.query_map(params_from_iter(candidates.iter().map(ToString::to_string)), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })?;
            let mut best: Option<(IpNet, Vec<u32>)> = None;
            for row in rows {
                let (text, asn) = row?;
                let Ok(net) = text.parse::<IpNet>() else { continue };
                match &mut best {
                    Some((b, asns)) if b.prefix_len() == net.prefix_len() => asns.push(asn),
                    Some((b, _)) if b.prefix_len() > net.prefix_len() => {}
                    _ => best = Some((net, vec![asn])),
                }
            }
            Ok(match best {
                Some((prefix, mut asns)) => {
                    asns.sort_unstable();
                    asns.dedup();
                    RouteHit {
                        asns,
                        prefix: Some(prefix),
                    }
                }
                None => RouteHit {
                    asns: Vec::new(),
                    prefix: None,
                },
            })
        })
    }
}
