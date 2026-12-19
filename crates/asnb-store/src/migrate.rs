//! Schema migrations. The schema version is SQLite's `user_version`. Each step runs once, in order, in its own
//! `BEGIN IMMEDIATE` transaction that re-reads the version first (another process, for example a Python CLI, may have
//! migrated meanwhile), so a crash leaves the database at the last completed step.
//!
//! Before the first pending step the database is copied to `<db>.schema-v<N>.bak` with `VACUUM INTO` – also at
//! version 0, which Python skipped (S-8.2) – unless the file has no table yet. An upgrade that starts below the last
//! Python schema (5) also copies the database to `<db>.schema-v5.bak` after step 5 and before step 6: that is the file
//! Python 0.7.16 tells the user to restore when it refuses a newer schema. Backups and steps run under an exclusive
//! lock on `<db>.migrate-lock`, so two migrators of this release never race on a backup file.

mod legacy;
mod v6;
mod v7;

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::StoreError;

pub use legacy::import_prototype;

/// The highest schema version this release knows.
pub const LATEST: u32 = 7;

/// The schema of the last Python release (0.7.16). Its refusal of a newer database names `<db>.schema-v5.bak`.
const PYTHON_LAST: u32 = 5;

/// What [`run`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct MigrationReport {
    /// The schema version found.
    pub from: u32,
    /// The schema version afterwards.
    pub to: u32,
    /// The copies made, in the order taken: before the first step, if a step was pending and the file had tables, and
    /// before step 6 when the upgrade started below 5 (`schema-v5.bak`).
    pub backups: Vec<PathBuf>,
    /// What the operator should know: rows not carried over, file modes not set, prototype entries skipped, settings
    /// that step 6 changed (CrowdSec mode, decision duration, limits).
    pub notes: Vec<String>,
}

/// The steps that take a database from schema `from` to `to`, with their descriptions.
pub fn steps(from: u32, to: u32) -> Vec<(u32, &'static str)> {
    STEPS
        .iter()
        .filter(|(v, ..)| *v > from && *v <= to)
        .map(|(v, d, _)| (*v, *d))
        .collect()
}

type Step = fn(&Transaction<'_>, &mut Vec<String>) -> Result<(), StoreError>;

const STEPS: [(u32, &str, Step); 7] = [
    (1, "base schema", legacy::base_schema),
    (2, "self-protection mode per ASN", legacy::protection_mode),
    (3, "lifetime of ASN rules", legacy::rule_lifetime),
    (4, "all rules in one policy table", legacy::policies),
    (5, "append-only run log, run phase and progress", legacy::run_log),
    (6, "first Rust release (secret, clean-ups, limits)", v6::rust_release),
    (7, "request paths of the attacker history", v7::attack_paths),
];

/// Brings the database open on `conn` (the file `db_file`, where the backups and the lock go; another file is refused)
/// to schema `target`. A database newer than [`LATEST`] is refused untouched. Errors leave the database at the last
/// completed step; a failed backup stops before the next step (the first one, or step 6 for the `schema-v5.bak`
/// copy).
pub fn run(conn: &mut Connection, db_file: &Path, target: u32) -> Result<MigrationReport, StoreError> {
    if target > LATEST {
        return Err(StoreError::Invalid(format!(
            "there is no migration to schema {target}; the latest is {LATEST}"
        )));
    }
    same_file(conn, db_file)?;
    let found = known_version(conn)?;
    if found >= target {
        return Ok(MigrationReport {
            from: found,
            to: found,
            backups: Vec::new(),
            notes: Vec::new(),
        });
    }

    let _lock = lock(db_file)?; // released when this function returns
    let from = known_version(conn)?; // another migrator may have finished while this one waited for the lock
    let mut report = MigrationReport {
        from,
        to: from,
        backups: Vec::new(),
        notes: Vec::new(),
    };
    if from >= target {
        return Ok(report);
    }
    let upgrade = from > 0 || has_tables(conn)?; // a brand-new file has nothing to go back to
    if upgrade {
        report.backups.push(backup(conn, db_file, from, &mut report.notes)?);
    }
    for (version, description, step) in STEPS {
        if version > target {
            break;
        }
        if upgrade && from < PYTHON_LAST && version == PYTHON_LAST + 1 && user_version(conn)? == i64::from(PYTHON_LAST)
        {
            report
                .backups
                .push(backup(conn, db_file, PYTHON_LAST, &mut report.notes)?);
        }
        apply(conn, version, step, &mut report.notes).map_err(|e| StoreError::Migration {
            version,
            description,
            source: Box::new(e),
        })?;
    }
    report.to = known_version(conn)?;
    Ok(report)
}

/// One step in its own transaction; skipped if the version already reached it.
fn apply(conn: &mut Connection, version: u32, step: Step, notes: &mut Vec<String>) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if user_version(&tx)? >= i64::from(version) {
        return Ok(()); // migrated meanwhile by another process; dropping the transaction rolls it back
    }
    step(&tx, notes)?; // an error drops the transaction, which rolls the step back
    tx.pragma_update(None, "user_version", version)?;
    tx.commit()?;
    Ok(())
}

fn user_version(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

/// The schema version, refusing one newer than this release knows.
fn known_version(conn: &Connection) -> Result<u32, StoreError> {
    let v = user_version(conn)?;
    match u32::try_from(v) {
        Ok(found) if found > LATEST => Err(StoreError::NewerSchema { found, known: LATEST }),
        Ok(found) => Ok(found),
        Err(_) => Err(StoreError::Invalid(format!(
            "the database has schema version {v}, which no release wrote"
        ))),
    }
}

/// The backups and the lock are named after `db_file`: it must be the file open on `conn` (compared with symbolic links
/// and `.` resolved), or a backup would copy one database under another one's name.
fn same_file(conn: &Connection, db_file: &Path) -> Result<(), StoreError> {
    // The file name as bytes: `Connection::path()` is `None` for a path that is not UTF-8.
    let open: Vec<u8> = conn.query_row("SELECT file FROM pragma_database_list WHERE name = 'main'", [], |r| {
        Ok(r.get_ref(0)?.as_bytes().map(<[u8]>::to_vec).unwrap_or_default())
    })?;
    let open = Path::new(OsStr::from_bytes(&open));
    let same = !open.as_os_str().is_empty()
        && match (fs::canonicalize(open), fs::canonicalize(db_file)) {
            (Ok(a), Ok(b)) => a
                .metadata()
                .ok()
                .zip(b.metadata().ok())
                .is_some_and(|(a, b)| (a.dev(), a.ino()) == (b.dev(), b.ino())),
            _ => false,
        };
    if same {
        return Ok(());
    }
    Err(StoreError::Invalid(format!(
        "{} is not the database file open on this connection ({})",
        db_file.display(),
        if open.as_os_str().is_empty() {
            "in memory".into()
        } else {
            open.display().to_string()
        }
    )))
}

fn has_tables(conn: &Connection) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table')",
        [],
        |r| r.get(0),
    )?)
}

/// `<db_file><suffix>` in the same directory.
fn sibling(db_file: &Path, suffix: &str) -> Result<PathBuf, StoreError> {
    let Some(name) = db_file.file_name() else {
        return Err(StoreError::Invalid(format!(
            "{} does not name a file",
            db_file.display()
        )));
    };
    let mut name = name.to_os_string();
    name.push(suffix);
    Ok(db_file.with_file_name(name))
}

/// Blocks until no other migrator of this release holds the lock. The file stays in place.
fn lock(db_file: &Path) -> Result<File, StoreError> {
    let path = sibling(db_file, ".migrate-lock")?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(StoreError::io(&path))?;
    file.lock().map_err(StoreError::io(&path))?;
    Ok(file)
}

/// `VACUUM INTO <db_file>.schema-v<version>.bak`, replacing an earlier copy of the same version (as Python does).
fn backup(conn: &Connection, db_file: &Path, version: u32, notes: &mut Vec<String>) -> Result<PathBuf, StoreError> {
    let path = sibling(db_file, &format!(".schema-v{version}.bak"))?;
    let Some(target) = path.to_str() else {
        return Err(StoreError::Invalid(format!(
            "the backup path {} is not UTF-8",
            path.display()
        )));
    };
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(StoreError::io(&path)(e)),
        _ => {}
    }
    // Created empty with mode 0600 first (VACUUM INTO accepts an empty file): the copy holds the same secrets.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(StoreError::io(&path))?;
    // No half-written copy that someone might restore later: removed when the copy or its sync fails.
    if let Err(source) = conn.execute("VACUUM INTO ?1", [target]) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(StoreError::Backup {
            database: db_file.to_path_buf(),
            path,
            source,
        });
    }
    // VACUUM INTO does not sync; the copy has to be on disk before a step changes the database.
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(StoreError::io(&path)(e));
    }
    if let Some(dir) = path.parent().and_then(|d| File::open(d).ok()) {
        let _ = dir.sync_all(); // the new directory entry; not every file system supports this
    }
    if let Err(e) = fs::set_permissions(&path, Permissions::from_mode(0o600)) {
        notes.push(format!("could not set mode 0600 on {}: {e}", path.display()));
    }
    Ok(path)
}
