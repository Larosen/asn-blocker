//! The one error type of this crate.

use std::io;
use std::path::PathBuf;

/// Everything that can go wrong while opening, migrating, reading or writing the database.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Opening the database file failed, or a statement on it while it was being opened and migrated (a file that is
    /// not a database, a damaged one, no permission).
    #[error("{}: {source}", path.display())]
    Database { path: PathBuf, source: rusqlite::Error },
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    /// The database was upgraded by a newer release; this one must not use it. A leftover `-wal` would be replayed over
    /// a restored copy (SQLite applies any `-wal` next to the database), so the message says to delete it.
    #[error(
        "the database has schema version {found}, but this release only knows up to {known}: a newer release has \
         upgraded it. Either start the newer release again, or, to go back to this one: stop the container, restore \
         asn-blocker.db.schema-v{known}.bak (the copy the newer release made before upgrading) over asn-blocker.db, \
         delete asn-blocker.db-wal and asn-blocker.db-shm if they exist, and start this release"
    )]
    NewerSchema { found: u32, known: u32 },
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
    /// `VACUUM INTO` the backup file `path` failed: reading `database` (a damaged page, for example) or writing the
    /// copy. The step it was taken for has not run.
    #[error(
        "could not back up {} to {}, so the upgrade stopped before its next step (reading the database or writing the \
         copy failed): {source}",
        database.display(),
        path.display()
    )]
    Backup {
        database: PathBuf,
        path: PathBuf,
        source: rusqlite::Error,
    },
    /// A migration step failed and was rolled back; the database is at the previous version.
    #[error("migration to schema {version} ({description}) failed: {source}")]
    Migration {
        version: u32,
        description: &'static str,
        source: Box<StoreError>,
    },
    /// The blocking task that ran a database call did not finish (it panicked or the runtime shut down).
    #[error("database task: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// [`crate::Db::close`] has closed the connections.
    #[error("the database is closed")]
    Closed,
}

impl StoreError {
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> StoreError {
        let path = path.into();
        move |source| StoreError::Io { path, source }
    }
}
