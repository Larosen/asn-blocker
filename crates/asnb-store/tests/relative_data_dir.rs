//! M10: a relative DATA_DIR that starts with "file:". SQLite is built with SQLITE_USE_URI, so the relative path
//! "file:data/asn-blocker.db" would be read as a URI naming "data/asn-blocker.db", not the file `Db::open` created and
//! restricted. Its own test binary: it changes the working directory of the process.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use asnb_store::{Db, migrate};
use rusqlite::Connection;

#[test]
fn relative_data_dir_starting_with_file_colon() {
    let cwd = tempfile::tempdir().unwrap();
    std::env::set_current_dir(cwd.path()).unwrap();

    let db = Db::open(Path::new("file:data")).unwrap();
    db.close().unwrap();

    let file = cwd.path().join("file:data").join("asn-blocker.db");
    let version: u32 = Connection::open(&file)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, migrate::LATEST, "{} was not migrated", file.display());
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!cwd.path().join("data").exists(), "a second database was created");
}
