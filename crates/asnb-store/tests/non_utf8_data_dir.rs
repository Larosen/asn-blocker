//! A DATA_DIR whose name is not UTF-8 (Linux allows any bytes) opens, migrates and reopens.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use asnb_store::{Db, migrate};

#[test]
fn non_utf8_data_dir_opens() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(OsStr::from_bytes(b"d\xff"));

    let db = Db::open(&dir).unwrap();
    assert_eq!(db.migration_report().to, migrate::LATEST);
    db.close().unwrap();

    let db = Db::open(&dir).unwrap();
    assert_eq!(db.migration_report().from, migrate::LATEST);
    db.close().unwrap();
}
