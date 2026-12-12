//! Fixture helpers shared by the migration tests. Each test crate uses a subset of them.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::Connection;
use serde_json::Value;

pub const DB_NAME: &str = "asn-blocker.db";
/// The clock the generator pinned while Python ran the prototype import (`policies.created/updated`).
pub const PROTOTYPE_NOW: f64 = 1_765_550_000.0;

pub fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

/// A temporary DATA_DIR with the fixture's input database (if it has one) and its config.json (if it has one).
pub fn load_fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(DB_NAME);
    let src = fixture_dir(name);
    if let Ok(sql) = fs::read_to_string(src.join("input.sql")) {
        Connection::open(&file).unwrap().execute_batch(&sql).unwrap();
    }
    if src.join("config.json").exists() {
        fs::copy(src.join("config.json"), dir.path().join("config.json")).unwrap();
    }
    (dir, file)
}

pub fn connect(file: &Path) -> Connection {
    let c = Connection::open(file).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c
}

/// The canonical dump Python 0.7.16 made of the fixture at schema 5.
pub fn expected(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(fixture_dir(name).join("expected-v5.json")).unwrap()).unwrap()
}

pub fn user_version(c: &Connection) -> i64 {
    c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap()
}

/// Removes and returns the "backups" entry, so the rest can be compared on its own.
pub fn take_backups(dump: &mut Value) -> Value {
    dump.as_object_mut().unwrap().remove("backups").unwrap()
}

/// Compares two canonical dumps table by table, so a failure names the table that differs.
pub fn assert_same_dump(name: &str, actual: &Value, want: &Value) {
    assert_eq!(actual["user_version"], want["user_version"], "{name}: user_version");
    assert_eq!(actual["indexes"], want["indexes"], "{name}: indexes");
    let tables = |v: &Value| v["tables"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(tables(actual), tables(want), "{name}: table names");
    for table in tables(want) {
        assert_eq!(
            actual["tables"][&table], want["tables"][&table],
            "{name}: table {table}"
        );
    }
    assert_eq!(actual, want, "{name}");
}
