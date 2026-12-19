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

/// Runs `f` and returns what it logged at WARN level, one `field=value ...` line per event.
pub fn capture_warnings<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    use std::fmt::Write as _;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Level, Metadata, span};

    struct Line(String);
    impl Visit for Line {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, "{}={:?} ", field.name(), value);
        }
    }
    struct Collect(Arc<Mutex<Vec<String>>>);
    impl tracing::Subscriber for Collect {
        fn enabled(&self, m: &Metadata<'_>) -> bool {
            *m.level() == Level::WARN
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, e: &Event<'_>) {
            let mut line = Line(String::new());
            e.record(&mut line);
            self.0.lock().unwrap().push(line.0);
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
    keep_callsites_interested();
    let lines = Arc::new(Mutex::new(Vec::new()));
    // Parallel test threads without a subscriber can cache a callsite as "never interested"; rebuild the cache
    // once this thread's subscriber is set, or the warning is lost (seen as a flaky CI failure).
    let out = tracing::subscriber::with_default(Collect(lines.clone()), || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let lines = lines.lock().unwrap().clone();
    (out, lines)
}

/// Installs a global subscriber that accepts everything and records nothing. Without one, a thread that hits a
/// callsite first can cache it as "never interested" for every other thread, and a later per-thread capture misses it.
pub fn keep_callsites_interested() {
    use std::sync::Once;
    use tracing::{Event, Metadata, span};
    struct Noop;
    impl tracing::Subscriber for Noop {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Noop);
    });
}
