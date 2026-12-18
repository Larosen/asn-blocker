//! Migrations 1–5 on every database shape a released version has written, compared with what the Python migrator
//! (app/db.py, 0.7.16) made of the same input (fixtures made by scripts/rewrite/make_store_fixtures.py, removed in 1.0 with the Python code).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Barrier};

use asnb_store::{Db, StoreError, dump, migrate};
use common::{
    DB_NAME, PROTOTYPE_NOW, assert_same_dump, connect, expected, fixture_dir, load_fixture, take_backups, user_version,
};
use serde_json::json;

/// Shapes at user_version 0 that already have tables: Python made no backup of them (S-8.2), Rust does.
const V0_FIXTURES: [&str; 4] = ["v0_020", "v0_quirks", "v0_073", "v0_075_altered"];

fn input_version(name: &str) -> u32 {
    let sql = fs::read_to_string(fixture_dir(name).join("input.sql")).unwrap_or_default();
    sql.lines()
        .next()
        .and_then(|l| l.strip_prefix("PRAGMA user_version="))
        .and_then(|l| l.strip_suffix(';'))
        .map_or(0, |v| v.parse().unwrap())
}

/// What Python's init() does on start: migrate to 5, then the prototype import (a no-op without config.json).
fn migrate_fixture_to_v5(name: &str) {
    let (dir, file) = load_fixture(name);
    let mut c = connect(&file);
    let report = migrate::run(&mut c, &file, 5).unwrap();
    let notes = migrate::import_prototype(&mut c, dir.path(), PROTOTYPE_NOW).unwrap();
    let mut actual = dump::canonical(&c, dir.path()).unwrap();
    let mut want = expected(name);

    let rust_backups = take_backups(&mut actual);
    let python_backups = take_backups(&mut want);
    assert_same_dump(name, &actual, &want);

    let from = input_version(name);
    let want_backups = if V0_FIXTURES.contains(&name) {
        json!([format!("{DB_NAME}.schema-v0.bak")])
    } else {
        python_backups
    };
    assert_eq!(rust_backups, want_backups, "{name}: backups");
    let want_backups: Vec<_> = want_backups
        .as_array()
        .unwrap()
        .iter()
        .map(|b| dir.path().join(b.as_str().unwrap()))
        .collect();
    assert_eq!(
        (report.from, report.to, report.backups),
        (from, 5, want_backups),
        "{name}: report"
    );
    assert!(report.notes.is_empty(), "{name}: migration notes {:?}", report.notes);
    assert!(notes.is_empty(), "{name}: prototype notes {notes:?}");
}

#[test]
fn fresh() {
    migrate_fixture_to_v5("fresh")
}
#[test]
fn v0_020() {
    migrate_fixture_to_v5("v0_020")
}
#[test]
fn v0_quirks() {
    migrate_fixture_to_v5("v0_quirks")
}
#[test]
fn v0_073() {
    migrate_fixture_to_v5("v0_073")
}
#[test]
fn v0_075_altered() {
    migrate_fixture_to_v5("v0_075_altered")
}
#[test]
fn v2() {
    migrate_fixture_to_v5("v2")
}
#[test]
fn v3() {
    migrate_fixture_to_v5("v3")
}
#[test]
fn v4() {
    migrate_fixture_to_v5("v4")
}
#[test]
fn v5_full() {
    migrate_fixture_to_v5("v5_full")
}
#[test]
fn prototype() {
    migrate_fixture_to_v5("prototype")
}

/// Every action Python's `upsert` takes (cap and allow included), ASN strings `int()` accepts in their written form,
/// and VPN parts, names, notes and manual exemptions that are not strings: stored exactly as Python 0.7.16 stored them.
#[test]
fn prototype_tricky() {
    migrate_fixture_to_v5("prototype_tricky")
}

#[test]
fn version_zero_gets_a_backup_too() {
    // Python skips the backup at version 0 (S-8.2), although step 4 drops four tables; spec §7.1 fixes that.
    let (dir, file) = load_fixture("v0_020");
    let report = migrate::run(&mut connect(&file), &file, 5).unwrap();
    let bak = dir.path().join(format!("{DB_NAME}.schema-v0.bak"));
    assert_eq!(report.backups, std::slice::from_ref(&bak));
    assert_eq!(
        dump::canonical(&connect(&file), dir.path()).unwrap()["backups"],
        json!([format!("{DB_NAME}.schema-v0.bak")])
    );

    // the backup is the input as it was: same rows, still version 0
    let (orig_dir, orig_file) = load_fixture("v0_020");
    let mut original = dump::canonical(&connect(&orig_file), orig_dir.path()).unwrap();
    let mut backup = dump::canonical(&connect(&bak), dir.path()).unwrap();
    take_backups(&mut original);
    take_backups(&mut backup);
    assert_same_dump("v0_020 backup", &backup, &original);

    // a brand-new file gets none
    let empty = tempfile::tempdir().unwrap();
    let new_file = empty.path().join(DB_NAME);
    let report = migrate::run(&mut connect(&new_file), &new_file, 5).unwrap();
    assert_eq!((report.from, report.to, report.backups), (0, 5, vec![]));
    assert_eq!(
        dump::canonical(&connect(&new_file), empty.path()).unwrap()["backups"],
        json!([])
    );
}

#[test]
fn newer_schema_is_refused() {
    let (dir, file) = load_fixture("v5_full");
    connect(&file)
        .execute_batch(&format!("PRAGMA user_version = {}", migrate::LATEST + 1))
        .unwrap();
    let before = fs::read(&file).unwrap();

    let mut c = connect(&file);
    let err = migrate::run(&mut c, &file, migrate::LATEST).unwrap_err();
    assert!(
        matches!(err, StoreError::NewerSchema { found, known } if found == migrate::LATEST + 1 && known == migrate::LATEST),
        "{err:?}"
    );
    // how to go back: the copy to restore, and the WAL files that SQLite would otherwise replay over it
    let message = err.to_string();
    for part in [
        "stop the container",
        &format!("restore {DB_NAME}.schema-v{}.bak", migrate::LATEST),
        &format!("over {DB_NAME},"),
        &format!("delete {DB_NAME}-wal and {DB_NAME}-shm"),
        "start the newer release again",
    ] {
        assert!(message.contains(part), "{part:?} missing: {message}");
    }
    drop(c);
    assert_eq!(fs::read(&file).unwrap(), before, "the database file changed");
    let baks: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".bak"))
        .collect();
    assert!(baks.is_empty(), "{baks:?}");

    // the server refuses to start on it as well
    let err = Db::open(dir.path()).unwrap_err();
    assert!(matches!(err, StoreError::NewerSchema { .. }), "{err:?}");
}

#[test]
fn concurrent_migration_applies_each_step_once() {
    for round in 0..5 {
        let (dir, file) = load_fixture("v3");
        connect(&file).pragma_update(None, "journal_mode", "WAL").unwrap();
        let start = Arc::new(Barrier::new(2));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let (file, start) = (file.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    let mut c = connect(&file);
                    start.wait();
                    migrate::run(&mut c, &file, 5)
                })
            })
            .collect();
        let reports: Vec<_> = workers.into_iter().map(|w| w.join().unwrap().unwrap()).collect();

        assert!(reports.iter().all(|r| r.to == 5), "round {round}: {reports:?}");
        assert_eq!(
            reports.iter().filter(|r| r.from == 3).count(),
            1,
            "round {round}: {reports:?}"
        );
        assert_eq!(
            reports.iter().filter(|r| !r.backups.is_empty()).count(),
            1,
            "round {round}: {reports:?}"
        );
        let c = connect(&file);
        let mut actual = dump::canonical(&c, dir.path()).unwrap();
        let mut want = expected("v3");
        assert_eq!(take_backups(&mut actual), take_backups(&mut want), "round {round}");
        assert_same_dump("v3 (two migrators)", &actual, &want);
    }
}

#[test]
fn failed_backup_stops_before_any_step() {
    let (dir, file) = load_fixture("v3");
    let bak = dir.path().join(format!("{DB_NAME}.schema-v3.bak"));
    fs::create_dir(&bak).unwrap(); // neither removable as a file nor a target for VACUUM INTO

    let err = migrate::run(&mut connect(&file), &file, 5).unwrap_err();
    assert!(err.to_string().contains(&format!("{DB_NAME}.schema-v3.bak")), "{err}");
    // removing the earlier copy fails, before VACUUM INTO
    assert!(
        matches!(&err, StoreError::Io { path, source } if path == &bak && source.kind() == io::ErrorKind::IsADirectory),
        "{err:?}"
    );

    let c = connect(&file);
    assert_eq!(user_version(&c), 3);
    let legacy: i64 = c.query_row("SELECT count(*) FROM asn_rules", [], |r| r.get(0)).unwrap();
    assert_eq!(legacy, 2);
    let policies: i64 = c
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('policies', 'run_log')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(policies, 0);
    assert!(bak.is_dir());
}

/// Overwrites the b-tree page header of `table`'s root page: the file header (user_version) and the schema on page 1
/// stay readable, reading the table fails with "database disk image is malformed".
fn corrupt_table(file: &Path, table: &str) {
    let c = connect(file);
    let page_size: i64 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    let root: i64 = c
        .query_row("SELECT rootpage FROM sqlite_master WHERE name=?1", [table], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(root > 1);
    drop(c);
    let mut f = OpenOptions::new().write(true).open(file).unwrap();
    f.seek(SeekFrom::Start(u64::try_from((root - 1) * page_size).unwrap()))
        .unwrap();
    f.write_all(&[0xFF; 16]).unwrap();
}

#[test]
fn failed_copy_leaves_no_partial_backup() {
    // VACUUM INTO itself fails (a damaged page in the database): the error says so, the empty copy it had started is
    // removed, and no step runs.
    let (dir, file) = load_fixture("v3");
    corrupt_table(&file, "asn_rules");
    let bak = dir.path().join(format!("{DB_NAME}.schema-v3.bak"));

    let err = migrate::run(&mut connect(&file), &file, 6).unwrap_err();
    assert!(
        matches!(&err, StoreError::Backup { database, path, source }
            if database == &file && path == &bak
                && source.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseCorrupt)),
        "{err:?}"
    );
    // M3: the message names the database first and does not say the copy is what is damaged
    let message = err.to_string();
    assert!(
        message.starts_with(&format!("could not back up {} to {}", file.display(), bak.display())),
        "{message}"
    );
    assert!(
        message.contains("reading the database or writing the copy failed"),
        "{message}"
    );
    assert!(!bak.exists(), "a partial copy is left behind");
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".bak"))
        .collect();
    assert!(names.is_empty(), "{names:?}");
    assert_eq!(user_version(&connect(&file)), 3);
}

#[test]
fn db_file_must_be_the_open_database() {
    // M6: the backups and the lock go next to `db_file`; a path that is not the file open on the connection is refused
    // before anything is written
    let (dir, file) = load_fixture("v3");
    let elsewhere = tempfile::tempdir().unwrap();
    let wrong = elsewhere.path().join(DB_NAME);
    fs::write(&wrong, b"").unwrap();
    let err = migrate::run(&mut connect(&file), &wrong, 6).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains(&wrong.display().to_string()), "{err}");
    assert_eq!(user_version(&connect(&file)), 3);
    for d in [dir.path(), elsewhere.path()] {
        let names: Vec<_> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".bak") || n.ends_with(".migrate-lock"))
            .collect();
        assert!(names.is_empty(), "{}: {names:?}", d.display());
    }

    // the same file under another spelling of its path is fine
    let dotted = dir.path().join(".").join(DB_NAME);
    let report = migrate::run(&mut connect(&file), &dotted, 6).unwrap();
    assert_eq!((report.from, report.to), (3, 6));
}

#[test]
fn failed_step_is_rolled_back() {
    // An index on runs.log makes step 5's DROP COLUMN fail after it has already filled run_log: all of step 5 is
    // undone, the database stays a complete v4, and the error names the step.
    let (dir, file) = load_fixture("v4");
    connect(&file)
        .execute_batch("CREATE INDEX runs_log ON runs(log)")
        .unwrap();
    let err = migrate::run(&mut connect(&file), &file, 5).unwrap_err();
    assert!(matches!(err, StoreError::Migration { version: 5, .. }), "{err:?}");
    assert!(err.to_string().contains("schema 5"), "{err}");

    let c = connect(&file);
    assert_eq!(user_version(&c), 4);
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(count("SELECT count(*) FROM sqlite_master WHERE name='run_log'"), 0);
    assert_eq!(count("SELECT count(*) FROM runs WHERE log != ''"), 3);
    assert!(dir.path().join(format!("{DB_NAME}.schema-v4.bak")).is_file());

    // once the obstacle is gone, the next start finishes the job
    c.execute_batch("DROP INDEX runs_log").unwrap();
    drop(c);
    let report = migrate::run(&mut connect(&file), &file, 5).unwrap();
    assert_eq!((report.from, report.to), (4, 5));
    let mut actual = dump::canonical(&connect(&file), dir.path()).unwrap();
    let mut want = expected("v4");
    assert_eq!(take_backups(&mut actual), take_backups(&mut want));
    assert_same_dump("v4 after a failed attempt", &actual, &want);
}

#[test]
fn odd_rows_do_not_stop_the_migration() {
    // Values no release wrote through its UI but a database can hold. Each is carried over as Python did; where
    // Python dropped a row silently or failed, there is a note.
    let (_dir, file) = load_fixture("v3");
    connect(&file)
        .execute_batch(
            "INSERT INTO vpn_rules VALUES('a:b','c'), ('a','b:c');  -- both become 'a:b:c', INSERT OR IGNORE drops one
             UPDATE asn_rules SET name=CAST(X'41C3' AS TEXT) WHERE asn=64501;  -- not UTF-8
             INSERT INTO runs(id,kind,status,triggered_by,started_at,log) VALUES(2,'plan','ok','admin',1,X'6F6E650A74776F');
             UPDATE settings SET value='ban' WHERE key='spamhaus_asndrop';  -- not JSON: Python's json.loads raised",
        )
        .unwrap();
    let mut c = connect(&file);
    let report = migrate::run(&mut c, &file, 5).unwrap();
    assert_eq!((report.from, report.to), (3, 5));
    assert_eq!(report.notes.len(), 2, "{:?}", report.notes);
    assert!(
        report.notes.iter().any(|n| n.contains("vpn_rules row a:b:c")),
        "{:?}",
        report.notes
    );
    assert!(
        report.notes.iter().any(|n| n.contains("spamhaus_asndrop")),
        "{:?}",
        report.notes
    );

    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(
        count("SELECT count(*) FROM policies WHERE source='vpn' AND value='a:b:c'"),
        1
    );
    assert_eq!(count("SELECT count(*) FROM policies"), 10);
    assert_eq!(count("SELECT count(*) FROM policies WHERE source='list'"), 0);
    assert_eq!(count("SELECT count(*) FROM settings WHERE key='spamhaus_asndrop'"), 0);
    let name: Vec<u8> = c
        .query_row("SELECT CAST(name AS BLOB) FROM policies WHERE value='64501'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(name, b"A\xC3", "text is carried over byte for byte");
    let lines: Vec<String> = c
        .prepare("SELECT line FROM run_log WHERE run_id=2 ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(lines, ["one", "two"]);
}

#[test]
fn prototype_with_invalid_action_does_not_stop_start() {
    // Python raised on an unknown action, a missing key and a list as name, and the app did not start (S-8.14). It
    // stored "AS64501" and "AS1", which every reader's int() then raised on, and wrote a list exemption as its repr.
    // Rust skips each of these with a note and imports the rest.
    let dir = tempfile::tempdir().unwrap();
    let config = json!({
        "asns": [
            {"asn": 24940, "name": "HETZNER", "action": "ban", "note": "x"},
            {"asn": 64500, "name": "DROPPED", "action": "drop"},
            {"name": "NO-ASN", "action": "captcha"},
            {"asn": 16509, "action": "captcha"},
            {"asn": "AS64501", "action": "ban"},
            {"asn": 64502, "action": "ban", "name": ["x"]},
        ],
        "vpn_whitelist": [{"provider": "nordvpn"}],
        "exempt_asns": [13335, "AS1"],
        "manual_exempt": ["198.51.100.7", ["x"]],
    });
    fs::write(dir.path().join("config.json"), config.to_string()).unwrap();

    let db = Db::open(dir.path()).unwrap();
    let notes = &db.migration_report().notes;
    let wanted = [
        ("asns[1]", "drop"),
        ("asns[2]", "no \"asn\""),
        ("asns[4]", "not an AS number"),
        ("asns[5]", "list"),
        ("vpn_whitelist[0]", "\"country\""),
        ("exempt_asns[1]", "not an AS number"),
        ("manual_exempt[1]", "list"),
    ];
    assert_eq!(notes.len(), wanted.len(), "{notes:?}");
    for (place, why) in wanted {
        assert!(
            notes.iter().any(|n| n.contains(place) && n.contains(why)),
            "{place}: {notes:?}"
        );
    }
    drop(db);

    let c = connect(&dir.path().join(DB_NAME));
    let rows: Vec<(String, String, String, String)> = c
        .prepare("SELECT source, value, effect, origin FROM policies ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let want = [
        ("asn", "24940", "ban", "import"),
        ("asn", "16509", "captcha", "import"),
        ("asn", "13335", "allow", "manual"),
        ("cidr", "198.51.100.7", "allow", "manual"),
    ];
    let rows: Vec<_> = rows
        .iter()
        .map(|(a, b, c, d)| (a.as_str(), b.as_str(), c.as_str(), d.as_str()))
        .collect();
    assert_eq!(rows, want);
    let setting = |k: &str| -> String {
        c.query_row("SELECT value FROM settings WHERE key=?1", [k], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(setting("migrated_v1"), "true");
    assert_eq!(setting("config_rev"), "2");
    assert_eq!(setting("include_ipv6"), "false");
}
