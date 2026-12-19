//! Migration 6, the first one of the Rust version (spec §7.2, §7.5, §7.6), on the fixtures Python brought to schema 5.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use asnb_store::settings::{self, keys};
use asnb_store::{Db, MigrationReport, StoreError, dump, migrate};
use common::{DB_NAME, PROTOTYPE_NOW, assert_same_dump, connect, expected, load_fixture, take_backups, user_version};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

const DOCKER_NOTE: &str = "CrowdSec was connected through the Docker socket, which 1.0 no longer supports. Set up the \
                           LAPI connection in Settings → CrowdSec.";
/// The table step 6 adds, as the plan gives it (the canonical dump collapses whitespace; this text has no runs of it).
const PLAN_SNAPSHOT_SQL: &str = "CREATE TABLE plan_snapshot (run_id INTEGER NOT NULL, type TEXT NOT NULL, value TEXT NOT \
                                 NULL, PRIMARY KEY (run_id, type, value)) WITHOUT ROWID";
const V5_FULL_DECISION_NOTE: &str = "Decision duration raised from 96 to 144 hours, three times the run interval of 48 \
                                     hours: with a shorter one every run renewed every decision. Change it in Settings → \
                                     Schedule & safety.";

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn setting(c: &Connection, key: &str) -> Option<String> {
    c.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0))
        .optional()
        .unwrap()
}

/// The settings table of a dump as key → JSON text.
fn settings_of(dump: &Value) -> BTreeMap<String, String> {
    dump["tables"]["settings"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].as_str().unwrap().to_owned()))
        .collect()
}

/// Replaces the settings rows of a dump (sorted by key, as the dump sorts them).
fn set_settings(dump: &mut Value, settings: &BTreeMap<String, String>) {
    dump["tables"]["settings"]["rows"] = settings.iter().map(|(k, v)| json!([k, v])).collect();
}

/// Applies `edit` to the audit row with this id; `[id, ts, user, action, detail]`.
fn edit_audit_row(dump: &mut Value, id: i64, edit: impl FnOnce(&mut Vec<Value>)) {
    let rows = dump["tables"]["audit_log"]["rows"].as_array_mut().unwrap();
    let row = rows.iter_mut().find(|r| r[0] == json!(id)).unwrap();
    edit(row.as_array_mut().unwrap());
}

fn assert_secret(secret: &str) {
    let hex = secret
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .expect("server_secret is a JSON string");
    assert_eq!(hex.len(), 64, "{secret}");
    assert!(
        hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{secret}"
    );
}

/// v5_full after `sql`, migrated to 6.
fn v5_full_with(sql: &str) -> (tempfile::TempDir, PathBuf, MigrationReport) {
    let (dir, file) = load_fixture("v5_full");
    connect(&file).execute_batch(sql).unwrap();
    let report = migrate::run(&mut connect(&file), &file, 6).unwrap();
    assert_eq!((report.from, report.to), (5, 6));
    (dir, file, report)
}

#[test]
fn v5_full_to_v6() {
    let (dir, file) = load_fixture("v5_full");
    let mut c = connect(&file);
    let report = migrate::run(&mut c, &file, 6).unwrap();
    let prototype_notes = migrate::import_prototype(&mut c, dir.path(), PROTOTYPE_NOW).unwrap();
    assert!(prototype_notes.is_empty(), "{prototype_notes:?}");

    let bak = dir.path().join(format!("{DB_NAME}.schema-v5.bak"));
    assert_eq!((report.from, report.to), (5, 6));
    assert_eq!(report.backups, std::slice::from_ref(&bak));
    assert_eq!(report.notes, [DOCKER_NOTE, V5_FULL_DECISION_NOTE]);

    let mut actual = dump::canonical(&c, dir.path()).unwrap();
    let mut want = expected("v5_full");
    assert_eq!(take_backups(&mut actual), json!([format!("{DB_NAME}.schema-v5.bak")]));
    take_backups(&mut want);

    // settings: Docker mode gone, the adoption flag set, dead local account removed (auth_mode is proxy), decision
    // duration raised to 3 × 48, a new secret; no OIDC keys and no limits (code defaults apply)
    let mut got = settings_of(&actual);
    assert_secret(&got.remove("server_secret").unwrap());
    let mut want_settings = settings_of(&want);
    assert_eq!(want_settings["crowdsec_mode"], r#""docker""#);
    assert_eq!(want_settings["decision_hours"], "96");
    assert_eq!(want_settings["auth_mode"], r#""proxy""#);
    for key in ["docker_container", "local_password_hash", "local_user"] {
        assert!(want_settings.remove(key).is_some(), "{key}");
    }
    want_settings.insert("crowdsec_mode".into(), "null".into());
    want_settings.insert("adopt_cscli_decisions".into(), "true".into());
    want_settings.insert("decision_hours".into(), "144".into());
    assert_eq!(got, want_settings);
    set_settings(&mut actual, &got);
    set_settings(&mut want, &want_settings);

    // audit: the notification URL masked as Python's notify.mask writes it, the legacy action renamed
    edit_audit_row(&mut want, 2, |r| {
        assert_eq!(r[4], json!(r#"{"notify_url": "https://ntfy.example/secret-topic"}"#));
        r[4] = json!(r#"{"notify_url": "https://ntfy.example/***"}"#);
    });
    edit_audit_row(&mut want, 3, |r| {
        assert_eq!(r[3], json!("proxy.names_learned"));
        r[3] = json!("proxy.name_learned");
    });

    want["tables"]["plan_snapshot"] =
        json!({"columns": ["run_id", "type", "value"], "rows": [], "sql": PLAN_SNAPSHOT_SQL});
    want["user_version"] = json!(6);
    assert_same_dump("v5_full → 6", &actual, &want);

    // the values read back through the runtime settings
    assert_eq!(settings::get(&c, &keys::CROWDSEC_MODE).unwrap(), None);
    assert!(settings::get(&c, &keys::ADOPT_CSCLI_DECISIONS).unwrap());
    assert_eq!(settings::get(&c, &keys::DECISION_HOURS).unwrap(), 144);
    let secret = settings::get(&c, &keys::SERVER_SECRET).unwrap().unwrap();
    assert_eq!(setting(&c, "server_secret").unwrap(), format!("\"{secret}\""));
    assert_eq!(settings::get(&c, &keys::MAX_RANGES).unwrap(), 150_000);

    // the backup is the v5 database as it was
    let mut backup = dump::canonical(&connect(&bak), dir.path()).unwrap();
    let mut v5 = expected("v5_full");
    take_backups(&mut backup);
    take_backups(&mut v5);
    assert_same_dump("v5 backup", &backup, &v5);
}

#[test]
fn upgrade_from_below_5_also_keeps_a_v5_copy() {
    // Python 0.7.16 refuses a v6 database and tells the user to restore asn-blocker.db.schema-v5.bak: an upgrade that
    // starts below 5 takes that copy too, after step 5 and before step 6. It is what Python made of the same input.
    for (name, from) in [("v3", 3), ("v0_020", 0)] {
        let (dir, file) = load_fixture(name);
        let report = migrate::run(&mut connect(&file), &file, 6).unwrap();
        assert_eq!((report.from, report.to), (from, 6), "{name}");
        let first = format!("{DB_NAME}.schema-v{from}.bak");
        let v5 = format!("{DB_NAME}.schema-v5.bak");
        let mut actual = dump::canonical(&connect(&file), dir.path()).unwrap();
        assert_eq!(take_backups(&mut actual), json!([first, v5]), "{name}");
        let (first, v5) = (dir.path().join(first), dir.path().join(v5));
        assert_eq!(report.backups, [first, v5.clone()], "{name}: in the order taken");
        assert_eq!(mode(&v5), 0o600, "{name}");

        let mut backup = dump::canonical(&connect(&v5), dir.path()).unwrap();
        let mut want = expected(name);
        take_backups(&mut backup);
        take_backups(&mut want);
        assert_same_dump(&format!("{name}: schema-v5.bak"), &backup, &want);
    }
}

#[test]
fn v0_quirks_audit_is_cleaned() {
    let (dir, file) = load_fixture("v0_quirks");
    let mut c = connect(&file);
    let report = migrate::run(&mut c, &file, 6).unwrap();
    assert_eq!((report.from, report.to), (0, 6));
    assert!(report.notes.is_empty(), "{:?}", report.notes);

    let rows: Vec<(i64, String, Option<String>)> = c
        .prepare("SELECT id, action, detail FROM audit_log ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        rows.iter()
            .all(|(_, _, d)| !d.as_deref().unwrap_or("").contains("secret-topic")),
        "{rows:?}"
    );
    assert!(rows.iter().all(|(_, a, _)| a != "proxy.names_learned"), "{rows:?}");
    // key order and the other members as Python wrote them
    assert_eq!(
        rows[3].2.as_deref(),
        Some(r#"{"notify_url": "https://ntfy.example/***", "notify_format": "ntfy"}"#)
    );
    assert_eq!(
        (rows[4].1.as_str(), rows[4].2.as_deref()),
        ("proxy.name_learned", Some(r#"{"names": ["gerbil"]}"#))
    );

    // every other audit row is unchanged
    let mut want = expected("v0_quirks");
    edit_audit_row(&mut want, 4, |r| {
        r[4] = json!(r#"{"notify_url": "https://ntfy.example/***", "notify_format": "ntfy"}"#)
    });
    edit_audit_row(&mut want, 5, |r| r[3] = json!("proxy.name_learned"));
    let actual = dump::canonical(&c, dir.path()).unwrap();
    assert_eq!(actual["tables"]["audit_log"], want["tables"]["audit_log"]);
    assert_eq!(actual["tables"]["sqlite_sequence"], want["tables"]["sqlite_sequence"]);
}

#[test]
fn odd_audit_rows_are_left_alone() {
    // Values the migration cannot or must not mask stay byte for byte; only real http(s) URLs under notify_url change.
    let odd = [
        (101, r#"{"notify_url": "https://h.example/secret"#), // not valid JSON
        (102, r#"["https://h.example/secret"]"#),             // not an object
        (103, r#"{"notify_url": null}"#),                     // not a string
        (104, r#"{"notify_url": ""}"#),                       // notifications off
        (105, r#"{"notify_url": "not a url"}"#),              // not a URL
        (106, r#"{"notify_url": "https://ntfy.example/***"}"#), // already masked
        (107, r#"{"url": "https://ntfy.example/***", "format": "ntfy"}"#), // notify.put of today
    ];
    let mut sql = String::new();
    for (id, detail) in odd {
        sql.push_str(&format!(
            "INSERT INTO audit_log VALUES({id}, 1765538000.0, 'admin', 'settings.put', '{detail}');"
        ));
    }
    sql.push_str(
        "INSERT INTO audit_log VALUES(108, 1765538000.0, 'admin', 'settings.put',
           CAST(X'7B226E6F746966795F75726C223A202268747470733A2F2F682E6578616D706C652FFF227D' AS TEXT));  -- not UTF-8: does not parse
         INSERT INTO audit_log VALUES(109, 1765538000.0, 'admin', 'settings.put', X'7B7D');
         INSERT INTO audit_log VALUES(110, 1765538000.0, 'admin', 'settings.put',
           '{\"notify_url\":\"HTTPS://u:p@[2001:db8::1]:8443/t?k=1#f\",\"note\":\"\\u00fc\",\"n\":1.0e+16}');",
    );
    let (_dir, file, _report) = v5_full_with(&sql);

    let c = connect(&file);
    let detail = |id: i64| -> Vec<u8> {
        c.query_row("SELECT CAST(detail AS BLOB) FROM audit_log WHERE id=?1", [id], |r| {
            r.get(0)
        })
        .unwrap()
    };
    for (id, d) in odd {
        assert_eq!(String::from_utf8(detail(id)).unwrap(), d, "row {id}");
    }
    assert_eq!(
        detail(108),
        b"{\"notify_url\": \"https://h.example/\xFF\"}",
        "not UTF-8"
    );
    let kind: String = c
        .query_row("SELECT typeof(detail) FROM audit_log WHERE id=109", [], |r| r.get(0))
        .unwrap();
    assert_eq!((kind.as_str(), detail(109)), ("blob", b"{}".to_vec()));
    // a masked row is written as Python's json.dumps writes it; the other members keep their text
    assert_eq!(
        String::from_utf8(detail(110)).unwrap(),
        r#"{"notify_url": "https://2001:db8::1:8443/***", "note": "\u00fc", "n": 1.0e+16}"#
    );
}

#[test]
fn caps_are_raised_to_the_applied_state() {
    // R4: v5_full plus generated /24 ban rows, 150,100 rows in all (the fixture's 2 ban and 1 captcha rows included:
    // the count covers both types, without the captcha row the limit would be 165,109).
    let (_dir, file) = load_fixture("v5_full");
    {
        let mut c = connect(&file);
        let tx = c.transaction().unwrap();
        let before: i64 = tx.query_row("SELECT count(*) FROM applied", [], |r| r.get(0)).unwrap();
        assert_eq!(before, 3);
        let mut ins = tx.prepare("INSERT INTO applied VALUES('ban', ?1)").unwrap();
        for i in 0..150_097_u32 {
            let (a, b, d) = (11 + i / 65_536, (i / 256) % 256, i % 256);
            ins.execute(params![format!("{a}.{b}.{d}.0/24")]).unwrap();
        }
        drop(ins);
        tx.commit().unwrap();
    }
    let c = connect(&file);
    let rows: i64 = c.query_row("SELECT count(*) FROM applied", [], |r| r.get(0)).unwrap();
    assert_eq!(rows, 150_100);
    drop(c);

    let mut c = connect(&file);
    let report = migrate::run(&mut c, &file, 6).unwrap();
    assert_eq!(
        report.notes,
        [
            DOCKER_NOTE,
            V5_FULL_DECISION_NOTE,
            "Range limit raised from 150,000 to 165,110: the last applied state has 150,100 ranges, and runs above \
             the limit are stopped. Change it in Settings → Schedule & safety.",
        ]
    );
    assert_eq!(setting(&c, "max_ranges").as_deref(), Some("165110"));
    assert_eq!(settings::get(&c, &keys::MAX_RANGES).unwrap(), 165_110);
    // 150,100 /24s are 38 million addresses, below 2^29: that limit keeps its default and gets no row
    assert_eq!(setting(&c, "max_v4_addresses"), None);
    assert_eq!(setting(&c, "max_v6_units"), None);
    assert_eq!(settings::get(&c, &keys::MAX_V4_ADDRESSES).unwrap(), 1 << 29);
}

#[test]
fn address_caps_are_raised_to_the_applied_state() {
    // Each family is just above its limit only with both types counted: 0.0.0.0/3 alone is exactly 2^29 addresses and
    // 2000::/12 exactly 2^36 /48s, which is not above. A value that is not a network counts as a range only.
    let (_dir, file, report) = v5_full_with(
        "DELETE FROM applied;
         INSERT INTO applied VALUES('ban', '0.0.0.0/3'), ('captcha', '192.0.2.0/24'), ('ban', '2000::/12'),
           ('captcha', '3000::/48'), ('ban', 'not a network');",
    );
    assert_eq!(
        report.notes,
        [
            DOCKER_NOTE,
            V5_FULL_DECISION_NOTE,
            "IPv4 address limit raised from 536,870,912 to 590,558,285: the last applied state has 536,871,168 IPv4 \
             addresses, and runs above the limit are stopped. Change it in Settings → Schedule & safety.",
            "IPv6 limit raised from 68,719,476,736 to 75,591,424,411: the last applied state has 68,719,476,737 IPv6 \
             /48 networks, and runs above the limit are stopped. Change it in Settings → Schedule & safety.",
        ]
    );
    let c = connect(&file);
    assert_eq!(setting(&c, "max_ranges"), None);
    assert_eq!(setting(&c, "max_v4_addresses").as_deref(), Some("590558285"));
    assert_eq!(setting(&c, "max_v6_units").as_deref(), Some("75591424411"));
    assert_eq!(settings::get(&c, &keys::MAX_V4_ADDRESSES).unwrap(), 590_558_285);
    assert_eq!(settings::get(&c, &keys::MAX_V6_UNITS).unwrap(), 75_591_424_411);

    // exactly at the limits: nothing is raised
    let (_dir, file, report) = v5_full_with(
        "DELETE FROM applied;
         INSERT INTO applied VALUES('ban', '0.0.0.0/3'), ('ban', '2000::/12');",
    );
    assert_eq!(report.notes, [DOCKER_NOTE, V5_FULL_DECISION_NOTE]);
    let c = connect(&file);
    for key in ["max_ranges", "max_v4_addresses", "max_v6_units"] {
        assert_eq!(setting(&c, key), None, "{key}");
    }
}

#[test]
fn decision_hours_use_defaults_where_absent() {
    // R10: stored values, else the defaults (interval 48, decision 168); written only when below 3 × interval.
    let cases = [
        // (interval_hours row, decision_hours row, stored afterwards, note)
        (
            Some("72"),
            None,
            Some("216"),
            Some("from 168 to 216 hours, three times the run interval of 72 hours"),
        ),
        (
            None,
            Some("100"),
            Some("144"),
            Some("from 100 to 144 hours, three times the run interval of 48 hours"),
        ),
        (Some("48"), Some("144"), Some("144"), None),
        (None, None, None, None),
        (Some("null"), Some("120"), Some("144"), Some("from 120 to 144 hours")),
    ];
    for (interval, decision, after, note) in cases {
        let mut sql = "DELETE FROM settings WHERE key IN ('interval_hours', 'decision_hours');".to_owned();
        if let Some(v) = interval {
            sql.push_str(&format!("INSERT INTO settings VALUES('interval_hours', '{v}');"));
        }
        if let Some(v) = decision {
            sql.push_str(&format!("INSERT INTO settings VALUES('decision_hours', '{v}');"));
        }
        let (_dir, file, report) = v5_full_with(&sql);
        let case = format!("interval {interval:?}, decision {decision:?}");
        assert_eq!(setting(&connect(&file), "decision_hours").as_deref(), after, "{case}");
        let notes: Vec<_> = report
            .notes
            .iter()
            .filter(|n| n.starts_with("Decision duration"))
            .collect();
        match note {
            Some(part) => assert!(notes.len() == 1 && notes[0].contains(part), "{case}: {notes:?}"),
            None => assert!(notes.is_empty(), "{case}: {notes:?}"),
        }
    }
}

#[test]
fn only_dead_data_is_removed() {
    // A local account stays in local mode; LAPI mode and its settings stay; docker_container goes in every mode.
    let (_dir, file, report) = v5_full_with(
        "UPDATE settings SET value='\"local\"' WHERE key='auth_mode';
         UPDATE settings SET value='\"lapi\"' WHERE key='crowdsec_mode';",
    );
    assert_eq!(report.notes, [V5_FULL_DECISION_NOTE]);
    let c = connect(&file);
    assert_eq!(setting(&c, "local_user").as_deref(), Some(r#""admin""#));
    assert!(setting(&c, "local_password_hash").unwrap().starts_with(r#""scrypt$"#));
    assert_eq!(setting(&c, "crowdsec_mode").as_deref(), Some(r#""lapi""#));
    assert_eq!(setting(&c, "docker_container"), None);
    assert_eq!(setting(&c, "adopt_cscli_decisions"), None);

    // not set up (after reset-auth): the old local account is dead too
    let (_dir, file, _report) = v5_full_with("UPDATE settings SET value='null' WHERE key='auth_mode';");
    let c = connect(&file);
    assert_eq!(setting(&c, "local_user"), None);
    assert_eq!(setting(&c, "local_password_hash"), None);

    // an existing server_secret is kept
    let secret = format!("\"{}\"", "ab".repeat(32));
    let (_dir, file, _report) = v5_full_with(&format!("INSERT INTO settings VALUES('server_secret', '{secret}');"));
    assert_eq!(setting(&connect(&file), "server_secret"), Some(secret));
}

#[test]
fn step6_is_not_run_twice() {
    let (dir, file) = load_fixture("v5_full");
    let first = migrate::run(&mut connect(&file), &file, 6).unwrap();
    assert_eq!((first.from, first.to), (5, 6));
    let c = connect(&file);
    let secret = setting(&c, "server_secret").unwrap();
    let before = dump::canonical(&c, dir.path()).unwrap();
    drop(c);

    let second = migrate::run(&mut connect(&file), &file, 6).unwrap();
    assert_eq!(
        second,
        MigrationReport {
            from: 6,
            to: 6,
            backups: Vec::new(),
            notes: Vec::new()
        }
    );
    let c = connect(&file);
    assert_eq!(setting(&c, "server_secret"), Some(secret));
    assert_eq!(dump::canonical(&c, dir.path()).unwrap(), before);
}

#[test]
fn failed_step_6_is_rolled_back() {
    // A plan_snapshot table that is already there makes step 6 fail after it has changed CrowdSec mode and written the
    // secret: all of it is undone and the database stays a complete v5.
    let (dir, file) = load_fixture("v5_full");
    connect(&file).execute_batch("CREATE TABLE plan_snapshot (x)").unwrap();
    let err = migrate::run(&mut connect(&file), &file, 6).unwrap_err();
    assert!(matches!(err, StoreError::Migration { version: 6, .. }), "{err:?}");
    assert!(err.to_string().contains("schema 6"), "{err}");

    let c = connect(&file);
    assert_eq!(user_version(&c), 5);
    let mut actual = dump::canonical(&c, dir.path()).unwrap();
    let mut want = expected("v5_full");
    assert_eq!(take_backups(&mut actual), json!([format!("{DB_NAME}.schema-v5.bak")]));
    take_backups(&mut want);
    want["tables"]["plan_snapshot"] = json!({"columns": ["x"], "rows": [], "sql": "CREATE TABLE plan_snapshot (x)"});
    assert_same_dump("v5_full after a failed step 6", &actual, &want);

    // once the obstacle is gone, the next start finishes the job
    c.execute_batch("DROP TABLE plan_snapshot").unwrap();
    drop(c);
    let report = migrate::run(&mut connect(&file), &file, 6).unwrap();
    assert_eq!((report.from, report.to), (5, 6));
    assert_eq!(report.notes, [DOCKER_NOTE, V5_FULL_DECISION_NOTE]);
}

#[test]
fn fresh_database_ends_at_latest() {
    assert_eq!(migrate::LATEST, 6);
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let report = db.migration_report();
    assert_eq!((report.from, report.to), (0, 6));
    assert!(report.backups.is_empty(), "{:?}", report.backups);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
    drop(db);

    let c = connect(&dir.path().join(DB_NAME));
    assert_eq!(user_version(&c), 6);
    let actual = dump::canonical(&c, dir.path()).unwrap();
    assert_eq!(actual["backups"], json!([]));
    // R16: only the secret is written; every other key of step 6 reads as its code default
    let settings = settings_of(&actual);
    assert_eq!(settings.keys().collect::<Vec<_>>(), ["server_secret"]);
    assert_secret(&settings["server_secret"]);
    assert_eq!(
        actual["tables"]["plan_snapshot"],
        json!({"columns": ["run_id", "type", "value"], "rows": [], "sql": PLAN_SNAPSHOT_SQL})
    );

    // two fresh databases get different secrets
    let other = tempfile::tempdir().unwrap();
    drop(Db::open(other.path()).unwrap());
    let c2 = connect(&other.path().join(DB_NAME));
    assert_ne!(setting(&c2, "server_secret"), setting(&c, "server_secret"));
}
