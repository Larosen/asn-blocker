#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use asnb_store::Db;
use asnb_store::attackers::{self, DayHit};

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (dir, db)
}

fn hit(day: &str, ip: &str, asn: Option<u32>, name: &str, alerts: u64, sc: &[&str], last: f64) -> DayHit {
    DayHit {
        day: day.into(),
        ip: ip.parse::<IpAddr>().unwrap(),
        asn,
        as_name: name.into(),
        alerts,
        scenarios: sc.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>(),
        paths: BTreeSet::new(),
        last_seen: last,
    }
}

fn put(db: &Db, hits: &[DayHit]) {
    db.blocking_write(|tx| attackers::record(tx, hits)).unwrap();
}

#[test]
fn record_accumulates_per_day_and_ip() {
    let (_d, db) = db();
    put(
        &db,
        &[hit(
            "2026-01-05",
            "198.51.100.1",
            Some(64500),
            "Old",
            1,
            &["a/x"],
            100.0,
        )],
    );
    put(&db, &[hit("2026-01-05", "198.51.100.1", None, "", 1, &["b/y"], 50.0)]);
    let row: (i64, String, f64, Option<i64>, String) = db
        .blocking_read(|c| {
            Ok(c.query_row(
                "SELECT alerts, scenarios, last_seen, asn, as_name FROM attack_ips",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?)
        })
        .unwrap();
    assert_eq!(
        row,
        (2, r#"["a/x", "b/y"]"#.to_owned(), 100.0, Some(64500), "Old".to_owned())
    );
    // a later name replaces the stored one, a later ASN replaces it too
    put(
        &db,
        &[hit("2026-01-05", "198.51.100.1", Some(64501), "New", 1, &[], 200.0)],
    );
    let (asn, name, last): (i64, String, f64) = db
        .blocking_read(|c| {
            Ok(c.query_row("SELECT asn, as_name, last_seen FROM attack_ips", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?)
        })
        .unwrap();
    assert_eq!((asn, name.as_str(), last), (64501, "New", 200.0));
}

#[test]
fn record_keeps_the_first_twenty_scenarios_sorted() {
    let (_d, db) = db();
    let names: Vec<String> = (0..30).map(|i| format!("a/s{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    put(&db, &[hit("2026-01-05", "198.51.100.1", Some(1), "", 1, &refs, 1.0)]);
    let rows = db.blocking_read(|c| attackers::ips_of(c, 1, "2026-01-01", 10)).unwrap();
    let got: Vec<String> = db
        .blocking_read(|c| Ok(c.query_row("SELECT scenarios FROM attack_ips", [], |r| r.get::<_, String>(0))?))
        .map(|s| serde_json::from_str(&s).unwrap())
        .unwrap();
    assert_eq!(got, names[..20].to_vec());
    assert_eq!(rows[0].3, names[..5].to_vec());
}

#[test]
fn report_uses_the_given_day_window() {
    let (_d, db) = db();
    put(
        &db,
        &[
            hit("2026-01-01", "198.51.100.1", Some(1), "One", 3, &["a/x"], 10.0),
            hit("2026-01-09", "198.51.100.2", Some(1), "One", 2, &["a/x", "b/y"], 90.0),
            hit("2026-01-09", "198.51.100.3", Some(1), "One", 1, &["a/x"], 95.0),
            hit("2026-01-09", "203.0.113.1", Some(2), "Two", 9, &["c/z"], 91.0),
            hit("2026-01-09", "203.0.113.2", None, "", 9, &["c/z"], 91.0),
        ],
    );
    let all = db.blocking_read(|c| attackers::report(c, "2026-01-01", 100)).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].asn, 1);
    assert_eq!(
        (all[0].ips, all[0].alerts, all[0].first_day.as_str()),
        (3, 6, "2026-01-01")
    );
    assert_eq!(all[0].last_seen, 95.0);
    assert_eq!(all[0].as_name, "One");
    let late = db.blocking_read(|c| attackers::report(c, "2026-01-03", 100)).unwrap();
    assert_eq!(late.len(), 2);
    assert_eq!(
        (late[0].asn, late[0].ips, late[0].alerts, late[0].first_day.as_str()),
        (1, 2, 3, "2026-01-09")
    );
    let limited = db.blocking_read(|c| attackers::report(c, "2026-01-03", 1)).unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(
        db.blocking_read(attackers::first_day).unwrap().as_deref(),
        Some("2026-01-01")
    );
    let (_d2, empty) = self::db();
    assert_eq!(empty.blocking_read(attackers::first_day).unwrap(), None);
}

#[test]
fn unresolved_ips_backfill_and_active_asns() {
    let (_d, db) = db();
    put(
        &db,
        &[
            hit("2026-01-08", "198.51.100.1", None, "", 1, &[], 1.0),
            hit("2026-01-09", "198.51.100.1", None, "", 1, &[], 2.0),
            hit("2026-01-09", "198.51.100.2", None, "", 1, &[], 2.0),
            hit("2026-01-09", "203.0.113.1", Some(7), "", 1, &[], 2.0),
            hit("2026-01-09", "203.0.113.2", Some(7), "", 1, &[], 2.0),
            hit("2026-01-02", "203.0.113.3", Some(7), "", 1, &[], 2.0),
            hit("2026-01-09", "192.0.2.1", Some(8), "", 1, &[], 2.0),
        ],
    );
    let mut un = db.blocking_read(|c| attackers::unresolved_ips(c, 10)).unwrap();
    un.sort();
    assert_eq!(un, ["198.51.100.1", "198.51.100.2"]);
    assert_eq!(db.blocking_read(|c| attackers::unresolved_ips(c, 1)).unwrap().len(), 1);
    assert_eq!(
        db.blocking_write(|tx| attackers::backfill(tx, "198.51.100.1", 9))
            .unwrap(),
        2
    );
    // a row that already has an ASN is not overwritten
    assert_eq!(
        db.blocking_write(|tx| attackers::backfill(tx, "198.51.100.1", 10))
            .unwrap(),
        0
    );
    assert_eq!(
        db.blocking_read(|c| attackers::unresolved_ips(c, 10)).unwrap(),
        ["198.51.100.2"]
    );
    let act = db
        .blocking_read(|c| attackers::active_asns(c, "2026-01-05", 1, 10))
        .unwrap();
    assert_eq!(act, [(7, 2), (8, 1), (9, 1)]);
    let act = db
        .blocking_read(|c| attackers::active_asns(c, "2026-01-01", 3, 10))
        .unwrap();
    assert_eq!(act, [(7, 3)]);
    let act = db
        .blocking_read(|c| attackers::active_asns(c, "2026-01-01", 1, 1))
        .unwrap();
    assert_eq!(act, [(7, 3)]);
}

#[test]
fn scenario_counts_and_ips_of() {
    let (_d, db) = db();
    put(
        &db,
        &[
            hit("2026-01-08", "198.51.100.1", Some(1), "", 2, &["a/x", "b/y"], 5.0),
            hit("2026-01-09", "198.51.100.1", Some(1), "", 3, &["a/x", "c/z"], 9.0),
            hit("2026-01-09", "198.51.100.2", Some(1), "", 1, &["a/x"], 7.0),
            hit("2026-01-01", "198.51.100.2", Some(1), "", 1, &["old/old"], 1.0),
            hit("2026-01-09", "203.0.113.1", Some(2), "", 1, &["d/w"], 7.0),
        ],
    );
    let counts = db
        .blocking_read(|c| attackers::scenario_counts(c, "2026-01-05"))
        .unwrap();
    let want: BTreeMap<u32, BTreeMap<String, u64>> = BTreeMap::from([
        (
            1,
            BTreeMap::from([("a/x".into(), 3), ("b/y".into(), 1), ("c/z".into(), 1)]),
        ),
        (2, BTreeMap::from([("d/w".into(), 1)])),
    ]);
    assert_eq!(counts, want);
    let ips = db.blocking_read(|c| attackers::ips_of(c, 1, "2026-01-05", 10)).unwrap();
    assert_eq!(
        ips,
        vec![
            (
                "198.51.100.1".to_owned(),
                5,
                9.0,
                vec!["a/x".to_owned(), "b/y".to_owned(), "c/z".to_owned()],
                Vec::<String>::new()
            ),
            (
                "198.51.100.2".to_owned(),
                1,
                7.0,
                vec!["a/x".to_owned()],
                Vec::<String>::new()
            ),
        ]
    );
    assert_eq!(
        db.blocking_read(|c| attackers::ips_of(c, 1, "2026-01-05", 1))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_scenario_name_with_a_pipe_round_trips() {
    let (_d, db) = db();
    put(
        &db,
        &[
            hit("2026-01-05", "198.51.100.1", Some(64500), "A", 1, &["a|b", "c"], 1.0),
            hit("2026-01-06", "198.51.100.1", Some(64500), "A", 1, &["d"], 2.0),
        ],
    );
    let rows = db
        .blocking_read(|c| attackers::ips_of(c, 64500, "2026-01-01", 10))
        .unwrap();
    assert_eq!(rows[0].3, vec!["a|b", "c", "d"]);
}

#[test]
fn rows_with_unparsable_scenarios_are_skipped() {
    let (_d, db) = db();
    put(
        &db,
        &[
            hit("2026-01-05", "198.51.100.1", Some(64500), "A", 1, &["ssh"], 1.0),
            hit("2026-01-05", "198.51.100.2", Some(64500), "A", 1, &["x"], 1.0),
        ],
    );
    db.blocking_write(|tx| {
        tx.execute("UPDATE attack_ips SET scenarios='not json' WHERE ip='198.51.100.2'", [])?;
        Ok(())
    })
    .unwrap();
    let rows = db
        .blocking_read(|c| attackers::ips_of(c, 64500, "2026-01-01", 10))
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].3.len() + rows[1].3.len(), 1);
    let counts = db
        .blocking_read(|c| attackers::scenario_counts(c, "2026-01-01"))
        .unwrap();
    assert_eq!(counts[&64500], BTreeMap::from([("ssh".to_owned(), 1)]));
    // recording over the bad row replaces it instead of failing
    put(
        &db,
        &[hit("2026-01-05", "198.51.100.2", Some(64500), "A", 1, &["y"], 2.0)],
    );
}

#[test]
fn request_paths_merge_per_day_and_show_per_ip() {
    let (_d, db) = db();
    let mut a = hit("2026-01-05", "198.51.100.1", Some(1), "", 1, &["a/x"], 5.0);
    a.paths.insert("GET /wp-login.php".to_owned());
    let mut b = hit("2026-01-05", "198.51.100.1", Some(1), "", 1, &["a/x"], 6.0);
    b.paths.insert("GET /.env".to_owned());
    let mut c = hit("2026-01-06", "198.51.100.1", Some(1), "", 1, &["a/x"], 7.0);
    c.paths.insert("GET /.env".to_owned());
    put(&db, &[a]);
    put(&db, &[b, c]);
    let ips = db.blocking_read(|c| attackers::ips_of(c, 1, "2026-01-05", 10)).unwrap();
    assert_eq!(ips.len(), 1);
    assert_eq!(ips[0].4, vec!["GET /.env".to_owned(), "GET /wp-login.php".to_owned()]);
}
