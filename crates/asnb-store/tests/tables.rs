#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_store::asn_names::{self, AsnName};
use asnb_store::policies::Block;
use asnb_store::prune::{Pruned, prune};
use asnb_store::watch::{self, WatchStatus, Watched};
use asnb_store::{Db, cache, sessions};

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (dir, db)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn status_of(db: &Db, text: &str) -> Option<WatchStatus> {
    db.blocking_read(watch::list)
        .unwrap()
        .into_iter()
        .find(|w| w.ip == text)
        .unwrap()
        .last_status
}

#[test]
fn watch_list_is_ordered_and_counted() {
    let (_d, db) = db();
    let rows = [(ip("2001:db8::1"), "v6".to_owned()), (ip("1.2.3.4"), "v4".to_owned())];
    assert_eq!(db.blocking_write(|tx| watch::add(tx, &rows)).unwrap(), 2);
    assert_eq!(db.blocking_read(watch::count).unwrap(), 2);
    assert_eq!(
        db.blocking_read(watch::list).unwrap(),
        vec![
            Watched {
                ip: "1.2.3.4".into(),
                note: "v4".into(),
                last_status: None
            },
            Watched {
                ip: "2001:db8::1".into(),
                note: "v6".into(),
                last_status: None
            },
        ]
    );
    assert_eq!(
        db.blocking_read(watch::ips).unwrap(),
        vec![ip("1.2.3.4"), ip("2001:db8::1")]
    );
}

#[test]
fn watch_stores_addresses_unmapped() {
    let (_d, db) = db();
    let n = db
        .blocking_write(|tx| {
            watch::add(
                tx,
                &[(ip("::ffff:1.2.3.4"), "m".to_owned()), (ip("1.2.3.4"), "m".to_owned())],
            )
        })
        .unwrap();
    assert_eq!(n, 1, "one distinct address after unmapping");
    assert_eq!(db.blocking_read(watch::list).unwrap()[0].ip, "1.2.3.4");
}

#[test]
fn re_adding_a_watched_ip_keeps_its_status() {
    let (_d, db) = db();
    db.blocking_write(|tx| watch::add(tx, &[(ip("1.2.3.4"), "old".to_owned())]))
        .unwrap();
    let status = BTreeMap::from([("1.2.3.4".to_owned(), Some(Block::Ban))]);
    db.blocking_write(|tx| watch::set_status(tx, &status)).unwrap();
    db.blocking_write(|tx| watch::add(tx, &[(ip("::ffff:1.2.3.4"), "new".to_owned())]))
        .unwrap();
    let rows = db.blocking_read(watch::list).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].note, "new");
    assert_eq!(rows[0].last_status, Some(WatchStatus::Ban));
}

#[test]
fn set_status_stores_none_as_clear() {
    let (_d, db) = db();
    let rows = [(ip("1.2.3.4"), String::new()), (ip("5.6.7.8"), String::new())];
    db.blocking_write(|tx| watch::add(tx, &rows)).unwrap();
    let status = BTreeMap::from([
        ("1.2.3.4".to_owned(), Some(Block::Captcha)),
        ("5.6.7.8".to_owned(), None),
        ("9.9.9.9".to_owned(), Some(Block::Ban)),
    ]);
    db.blocking_write(|tx| watch::set_status(tx, &status)).unwrap();
    assert_eq!(status_of(&db, "1.2.3.4"), Some(WatchStatus::Captcha));
    assert_eq!(status_of(&db, "5.6.7.8"), Some(WatchStatus::Clear));
    let raw: String = db
        .blocking_read(|c| Ok(c.query_row("SELECT last_status FROM watch_ips WHERE ip='5.6.7.8'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(raw, "clear");
    assert_eq!(db.blocking_read(watch::count).unwrap(), 2, "no row for an unknown key");
}

#[test]
fn legacy_watch_rows() {
    let (dir, _) = common::load_fixture("v0_quirks");
    let db = Db::open(dir.path()).unwrap();
    assert_eq!(status_of(&db, "198.51.100.7"), Some(WatchStatus::Ban));
    assert_eq!(
        status_of(&db, "2001:db8::1"),
        Some(WatchStatus::Clear),
        "'frei' reads as clear"
    );
    assert_eq!(status_of(&db, "::ffff:192.0.2.1"), Some(WatchStatus::Clear));
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO watch_ips(ip, note, last_status) VALUES('weird', '', 'other')",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        status_of(&db, "weird"),
        Some(WatchStatus::Clear),
        "unknown text reads as clear"
    );
    let (ips, warnings) = common::capture_warnings(|| db.blocking_read(watch::ips).unwrap());
    assert!(ips.contains(&ip("192.0.2.1")), "{ips:?}");
    assert!(!ips.contains(&ip("::ffff:192.0.2.1")), "{ips:?}");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("weird"), "{warnings:?}");
    // the legacy mapped row goes when its unmapped address is deleted
    assert_eq!(db.blocking_write(|tx| watch::delete(tx, ip("192.0.2.1"))).unwrap(), 1);
    assert_eq!(db.blocking_write(|tx| watch::delete(tx, ip("192.0.2.1"))).unwrap(), 0);
    // and a mapped spelling removes an unmapped row
    assert_eq!(
        db.blocking_write(|tx| watch::delete(tx, ip("::ffff:198.51.100.7")))
            .unwrap(),
        1
    );
    let left: Vec<_> = db
        .blocking_read(watch::list)
        .unwrap()
        .into_iter()
        .map(|w| w.ip)
        .collect();
    assert_eq!(left, vec!["2001:db8::1", "weird"]);
}

#[test]
fn null_watch_status_reads_as_none() {
    let (_d, db) = db();
    db.blocking_write(|tx| watch::add(tx, &[(ip("1.2.3.4"), String::new())]))
        .unwrap();
    assert_eq!(status_of(&db, "1.2.3.4"), None);
}

#[test]
fn cache_respects_max_age_and_bad_json() {
    let (_d, db) = db();
    let key = cache::prefixes_key(64500);
    db.blocking_write(|tx| cache::put(tx, &key, &vec!["192.0.2.0/24".to_owned()], 0.0))
        .unwrap();
    let get = |max_age: f64, now: f64| -> Option<Vec<String>> {
        db.blocking_read(|c| cache::get(c, &key, max_age, now)).unwrap()
    };
    assert_eq!(get(10.0, 5.0), Some(vec!["192.0.2.0/24".to_owned()]));
    assert_eq!(get(10.0, 10.0), None, "Python compared with <");
    assert_eq!(get(10.0, 11.0), None);
    assert!(get(f64::INFINITY, 1e12).is_some());
    // a newer put replaces the value and the age
    db.blocking_write(|tx| cache::put(tx, &key, &Vec::<String>::new(), 100.0))
        .unwrap();
    assert_eq!(get(10.0, 105.0), Some(Vec::new()));

    db.blocking_write(|tx| {
        tx.execute("INSERT INTO cache VALUES('holder:secret-key', 'x', 0)", [])?;
        Ok(())
    })
    .unwrap();
    let (got, warnings) = common::capture_warnings(|| {
        db.blocking_read(|c| cache::get::<String>(c, "holder:secret-key", f64::INFINITY, 1.0))
            .unwrap()
    });
    assert_eq!(got, None);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("holder:secret-key"), "{warnings:?}");
    assert!(
        !warnings[0].contains("x\""),
        "the stored text is not logged: {warnings:?}"
    );
    assert_eq!(
        db.blocking_read(|c| cache::get::<String>(c, "absent", 1.0, 0.0))
            .unwrap(),
        None
    );
}

#[test]
fn cache_keys_match_the_inventory() {
    assert_eq!(cache::prefixes_key(13335), "prefixes:13335");
    assert_eq!(cache::ipinfo_key(ip("192.0.2.1")), "ipinfo:192.0.2.1");
    assert_eq!(cache::holder_key(ip("2001:db8::1")), "holder:2001:db8::1");
    assert_eq!(cache::SPAMHAUS_KEY, "spamhaus_asndrop");
    assert_eq!(cache::vpn_key("nordvpn"), "vpn:nordvpn");
    assert_eq!(cache::asnsize_key(24940), "asnsize:24940");
}

#[test]
fn cache_values_round_trip_as_python_wrote_them() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO cache VALUES('vpn:nordvpn', '[[\"DE\", \"Germany\", \"1.2.3.4\"]]', 0)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let v: Option<Vec<(String, String, String)>> = db
        .blocking_read(|c| cache::get(c, &cache::vpn_key("nordvpn"), f64::INFINITY, 1.0))
        .unwrap();
    assert_eq!(v.unwrap()[0].1, "Germany");
}

#[test]
fn sessions_expire() {
    let (_d, db) = db();
    db.blocking_write(|tx| sessions::create(tx, "h1", "admin", 0.0, 10.0))
        .unwrap();
    let user = |now: f64| db.blocking_read(|c| sessions::user_for(c, "h1", now)).unwrap();
    assert_eq!(user(9.0).as_deref(), Some("admin"));
    assert_eq!(user(10.0), None);
    db.blocking_write(|tx| sessions::create(tx, "h2", "other", 20.0, 10.0))
        .unwrap();
    let rows: i64 = db
        .blocking_read(|c| Ok(c.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(rows, 1, "creating a session removed the expired one");
    assert_eq!(
        db.blocking_read(|c| sessions::user_for(c, "h2", 25.0))
            .unwrap()
            .as_deref(),
        Some("other")
    );
}

#[test]
fn sessions_delete() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        sessions::create(tx, "a", "u", 0.0, 100.0)?;
        sessions::create(tx, "b", "u", 0.0, 100.0)?;
        sessions::create(tx, "c", "u", 0.0, 100.0)
    })
    .unwrap();
    assert_eq!(db.blocking_write(|tx| sessions::delete(tx, "a")).unwrap(), 1);
    assert_eq!(db.blocking_write(|tx| sessions::delete(tx, "a")).unwrap(), 0);
    assert_eq!(db.blocking_write(sessions::delete_all).unwrap(), 2);
    assert_eq!(db.blocking_read(|c| sessions::user_for(c, "b", 1.0)).unwrap(), None);
}

fn name(asn: u32, name: &str) -> AsnName {
    AsnName {
        asn,
        name: name.to_owned(),
        class: "Test".to_owned(),
        cc: "DE".to_owned(),
    }
}

fn load(db: &Db, rows: &[AsnName]) {
    db.blocking_write(|tx| asn_names::replace_all(tx, rows)).unwrap();
}

fn found(db: &Db, q: &str) -> Vec<u32> {
    db.blocking_read(|c| asn_names::search(c, q, 25))
        .unwrap()
        .iter()
        .map(|r| r.asn)
        .collect()
}

#[test]
fn asn_names_replace_info_and_count() {
    let (_d, db) = db();
    load(&db, &[name(1, "One"), name(2, "Two"), name(3, "Three")]);
    load(&db, &[name(2, "Two again"), name(4, "Four")]);
    assert_eq!(db.blocking_read(asn_names::count).unwrap(), 2);
    assert_eq!(db.blocking_read(|c| asn_names::info(c, 1)).unwrap(), None);
    assert_eq!(
        db.blocking_read(|c| asn_names::info(c, 2)).unwrap().unwrap().name,
        "Two again"
    );
    let many = db.blocking_read(|c| asn_names::infos(c, &[2, 3, 4, 4])).unwrap();
    assert_eq!(many.keys().copied().collect::<Vec<_>>(), vec![2, 4]);
    assert_eq!(many[&4].cc, "DE");
    let big: Vec<u32> = (0..1200).collect();
    assert_eq!(db.blocking_read(|c| asn_names::infos(c, &big)).unwrap().len(), 2);
}

#[test]
fn null_class_and_cc_read_as_empty() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        tx.execute("INSERT INTO asn_names VALUES(7, 'Seven', NULL, NULL)", [])?;
        Ok(())
    })
    .unwrap();
    let r = db.blocking_read(|c| asn_names::info(c, 7)).unwrap().unwrap();
    assert_eq!((r.class.as_str(), r.cc.as_str()), ("", ""));
}

#[test]
fn search_escapes_like_wildcards() {
    let (_d, db) = db();
    load(
        &db,
        &[
            name(1, "a%b"),
            name(2, "axb"),
            name(3, "c_d"),
            name(4, "cxd"),
            name(5, "e\\f"),
        ],
    );
    assert_eq!(found(&db, "a%b"), vec![1]);
    assert_eq!(found(&db, "c_d"), vec![3]);
    assert_eq!(found(&db, "e\\f"), vec![5]);
    assert_eq!(found(&db, "%"), vec![1]);
}

#[test]
fn search_by_number_puts_the_exact_match_first() {
    let (_d, db) = db();
    load(
        &db,
        &[
            name(133_350, "Longer"),
            name(13_335, "Exact"),
            name(7, "Other"),
            name(133_351, "Next"),
        ],
    );
    assert_eq!(found(&db, "13335"), vec![13_335, 133_350, 133_351]);
    assert_eq!(found(&db, "as13335"), vec![13_335, 133_350, 133_351]);
    assert_eq!(found(&db, " AS13335 "), vec![13_335, 133_350, 133_351]);
    assert_eq!(db.blocking_read(|c| asn_names::search(c, "1333", 2)).unwrap().len(), 2);
}

#[test]
fn search_by_name_prefers_prefix_then_short() {
    let (_d, db) = db();
    load(
        &db,
        &[
            name(1, "The Hetzner Online"),
            name(2, "Hetzner Online GmbH"),
            name(3, "HETZNER"),
            name(4, "Other"),
        ],
    );
    assert_eq!(found(&db, "hetzner"), vec![3, 2, 1]);
    assert_eq!(found(&db, ""), Vec::<u32>::new());
    assert_eq!(found(&db, "   "), Vec::<u32>::new());
    // too large for an ASN: a name search
    load(&db, &[name(1, "99999999999 Ltd")]);
    assert_eq!(found(&db, "99999999999"), vec![1]);
}

#[test]
fn prune_keeps_the_newest_20000_audit_rows() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        tx.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<20005) \
             INSERT INTO audit_log(ts,user,action) SELECT 0,'u','a' FROM n",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let pruned = db.blocking_write(|tx| prune(tx, 1_000_000.0)).unwrap();
    assert_eq!(
        pruned,
        Pruned {
            audit: 5,
            ..Pruned::default()
        }
    );
    let (min, max, n): (i64, i64, i64) = db
        .blocking_read(|c| {
            Ok(
                c.query_row("SELECT min(id), max(id), count(*) FROM audit_log", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?,
            )
        })
        .unwrap();
    assert_eq!((min, max, n), (6, 20_005, 20_000));
    assert_eq!(
        db.blocking_write(|tx| prune(tx, 1_000_000.0)).unwrap(),
        Pruned::default()
    );
}

#[test]
fn prune_applies_the_other_retention_rules() {
    let (_d, db) = db();
    let now = 1_765_540_000.5; // 2025-12-12
    let week = 7.0 * 86_400.0;
    db.blocking_write(|tx| {
        for (k, at) in [("old", now - week - 1.0), ("edge", now - week), ("new", now - 1.0)] {
            cache::put(tx, k, &1, at)?;
        }
        sessions::create(tx, "live", "u", now, 50.0)?;
        tx.execute("INSERT INTO sessions VALUES('dead', 'u', ?)", [now - 1.0])?;
        // day 2025-06-15 is exactly 180 days before; the day before it goes
        for day in ["2025-06-14", "2025-06-15", "2025-12-12"] {
            tx.execute(
                "INSERT INTO attack_ips(day, ip, alerts, last_seen) VALUES(?, '1.2.3.4', 1, 0)",
                [day],
            )?;
        }
        Ok(())
    })
    .unwrap();
    let pruned = db.blocking_write(|tx| prune(tx, now)).unwrap();
    assert_eq!(
        pruned,
        Pruned {
            cache: 1,
            audit: 0,
            attack_ips: 1,
            sessions: 1
        }
    );
}

fn raw_rows(db: &Db) -> Vec<(String, String, Option<String>)> {
    db.blocking_read(|c| {
        let mut stmt = c.prepare("SELECT ip, note, last_status FROM watch_ips ORDER BY rowid")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    })
    .unwrap()
}

fn insert_raw(db: &Db, rows: &[(&str, &str, Option<&str>)]) {
    db.blocking_write(|tx| {
        for (ip, note, status) in rows {
            tx.execute(
                "INSERT INTO watch_ips(ip, note, last_status) VALUES(?, ?, ?)",
                (ip, note, status),
            )?;
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn adding_over_a_legacy_row_merges_into_one() {
    let (_d, db) = db();
    insert_raw(
        &db,
        &[
            ("::ffff:1.2.3.4", "old", None),
            ("::FFFF:1.2.3.4", "older", Some("ban")),
            ("5.6.7.8", "other", None),
        ],
    );
    let n = db
        .blocking_write(|tx| watch::add(tx, &[(ip("1.2.3.4"), "new".to_owned())]))
        .unwrap();
    assert_eq!(n, 1);
    let rows = raw_rows(&db);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.contains(&("1.2.3.4".to_owned(), "new".to_owned(), Some("ban".to_owned()))),
        "{rows:?}"
    );
}

#[test]
fn ips_lists_each_address_once_unmapped() {
    let (_d, db) = db();
    insert_raw(
        &db,
        &[
            ("::ffff:1.2.3.4", "", None),
            ("1.2.3.4", "", None),
            ("::ffff:9.9.9.9", "", None),
        ],
    );
    assert_eq!(
        db.blocking_read(watch::ips).unwrap(),
        vec![ip("1.2.3.4"), ip("9.9.9.9")]
    );
}

#[test]
fn set_status_reaches_legacy_spellings() {
    let (_d, db) = db();
    insert_raw(&db, &[("::ffff:1.2.3.4", "", None), ("1.2.3.4", "", None)]);
    let status = BTreeMap::from([
        ("1.2.3.4".to_owned(), Some(Block::Ban)),
        ("not an ip".to_owned(), Some(Block::Ban)),
    ]);
    let (res, warnings) = common::capture_warnings(|| db.blocking_write(|tx| watch::set_status(tx, &status)));
    res.unwrap();
    assert!(raw_rows(&db).iter().all(|r| r.2.as_deref() == Some("ban")));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("not an ip"), "{warnings:?}");
}
