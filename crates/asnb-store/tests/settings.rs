#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use asnb_store::Db;
use asnb_store::settings::{AuthMode, VpnMode, bump_rev, get, keys, put};
use rusqlite::params;

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (dir, db)
}

fn raw(db: &Db, key: &str, value: &str) {
    let (k, v) = (key.to_owned(), value.to_owned());
    db.blocking_write(move |tx| {
        tx.execute(
            "INSERT OR REPLACE INTO settings(key,value) VALUES(?1,?2)",
            params![k, v],
        )?;
        Ok(())
    })
    .unwrap();
}

fn text(db: &Db, key: &str) -> String {
    let k = key.to_owned();
    db.blocking_write(move |tx| Ok(tx.query_row("SELECT value FROM settings WHERE key=?1", [k], |r| r.get(0))?))
        .unwrap()
}

#[test]
fn absent_key_gives_default_and_stored_null_stays_null() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        assert_eq!(get(tx, &keys::INTERVAL_HOURS)?, 48);
        assert_eq!(get(tx, &keys::PUBLIC_URL)?, None);
        assert!(put(tx, &keys::PUBLIC_URL, &None)?);
        assert_eq!(get(tx, &keys::PUBLIC_URL)?, None);
        Ok(())
    })
    .unwrap();
    assert_eq!(text(&db, "public_url"), "null");
}

#[test]
fn stored_null_for_non_option_gives_default() {
    let (_d, db) = db();
    raw(&db, "interval_hours", "null");
    raw(&db, "lapi_url", "not json");
    db.blocking_write(|tx| {
        assert_eq!(get(tx, &keys::INTERVAL_HOURS)?, 48);
        assert_eq!(get(tx, &keys::LAPI_URL)?, "http://crowdsec:8080");
        Ok(())
    })
    .unwrap();
}

#[test]
fn put_unchanged_value_is_a_no_op() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        assert!(put(tx, &keys::INTERVAL_HOURS, &48)?);
        assert!(!put(tx, &keys::INTERVAL_HOURS, &48)?);
        assert!(put(tx, &keys::INTERVAL_HOURS, &49)?);
        Ok(())
    })
    .unwrap();
}

#[test]
fn put_compares_parsed_json_not_text() {
    let (_d, db) = db();
    raw(&db, "trusted_proxies", r#"["10.9.9.9/32", "gerbil"]"#);
    db.blocking_write(|tx| {
        let v = vec!["10.9.9.9/32".to_owned(), "gerbil".to_owned()];
        assert!(!put(tx, &keys::TRUSTED_PROXIES, &v)?);
        Ok(())
    })
    .unwrap();
    assert_eq!(text(&db, "trusted_proxies"), r#"["10.9.9.9/32", "gerbil"]"#);
}

#[test]
fn reads_python_encoded_values() {
    let (_d, db) = db();
    let hash = format!("scrypt${}${}", "ab".repeat(16), "cd".repeat(64));
    raw(&db, "local_password_hash", &format!("\"{hash}\""));
    raw(&db, "attackers_updated", "1765540000.123456");
    raw(&db, "vpn_modes", r#"{"nordvpn": "net"}"#);
    raw(&db, "trusted_proxies", r#"["10.9.9.9/32", "gerbil"]"#);
    raw(&db, "auth_mode", r#""proxy""#);
    raw(&db, "attackers_notified", r#"{"64496": 1765540000.5}"#);
    raw(&db, "local_user", r#""jürgen""#);
    db.blocking_write(|tx| {
        assert_eq!(get(tx, &keys::LOCAL_PASSWORD_HASH)?, Some(hash));
        assert_eq!(get(tx, &keys::ATTACKERS_UPDATED)?, Some(1_765_540_000.123_456));
        assert_eq!(
            get(tx, &keys::VPN_MODES)?,
            BTreeMap::from([("nordvpn".to_owned(), VpnMode::Net)])
        );
        assert_eq!(get(tx, &keys::TRUSTED_PROXIES)?, ["10.9.9.9/32", "gerbil"]);
        assert_eq!(get(tx, &keys::AUTH_MODE)?, Some(AuthMode::Proxy));
        assert_eq!(get(tx, &keys::ATTACKERS_NOTIFIED)?["64496"], 1_765_540_000.5);
        assert_eq!(get(tx, &keys::LOCAL_USER)?, "jürgen");
        Ok(())
    })
    .unwrap();
}

#[test]
fn defaults_of_step_6_keys() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        // migration 6 fills the secret of a new database: 32 random bytes, lower-case hex
        let secret = get(tx, &keys::SERVER_SECRET)?.unwrap();
        assert_eq!(secret.len(), 64);
        assert!(
            secret.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{secret}"
        );
        assert_eq!(get(tx, &keys::MAX_RANGES)?, 150_000);
        assert_eq!(get(tx, &keys::MAX_V4_ADDRESSES)?, 1 << 29);
        assert_eq!(get(tx, &keys::MAX_V6_UNITS)?, 1 << 36);
        assert_eq!(get(tx, &keys::OIDC_SCOPES)?, "openid profile email");
        Ok(())
    })
    .unwrap();
}

#[test]
fn bump_rev_counts_up() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        assert_eq!(get(tx, &keys::CONFIG_REV)?, 0);
        assert_eq!(bump_rev(tx)?, 1);
        assert_eq!(bump_rev(tx)?, 2);
        Ok(())
    })
    .unwrap();
    assert_eq!(text(&db, "config_rev"), "2");
}
