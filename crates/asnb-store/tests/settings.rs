#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use asnb_store::settings::{AuthMode, VpnMode, bump_rev, get, get_strict, keys, put};
use asnb_store::{Db, StoreError};
use rusqlite::params;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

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

/// The fields of one event, as (name, value).
type EventFields = Vec<(String, String)>;

/// Records the fields of every event (a subscriber for this thread only, see `tracing::subscriber::with_default`).
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<EventFields>>>);

struct Fields(EventFields);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push((field.name().to_owned(), format!("{value:?}")));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().to_owned(), value.to_owned()));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields(Vec::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[test]
fn undecodable_value_is_logged_without_its_text() {
    // M4: serde's message can quote the stored value (`invalid type: string "…"`); the warning has the key and the
    // kind of error only. sanity_percent is not used by another test of this binary: the warning comes once per key.
    let (_d, db) = db();
    raw(&db, "sanity_percent", r#""hunter2-secret""#);
    common::keep_callsites_interested();
    let capture = Capture::default();
    let value = tracing::subscriber::with_default(capture.clone(), || {
        tracing::callsite::rebuild_interest_cache(); // see common::capture_warnings
        db.blocking_write(|tx| get(tx, &keys::SANITY_PERCENT))
    })
    .unwrap();
    assert_eq!(value, 30);
    let events = capture.0.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let fields = &events[0];
    assert!(!format!("{fields:?}").contains("hunter2"), "{fields:?}");
    let field = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    assert_eq!(field("key"), Some("sanity_percent"), "{fields:?}");
    assert_eq!(field("error"), Some("wrong type or value"), "{fields:?}");
}

#[test]
fn get_strict_refuses_an_undecodable_value() {
    // M4: for settings where falling back to the default would be unsafe (auth_mode in phase 4)
    let (_d, db) = db();
    db.blocking_write(|tx| {
        assert_eq!(get_strict(tx, &keys::AUTH_MODE)?, None); // no row: the default
        Ok(())
    })
    .unwrap();
    raw(&db, "auth_mode", r#""local""#);
    let mode = db.blocking_write(|tx| get_strict(tx, &keys::AUTH_MODE)).unwrap();
    assert_eq!(mode, Some(AuthMode::Local));

    raw(&db, "auth_mode", r#""hunter2-mode""#);
    let err = db.blocking_write(|tx| get_strict(tx, &keys::AUTH_MODE)).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    let message = err.to_string();
    assert!(
        message.contains("auth_mode") && !message.contains("hunter2"),
        "{message}"
    );
    raw(&db, "auth_mode", "not json");
    let err = db.blocking_write(|tx| get_strict(tx, &keys::AUTH_MODE)).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    // the lenient getter still gives the default
    assert_eq!(db.blocking_write(|tx| get(tx, &keys::AUTH_MODE)).unwrap(), None);
}

#[test]
fn auth_mode_oidc_round_trips() {
    let (_d, db) = db();
    db.blocking_write(|tx| put(tx, &keys::AUTH_MODE, &Some(AuthMode::Oidc)).map(|_| ()))
        .unwrap();
    let stored: String = db
        .blocking_read(|c| Ok(c.query_row("SELECT value FROM settings WHERE key='auth_mode'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(stored, r#""oidc""#);
    let mode = db.blocking_read(|c| get_strict(c, &keys::AUTH_MODE)).unwrap();
    assert_eq!(mode, Some(AuthMode::Oidc));
}

#[test]
fn put_over_an_unparsable_stored_value_writes() {
    let (_dir, db) = db();
    raw(&db, "interval_hours", "not json");
    let wrote = db.blocking_write(|tx| put(tx, &keys::INTERVAL_HOURS, &48)).unwrap();
    assert!(wrote);
    assert_eq!(db.blocking_read(|c| get(c, &keys::INTERVAL_HOURS)).unwrap(), 48);
}
