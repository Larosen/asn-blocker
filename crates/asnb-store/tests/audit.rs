#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use asnb_store::audit::{list, record};
use asnb_store::{Db, StoreError};
use serde_json::json;

#[test]
fn record_is_rolled_back_with_its_change() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let r: Result<(), StoreError> = db.blocking_write(|tx| {
        record(tx, 1.0, "admin", "asn.put", Some(&json!({"asn": 1})))?;
        Err(StoreError::Invalid("later step failed".into()))
    });
    assert!(r.is_err());
    assert!(db.blocking_read(|c| list(c, 10, None)).unwrap().is_empty());
}

#[test]
fn record_stores_compact_utf8_and_list_pages_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let ids = db
        .blocking_write(|tx| {
            let a = record(
                tx,
                1.0,
                "admin",
                "note.set",
                Some(&json!({"text": "Überprüft – ok", "n": [1, 2]})),
            )?;
            let b = record(tx, 2.0, "system", "run.apply", None)?;
            let c = record(tx, 3.0, "admin", "login", Some(&json!({"ip": "192.0.2.1"})))?;
            Ok((a, b, c))
        })
        .unwrap();
    assert_eq!((ids.1, ids.2), (ids.0 + 1, ids.0 + 2));
    let all = db.blocking_read(|c| list(c, 10, None)).unwrap();
    assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![ids.2, ids.1, ids.0]);
    assert_eq!(all[2].detail.as_deref(), Some(r#"{"n":[1,2],"text":"Überprüft – ok"}"#));
    assert_eq!(all[1].detail, None);
    let page = db.blocking_read(|c| list(c, 1, Some(ids.2))).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, ids.1);
}

#[test]
fn legacy_details_are_returned_raw() {
    let (dir, _) = common::load_fixture("v0_quirks");
    let db = Db::open(dir.path()).unwrap();
    // R2: the fixture's legacy row has the {"names": [...]} shape; add the {ip: name} shape of 0.7.0 as well
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO audit_log(ts,user,action,detail) VALUES(9.0,'proxy','proxy.name_learned','{ \"192.0.2.9\": \"gerbil\" }')",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let rows = db.blocking_read(|c| list(c, 100, None)).unwrap();
    let learned: Vec<_> = rows.iter().filter(|r| r.action == "proxy.name_learned").collect();
    assert_eq!(learned.len(), 2);
    assert_eq!(learned[0].detail.as_deref(), Some("{ \"192.0.2.9\": \"gerbil\" }"));
    assert_eq!(learned[1].detail.as_deref(), Some(r#"{"names": ["gerbil"]}"#));
    let plain = rows.iter().find(|r| r.action == "run.apply").unwrap();
    assert_eq!(plain.detail, None);
}
