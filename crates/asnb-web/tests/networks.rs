#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::asn_names::{self, AsnName};
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules;
use asnb_store::settings::{self, keys};
use axum::http::StatusCode;

async fn names(w: &common::Web) {
    w.f.db
        .write(|tx| {
            asn_names::replace_all(
                tx,
                &[
                    AsnName {
                        asn: 24940,
                        name: "Hetzner Online GmbH".into(),
                        class: "Content".into(),
                        cc: "DE".into(),
                    },
                    AsnName {
                        asn: 64500,
                        name: "<script>alert(1)</script> Net".into(),
                        class: String::new(),
                        cc: "US".into(),
                    },
                ],
            )
        })
        .await
        .unwrap();
}

async fn stored(w: &common::Web) -> Vec<(u32, bool, String, bool)> {
    w.f.db
        .read(|c| {
            Ok(rules::list(c)?
                .into_iter()
                .map(|r| {
                    (
                        r.asn,
                        r.action == asnb_store::policies::Block::Ban,
                        r.note,
                        r.expires_at.is_some(),
                    )
                })
                .collect())
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn networks_write_flow() {
    let w = common::Web::new().await;
    names(&w).await;
    let rev = |w: &common::Web| {
        let db = w.f.db.clone();
        async move { db.read(|c| settings::get(c, &keys::CONFIG_REV)).await.unwrap() }
    };
    assert_eq!(w.get("/rules/networks").await.status, StatusCode::OK);
    assert!(w.get("/rules/networks").await.text().contains("No network rules yet"));

    let hits = w.get("/rules/networks/search?q=hetzner").await.text();
    assert!(hits.contains("AS24940") && hits.contains("Block AS24940"));

    // Add, change the action, set a lifetime and a note, remove, undo the removal.
    let r = w.post("/rules/networks", "asn=AS24940&action=ban").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["hx-trigger"]
            .to_str()
            .unwrap()
            .contains("AS24940 added as Block")
    );
    assert!(r.text().contains("Hetzner Online GmbH"));
    assert_eq!(rev(&w).await, 1);
    w.post("/rules/networks/24940", "action=captcha").await;
    w.post("/rules/networks/24940", "expires=30").await;
    let r = w.post("/rules/networks/24940", "note=scanner").await;
    assert!(r.headers["hx-trigger"].to_str().unwrap().contains("Note saved"));
    assert_eq!(stored(&w).await, vec![(24940, false, "scanner".to_owned(), true)]);
    let r = w.post("/rules/networks/24940/delete", "").await;
    assert!(r.headers["hx-trigger"].to_str().unwrap().contains("removed"));
    assert!(stored(&w).await.is_empty());
    w.post(
        "/rules/networks",
        "asn=24940&action=captcha&until=none&note=scanner&name=Hetzner",
    )
    .await;
    assert_eq!(stored(&w).await, vec![(24940, false, "scanner".to_owned(), false)]);
    w.post("/rules/networks/spamhaus", "effect=ban").await;
    assert!(
        w.get("/rules/networks")
            .await
            .text()
            .contains("aria-pressed=\"true\" hx-post=\"/rules/networks/spamhaus\" hx-vals='{\"effect\":\"ban\"}'")
    );
    // Seven writes above that changed something, one audit row each.
    assert_eq!(w.audit_count("asn.put").await, 5);
    assert_eq!(w.audit_count("asn.delete").await, 1);
    assert_eq!(w.audit_count("settings.put").await, 1);
    assert_eq!(rev(&w).await, 7);

    // Bad input and protected networks.
    assert_eq!(
        w.post("/rules/networks", "asn=abc&action=ban").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        w.post("/rules/networks", "asn=1&action=allow").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    w.f.db
        .write(|tx| protection::add(tx, &Protected::Asn(65001), "mine", ProtectMode::Exempt, 1.0).map(|_| ()))
        .await
        .unwrap();
    let r = w.post("/rules/networks", "asn=65001&action=captcha").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.headers["hx-trigger"].to_str().unwrap().contains("protected"));
    assert_eq!(stored(&w).await.len(), 1);
}

#[tokio::test]
async fn networks_edit_of_deleted_rule_fails() {
    let w = common::Web::new().await;
    names(&w).await;
    w.post("/rules/networks", "asn=24940&action=ban").await;
    w.post("/rules/networks/24940/delete", "").await;
    let audits = w.audit_count("asn.put").await;
    for (uri, form) in [
        ("/rules/networks/24940", "action=captcha"),
        ("/rules/networks/24940", "note=x"),
        ("/rules/networks/24940/delete", ""),
    ] {
        let r = w.post(uri, form).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{uri}");
        assert!(r.headers["hx-trigger"].to_str().unwrap().contains("error"));
    }
    assert!(stored(&w).await.is_empty());
    assert_eq!(w.audit_count("asn.put").await, audits);
}

#[tokio::test]
async fn networks_escape_names_and_notes() {
    let w = common::Web::new().await;
    names(&w).await;
    let hits = w.get("/rules/networks/search?q=64500").await.text();
    assert!(!hits.contains("<script>"));
    assert!(hits.contains("&#60;script&#62;") || hits.contains("&lt;script&gt;"));
    w.post("/rules/networks", "asn=64500&action=ban").await;
    let r = w.post("/rules/networks/64500", "note=%22%3E%3Cimg%20src%3Dx%3E").await;
    let html = r.text();
    assert!(!html.contains("<img") && !html.contains("<script>"));
    let page = w.get("/rules/networks?q=%3Cscript").await.text();
    assert!(!page.contains("<script>alert"));
    // The toast header is ASCII, so htmx reads it correctly whatever the text.
    let r = w.post("/rules/networks/64500", "note=caf%C3%A9").await;
    assert!(r.headers["hx-trigger"].to_str().unwrap().is_ascii());
}

#[tokio::test]
async fn palette_offers_networks() {
    let w = common::Web::new().await;
    names(&w).await;
    let html = w.get("/palette?q=hetz").await.text();
    assert!(html.contains("data-href=\"/rules/networks?add=AS24940\""), "{html}");
    let html = w.get("/palette?q=as645").await.text();
    assert!(html.contains("AS64500") && !html.contains("<script>"), "{html}");
    for q in ["h", "", "no-such-name"] {
        assert!(!w.get(&format!("/palette?q={q}")).await.text().contains("<li"), "{q}");
    }
    // The link opens the page with the result already there.
    let page = w.get("/rules/networks?add=AS24940").await.text();
    assert!(page.contains("aria-label=\"Block AS24940\"") && page.contains("value=\"AS24940\""));
}

#[tokio::test]
async fn a_write_is_announced_to_open_pages() {
    let w = common::Web::new().await;
    names(&w).await;
    let mut rev = w.f.state.engine().events().subscribe();
    rev.mark_unchanged();
    w.get("/rules/networks").await;
    let r = w.post("/rules/networks", "asn=not-a-number&action=ban").await;
    assert!(r.status.is_client_error());
    assert!(!rev.has_changed().unwrap(), "reading and refused writes change nothing");
    let r = w.post("/rules/networks", "asn=24940&action=ban").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(rev.has_changed().unwrap());
}
