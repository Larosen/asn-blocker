#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::audit;
use axum::http::StatusCode;

async fn seed(w: &common::Web, rows: &[(&'static str, &'static str, Option<&'static str>)]) {
    let rows: Vec<_> = rows.to_vec();
    w.f.db
        .write(move |tx| {
            for (user, action, detail) in rows {
                let detail = detail.map(|d| serde_json::from_str::<serde_json::Value>(d).unwrap());
                audit::record(tx, common::T0, user, action, detail.as_ref())?;
            }
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn log_shows_labels_details_and_both_learned_shapes() {
    let w = common::Web::new().await;
    assert!(w.get("/log").await.text().contains("No entries yet."));
    seed(
        &w,
        &[
            ("alice", "asn.put", Some(r#"[{"asn":64500,"action":"ban"}]"#)),
            (
                "system",
                "proxy.name_learned",
                Some(r#"{"ip":"192.0.2.9","name":"gerbil"}"#),
            ),
            ("proxy", "proxy.name_learned", Some(r#"{ "192.0.2.10": "traefik" }"#)),
            ("proxy", "proxy.name_learned", Some(r#"{"names": ["caddy"]}"#)),
            ("alice", "future.thing", Some(r#"{"x":1}"#)),
            (
                "<b>eve</b>",
                "notify.put",
                Some(r#"{"url":"https://h/***","token":"abc","token_set":true}"#),
            ),
        ],
    )
    .await;
    let r = w.get("/log").await;
    assert_eq!(r.status, StatusCode::OK);
    let t = r.text();
    assert!(t.contains("Network rule saved") && t.contains("AS64500 ban"));
    assert!(t.contains("192.0.2.9 is now gerbil"));
    assert!(t.contains("192.0.2.10 is now traefik"));
    assert!(t.contains("caddy"));
    // an unknown action is shown with a warning, not hidden
    assert!(t.contains("future.thing") && t.contains("Unlabelled"));
    // text from outside is escaped; a token value is never shown
    assert!(!t.contains("<b>eve</b>") && t.contains("eve"));
    assert!(t.contains("token=***") && !t.contains("abc"));
}

#[tokio::test]
async fn log_filters_and_pages() {
    let w = common::Web::new().await;
    let mut rows = Vec::new();
    for _ in 0..130 {
        rows.push(("alice", "asn.put", None));
    }
    rows.push(("bob", "asn.delete", None));
    seed(&w, &rows).await;
    let first = w.get("/log").await.text();
    assert!(first.contains("Older entries"));
    assert_eq!(first.matches("<tr>").count(), 101);
    // the next page starts after the last id shown
    let before = first
        .split("before=")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let second = w.get(&format!("/log?action=&user=&before={before}")).await.text();
    assert_eq!(second.matches("<tr>").count(), 32);
    assert!(!second.contains("Older entries"));
    // filters by action and by user
    let f = w.get("/log?action=asn.delete").await.text();
    assert_eq!(f.matches("<tr>").count(), 2);
    assert!(f.contains("bob"));
    let f = w.get("/log?user=nobody").await.text();
    assert!(f.contains("No entries match."));
    // an htmx request gets the fragment only
    let r = w
        .send("GET", "/log?user=bob", &[("hx-request", "true")], String::new())
        .await;
    assert!(r.text().starts_with("<div id=\"log\""));
}
