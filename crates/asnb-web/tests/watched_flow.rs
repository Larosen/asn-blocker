#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::policies::Block;
use asnb_store::watch;
use axum::http::StatusCode;

fn toast(r: &common::Reply) -> String {
    r.headers
        .get("hx-trigger")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn stored(w: &common::Web) -> Vec<(String, String)> {
    w.f.db
        .read(|c| Ok(watch::list(c)?.into_iter().map(|r| (r.ip, r.note)).collect()))
        .await
        .unwrap()
}

#[tokio::test]
async fn watched_flow() {
    let w = common::Web::new().await;
    let page = w.get("/watched").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("No watched IPs yet"));
    assert!(page.text().contains("aria-current=\"page\""));

    // Add; an IPv4-mapped address is the same address.
    let r = w.post("/watched", "ip=203.0.113.7&note=phone").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(toast(&r).contains("203.0.113.7 is watched") && toast(&r).contains("undo"));
    assert!(r.text().contains("not checked yet"));
    w.post("/watched", "ip=2001:db8::5&note=").await;
    assert_eq!(stored(&w).await.len(), 2);
    w.post("/watched", "ip=%3A%3Affff%3A203.0.113.7&note=phone2").await;
    assert_eq!(
        stored(&w).await,
        vec![
            ("2001:db8::5".to_owned(), String::new()),
            ("203.0.113.7".to_owned(), "phone2".to_owned())
        ]
    );
    assert_eq!(w.audit_count("watch.add").await, 3);

    // Bad input changes nothing.
    for form in ["ip=nope", "ip=&note=x", "ip=1.2.3.4%2F24"] {
        assert_eq!(
            w.post("/watched", form).await.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{form}"
        );
    }
    assert_eq!(w.audit_count("watch.add").await, 3);

    // Status tags follow the last run.
    w.f.db
        .write(|tx| {
            watch::set_status(
                tx,
                &[
                    ("203.0.113.7".to_owned(), Some(Block::Ban)),
                    ("2001:db8::5".to_owned(), None),
                ]
                .into_iter()
                .collect(),
            )
        })
        .await
        .unwrap();
    let html = w.get("/watched").await.text();
    assert!(html.contains("tag block\">Block") && html.contains("tag ok\">clear"));

    // A note change saves at once and can be undone.
    let r = w.post("/watched", "ip=203.0.113.7&note=laptop").await;
    assert!(toast(&r).contains("Note saved") && toast(&r).contains("phone2"));
    assert_eq!(stored(&w).await[1].1, "laptop");

    // Remove, and removing again is a conflict that writes nothing.
    let r = w.post("/watched/delete", "ip=203.0.113.7").await;
    assert!(toast(&r).contains("no longer watched") && toast(&r).contains("laptop"));
    assert_eq!(stored(&w).await.len(), 1);
    assert_eq!(w.audit_count("watch.delete").await, 1);
    let r = w.post("/watched/delete", "ip=203.0.113.7").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(toast(&r).contains("error"));
    assert_eq!(w.audit_count("watch.delete").await, 1);

    // Notes are text, not markup.
    let r = w
        .post("/watched", "ip=198.51.100.1&note=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        .await;
    assert!(!r.text().contains("<script>"));
    assert!(!w.get("/watched").await.text().contains("<script>alert"));
    assert!(toast(&r).is_ascii());
}
