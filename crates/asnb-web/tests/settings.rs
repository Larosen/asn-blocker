#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::audit;
use asnb_store::settings::{self, CrowdsecMode, keys};
use axum::http::StatusCode;

fn toast(r: &common::Reply) -> String {
    r.headers
        .get("hx-trigger")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn details(w: &common::Web, action: &'static str) -> Vec<String> {
    w.f.db
        .read(move |c| {
            Ok(audit::list(c, 100, None)?
                .into_iter()
                .filter(|r| r.action == action)
                .filter_map(|r| r.detail)
                .collect())
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn settings_tabs() {
    let w = common::Web::new().await;

    // Every tab renders, with its own tab marked as current.
    for (path, label) in [
        ("/settings", "Schedule &amp; safety"),
        ("/settings/crowdsec", "CrowdSec"),
        ("/settings/access", "Sign-in &amp; access"),
        ("/settings/notifications", "Notifications"),
        ("/settings/data", "Data"),
    ] {
        let r = w.get(path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        let t = r.text();
        assert!(t.contains(&format!("href=\"{path}\" aria-current=\"page\">")), "{path}");
        assert!(t.contains(label.split(' ').next().unwrap()), "{path}");
    }

    // Schedule and safety: validation, one audit row, a rev bump only for IPv6.
    let form = "interval_hours=24&decision_hours=72&sanity_percent=40&include_ipv6=on&max_ranges=200000\
                &max_v4_addresses=600000000&max_v6_units=70000000000";
    let r = w.post("/settings/schedule", form).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(toast(&r).contains("Saved"));
    assert_eq!(w.audit_count("settings.put").await, 1);
    let (rev, ipv6, max): (i64, bool, u64) =
        w.f.db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::CONFIG_REV)?,
                    settings::get(c, &keys::INCLUDE_IPV6)?,
                    settings::get(c, &keys::MAX_RANGES)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!((rev, ipv6, max), (1, true, 200_000));
    w.post(
        "/settings/schedule",
        &form.replace("sanity_percent=40", "sanity_percent=50"),
    )
    .await;
    let rev2: i64 = w.f.db.read(|c| settings::get(c, &keys::CONFIG_REV)).await.unwrap();
    assert_eq!(rev2, 1);
    let bad = w
        .post(
            "/settings/schedule",
            &form.replace("decision_hours=72", "decision_hours=30"),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(toast(&bad).contains("at least three times"));
    // two to three intervals long would renew every decision on every run
    let bad = w
        .post(
            "/settings/schedule",
            &form.replace("decision_hours=72", "decision_hours=71"),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(toast(&bad).contains("renews every decision on every run"));
    let bad = w
        .post(
            "/settings/schedule",
            &form.replace("sanity_percent=40", "sanity_percent=2"),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(w.audit_count("settings.put").await, 2);

    // CrowdSec: a query or fragment in the URL is refused, a changed URL needs the password again.
    let url = |u: &str| format!("lapi_url={u}&machine_id=asn-blocker&password=");
    for u in [
        "http://crowdsec:8080%3Fx%3D1",
        "http://crowdsec:8080%23top",
        "http://crowdsec:8080/v1",
    ] {
        let r = w.post("/settings/crowdsec/save", &url(u)).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{u}");
    }
    let r = w.post("/settings/crowdsec/save", &url("http://crowdsec:8080")).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(toast(&r).contains("password"));
    let r = w.post("/settings/crowdsec/save", &url("http://169.254.169.254")).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = w
        .post(
            "/settings/crowdsec/save",
            "lapi_url=http%3A%2F%2Fcrowdsec%3A8080%2F&machine_id=asn-blocker&password=hunter2hunter2",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(!r.text().contains("hunter2"));
    let (mode, stored_url): (Option<CrowdsecMode>, String) =
        w.f.db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::CROWDSEC_MODE)?,
                    settings::get(c, &keys::LAPI_URL)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!(
        (mode, stored_url.as_str()),
        (Some(CrowdsecMode::Lapi), "http://crowdsec:8080")
    );
    let d = details(&w, "crowdsec.put").await;
    assert_eq!(d.len(), 1);
    assert!(!d[0].contains("hunter2"));
    // the same URL and machine keep the stored password
    let r = w.post("/settings/crowdsec/save", &url("http://crowdsec:8080")).await;
    assert_eq!(r.status, StatusCode::OK);
    let page = w.get("/settings/crowdsec").await.text();
    assert!(page.contains("connected") && !page.contains("hunter2"));

    // Notifications: saving needs a test of exactly these values; the URL path stays out of pages and logs.
    let n = "notify_url=https%3A%2F%2Fntfy.example.org%2Fsecret-topic&notify_format=ntfy&notify_token=tok123";
    let r = w.post("/settings/notifications/save", n).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = w.post("/settings/notifications/test", n).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = w
        .post("/settings/notifications/save", &n.replace("tok123", "other"))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = w.post("/settings/notifications/save", n).await;
    assert_eq!(r.status, StatusCode::OK);
    let shown = r.text();
    assert!(shown.contains("https://ntfy.example.org/***"));
    assert!(!shown.contains("secret-topic") && !shown.contains("tok123"));
    let d = details(&w, "notify.put").await;
    assert_eq!(d.len(), 1);
    assert!(!d[0].contains("secret-topic") && !d[0].contains("tok123") && d[0].contains("\"token_set\":true"));
    // the masked URL in the form stands for the stored one; the stored token is kept for the same server
    let again = "notify_url=https%3A%2F%2Fntfy.example.org%2F%2A%2A%2A&notify_format=ntfy&notify_token=";
    assert_eq!(
        w.post("/settings/notifications/test", again).await.status,
        StatusCode::OK
    );
    assert_eq!(
        w.post("/settings/notifications/save", again).await.status,
        StatusCode::OK
    );
    let stored: (String, String) =
        w.f.db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::NOTIFY_URL)?,
                    settings::get(c, &keys::NOTIFY_TOKEN)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!(
        stored,
        ("https://ntfy.example.org/secret-topic".to_owned(), "tok123".to_owned())
    );
    // an empty URL turns them off without a test
    let r = w
        .post("/settings/notifications/save", "notify_url=&notify_format=ntfy")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(w.get("/settings/notifications").await.text().contains("off"));

    // Data: links, the routing status, and the cleanup that refuses asn-blocker's own reasons.
    let t = w.get("/settings/data").await.text();
    assert!(t.contains("/ranges/ban.txt") && t.contains("/export") && t.contains("Not loaded"));
    let r = w.get("/settings/data/cleanup/confirm?reason=ASN-Blocker%20Ban").await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = w.get("/settings/data/cleanup/confirm?reason=ab").await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = w.get("/settings/data/cleanup/confirm?reason=my-old-list").await;
    assert!(r.text().contains("my-old-list") && r.text().contains("autofocus"));
    let r = w.post("/settings/data/cleanup", "reason=asn-blocker+captcha").await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = w.post("/settings/data/cleanup", "reason=my-old-list").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(toast(&r).contains("0 decisions removed"));
    assert_eq!(w.audit_count("crowdsec.cleanup").await, 1);
}
