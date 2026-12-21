#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Read as _;

use asnb_store::runs;
use asnb_store::settings::{self, keys};
use axum::http::StatusCode;

async fn apply(w: &common::Web, ban: &[&str], captcha: &[&str], rev: i64) {
    let desired = runs::Ranges {
        ban: ban.iter().map(|s| (*s).to_owned()).collect(),
        captcha: captcha.iter().map(|s| (*s).to_owned()).collect(),
    };
    w.f.db
        .write(move |tx| runs::commit_apply(tx, &desired, &[], &Default::default(), rev))
        .await
        .unwrap();
}

#[tokio::test]
async fn map_bin_follows_applied_state() {
    let w = common::Web::new().await;
    let r = w.get("/overview/map.bin").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.bytes.len(), 131_072);
    assert!(r.bytes.iter().all(|b| *b == 0));

    // 1.0.0.0/8 is blocks 256..512; 3.0.0.0/16 is block 768, captcha.
    apply(&w, &["1.0.0.0/8"], &["3.0.0.0/16"], 1).await;
    let r = w.get("/overview/map.bin").await;
    assert_eq!((r.bytes[256], r.bytes[511], r.bytes[512]), (255, 255, 0));
    assert_eq!(r.bytes[65_536 + 768], 255);

    // The same state gives the same bytes; gzip is used when accepted and unpacks to the same bytes.
    let gz = w
        .send(
            "GET",
            "/overview/map.bin",
            &[("accept-encoding", "gzip")],
            String::new(),
        )
        .await;
    assert_eq!(gz.headers["content-encoding"], "gzip");
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&gz.bytes[..])
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, r.bytes);

    // A new applied state is recomputed.
    apply(&w, &["2.0.0.0/8"], &[], 2).await;
    let r = w.get("/overview/map.bin").await;
    assert_eq!((r.bytes[256], r.bytes[512]), (0, 255));
}

#[tokio::test]
async fn overview_renders_numbers_and_attention() {
    let w = common::Web::new().await;
    let page = w.get("/").await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Nothing blocked yet"));
    assert!(html.contains("CrowdSec is not connected"));
    assert!(html.contains("id=\"map\""));
    assert!(html.contains("alice"));
    for file in ["theme.js", "toast.js", "map.js", "csrf.js"] {
        assert!(html.contains(&format!("/static/js/{file}")), "{file}");
        assert_eq!(w.get(&format!("/static/js/{file}")).await.status, StatusCode::OK);
    }
    assert!(
        w.get("/static/css/base.css")
            .await
            .text()
            .contains("data-theme=\"oled\"")
    );

    // 1.0.0.0/8 is 16,777,216 of 4,294,967,296 addresses: 0.4 %.
    apply(&w, &["1.0.0.0/8"], &[], 1).await;
    w.f.db
        .write(|tx| {
            settings::put(tx, &keys::CONFIG_REV, &5)?;
            settings::put(tx, &keys::ROUTES_ERROR, &Some("<b>down</b>".to_owned()))?;
            Ok(())
        })
        .await
        .unwrap();
    let html = w.get("/").await.text();
    assert!(html.contains("0.4 %"), "{html}");
    assert!(html.contains("16.8 M addresses blocked"));
    assert!(html.contains("Rules changed"));
    assert!(html.contains("&#60;b&#62;down&#60;/b&#62;") || html.contains("&lt;b&gt;down&lt;/b&gt;"));
    assert!(!html.contains("<b>down</b>"));
}

#[tokio::test]
async fn a_stopped_run_with_lapsing_coverage_is_called_out() {
    let w = common::Web::new().await;
    let now = w.f.env.now();
    let lapse = serde_json::json!({"coverage_lapses_at": now + 3.0 * 3600.0});
    w.f.db
        .write(move |tx| {
            let id = runs::create(tx, runs::RunKind::Apply, "scheduler", now - 60.0)?;
            runs::finish(tx, id, runs::RunStatus::Blocked, &lapse, now - 30.0)
        })
        .await
        .unwrap();
    let html = w.get("/").await.text();
    assert!(html.contains("stopped by a safety check."), "{html}");
    assert!(
        html.contains("Coverage will lapse: the oldest active decision expires in 3 h"),
        "{html}"
    );
}

#[tokio::test]
async fn a_map_cell_lists_the_ranges_that_touch_it() {
    let w = common::Web::new().await;
    // A range inside the cell, one around it, one in the cell next to it, and IPv6.
    apply(&w, &["5.6.128.0/20", "5.7.0.0/16", "2001:db8::/32"], &["5.4.0.0/14"], 1).await;
    let block = 5 * 256 + 6;
    let html = w.get(&format!("/overview/cell/{block}?len=16")).await.text();
    assert!(
        html.contains("5.6.0.0/16") && html.contains("5.6.128.0/20") && html.contains("5.4.0.0/14"),
        "{html}"
    );
    assert!(!html.contains("5.7.0.0") && !html.contains("2001:"), "{html}");
    // "Why?" asks about an address that is in the range and in the cell.
    assert!(html.contains("/check?ip=5.6.0.0\"") && html.contains("/check?ip=5.6.128.0\""));

    // The /8 around it has all of them, except IPv6.
    let html = w.get("/overview/cell/1280?len=8").await.text();
    assert!(
        html.contains("5.0.0.0/8") && html.contains("5.7.0.0/16") && !html.contains("2001:"),
        "{html}"
    );
    for bad in ["1286?len=8", "1286?len=12", "1286"] {
        assert_eq!(
            w.get(&format!("/overview/cell/{bad}")).await.status,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }

    assert!(
        w.get("/overview/cell/300?len=16")
            .await
            .text()
            .contains("Nothing is blocked here")
    );
    assert!(
        w.get("/overview/cell/2560?len=8")
            .await
            .text()
            .contains("This network is reserved")
    );
    assert_eq!(
        w.get("/overview/cell/65536?len=16").await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_navigation_shows_state() {
    let w = common::Web::new().await;
    let html = w.get("/log").await.text();
    assert!(html.contains("id=\"nav-settings\" class=\"mark\"><span class=\"count warn\">not connected"));
    assert!(html.contains("id=\"nav-runs\" class=\"mark\"></span>"));
    // The bar is part of the page, not only of the live stream.
    assert!(html.contains("data-pending=\"false\""));
    let now = w.f.env.now();
    w.f.db
        .write(move |tx| {
            settings::put(tx, &keys::CONFIG_REV, &9)?;
            let id = runs::create(tx, runs::RunKind::Apply, "alice", now - 60.0)?;
            runs::finish(tx, id, runs::RunStatus::Failed, &serde_json::json!({}), now - 30.0)
        })
        .await
        .unwrap();
    let html = w.get("/log").await.text();
    assert!(html.contains("<span class=\"count bad\">failed</span>"), "{html}");
    assert!(html.contains("data-pending=\"true\""));
}
