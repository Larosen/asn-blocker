#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::StatusCode;

#[tokio::test]
async fn check_ip_fragment() {
    let w = common::Web::new().await;

    // htmx asks for the dialog only
    let r = w
        .send("GET", "/check?ip=10.1.2.3", &[("hx-request", "true")], String::new())
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let t = r.text();
    assert!(t.starts_with("<dialog"), "{t}");
    assert!(t.contains("Check IP 10.1.2.3") && t.contains("Not a public address"));
    assert!(t.contains("not affected") && t.contains("hx-post=\"/watched\""));
    assert!(!t.contains("<html"));

    // an IPv4-mapped address is the same address
    let r = w
        .send(
            "GET",
            "/check?ip=::ffff:10.1.2.3",
            &[("hx-request", "true")],
            String::new(),
        )
        .await;
    assert!(r.text().contains("Check IP 10.1.2.3"));

    // a plain request gets the page around it
    let r = w.get("/check?ip=10.1.2.3").await;
    assert_eq!(r.status, StatusCode::OK);
    let t = r.text();
    assert!(t.contains("<html") && t.contains("<h1 id=\"check-title\"") && !t.contains("<dialog class=\"overlay\""));

    // text that is not an address is shown escaped, nothing is looked up
    let r = w
        .send("GET", "/check?ip=%3Cb%3Ex", &[("hx-request", "true")], String::new())
        .await;
    let t = r.text();
    assert!(t.contains("Not a valid IP address") && !t.contains("<b>x"));
}
