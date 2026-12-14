#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, Response, StatusCode, header};
use axum::routing::get;
use tower::ServiceExt;

use asnb_store::settings::{self, AuthMode, keys};

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
                   font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn req(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Body::empty()).unwrap()
}

fn assert_headers(r: &Response<Body>) {
    let h = r.headers();
    assert_eq!(h["content-security-policy"], CSP);
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin");
    assert_eq!(
        h["permissions-policy"],
        "camera=(), microphone=(), geolocation=(), interest-cohort=()"
    );
    assert!(!h.contains_key(header::SERVER));
}

async fn body(r: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn boom() -> &'static str {
    panic!("test panic")
}

#[tokio::test]
async fn guard_rejections_and_headers() {
    let f = common::fixture();
    let boom = Router::new().route("/boom", get(boom));
    let app = asnb_web::router_with(f.state.clone(), boom);

    // Request limits come before anything else.
    let r = app
        .clone()
        .oneshot(req(Method::POST, "/healthz", &[("transfer-encoding", "chunked")]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::LENGTH_REQUIRED);
    assert_headers(&r);
    let r = app
        .clone()
        .oneshot(req(Method::POST, "/healthz", &[("content-length", "abc")]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_headers(&r);
    let r = app
        .clone()
        .oneshot(req(Method::POST, "/healthz", &[("content-length", "4194305")]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_headers(&r);

    // The headers are on 200, 404, 405 and 500.
    let r = app.clone().oneshot(req(Method::GET, "/healthz", &[])).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_headers(&r);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(body(r).await, "{\"ok\":true}");
    let r = app.clone().oneshot(req(Method::GET, "/nope", &[])).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_headers(&r);
    let r = app.clone().oneshot(req(Method::POST, "/healthz", &[])).await.unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_headers(&r);
    let r = app.clone().oneshot(req(Method::GET, "/boom", &[])).await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_headers(&r);

    // HEAD works on a GET route and has no body.
    let r = app.clone().oneshot(req(Method::HEAD, "/healthz", &[])).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_headers(&r);
    assert_eq!(body(r).await, "");

    // Static files: ETag, 304, no path escape.
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/static/js/csrf.js", &[]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
    let etag = r.headers()[header::ETAG].to_str().unwrap().to_owned();
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/static/js/csrf.js", &[("if-none-match", &etag)]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    assert_headers(&r);
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/static/../Cargo.toml", &[]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Without setup, a page redirects to /setup; after setup it renders in the layout.
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/rules/networks", &[]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/setup");
    f.db.write(|tx| settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Local)).map(|_| ()))
        .await
        .unwrap();
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/rules/networks", &[]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_headers(&r);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    let html = body(r).await;
    assert!(html.contains("This page arrives in the next step"));
    assert!(html.contains("name=\"csrf-token\""));
}
