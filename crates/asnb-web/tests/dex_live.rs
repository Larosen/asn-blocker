//! Sign-in against a real Dex (`ci/dex/config.yaml`, issuer http://127.0.0.1:5556/dex). Run by the `oidc` CI job:
//! `cargo test -p asnb-web --test dex_live -- --ignored`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use asnb_web::auth;
use axum::Router;
use axum::body::Body;
use axum::http::header::SET_COOKIE;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

const ISSUER: &str = "http://127.0.0.1:5556/dex";
const CALLBACK: &str = "http://app.test/auth/oidc/callback";
const SECRET: &str = "dex-ci-client-secret";

struct Reply {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<String>,
    body: String,
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Reply {
    let mut b = Request::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let r = app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    let (p, body) = r.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    Reply {
        status: p.status,
        location: p.headers.get("location").map(|v| v.to_str().unwrap().to_owned()),
        cookies: p
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect(),
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

fn cookie(r: &Reply, name: &str) -> String {
    r.cookies
        .iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} cookie: {:?}", r.cookies))
        .clone()
}

/// The browser's visit at Dex: follows the redirects, posts the login form and returns the callback query.
async fn visit_dex(start: &str, user: &str) -> String {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let mut url = start.to_owned();
    for _ in 0..10 {
        let mut res = http.get(&url).send().await.unwrap();
        if res.status().is_success() {
            // the login form posts to its own address
            res = http
                .post(&url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!("login={user}%40example.org&password=password"))
                .send()
                .await
                .unwrap();
        }
        let status = res.status();
        let to = res
            .headers()
            .get("location")
            .unwrap_or_else(|| panic!("{status} without a redirect at {url}"))
            .to_str()
            .unwrap()
            .to_owned();
        if let Some(q) = to.strip_prefix(&format!("{CALLBACK}?")) {
            return q.to_owned();
        }
        url = if to.starts_with("http") {
            to
        } else {
            format!("http://127.0.0.1:5556{to}")
        };
    }
    panic!("no callback after 10 redirects");
}

async fn set<V: serde::Serialize + Send + 'static>(f: &common::Fixture, key: &'static settings::Key<V>, v: V) {
    f.db.write(move |tx| settings::put(tx, key, &v).map(|_| ()))
        .await
        .unwrap();
}

/// Start, the visit at Dex as `user`, and the callback.
async fn login(app: &Router, user: &str) -> Reply {
    let start = get(app, "/auth/oidc/start", None).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
    let query = visit_dex(start.location.as_ref().unwrap(), user).await;
    get(
        app,
        &format!("/auth/oidc/callback?{query}"),
        Some(&cookie(&start, "asnb_oidc")),
    )
    .await
}

#[tokio::test]
#[ignore = "needs Dex on 127.0.0.1:5556"]
async fn dex_live() {
    let f = common::fixture();
    f.env.set_now(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64(),
    );
    let app = asnb_web::router(f.state.clone());
    set(&f, &keys::AUTH_MODE, Some(AuthMode::Oidc)).await;
    set(&f, &keys::OIDC_ISSUER, Some(ISSUER.to_owned())).await;
    set(&f, &keys::OIDC_CLIENT_ID, "asn-blocker".to_owned()).await;
    set(&f, &keys::OIDC_CLIENT_SECRET, SECRET.to_owned()).await;
    set(&f, &keys::OIDC_USERNAME_CLAIM, "email".to_owned()).await;
    set(&f, &keys::OIDC_ALLOWED_USERS, vec!["alice@example.org".to_owned()]).await;
    set(&f, &keys::PUBLIC_URL, Some("http://app.test".to_owned())).await;
    set(&f, &keys::SERVER_SECRET, Some("server-secret".to_owned())).await;

    // alice is allowed: a session for her
    let r = login(&app, "alice").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location.as_deref(), Some("/"));
    let token = cookie(&r, "asnb_session");
    let hash = auth::token_hash(token.strip_prefix("asnb_session=").unwrap());
    let now = f.env.now();
    let user = f.db.read(move |c| sessions::user_for(c, &hash, now)).await.unwrap();
    assert_eq!(user.as_deref(), Some("alice@example.org"));

    // logout leaves through Dex's end-session endpoint when it has one
    let hash = auth::token_hash(token.strip_prefix("asnb_session=").unwrap());
    let leave = asnb_web::oidc::end_session_url(&f.state, &hash).await.unwrap();
    let text = reqwest::get(format!("{ISSUER}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    match doc["end_session_endpoint"].as_str() {
        Some(end) => assert!(leave.as_deref().unwrap().starts_with(end), "{leave:?}"),
        None => assert_eq!(leave, None, "Dex has no end-session endpoint"),
    }

    // bob is not: no session, and the denial is audited
    let r = login(&app, "bob").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(r.body.contains("bob@example.org is not allowed"), "{}", r.body);
    let actions: Vec<String> =
        f.db.read(|c| audit::list(c, 20, None))
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.action)
            .collect();
    assert!(actions.contains(&"login.denied".to_owned()), "{actions:?}");

    // a wrong client secret
    set(&f, &keys::OIDC_CLIENT_SECRET, "not-the-secret".to_owned()).await;
    let r = login(&app, "alice").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    assert!(r.body.contains("Check the client secret"), "{}", r.body);
}
