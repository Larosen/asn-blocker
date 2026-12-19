#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;

use asnb_store::audit;
use asnb_store::settings::{self, AuthMode, keys};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::{Router, body::Body, extract::Request};
use tower::ServiceExt;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct T {
    f: common::Fixture,
    app: Router,
    token: String,
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap() + a.len();
    let j = s[i..].find(b).unwrap() + i;
    &s[i..j]
}

impl T {
    async fn new() -> T {
        let f = common::fixture();
        let token = asnb_web::auth::new_setup_token(&f.state).await.unwrap();
        assert_eq!(token.len(), 24);
        let app = asnb_web::router(f.state.clone());
        T { f, app, token }
    }

    async fn send(&self, method: Method, uri: &str, peer: &str, headers: &[(&str, String)], body: String) -> Reply {
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, v.as_str());
        }
        let mut req = b.body(Body::from(body)).unwrap();
        let addr: SocketAddr = format!("{peer}:4000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        let r = self.app.clone().oneshot(req).await.unwrap();
        let (p, b) = r.into_parts();
        let body = axum::body::to_bytes(b, usize::MAX).await.unwrap();
        Reply {
            status: p.status,
            headers: p.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    /// The pre-session cookie and form token of `GET /setup`.
    async fn pre(&self, peer: &str) -> (String, String) {
        let page = self.send(Method::GET, "/setup", peer, &[], String::new()).await;
        assert_eq!(page.status, StatusCode::OK);
        let csrf = between(&page.body, "name=\"_csrf\" value=\"", "\"").to_owned();
        let set = page.headers["set-cookie"].to_str().unwrap();
        (set.split(';').next().unwrap().to_owned(), csrf)
    }

    async fn post(&self, pre: &(String, String), peer: &str, extra: &[(&str, &str)], fields: &[(&str, &str)]) -> Reply {
        let mut body = format!("_csrf={}", pre.1);
        for (k, v) in fields {
            body.push_str(&format!("&{k}={}", enc(v)));
        }
        let mut headers = vec![
            ("cookie", pre.0.clone()),
            ("content-type", "application/x-www-form-urlencoded".to_owned()),
        ];
        for (k, v) in extra {
            headers.push((*k, (*v).to_owned()));
        }
        self.send(Method::POST, "/setup", peer, &headers, body).await
    }

    async fn audit(&self) -> Vec<(String, String, Option<String>)> {
        let rows = self.f.db.read(|c| audit::list(c, 100, None)).await.unwrap();
        rows.into_iter().rev().map(|r| (r.user, r.action, r.detail)).collect()
    }

    async fn mode(&self) -> Option<AuthMode> {
        self.f
            .db
            .read(|c| settings::get_strict(c, &keys::AUTH_MODE))
            .await
            .unwrap()
    }
}

const PEER: &str = "203.0.113.5";

#[tokio::test]
async fn setup_flow() {
    // A wrong token is never throttled.
    let t = T::new().await;
    let pre = t.pre(PEER).await;
    for _ in 0..20 {
        let r = t.post(&pre, PEER, &[], &[("token", "nope"), ("mode", "local")]).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(r.body.contains("Wrong setup token (see the container log)"));
    }

    // Proxy mode: the request must pass the settings it stores.
    let t = T::new().await;
    let pre = t.pre("10.0.0.1").await;
    let tok = t.token.clone();
    let proxy = |header: &'static str| -> Vec<(&'static str, String)> {
        vec![
            ("token", tok.clone()),
            ("mode", "proxy".to_owned()),
            ("user_header", header.to_owned()),
            ("trusted_proxies", "10.0.0.0/8".to_owned()),
        ]
    };
    let post_proxy = |header: &'static str, peer: &'static str, extra: Vec<(&'static str, &'static str)>| {
        let fields = proxy(header);
        let t = &t;
        let pre = &pre;
        async move {
            let f: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            t.post(pre, peer, &extra, &f).await
        }
    };
    for (peer, extra) in [
        ("10.0.0.1", vec![]),
        ("10.0.0.1", vec![("remote-user", " ")]),
        ("10.0.0.1", vec![("remote-user", "a"), ("remote-user", "b")]),
        ("8.8.8.8", vec![("remote-user", "a")]),
    ] {
        let r = post_proxy("Remote-User", peer, extra.clone()).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{peer} {extra:?}");
        assert!(r.body.contains("These settings would lock you out"));
    }
    for name in [
        "Host",
        "If-Match",
        "sec-fetch-site",
        "Range",
        "Keep-Alive",
        "CF-Connecting-IP",
        "x bad",
    ] {
        let r = post_proxy(name, "10.0.0.1", vec![("remote-user", "a")]).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{name}");
    }
    assert_eq!(t.mode().await, None);
    let r = post_proxy("Remote-User", "10.0.0.1", vec![("remote-user", "alice")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.mode().await, Some(AuthMode::Proxy));
    let rows = t.audit().await;
    assert_eq!(rows.last().unwrap().0, "alice");
    assert_eq!(rows.last().unwrap().1, "setup.auth");
    assert_eq!(rows.last().unwrap().2.as_deref(), Some(r#"{"mode":"proxy"}"#));
    let r = post_proxy("Remote-User", "10.0.0.1", vec![("remote-user", "alice")]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("Already set up"));

    // Local mode: a short password is refused, success signs in, the token is used up.
    let t = T::new().await;
    let pre = t.pre(PEER).await;
    let short = [
        ("token", t.token.as_str()),
        ("mode", "local"),
        ("username", "root"),
        ("password", "short"),
    ];
    let r = t.post(&pre, PEER, &[], &short).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r.body.contains("Password: at least 12 characters"));
    let ok = [
        ("token", t.token.as_str()),
        ("mode", "local"),
        ("username", "root"),
        ("password", "twelve chars!!"),
        ("trusted_proxies", "203.0.113.5"),
    ];
    let r = t.post(&pre, PEER, &[], &ok).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.headers["set-cookie"].to_str().unwrap().starts_with("asnb_session="));
    let (user, proxies, token_hash) =
        t.f.db
            .read(|c| {
                Ok((
                    settings::get_strict(c, &keys::LOCAL_USER)?,
                    settings::get_strict(c, &keys::TRUSTED_PROXIES)?,
                    settings::get_strict(c, &keys::SETUP_TOKEN_HASH)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!(user, "root");
    assert!(proxies.is_empty());
    assert!(token_hash.is_none());
    assert_eq!(t.mode().await, Some(AuthMode::Local));
    let r = t.post(&pre, PEER, &[], &ok).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(t.audit().await.iter().any(|r| r.0 == "root" && r.1 == "setup.auth"));

    // OIDC: settings are stored, the mode stays pending until the first sign-in finishes it.
    let t = T::new().await;
    let pre = t.pre(PEER).await;
    let base = [
        ("token", t.token.as_str()),
        ("mode", "oidc"),
        ("public_url", "https://asnb.example"),
        ("oidc_issuer", "https://idp.example"),
        ("oidc_client_id", "asnb"),
        ("oidc_client_secret", "s3cret"),
    ];
    let r = t.post(&pre, PEER, &[], &base).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut full = base.to_vec();
    full.push(("oidc_allowed_users", "alice"));
    let r = t.post(&pre, PEER, &[], &full).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/auth/oidc/start?setup=1");
    assert_eq!(t.mode().await, None);
    assert!(asnb_web::oidc_setup_pending(&t.f.state));
    asnb_web::finish_oidc_setup(&t.f.state, "alice").await.unwrap();
    assert_eq!(t.mode().await, Some(AuthMode::Oidc));
    assert!(
        !t.audit()
            .await
            .iter()
            .any(|r| r.2.as_deref().is_some_and(|d| d.contains("s3cret")))
    );
    assert!(asnb_web::finish_oidc_setup(&t.f.state, "alice").await.is_err());
}

#[tokio::test]
async fn no_access_page_has_no_oracles() {
    let t = T::new().await;
    t.f.db
        .write(|tx| {
            settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Proxy))?;
            settings::put(tx, &keys::TRUSTED_PROXIES, &vec!["10.0.0.0/8".to_owned()])?;
            Ok(())
        })
        .await
        .unwrap();
    let r = t
        .send(
            Method::GET,
            "/no-access",
            "8.8.8.8",
            &[("x-odd-header", "value-must-not-show".to_owned())],
            String::new(),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("8.8.8.8"));
    assert!(r.body.contains("not a trusted proxy"));
    assert!(r.body.contains("x-odd-header"));
    assert!(!r.body.contains("value-must-not-show"));
    assert!(!r.body.to_lowercase().contains("remote-user"));
    assert!(
        r.body
            .contains("docker exec asn-blocker asn-blocker trust-proxy 8.8.8.8")
    );
    assert!(r.body.contains("docker exec asn-blocker asn-blocker reset-auth"));
    // A trusted peer without the header: still no hint about the header.
    let r = t.send(Method::GET, "/no-access", "10.0.0.1", &[], String::new()).await;
    assert!(r.body.contains("10.0.0.1"));
    assert!(!r.body.contains("trust-proxy"));
}

#[tokio::test]
async fn oidc_setup_checks_the_public_url_against_the_origin() {
    let t = T::new().await;
    let pre = t.pre(PEER).await;
    let fields = [
        ("token", t.token.as_str()),
        ("mode", "oidc"),
        ("public_url", "https://asnb.example"),
        ("oidc_issuer", "https://idp.example"),
        ("oidc_client_id", "asnb"),
        ("oidc_allow_any", "on"),
    ];
    // Opened at another address: every later save would fail the Origin check.
    let other = [("origin", "https://other.example"), ("host", "other.example")];
    let r = t.post(&pre, PEER, &other, &fields).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.body);
    let same = [("origin", "https://asnb.example"), ("host", "asnb.example:443")];
    let r = t.post(&pre, PEER, &same, &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

#[tokio::test]
async fn oidc_setup_belongs_to_the_browser_that_posted_it() {
    let idp = asnb_web::oidc::fake::FakeProvider::start(common::T0, "asnb", "s3cret")
        .await
        .unwrap();
    let t = T::new().await;
    let pre = t.pre(PEER).await;
    let issuer = idp.issuer();
    let fields = [
        ("token", t.token.as_str()),
        ("mode", "oidc"),
        ("public_url", "http://asnb.example"),
        ("oidc_issuer", issuer.as_str()),
        ("oidc_client_id", "asnb"),
        ("oidc_client_secret", "s3cret"),
        ("oidc_allow_any", "on"),
    ];
    let r = t.post(&pre, PEER, &[], &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let start = |cookie: Option<String>| {
        let t = &t;
        async move {
            let h: Vec<(&str, String)> = cookie.into_iter().map(|c| ("cookie", c)).collect();
            t.send(
                Method::GET,
                "/auth/oidc/start?setup=1",
                "198.51.100.9",
                &h,
                String::new(),
            )
            .await
        }
    };
    // Someone else, with or without a pre-session of their own, cannot take the pending setup over.
    assert_eq!(start(None).await.status, StatusCode::BAD_REQUEST);
    let stranger = t.pre("198.51.100.9").await;
    assert_eq!(start(Some(stranger.0)).await.status, StatusCode::BAD_REQUEST);
    // The browser that posted the form can.
    assert_eq!(start(Some(pre.0.clone())).await.status, StatusCode::SEE_OTHER);
}
