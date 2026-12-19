#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;

use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use asnb_web::auth::{self, Identity};
use asnb_web::oidc::fake::{FakeProvider, Signing};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use serde_json::json;
use tower::ServiceExt;

const PROXY: &str = "203.0.113.9";
const LOCAL_PEER: &str = "198.51.100.7";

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

struct T {
    f: common::Fixture,
    app: axum::Router,
}

impl T {
    async fn set<V: serde::Serialize + Send + 'static>(&self, key: &'static settings::Key<V>, v: V) {
        self.f
            .db
            .write(move |tx| settings::put(tx, key, &v).map(|_| ()))
            .await
            .unwrap();
    }

    async fn mode(&self) -> Option<AuthMode> {
        self.f
            .db
            .read(|c| settings::get_strict(c, &keys::AUTH_MODE))
            .await
            .unwrap()
    }

    async fn sessions(&self) -> usize {
        self.f
            .db
            .read(|c| {
                c.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get::<_, i64>(0))
                    .map_err(Into::into)
            })
            .await
            .unwrap() as usize
    }

    /// A local session: the cookie and the form token.
    async fn local_login(&self) -> (String, Identity) {
        let token = format!("tok{}", self.sessions().await);
        let hash = auth::token_hash(&token);
        let h = hash.clone();
        self.f
            .db
            .write(move |tx| sessions::create(tx, &h, "admin", common::T0, 3600.0))
            .await
            .unwrap();
        let ident = Identity {
            user: "admin".to_owned(),
            mode: AuthMode::Local,
            session_hash: Some(hash),
        };
        (format!("asnb_session={token}"), ident)
    }

    /// POST /settings/access as `ident`, from `peer`, with optional extra headers.
    async fn post(
        &self,
        ident: &Identity,
        cookie: Option<&str>,
        peer: &str,
        extra: &[(&str, &str)],
        fields: &[(&str, &str)],
    ) -> Response {
        let mut body = format!("_csrf={}", auth::csrf_token(&self.f.state, ident).await.unwrap());
        for (k, v) in fields {
            body.push_str(&format!("&{k}={}", enc(v)));
        }
        let mut b = Request::builder()
            .method("POST")
            .uri("/settings/access")
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let mut req = b.body(Body::from(body)).unwrap();
        let addr: SocketAddr = format!("{peer}:4000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        self.app.clone().oneshot(req).await.unwrap()
    }

    async fn audit_details(&self) -> Vec<String> {
        self.f
            .db
            .read(|c| audit::list(c, 100, None))
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.action == "settings.access")
            .filter_map(|r| r.detail)
            .collect()
    }
}

async fn get_plain(app: &axum::Router, uri: &str, cookie: Option<&str>) -> Response {
    let mut b = Request::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap()
}

#[tokio::test]
async fn mode_switch_refuses_lockout() {
    let f = common::fixture();
    let idp = FakeProvider::start(common::T0, "asnb", "client-secret").await.unwrap();
    let app = asnb_web::router(f.state.clone());
    let t = T { f, app };
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    t.set(&keys::SERVER_SECRET, Some("server-secret".to_owned())).await;
    let (cookie, ident) = t.local_login().await;

    // Proxy: refused from an untrusted peer, and from a trusted one without the header.
    let proxy = [
        ("mode", "proxy"),
        ("user_header", "Remote-User"),
        ("trusted_proxies", PROXY),
    ];
    let r = t
        .post(&ident, Some(&cookie), LOCAL_PEER, &[("remote-user", "boss")], &proxy)
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = t.post(&ident, Some(&cookie), PROXY, &[], &proxy).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.mode().await, Some(AuthMode::Local));
    assert_eq!(t.sessions().await, 1);

    // Proxy from a trusted peer with the header: switches and ends the local sessions.
    let r = t
        .post(&ident, Some(&cookie), PROXY, &[("remote-user", "boss")], &proxy)
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.headers());
    assert_eq!(t.mode().await, Some(AuthMode::Proxy));
    assert_eq!(t.sessions().await, 0);

    // Local: refused without a password while none is stored, accepted with one.
    let boss = Identity {
        user: "boss".to_owned(),
        mode: AuthMode::Proxy,
        session_hash: None,
    };
    let hdr = [("remote-user", "boss")];
    let r = t
        .post(&boss, None, PROXY, &hdr, &[("mode", "local"), ("username", "admin")])
        .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.mode().await, Some(AuthMode::Proxy));
    let local = [
        ("mode", "local"),
        ("username", "admin"),
        ("password", "correct horse battery"),
    ];
    let r = t.post(&boss, None, PROXY, &hdr, &local).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()["location"], "/login");
    assert_eq!(t.mode().await, Some(AuthMode::Local));

    // OIDC: public URL, access rule and discovery are required.
    let (cookie, ident) = t.local_login().await;
    let issuer = idp.issuer();
    let oidc = |extra: &'static [(&'static str, &'static str)], issuer: &str, secret: &str| {
        let mut v = vec![
            ("mode".to_owned(), "oidc".to_owned()),
            ("public_url".to_owned(), "http://app.test".to_owned()),
            ("oidc_issuer".to_owned(), issuer.to_owned()),
            ("oidc_client_id".to_owned(), "asnb".to_owned()),
            ("oidc_client_secret".to_owned(), secret.to_owned()),
            ("oidc_allow_any".to_owned(), "on".to_owned()),
        ];
        for (k, x) in extra {
            v.retain(|(name, _)| name != k);
            v.push(((*k).to_owned(), (*x).to_owned()));
        }
        v
    };
    let send = |fields: Vec<(String, String)>| {
        let (t, ident, cookie) = (&t, &ident, &cookie);
        async move {
            let refs: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            t.post(ident, Some(cookie), LOCAL_PEER, &[], &refs).await
        }
    };
    let no_url = oidc(&[("public_url", "")], &issuer, "client-secret");
    assert_eq!(send(no_url).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let no_rule = oidc(&[("oidc_allow_any", "")], &issuer, "client-secret");
    assert_eq!(send(no_rule).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let dead = oidc(&[], "http://127.0.0.1:1", "client-secret");
    assert_eq!(send(dead).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(t.audit_details().await.iter().all(|d| !d.contains("client-secret")));

    // A good save stays pending: the old mode is active and the settings are stored.
    let r = send(oidc(&[], &issuer, "client-secret")).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()["location"], "/auth/oidc/start?switch=1");
    assert_eq!(t.mode().await, Some(AuthMode::Local));
    let stored = |key: &'static settings::Key<String>| t.f.db.read(move |c| settings::get_strict(c, key));
    assert_eq!(stored(&keys::OIDC_CLIENT_SECRET).await.unwrap(), "client-secret");

    // An empty secret keeps the stored one while issuer and client id are unchanged, and clears it otherwise.
    assert_eq!(send(oidc(&[], &issuer, "")).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&keys::OIDC_CLIENT_SECRET).await.unwrap(), "client-secret");
    let other = oidc(&[("oidc_client_id", "other")], &issuer, "");
    assert_eq!(send(other).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&keys::OIDC_CLIENT_SECRET).await.unwrap(), "");
    assert_eq!(
        send(oidc(&[], &issuer, "client-secret")).await.status(),
        StatusCode::SEE_OTHER
    );

    // The audit rows never hold the secret.
    let details = t.audit_details().await;
    assert!(details.iter().all(|d| !d.contains("client-secret")));
    assert!(details.iter().any(|d| d.contains("***")));

    // The switch completes after a sign-in with the provider in this browser.
    // Only the administrator who saved the settings may start it: not an anonymous visitor, not another session.
    let anonymous = get_plain(&t.app, "/auth/oidc/start?switch=1", None).await;
    assert_eq!(anonymous.status(), StatusCode::BAD_REQUEST);
    let (other_cookie, _) = t.local_login().await;
    let other = get_plain(&t.app, "/auth/oidc/start?switch=1", Some(&other_cookie)).await;
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);
    let start = get_plain(&t.app, "/auth/oidc/start?switch=1", Some(&cookie)).await;
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let url = start.headers()["location"].to_str().unwrap().to_owned();
    let state_cookie = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|v| v.to_str().ok().filter(|v| v.starts_with("asnb_oidc=")))
        .and_then(|v| v.split(';').next())
        .unwrap()
        .to_owned();
    let query = idp
        .approve(&url, json!({"preferred_username": "alice"}), Signing::Es256)
        .unwrap();
    let r = get_plain(&t.app, &format!("/auth/oidc/callback?{query}"), Some(&state_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(t.mode().await, Some(AuthMode::Oidc));
    assert_eq!(t.sessions().await, 1);
}

#[tokio::test]
async fn public_url_must_pass_the_origin_of_the_saving_request() {
    let f = common::fixture();
    let app = asnb_web::router(f.state.clone());
    let t = T { f, app };
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    t.set(&keys::SERVER_SECRET, Some("server-secret".to_owned())).await;
    let (cookie, ident) = t.local_login().await;
    let save = |url: &'static str, origin: &'static str, host: &'static str| {
        let (t, ident, cookie) = (&t, &ident, &cookie);
        async move {
            let fields = [
                ("mode", "local"),
                ("username", "admin"),
                ("password", "correct horse battery"),
                ("public_url", url),
            ];
            t.post(
                ident,
                Some(cookie),
                LOCAL_PEER,
                &[("origin", origin), ("host", host)],
                &fields,
            )
            .await
        }
    };
    let stored = || t.f.db.read(|c| settings::get_strict(c, &keys::PUBLIC_URL));
    // The browser opened the UI at other.test: saving app.test would reject every later save.
    let r = save("http://app.test", "http://other.test", "other.test").await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(stored().await.unwrap(), None);
    // The same address with its default port written out passes, and later saves still work.
    let r = save("http://app.test:80", "http://app.test", "app.test").await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.headers());
    assert_eq!(stored().await.unwrap().as_deref(), Some("http://app.test:80"));
    let r = save("http://app.test", "http://app.test", "internal:8080").await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn credential_and_rule_changes_end_the_other_sessions() {
    let f = common::fixture();
    let idp = FakeProvider::start(common::T0, "asnb", "client-secret").await.unwrap();
    let app = asnb_web::router(f.state.clone());
    let t = T { f, app };
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    t.set(&keys::SERVER_SECRET, Some("server-secret".to_owned())).await;
    let (cookie, ident) = t.local_login().await;
    t.local_login().await;
    t.local_login().await;
    assert_eq!(t.sessions().await, 3);
    let local = |password: &'static str| {
        let (t, ident, cookie) = (&t, &ident, &cookie);
        async move {
            let fields = [("mode", "local"), ("username", "admin"), ("password", password)];
            t.post(ident, Some(cookie), LOCAL_PEER, &[], &fields).await
        }
    };
    // The first save needs a password and stores one; nothing else changes the sessions afterwards.
    assert_eq!(local("correct horse battery").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(t.sessions().await, 1, "a new password ends the other sessions");
    let (_, _) = (t.local_login().await, t.local_login().await);
    assert_eq!(local("").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(t.sessions().await, 3, "saving without changes keeps them");
    // The saving administrator stays signed in.
    let hash = auth::token_hash(cookie.strip_prefix("asnb_session=").unwrap());
    let kept =
        t.f.db
            .read(move |c| sessions::user_for(c, &hash, common::T0))
            .await
            .unwrap();
    assert_eq!(kept.as_deref(), Some("admin"));

    // OIDC: other access rules end the other sessions, the same rules do not.
    t.set(&keys::AUTH_MODE, Some(AuthMode::Oidc)).await;
    t.set(&keys::OIDC_ISSUER, Some(idp.issuer())).await;
    t.set(&keys::OIDC_CLIENT_ID, "asnb".to_owned()).await;
    t.set(&keys::OIDC_CLIENT_SECRET, "client-secret".to_owned()).await;
    t.set(&keys::OIDC_ALLOWED_USERS, vec!["alice".to_owned()]).await;
    let issuer = idp.issuer();
    let oidc = |users: &'static str| {
        let (t, ident, cookie, issuer) = (&t, &ident, &cookie, issuer.clone());
        async move {
            let fields = [
                ("mode", "oidc"),
                ("public_url", "http://app.test"),
                ("oidc_issuer", issuer.as_str()),
                ("oidc_client_id", "asnb"),
                ("oidc_allowed_users", users),
            ];
            t.post(ident, Some(cookie), LOCAL_PEER, &[], &fields).await
        }
    };
    assert_eq!(oidc("alice").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(t.sessions().await, 3);
    assert_eq!(oidc("alice\nbob").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(t.sessions().await, 1);
}
