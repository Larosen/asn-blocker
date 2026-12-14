#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use asnb_web::auth;
use asnb_web::oidc::fake::{FakeProvider, Signing};
use axum::Router;
use axum::body::Body;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

const CID: &str = "asnb";
const SECRET: &str = "client-secret";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct T {
    f: common::Fixture,
    app: Router,
    idp: FakeProvider,
}

impl T {
    async fn new(secret: &str) -> T {
        let f = common::fixture();
        let idp = FakeProvider::start(common::T0, CID, secret).await.unwrap();
        let app = asnb_web::router(f.state.clone());
        let t = T { f, app, idp };
        t.set(&keys::AUTH_MODE, Some(AuthMode::Oidc)).await;
        t.set(&keys::OIDC_ISSUER, Some(t.idp.issuer())).await;
        t.set(&keys::OIDC_CLIENT_ID, CID.to_owned()).await;
        t.set(&keys::OIDC_CLIENT_SECRET, secret.to_owned()).await;
        t.set(&keys::OIDC_ALLOW_ANY, true).await;
        t.set(&keys::PUBLIC_URL, Some("http://app.test".to_owned())).await;
        t.set(&keys::SERVER_SECRET, Some("server-secret".to_owned())).await;
        t
    }

    async fn set<V: serde::Serialize + Send + 'static>(&self, key: &'static settings::Key<V>, v: V) {
        self.f
            .db
            .write(move |tx| settings::put(tx, key, &v).map(|_| ()))
            .await
            .unwrap();
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> Reply {
        let mut b = Request::builder().uri(uri);
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        let r = self.app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
        let (p, body) = r.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: p.status,
            headers: p.headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// Start, the visit at the provider, and the callback.
    async fn login(&self, claims: Value, signing: Signing) -> (Reply, String) {
        let start = self.get("/auth/oidc/start", None).await;
        assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
        let url = start.headers["location"].to_str().unwrap().to_owned();
        let cookie = cookie_pair(&start, "asnb_oidc").unwrap();
        let query = self.idp.approve(&url, claims, signing).unwrap();
        let uri = format!("/auth/oidc/callback?{query}");
        (self.get(&uri, Some(&cookie)).await, format!("{cookie}|{uri}"))
    }

    async fn session_count(&self) -> i64 {
        self.f
            .db
            .read(|c| Ok(c.query_row("SELECT count(*) FROM sessions", [], |r| r.get::<_, i64>(0))?))
            .await
            .unwrap()
    }

    async fn audit_actions(&self) -> Vec<(String, String)> {
        self.f
            .db
            .read(|c| audit::list(c, 50, None))
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.action, r.user))
            .collect()
    }
}

/// `name=value` of the `Set-Cookie` header for `name`.
fn cookie_pair(r: &Reply, name: &str) -> Option<String> {
    r.headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap_or("").to_owned())
}

fn set_cookie_line(r: &Reply, name: &str) -> String {
    r.headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn oidc_sign_in() {
    let t = T::new(SECRET).await;

    // Start: signed state cookie and a PKCE redirect.
    let start = t.get("/auth/oidc/start", None).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let loc = start.headers["location"].to_str().unwrap();
    assert!(loc.starts_with(&format!("{}/authorize?", t.idp.issuer())));
    for want in [
        "code_challenge_method=S256",
        "state=",
        "nonce=",
        "client_id=asnb",
        "response_type=code",
    ] {
        assert!(loc.contains(want), "{loc}");
    }
    assert!(loc.contains("redirect_uri=http%3A%2F%2Fapp.test%2Fauth%2Foidc%2Fcallback"));
    let line = set_cookie_line(&start, "asnb_oidc");
    for want in ["HttpOnly", "SameSite=Lax", "Max-Age=600", "Path=/auth/oidc"] {
        assert!(line.contains(want), "{line}");
    }

    // Happy path: session, redirect, audited login.
    let (r, replay) = t.login(json!({}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/");
    let session = cookie_pair(&r, "asnb_session").unwrap();
    let token = session.strip_prefix("asnb_session=").unwrap().to_owned();
    let hash = auth::token_hash(&token);
    let user =
        t.f.db
            .read(move |c| sessions::user_for(c, &hash, common::T0))
            .await
            .unwrap();
    assert_eq!(user.as_deref(), Some("alice"));
    assert!(set_cookie_line(&r, "asnb_session").contains("SameSite=Strict"));
    assert!(
        t.audit_actions()
            .await
            .contains(&("login".to_owned(), "alice".to_owned()))
    );

    // A replayed callback and a wrong or expired state end on the error page.
    let (cookie, uri) = replay.split_once('|').unwrap();
    let again = t.get(uri, Some(cookie)).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.body.contains("expired or did not match"));
    let start = t.get("/auth/oidc/start", None).await;
    let c = cookie_pair(&start, "asnb_oidc").unwrap();
    let r = t.get("/auth/oidc/callback?code=x&state=wrong", Some(&c)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let url = start.headers["location"].to_str().unwrap().to_owned();
    let q = t.idp.approve(&url, json!({}), Signing::Es256).unwrap();
    t.f.env.advance(601.0);
    let r = t.get(&format!("/auth/oidc/callback?{q}"), Some(&c)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    t.f.env.advance(-601.0);

    // User name: configured claim, then e-mail, then sub.
    for (claims, want) in [
        (json!({"preferred_username": null}), "alice@example.org"),
        (json!({"preferred_username": null, "email": null}), "user-1"),
    ] {
        let (r, _) = t.login(claims, Signing::Es256).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
        assert!(t.audit_actions().await.contains(&("login".to_owned(), want.to_owned())));
    }
    t.set(&keys::OIDC_USERNAME_CLAIM, "nick".to_owned()).await;
    let (r, _) = t.login(json!({"nick": "ally"}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        t.audit_actions()
            .await
            .contains(&("login".to_owned(), "ally".to_owned()))
    );

    // Userinfo fills a missing claim.
    t.idp
        .faults(|f| f.userinfo = Some(json!({"sub": "user-1", "nick": "from-userinfo"})));
    let (r, _) = t.login(json!({"nick": null}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        t.audit_actions()
            .await
            .contains(&("login".to_owned(), "from-userinfo".to_owned()))
    );
    t.set(&keys::OIDC_USERNAME_CLAIM, "preferred_username".to_owned()).await;

    // Access rules: user list, group list, and everyone else denied.
    t.set(&keys::OIDC_ALLOW_ANY, false).await;
    t.set(&keys::OIDC_ALLOWED_USERS, vec!["alice".to_owned()]).await;
    t.set(&keys::OIDC_ALLOWED_GROUPS, vec!["admins".to_owned()]).await;
    let (r, _) = t.login(json!({}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let (r, _) = t
        .login(
            json!({"preferred_username": "bob", "groups": ["x", "admins"]}),
            Signing::Es256,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let before = t.session_count().await;
    let (r, _) = t
        .login(
            json!({"preferred_username": "mallory", "email": "m@example.org"}),
            Signing::Es256,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("mallory"));
    assert_eq!(t.session_count().await, before);
    assert!(
        t.audit_actions()
            .await
            .contains(&("login.denied".to_owned(), "mallory".to_owned()))
    );
    assert!(!r.body.contains("/login"));
    t.set(&keys::OIDC_LOCAL_FALLBACK, true).await;
    let (r, _) = t
        .login(
            json!({"preferred_username": "mallory", "email": "m@example.org"}),
            Signing::Es256,
        )
        .await;
    assert!(r.body.contains("/login"));

    // Logout: the provider's end-session endpoint with the hint and the return address.
    let (r, _) = t.login(json!({}), Signing::Es256).await;
    let token = cookie_pair(&r, "asnb_session").unwrap();
    let hash = auth::token_hash(token.strip_prefix("asnb_session=").unwrap());
    let url = asnb_web::oidc::end_session_url(&t.f.state, &hash)
        .await
        .unwrap()
        .unwrap();
    assert!(url.starts_with(&format!("{}/logout?", t.idp.issuer())), "{url}");
    assert!(url.contains("id_token_hint=") && url.contains("post_logout_redirect_uri=http%3A%2F%2Fapp.test"));

    // Not configured: another mode gives the error page.
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    assert_eq!(t.get("/auth/oidc/start", None).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_client_auth_methods() {
    // Basic when advertised, post otherwise, no secret for a public client.
    for (secret, methods) in [
        (SECRET, vec!["client_secret_basic"]),
        (SECRET, vec!["client_secret_post"]),
        ("", vec![]),
    ] {
        let t = T::new(secret).await;
        t.idp
            .faults(|f| f.auth_methods = methods.iter().map(|m| (*m).to_owned()).collect());
        let (r, _) = t.login(json!({}), Signing::Es256).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{methods:?}: {}", r.body);
    }
}

#[tokio::test]
async fn oidc_rejects_bad_tokens_and_slow_providers() {
    let t = T::new(SECRET).await;
    let now = common::T0;
    let cases: Vec<(Value, Signing, &str)> = vec![
        (json!({}), Signing::NoneAlg, "malformed header"),
        (json!({}), Signing::Hs256, "algorithm not allowed"),
        (json!({"iss": "http://evil.test"}), Signing::Es256, "wrong issuer"),
        (json!({"aud": "other"}), Signing::Es256, "wrong audience"),
        (json!({"aud": [CID, "second"]}), Signing::Es256, "azp"),
        (json!({"nonce": "not-the-nonce"}), Signing::Es256, "wrong nonce"),
        (json!({"exp": now - 61.0}), Signing::Es256, "expired"),
        (json!({"iat": now + 61.0}), Signing::Es256, "in the future"),
        (json!({}), Signing::UnknownKid, "unknown signing key"),
    ];
    for (claims, signing, want) in cases {
        let (r, _) = t.login(claims.clone(), signing).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{claims}: {}", r.body);
        assert!(r.body.contains(want), "{want}: {}", r.body);
        assert_eq!(t.session_count().await, 0);
    }
    assert!(t.idp.jwks_hits() <= 3);
    // Within the leeway.
    let (r, _) = t
        .login(json!({"exp": now - 59.0, "iat": now + 59.0}), Signing::Es256)
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // The token endpoint says 401: wrong client secret.
    t.idp.faults(|f| f.token_status = Some(401));
    let (r, _) = t.login(json!({}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(r.body.contains("client secret"));
    t.idp.faults(|f| f.token_status = None);
    t.set(&keys::OIDC_CLIENT_SECRET, "wrong".to_owned()).await;
    let (r, _) = t.login(json!({}), Signing::Es256).await;
    assert!(r.body.contains("client secret"), "{}", r.body);

    // A key set that is not JSON fails discovery.
    let t = T::new(SECRET).await;
    t.idp.faults(|f| f.jwks_garbage = true);
    let r = t.get("/auth/oidc/start", None).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(r.body.contains("cannot be used"));
    assert!(
        t.audit_actions()
            .await
            .iter()
            .any(|(a, u)| a == "login.failed" && u == "-")
    );
}

#[tokio::test(start_paused = true)]
async fn oidc_slow_provider_is_unreachable() {
    let t = T::new(SECRET).await;
    t.idp.faults(|f| f.discovery_delay = Duration::from_secs(11));
    let r = t.get("/auth/oidc/start", None).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(r.body.contains("could not be reached"), "{}", r.body);
}
