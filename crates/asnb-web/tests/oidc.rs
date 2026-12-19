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

    // User name: configured claim, then a verified e-mail, then sub.
    for (claims, want) in [
        (
            json!({"preferred_username": null, "email_verified": true}),
            "alice@example.org",
        ),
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

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap() + a.len();
    let j = s[i..].find(b).unwrap() + i;
    &s[i..j]
}

impl T {
    async fn post(&self, uri: &str, cookie: &str, body: String) -> Reply {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let r = self.app.clone().oneshot(req).await.unwrap();
        let (p, body) = r.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: p.status,
            headers: p.headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// The pre-session cookie and token of `GET /login`, and the page.
    async fn login_form(&self) -> (String, String, String) {
        let page = self.get("/login", None).await;
        let cookie = cookie_pair(&page, "asnb_pre").unwrap_or_default();
        let csrf = if page.body.contains("name=\"_csrf\"") {
            between(&page.body, "name=\"_csrf\" value=\"", "\"").to_owned()
        } else {
            String::new()
        };
        (cookie, csrf, page.body)
    }

    async fn failed_audits(&self) -> usize {
        self.audit_actions()
            .await
            .iter()
            .filter(|(a, _)| a == "login.failed")
            .count()
    }
}

#[tokio::test]
async fn local_fallback_signs_in_while_oidc_is_the_mode() {
    let t = T::new(SECRET).await;
    // Without the fallback there is no form, only the way to the provider.
    let (_, _, page) = t.login_form().await;
    assert!(
        !page.contains("name=\"password\"") && page.contains("/auth/oidc/start"),
        "{page}"
    );

    t.set(&keys::OIDC_LOCAL_FALLBACK, true).await;
    t.set(&keys::LOCAL_USER, "admin".to_owned()).await;
    t.set(
        &keys::LOCAL_PASSWORD_HASH,
        Some(auth::hash_password("correct horse battery").unwrap()),
    )
    .await;
    let (pre, csrf, page) = t.login_form().await;
    assert!(page.contains("name=\"password\""), "{page}");
    let form = |password: &str| format!("_csrf={csrf}&username=admin&password={password}");
    let r = t.post("/login", &pre, form("wrong")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.failed_audits().await, 1);
    let r = t.post("/login", &pre, form("correct%20horse%20battery")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let session = cookie_pair(&r, "asnb_session").unwrap();
    // The session is a local one: the account page is open to it, and signing out does not go to the provider.
    let r = t.get("/account/password", Some(&session)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("admin"));
    // Turning the fallback off ends the local sessions at once.
    t.set(&keys::OIDC_LOCAL_FALLBACK, false).await;
    let r = t.get("/account/password", Some(&session)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/login");
    // A provider user that is called "admin" is not the local account.
    let (r, _) = t.login(json!({"preferred_username": "admin"}), Signing::Es256).await;
    let oidc_session = cookie_pair(&r, "asnb_session").unwrap();
    assert_eq!(
        t.get("/account/password", Some(&oidc_session)).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn email_counts_only_when_verified() {
    let t = T::new(SECRET).await;
    t.set(&keys::OIDC_ALLOW_ANY, false).await;
    t.set(&keys::OIDC_ALLOWED_USERS, vec!["alice@example.org".to_owned()])
        .await;
    // The provider's default token has the e-mail alice@example.org, unverified, under another user name.
    let claims = json!({"preferred_username": "mallory"});
    let (r, _) = t.login(claims, Signing::Es256).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let claims = json!({"preferred_username": "mallory", "email_verified": false});
    let (r, _) = t.login(claims, Signing::Es256).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let claims = json!({"preferred_username": "mallory", "email_verified": true});
    let (r, _) = t.login(claims, Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    // An unverified e-mail is no user name either: the subject is used.
    t.set(&keys::OIDC_ALLOW_ANY, true).await;
    let (r, _) = t.login(json!({"preferred_username": null}), Signing::Es256).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        t.audit_actions()
            .await
            .contains(&("login".to_owned(), "user-1".to_owned()))
    );
}

#[tokio::test]
async fn an_empty_server_secret_signs_nothing() {
    let t = T::new(SECRET).await;
    let start = t.get("/auth/oidc/start", None).await;
    let url = start.headers["location"].to_str().unwrap().to_owned();
    let q: std::collections::HashMap<String, String> =
        url::Url::parse(&url).unwrap().query_pairs().into_owned().collect();
    // A state cookie signed with the empty key, as anyone could forge it.
    use base64::Engine as _;
    use hmac::{Hmac, KeyInit, Mac};
    let pending = json!({"s": "forged", "n": q["nonce"], "v": "verifier", "e": common::T0 + 500.0});
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pending.to_string());
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(b"").unwrap();
    mac.update(format!("oidc:{body}").as_bytes());
    let tag: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    t.set(&keys::SERVER_SECRET, Some(String::new())).await;
    let cookie = format!("asnb_oidc={body}.{tag}");
    let r = t.get("/auth/oidc/callback?state=forged&code=x", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("did not match"), "{}", r.body);
}

#[tokio::test]
async fn oidc_routes_are_throttled_and_audit_little() {
    // Hits of a deployment without OIDC leave no audit rows.
    let t = T::new(SECRET).await;
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    for _ in 0..5 {
        assert_eq!(t.get("/auth/oidc/start", None).await.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(t.failed_audits().await, 0);

    // Failures in OIDC mode: one audit row per address and window.
    t.set(&keys::AUTH_MODE, Some(AuthMode::Oidc)).await;
    for _ in 0..5 {
        assert_eq!(
            t.get("/auth/oidc/callback?state=x&code=y", None).await.status,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(t.failed_audits().await, 1);
    t.f.env.advance(901.0);
    t.get("/auth/oidc/callback?state=x&code=y", None).await;
    assert_eq!(t.failed_audits().await, 2);

    // A flood from one address is refused (and its lock-out is audited once).
    let mut refused = 0;
    for _ in 0..200 {
        if t.get("/auth/oidc/callback?state=x&code=y", None).await.status == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        }
    }
    assert!(refused > 100, "{refused}");
    let locked = t
        .audit_actions()
        .await
        .iter()
        .filter(|(a, _)| a == "login.locked")
        .count();
    assert_eq!(locked, 1);
}

#[tokio::test]
async fn oidc_logout_leaves_through_a_link_not_a_form_redirect() {
    let t = T::new(SECRET).await;
    let (r, _) = t.login(json!({}), Signing::Es256).await;
    let session = cookie_pair(&r, "asnb_session").unwrap();
    let token = session.strip_prefix("asnb_session=").unwrap();
    let ident = auth::Identity {
        user: "alice".to_owned(),
        mode: AuthMode::Oidc,
        session_hash: Some(auth::token_hash(token)),
    };
    let csrf = auth::csrf_token(&t.f.state, &ident).await.unwrap();
    let r = t.post("/logout", &session, format!("_csrf={csrf}")).await;
    // CSP form-action 'self' blocks the redirect that follows a form post.
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.headers.get("location").is_none());
    let want = format!("{}/logout?", t.idp.issuer());
    assert!(r.body.contains(&format!("href=\"{want}")), "{}", r.body);
    assert!(r.body.contains("http-equiv=\"refresh\""));
    assert!(!r.body.contains("&id_token_hint"), "ampersands are escaped: {}", r.body);
    assert!(set_cookie_line(&r, "asnb_session").contains("Max-Age=0"));
    assert_eq!(t.session_count().await, 0);
}
