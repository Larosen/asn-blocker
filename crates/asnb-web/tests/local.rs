#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;

use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use asnb_web::auth::{self, Identity, Throttle};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::{Router, body::Body, extract::Request};
use tower::ServiceExt;

/// scrypt of "correct horse battery staple" with the salt 00..0f, made by Python's hashlib.scrypt.
const VECTOR: &str = "scrypt$000102030405060708090a0b0c0d0e0f$7a8e34241db898d59175c696538c417467a975ffe569068425f16188d3159c58f43ee3448f79d47748ec9844f3199527f2a72c7c0864831e812be862e9c95fa2";
const PASSWORD: &str = "correct horse battery staple";
const PEER: &str = "203.0.113.5";

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct T {
    f: common::Fixture,
    app: Router,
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
    async fn new(mode: AuthMode) -> T {
        let f = common::fixture();
        let app = asnb_web::router(f.state.clone());
        f.db.write(move |tx| {
            settings::put(tx, &keys::AUTH_MODE, &Some(mode))?;
            settings::put(tx, &keys::LOCAL_USER, &"admin".to_owned())?;
            settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(VECTOR.to_owned()))?;
            Ok(())
        })
        .await
        .unwrap();
        T { f, app }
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

    /// A form post with the pre-session of a fresh `GET /login`.
    async fn login(&self, peer: &str, user: &str, pw: &str) -> Reply {
        let page = self.send(Method::GET, "/login", peer, &[], String::new()).await;
        let csrf = between(&page.body, "name=\"_csrf\" value=\"", "\"").to_owned();
        let set = page.headers["set-cookie"].to_str().unwrap().to_owned();
        let pre = set.split(';').next().unwrap().to_owned();
        let body = format!("_csrf={csrf}&username={}&password={}", enc(user), enc(pw));
        self.send(
            Method::POST,
            "/login",
            peer,
            &[
                ("cookie", pre),
                ("content-type", "application/x-www-form-urlencoded".to_owned()),
            ],
            body,
        )
        .await
    }

    async fn form(&self, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Reply {
        let ident = Identity {
            user: "admin".to_owned(),
            mode: AuthMode::Local,
            session_hash: Some(auth::token_hash(cookie)),
        };
        let csrf = auth::csrf_token(&self.f.state, &ident).await.unwrap();
        let mut body = format!("_csrf={csrf}");
        for (k, v) in fields {
            body.push_str(&format!("&{k}={}", enc(v)));
        }
        self.send(
            Method::POST,
            uri,
            PEER,
            &[
                ("cookie", format!("asnb_session={cookie}")),
                ("content-type", "application/x-www-form-urlencoded".to_owned()),
            ],
            body,
        )
        .await
    }

    async fn audit(&self) -> Vec<(String, String, Option<String>)> {
        let rows = self.f.db.read(|c| audit::list(c, 100, None)).await.unwrap();
        rows.into_iter().rev().map(|r| (r.user, r.action, r.detail)).collect()
    }

    async fn session(&self, token: &str) {
        let hash = auth::token_hash(token);
        let now = self.f.env.now();
        self.f
            .db
            .write(move |tx| sessions::create(tx, &hash, "admin", now, 3600.0))
            .await
            .unwrap();
    }
}

fn cookie_of(r: &Reply) -> String {
    let c = r.headers["set-cookie"].to_str().unwrap();
    between(c, "asnb_session=", ";").to_owned()
}

#[test]
fn hashing_and_throttle_buckets() {
    assert!(auth::verify_password(PASSWORD, Some(VECTOR)));
    assert!(!auth::verify_password("wrong", Some(VECTOR)));
    assert!(!auth::verify_password(PASSWORD, None));
    assert!(!auth::verify_password(PASSWORD, Some("scrypt$zz$00")));
    assert!(!auth::verify_password(PASSWORD, Some("bcrypt$00$00")));
    let long = "ä".repeat(1024);
    let h = auth::hash_password(&long).unwrap();
    assert!(h.starts_with("scrypt$") && h.len() == 7 + 32 + 1 + 128);
    assert!(auth::verify_password(&long, Some(&h)));

    // 5 per bucket per 900 s; a refused attempt is not recorded; the lock-out is audited once per window.
    let t = Throttle::new();
    for _ in 0..5 {
        assert!(t.attempt("198.51.100.9", 1000.0).is_ok());
    }
    assert!(t.attempt("198.51.100.9", 1001.0).unwrap_err().audit);
    assert!(!t.attempt("198.51.100.9", 1002.0).unwrap_err().audit);
    assert!(t.attempt("198.51.100.9", 1901.0).is_ok());
    // IPv6: one /64 is one bucket, 20 attempts per /48.
    let t = Throttle::new();
    for _ in 0..5 {
        assert!(t.attempt("2001:db8:7:1::5", 1000.0).is_ok());
    }
    assert!(t.attempt("2001:db8:7:1::9", 1000.0).is_err());
    let t = Throttle::new();
    for i in 0..20 {
        assert!(t.attempt(&format!("2001:db8:7:{i:x}::1"), 1000.0).is_ok());
    }
    assert!(t.attempt("2001:db8:7:ff::1", 1000.0).is_err());
    // Forgiving clears the narrow bucket.
    let t = Throttle::new();
    let keys = t.attempt("198.51.100.9", 1000.0).unwrap();
    t.forgive(&keys);
    assert!(t.is_empty());
    // Eviction keeps a locked bucket.
    let t = Throttle::new();
    for _ in 0..5 {
        t.attempt("198.51.100.9", 1000.0).unwrap();
    }
    for i in 0..10_001 {
        t.seed(&format!("x{i}"), 999.0);
    }
    assert!(t.attempt("203.0.113.1", 1000.0).is_ok());
    assert!(t.len() <= 9_001);
    assert!(t.attempt("198.51.100.9", 1000.0).is_err());
}

#[tokio::test]
async fn local_sign_in() {
    // Mode: proxy shows the explanation.
    let t = T::new(AuthMode::Proxy).await;
    let r = t.send(Method::GET, "/login", PEER, &[], String::new()).await;
    assert!(r.body.contains("Local sign-in is not enabled"));

    // Failures, then the lock-out (also for the right password).
    let t = T::new(AuthMode::Local).await;
    let r = t.login(PEER, "admin", "wrong").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Wrong username or password"));
    for _ in 0..4 {
        assert_eq!(t.login(PEER, "nobody", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
    }
    for _ in 0..2 {
        let r = t.login(PEER, "admin", PASSWORD).await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(r.body.contains("Too many failed attempts, please try again later"));
    }
    let rows = t.audit().await;
    assert_eq!(rows.iter().filter(|r| r.1 == "login.failed").count(), 5);
    assert_eq!(rows.iter().filter(|r| r.1 == "login.locked").count(), 1);
    assert!(rows.iter().all(|r| r.0 == "-"));
    assert!(rows[0].2.as_ref().unwrap().contains("203.0.113.5"));

    // Both hashing slots busy: 429 and nothing is counted.
    let t = T::new(AuthMode::Local).await;
    let slot_a = t.f.state.auth().slots.try_take().unwrap();
    let slot_b = t.f.state.auth().slots.try_take().unwrap();
    assert!(t.f.state.auth().slots.try_take().is_none());
    let r = t.login(PEER, "admin", PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        r.body
            .contains("Too many concurrent sign-in attempts, please try again")
    );
    assert!(t.f.state.auth().throttle.is_empty());
    drop((slot_a, slot_b));

    // Success: cookie, audit, page access, logout.
    let r = t.login(PEER, "admin", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let set = r.headers["set-cookie"].to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("Max-Age=43200") && set.contains("SameSite=Strict"));
    let token = cookie_of(&r);
    let home = t
        .send(
            Method::GET,
            "/",
            PEER,
            &[("cookie", format!("asnb_session={token}"))],
            String::new(),
        )
        .await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(t.audit().await.iter().any(|r| r.0 == "admin" && r.1 == "login"));
    let r = t.form("/logout", &token, &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.headers["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert!(t.audit().await.iter().any(|r| r.1 == "logout"));
    let gone = t
        .send(
            Method::GET,
            "/",
            PEER,
            &[("cookie", format!("asnb_session={token}"))],
            String::new(),
        )
        .await;
    assert_eq!(gone.status, StatusCode::SEE_OTHER);

    // Password change: wrong current, then success ends every session.
    t.session("tok-a").await;
    t.session("tok-b").await;
    let r = t
        .form(
            "/account/password",
            "tok-a",
            &[("current", "nope nope nope"), ("new", "a brand new passphrase")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Current password is wrong"));
    let r = t
        .form(
            "/account/password",
            "tok-a",
            &[("current", PASSWORD), ("new", "a brand new passphrase")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/login");
    let (hash, left) =
        t.f.db
            .read(|c| {
                Ok((
                    settings::get_strict(c, &keys::LOCAL_PASSWORD_HASH)?,
                    sessions::user_for(c, &auth::token_hash("tok-b"), 1_800_000_000.0)?,
                ))
            })
            .await
            .unwrap();
    assert!(auth::verify_password("a brand new passphrase", hash.as_deref()));
    assert!(left.is_none());
    assert!(t.audit().await.iter().any(|r| r.1 == "account.password"));
}
