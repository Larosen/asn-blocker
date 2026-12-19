#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;

use asnb_store::sessions;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_web::auth::{self, Identity, Subject};
use asnb_web::net::FakeResolver;
use asnb_web::{AppState, WebError};
use axum::extract::{ConnectInfo, Form, Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, body::Body, extract::Request};
use tower::ServiceExt;

async fn whoami(ident: Identity) -> String {
    ident.user
}

async fn csrf(State(s): State<AppState>, ident: Identity) -> Result<String, WebError> {
    auth::csrf_token(&s, &ident).await
}

async fn unsafe_post(State(s): State<AppState>, ident: Identity, parts: Parts) -> Result<&'static str, WebError> {
    auth::check_unsafe(&s, &parts, Subject::Identity(&ident), None).await?;
    Ok("ok")
}

async fn unsafe_form(
    State(s): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<HashMap<String, String>>,
) -> Result<&'static str, WebError> {
    auth::check_unsafe(
        &s,
        &parts,
        Subject::Identity(&ident),
        f.get("_csrf").map(String::as_str),
    )
    .await?;
    Ok("ok")
}

async fn pre(State(s): State<AppState>) -> Result<Response, WebError> {
    let (cookie, token) = auth::pre_cookie(&s, false).await?;
    Ok(([(SET_COOKIE, cookie)], token).into_response())
}

async fn pre_post(State(s): State<AppState>, parts: Parts) -> Result<&'static str, WebError> {
    auth::check_unsafe(&s, &parts, Subject::Pre, None).await?;
    Ok("ok")
}

async fn sign_in(State(s): State<AppState>, Path(user): Path<String>, h: HeaderMap) -> Result<Response, WebError> {
    let old = auth::cookie_value(&h, auth::COOKIE);
    let c = auth::sign_in(&s, &user, AuthMode::Local, old.as_deref(), false).await?;
    Ok(([(SET_COOKIE, c)], "ok").into_response())
}

async fn sign_in_https(State(s): State<AppState>) -> Result<Response, WebError> {
    let c = auth::sign_in(&s, "admin", AuthMode::Local, None, true).await?;
    Ok(([(SET_COOKIE, c)], "ok").into_response())
}

async fn sign_out() -> Response {
    ([(SET_COOKIE, auth::sign_out_cookie(false))], "ok").into_response()
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct T {
    f: common::Fixture,
    app: Router,
}

fn t_with(res: std::sync::Arc<FakeResolver>) -> T {
    let f = common::fixture_with(res);
    let extra = Router::new()
        .route("/whoami", get(whoami))
        .route("/csrf", get(csrf))
        .route("/unsafe", post(unsafe_post))
        .route("/unsafe-form", post(unsafe_form))
        .route("/pre", get(pre))
        .route("/pre-post", post(pre_post))
        .route("/signin/{user}", post(sign_in))
        .route("/signin-https", post(sign_in_https))
        .route("/signout", post(sign_out));
    let app = asnb_web::router_with(f.state.clone(), extra);
    T { f, app }
}

fn t() -> T {
    t_with(FakeResolver::new())
}

impl T {
    async fn set<V: serde::Serialize + Send + 'static>(&self, key: &'static settings::Key<V>, v: V) {
        self.f
            .db
            .write(move |tx| settings::put(tx, key, &v).map(|_| ()))
            .await
            .unwrap();
    }

    async fn proxy_mode(&self, header: &str, proxies: &[&str]) {
        self.set(&keys::AUTH_MODE, Some(AuthMode::Proxy)).await;
        self.set(&keys::AUTH_USER_HEADER, header.to_owned()).await;
        self.set(
            &keys::TRUSTED_PROXIES,
            proxies.iter().map(|s| (*s).to_owned()).collect(),
        )
        .await;
    }

    async fn session(&self, token: &str, ttl: f64) {
        let hash = auth::token_hash(token);
        let now = self.f.env.now();
        self.f
            .db
            .write(move |tx| sessions::create(tx, &hash, "admin", now, ttl))
            .await
            .unwrap();
    }

    async fn send(&self, method: Method, uri: &str, peer: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(Body::from(body.to_owned())).unwrap();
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

    async fn get(&self, uri: &str, peer: &str, headers: &[(&str, &str)]) -> Reply {
        self.send(Method::GET, uri, peer, headers, "").await
    }
}

fn location(r: &Reply) -> &str {
    r.headers["location"].to_str().unwrap()
}

#[tokio::test]
async fn identity_and_csrf() {
    // Proxy mode: exactly one non-blank header from a trusted peer.
    let t = t();
    assert_eq!(t.get("/whoami", "10.0.0.1", &[]).await.status, StatusCode::SEE_OTHER);
    assert_eq!(location(&t.get("/whoami", "10.0.0.1", &[]).await), "/setup");
    t.proxy_mode("Remote-User", &["10.0.0.0/8"]).await;
    let r = t.get("/whoami", "10.0.0.1", &[("remote-user", " alice ")]).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "alice"));
    for (peer, hdrs) in [
        ("10.0.0.1", vec![("remote-user", "alice"), ("remote-user", "bob")]),
        ("10.0.0.1", vec![("remote-user", "  ")]),
        ("10.0.0.1", vec![]),
        ("8.8.8.8", vec![("remote-user", "alice")]),
    ] {
        let r = t.get("/whoami", peer, &hdrs).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{peer} {hdrs:?}");
        assert_eq!(location(&r), "/no-access");
    }
    // htmx gets 401 with HX-Redirect instead of a redirect.
    let r = t.get("/whoami", "8.8.8.8", &[("hx-request", "true")]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers["hx-redirect"], "/no-access");

    // Proxy-mode CSRF token: yesterday's still works, the day before does not.
    let hdr = [
        ("remote-user", "alice"),
        ("origin", "http://asnb.local"),
        ("host", "asnb.local"),
    ];
    let token = t.get("/csrf", "10.0.0.1", &hdr).await.body;
    let post_with = |t: &str| {
        vec![
            ("remote-user", "alice"),
            ("origin", "http://asnb.local"),
            ("host", "asnb.local"),
            ("x-csrf-token", t.to_owned().leak() as &str),
        ]
    };
    let r = t
        .send(Method::POST, "/unsafe", "10.0.0.1", &post_with(&token), "")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    t.f.env.advance(86_400.0);
    let r = t
        .send(Method::POST, "/unsafe", "10.0.0.1", &post_with(&token), "")
        .await;
    assert_eq!(r.status, StatusCode::OK, "yesterday's token");
    t.f.env.advance(86_400.0);
    let r = t
        .send(Method::POST, "/unsafe", "10.0.0.1", &post_with(&token), "")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "token of two days ago");

    // Local mode: a session in the format Python wrote.
    let t = t_with_local().await;
    t.session("py-token", 43_200.0).await;
    t.session("expired", 10.0).await;
    t.session("other", 43_200.0).await;
    let r = t
        .get("/whoami", "1.2.3.4", &[("cookie", "asnb_session=py-token")])
        .await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "admin"));
    t.f.env.advance(20.0);
    let r = t.get("/whoami", "1.2.3.4", &[("cookie", "asnb_session=expired")]).await;
    assert_eq!(location(&r), "/login");
    let r = t.get("/whoami", "1.2.3.4", &[("hx-request", "true")]).await;
    assert_eq!(
        (r.status, r.headers["hx-redirect"].to_str().unwrap()),
        (StatusCode::UNAUTHORIZED, "/login")
    );

    // Unsafe requests.
    let cookie = "asnb_session=py-token";
    let token = t.get("/csrf", "1.2.3.4", &[("cookie", cookie)]).await.body;
    let other = t
        .get("/csrf", "1.2.3.4", &[("cookie", "asnb_session=other")])
        .await
        .body;
    let post = |tok: Option<&str>, origin: Option<&str>, host: &str| {
        let mut h = vec![("cookie", cookie.to_owned()), ("host", host.to_owned())];
        if let Some(t) = tok {
            h.push(("x-csrf-token", t.to_owned()));
        }
        if let Some(o) = origin {
            h.push(("origin", o.to_owned()));
        }
        h
    };
    let send_post = |h: Vec<(&'static str, String)>| {
        let t = &t;
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
            t.send(Method::POST, "/unsafe", "1.2.3.4", &h, "").await
        }
    };
    let r = send_post(post(None, None, "asnb.local")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Missing CSRF token"));
    assert_eq!(
        send_post(post(Some("deadbeef"), None, "asnb.local")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_post(post(Some("zz"), None, "asnb.local")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_post(post(Some(&other), None, "asnb.local")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_post(post(Some(&token), None, "asnb.local")).await.status,
        StatusCode::OK
    );
    let same = Some("http://asnb.local");
    assert_eq!(
        send_post(post(Some(&token), same, "asnb.local")).await.status,
        StatusCode::OK
    );
    let r = send_post(post(Some(&token), Some("http://evil.example"), "asnb.local")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Origin mismatch"));
    assert_eq!(
        send_post(post(Some(&token), Some("null"), "asnb.local")).await.status,
        StatusCode::FORBIDDEN
    );
    // The form field works like the header.
    let h = [
        ("cookie", cookie),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let r = t
        .send(Method::POST, "/unsafe-form", "1.2.3.4", &h, &format!("_csrf={token}"))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = t.send(Method::POST, "/unsafe-form", "1.2.3.4", &h, "a=b").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // With public_url, only its host is allowed, even when Host says otherwise.
    t.set(&keys::PUBLIC_URL, Some("https://asnb.example".to_owned())).await;
    let r = send_post(post(Some(&token), Some("https://evil.example"), "evil.example")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send_post(post(Some(&token), Some("https://asnb.example"), "internal:8080")).await;
    assert_eq!(r.status, StatusCode::OK);

    // Rotation: the old row goes, the new cookie has the session attributes.
    let r = t
        .send(
            Method::POST,
            "/signin/admin",
            "1.2.3.4",
            &[("cookie", "asnb_session=other")],
            "",
        )
        .await;
    let set = r.headers[SET_COOKIE].to_str().unwrap().to_owned();
    assert!(set.starts_with("asnb_session="), "{set}");
    assert!(
        set.ends_with("; HttpOnly; Max-Age=43200; Path=/; SameSite=Strict"),
        "{set}"
    );
    let new = set
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("asnb_session=")
        .to_owned();
    assert_eq!(new.len(), 43);
    let (old_hash, new_hash) = (auth::token_hash("other"), auth::token_hash(&new));
    let now = t.f.env.now();
    let (old_user, new_user) =
        t.f.db
            .read(move |c| {
                Ok((
                    sessions::user_for(c, &old_hash, now)?,
                    sessions::user_for(c, &new_hash, now)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!((old_user, new_user.as_deref()), (None, Some("admin")));
    let r = t.send(Method::POST, "/signin-https", "1.2.3.4", &[], "").await;
    assert!(
        r.headers[SET_COOKIE]
            .to_str()
            .unwrap()
            .ends_with("; SameSite=Strict; Secure")
    );
    // Logout cookie: same attributes, Max-Age=0.
    let r = t.send(Method::POST, "/signout", "1.2.3.4", &[], "").await;
    assert_eq!(
        r.headers[SET_COOKIE],
        "asnb_session=; HttpOnly; Max-Age=0; Path=/; SameSite=Strict"
    );

    // Pre-session tokens for setup and login.
    let r = t.get("/pre", "1.2.3.4", &[]).await;
    let pre_cookie = r.headers[SET_COOKIE].to_str().unwrap().to_owned();
    assert!(
        pre_cookie.contains("HttpOnly") && pre_cookie.contains("Max-Age=600") && pre_cookie.contains("SameSite=Strict")
    );
    let value = pre_cookie.split(';').next().unwrap().to_owned();
    let r = t
        .send(
            Method::POST,
            "/pre-post",
            "1.2.3.4",
            &[("cookie", &value), ("x-csrf-token", &r.body)],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = t
        .send(Method::POST, "/pre-post", "1.2.3.4", &[("x-csrf-token", "00")], "")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .send(Method::POST, "/pre-post", "1.2.3.4", &[("cookie", &value)], "")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

async fn t_with_local() -> T {
    let t = t();
    t.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
    t
}

#[tokio::test]
async fn proxy_sign_in_teaches_a_name_only_when_valid() {
    let res = FakeResolver::new();
    let t = t_with(res.clone());
    res.set_ptr("10.0.0.7".parse().unwrap(), "gerbil");
    res.set_forward("gerbil", &["10.0.0.7".parse().unwrap()]);
    t.proxy_mode("Remote-User", &["10.0.0.7/32"]).await;

    // Without a valid user header nothing is looked up.
    let r = t.get("/whoami", "10.0.0.7", &[]).await;
    assert_eq!(location(&r), "/no-access");
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(res.ptr_calls(), 0);

    // A valid sign-in starts the learning.
    let r = t.get("/whoami", "10.0.0.7", &[("remote-user", "alice")]).await;
    assert_eq!(r.status, StatusCode::OK);
    // The lookup runs in a spawned task that first reads the database on a blocking thread: wait for it by time.
    for _ in 0..2000 {
        if res.ptr_calls() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(res.ptr_calls(), 1);
}

#[tokio::test]
async fn origin_check_ignores_default_ports() {
    let t = t_with_local().await;
    t.session("tok", 43_200.0).await;
    let token = t.get("/csrf", "1.2.3.4", &[("cookie", "asnb_session=tok")]).await.body;
    let status = |origin: &'static str, host: &'static str| {
        let (t, token) = (&t, token.clone());
        async move {
            let h = [
                ("cookie", "asnb_session=tok"),
                ("x-csrf-token", token.as_str()),
                ("origin", origin),
                ("host", host),
            ];
            t.send(Method::POST, "/unsafe", "1.2.3.4", &h, "").await.status
        }
    };
    // Host rules: a browser leaves the default port out of Origin, and a proxy may add it to Host.
    assert_eq!(status("https://asnb.local", "asnb.local:443").await, StatusCode::OK);
    assert_eq!(status("http://asnb.local", "asnb.local:80").await, StatusCode::OK);
    assert_eq!(status("https://asnb.local:443", "asnb.local").await, StatusCode::OK);
    assert_eq!(
        status("http://asnb.local", "asnb.local:8080").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status("http://asnb.local", "asnb.local:443").await,
        StatusCode::FORBIDDEN
    );
    // public_url, written with or without the default port.
    t.set(&keys::PUBLIC_URL, Some("https://asnb.example:443".to_owned()))
        .await;
    assert_eq!(status("https://asnb.example", "x").await, StatusCode::OK);
    t.set(&keys::PUBLIC_URL, Some("https://asnb.example".to_owned())).await;
    assert_eq!(status("https://asnb.example:443", "x").await, StatusCode::OK);
    t.set(&keys::PUBLIC_URL, Some("http://asnb.example:80".to_owned()))
        .await;
    assert_eq!(status("http://asnb.example", "x").await, StatusCode::OK);
    assert_eq!(status("https://asnb.example:8443", "x").await, StatusCode::FORBIDDEN);
}
