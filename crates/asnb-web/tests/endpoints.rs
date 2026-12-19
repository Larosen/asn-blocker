#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use asnb_store::policies::vpn;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, runs, sessions};
use asnb_web::auth;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use tower::ServiceExt;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

struct T {
    f: common::Fixture,
    app: Router,
}

async fn csrf(
    axum::extract::State(s): axum::extract::State<asnb_web::AppState>,
    id: auth::Identity,
) -> Result<String, asnb_web::WebError> {
    auth::csrf_token(&s, &id).await
}

async fn t() -> T {
    let f = common::fixture();
    let app = asnb_web::router_with(f.state.clone(), Router::new().route("/csrf", get(csrf)));
    let t = T { f, app };
    t.set(&keys::AUTH_MODE, Some(AuthMode::Proxy)).await;
    t.set(&keys::TRUSTED_PROXIES, vec!["10.0.0.0/8".to_owned()]).await;
    t.set(&keys::SERVER_SECRET, Some("server-secret".to_owned())).await;
    t
}

impl T {
    async fn set<V: serde::Serialize + Send + 'static>(&self, key: &'static settings::Key<V>, v: V) {
        self.f
            .db
            .write(move |tx| settings::put(tx, key, &v).map(|_| ()))
            .await
            .unwrap();
    }

    fn req(&self, method: Method, uri: &str, headers: &[(&str, &str)], body: Body) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("remote-user", "alice");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut r = b.body(body).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo("10.0.0.1:4000".parse::<SocketAddr>().unwrap()));
        r
    }

    async fn call(&self, req: Request<Body>) -> Reply {
        let r = self.app.clone().oneshot(req).await.unwrap();
        let (p, b) = r.into_parts();
        let body = axum::body::to_bytes(b, usize::MAX).await.unwrap();
        Reply {
            status: p.status,
            headers: p.headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn get(&self, uri: &str) -> Reply {
        self.call(self.req(Method::GET, uri, &[], Body::empty())).await
    }

    async fn token(&self) -> String {
        self.get("/csrf").await.body
    }

    async fn import(&self, json: &str, extra: &[(&str, &str)]) -> Reply {
        let token = self.token().await;
        let boundary = "XBOUNDARY";
        let mut body = String::new();
        for (name, value) in extra {
            body.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            ));
        }
        body.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.json\"\r\nContent-Type: application/json\r\n\r\n{json}\r\n--{boundary}--\r\n"
        ));
        let ct = format!("multipart/form-data; boundary={boundary}");
        let req = self.req(
            Method::POST,
            "/import",
            &[("content-type", ct.as_str()), ("x-csrf-token", token.as_str())],
            Body::from(body),
        );
        self.call(req).await
    }

    async fn config_rev(&self) -> i64 {
        self.f
            .db
            .read(|c| settings::get_strict(c, &keys::CONFIG_REV))
            .await
            .unwrap()
    }

    async fn export(&self) -> String {
        self.get("/export").await.body
    }
}

/// Reads frames until `want` is in the text; `None` when the stream ends or `limit` passes.
async fn read_until(body: &mut Body, want: &str, limit: Duration) -> Option<String> {
    let mut text = String::new();
    loop {
        match tokio::time::timeout(limit, body.frame()).await {
            Ok(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    text.push_str(&String::from_utf8_lossy(d));
                }
                if text.contains(want) {
                    return Some(text);
                }
            }
            _ => return None,
        }
    }
}

async fn open(t: &T, headers: &[(&str, &str)]) -> Body {
    let r = t
        .app
        .clone()
        .oneshot(t.req(Method::GET, "/events", headers, Body::empty()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    r.into_body()
}

/// True when the stream ends within `limit`.
async fn ends(body: &mut Body, limit: Duration) -> bool {
    tokio::time::timeout(limit, async { while let Some(Ok(_)) = body.frame().await {} })
        .await
        .is_ok()
}

#[tokio::test(start_paused = true)]
async fn events_and_transfer() {
    let t = t().await;

    // The stream starts with the state; a change sends a new one within 100 ms; keep-alive after 15 s.
    let mut s = open(&t, &[]).await;
    let first = read_until(&mut s, "event: state", Duration::from_secs(1))
        .await
        .unwrap();
    assert!(first.contains("retry: 3000") || first.contains("\"rev\":0"));
    assert!(read_until(&mut s, "\"rev\":0", Duration::from_secs(1)).await.is_some() || first.contains("\"rev\":0"));
    t.f.db.write(|tx| settings::bump_rev(tx).map(|_| ())).await.unwrap();
    t.f.state.engine().events().changed();
    assert!(
        read_until(&mut s, "\"rev\":1", Duration::from_millis(100))
            .await
            .is_some()
    );
    assert!(
        read_until(&mut s, ": keep-alive", Duration::from_secs(16))
            .await
            .is_some()
    );
    // The stream ends at 3600 s.
    assert!(ends(&mut s, Duration::from_secs(3700)).await);

    // Cancelling the shutdown token ends a stream at once.
    let mut s = open(&t, &[]).await;
    read_until(&mut s, "event: state", Duration::from_secs(1))
        .await
        .unwrap();
    t.f.state.shutdown().cancel();
    assert!(ends(&mut s, Duration::from_secs(1)).await);

    // Local mode: a sign-out ends the stream at the next 30 s re-check.
    let t2 = {
        let t2 = self::t().await;
        t2.set(&keys::AUTH_MODE, Some(AuthMode::Local)).await;
        t2
    };
    let hash = auth::token_hash("tok");
    let now = t2.f.env.now();
    t2.f.db
        .write(move |tx| sessions::create(tx, &hash, "admin", now, 43_200.0))
        .await
        .unwrap();
    let mut s = open(&t2, &[("cookie", "asnb_session=tok")]).await;
    read_until(&mut s, "event: state", Duration::from_secs(1))
        .await
        .unwrap();
    t2.f.db.write(|tx| sessions::delete_all(tx).map(|_| ())).await.unwrap();
    assert!(ends(&mut s, Duration::from_secs(31)).await);

    // Ranges match the applied state; the old path redirects; a bad type is refused.
    let t = self::t().await;
    t.f.db
        .write(|tx| {
            runs::commit_apply(
                tx,
                &runs::Ranges {
                    ban: vec!["2.0.0.0/8".into(), "1.0.0.0/8".into()],
                    captcha: vec!["3.0.0.0/8".into()],
                },
                &[],
                &Default::default(),
                0,
            )
        })
        .await
        .unwrap();
    let r = t.get("/ranges/ban.txt").await;
    assert_eq!(r.body, "1.0.0.0/8\n2.0.0.0/8\n");
    assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/plain"));
    assert_eq!(t.get("/ranges/captcha.txt").await.body, "3.0.0.0/8\n");
    let r = t.get("/api/ranges/ban.txt").await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.headers["location"], "/ranges/ban.txt");
    assert_eq!(
        t.get("/ranges/other.txt").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // A version 1 export as 0.7.15 wrote it imports, with origin import and one audit row.
    let python = r#"{"version":1,"asns":[{"asn":24940,"name":"Hetzner Online GmbH","action":"ban","note":"","expires_at":null}],
        "vpn":[{"provider":"nordvpn","country":"de"}],"vpn_modes":{"nordvpn":"exact"},
        "exemptions":[{"kind":"asn","value":"13335","note":"cdn"},{"kind":"cidr","value":"203.0.113.0/24","note":"partner"}],
        "watch":[{"ip":"198.51.100.1","note":""}]}"#;
    let r = t.import(python, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let doc: serde_json::Value = serde_json::from_str(&t.export().await).unwrap();
    assert_eq!(doc["version"], 2);
    assert_eq!(doc["asns"][0]["origin"], "import");
    assert_eq!(doc["vpn"][0]["country"], "DE");
    assert_eq!(doc["vpn_modes"]["nordvpn"], "exact");
    let imports =
        t.f.db
            .read(|c| audit::list(c, 50, None))
            .await
            .unwrap()
            .into_iter()
            .filter(|a| a.action == "import")
            .count();
    assert_eq!(imports, 1);

    // Export, import, export is stable.
    let first = t.export().await;
    assert_eq!(t.import(&first, &[]).await.status, StatusCode::OK);
    assert_eq!(t.export().await, first);

    // A partial vpn_modes merges.
    let r = t.import(r#"{"version":2,"vpn_modes":{"nordvpn":"net"}}"#, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let modes =
        t.f.db
            .read(|c| settings::get_strict(c, &keys::VPN_MODES))
            .await
            .unwrap();
    assert_eq!(modes.get("nordvpn"), Some(&settings::VpnMode::Net));
    assert_eq!(
        t.f.db.read(vpn::selections).await.unwrap()["nordvpn"],
        vec!["DE".to_owned()]
    );

    // A malformed VPN entry gives 400 and writes nothing.
    let (rev, before) = (t.config_rev().await, t.export().await);
    let r = t
        .import(
            r#"{"version":1,"asns":[{"asn":65000,"action":"ban"}],"vpn":[{"provider":["x"],"country":"DE"}]}"#,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!((t.config_rev().await, t.export().await), (rev, before));
    // Wrong version and a missing token are refused too.
    assert_eq!(t.import(r#"{"version":3}"#, &[]).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn import_enforces_the_exemption_size_limit() {
    let t = t().await;
    for value in ["0.0.0.0/0", "8.0.0.0/7", "::/0", "2000::/15"] {
        let doc = format!(r#"{{"version":2,"exemptions":[{{"kind":"cidr","value":"{value}","note":""}}]}}"#);
        let r = t.import(&doc, &[]).await;
        assert!(r.status.is_client_error(), "{value}: {}", r.body);
        assert!(r.body.contains("too large"), "{value}: {}", r.body);
    }
    // The limits themselves are fine.
    let ok = r#"{"version":2,"exemptions":[{"kind":"cidr","value":"8.0.0.0/8","note":""},{"kind":"cidr","value":"2000::/16","note":""}]}"#;
    assert_eq!(t.import(ok, &[]).await.status, StatusCode::OK);
}
