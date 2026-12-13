#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asnb_engine::notify::http::{HttpNotifier, Resolver};
use asnb_engine::notify::{Level, Link, Message, Notifier, NotifyConfig};
use asnb_store::settings::NotifyFormat;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use futures_core::future::BoxFuture;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
struct Req {
    method: String,
    uri: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

type Log = Arc<Mutex<Vec<Req>>>;

async fn handler(
    State(log): State<Log>,
    uri: Uri,
    headers: HeaderMap,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    log.lock().unwrap().push(Req {
        method: method.to_string(),
        uri: uri.to_string(),
        headers,
        body: body.to_vec(),
    });
    match uri.path() {
        p if p.starts_with("/forbidden") => StatusCode::FORBIDDEN.into_response(),
        p if p.starts_with("/broken") => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        p if p.starts_with("/slow") => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            StatusCode::OK.into_response()
        }
        p if p.starts_with("/redirect") => (StatusCode::FOUND, [(header::LOCATION, "/elsewhere")]).into_response(),
        _ => StatusCode::OK.into_response(),
    }
}

async fn serve() -> (u16, Log) {
    let log: Log = Arc::default();
    let app = Router::new().fallback(handler).with_state(log.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, log)
}

/// Maps the given names to addresses; every other name is unresolvable.
fn resolver(map: Vec<(&'static str, Vec<IpAddr>)>) -> Resolver {
    Arc::new(move |host: &str| -> BoxFuture<'_, Vec<IpAddr>> {
        let found = map
            .iter()
            .find(|(h, _)| *h == host)
            .map(|(_, a)| a.clone())
            .unwrap_or_default();
        Box::pin(std::future::ready(found))
    })
}

fn local() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

fn notifier(names: Vec<(&'static str, Vec<IpAddr>)>) -> HttpNotifier {
    HttpNotifier::new("asnb-test/1").unwrap().with_resolver(resolver(names))
}

fn cfg(url: String, format: NotifyFormat, token: &str, public: Option<&str>) -> NotifyConfig {
    NotifyConfig {
        url,
        format,
        token: token.to_owned(),
        public_url: public.map(str::to_owned),
    }
}

fn msg(level: Level, link: Link) -> Message {
    Message {
        title: "asn-blocker: run failed".into(),
        message: "boom. The active decisions stay until they expire.".into(),
        level,
        link,
    }
}

#[tokio::test]
async fn formats_and_errors() {
    let (port, log) = serve().await;
    let n = notifier(vec![("ntfy.test", vec![local()])]);
    let last = || log.lock().unwrap().last().cloned().unwrap();

    // ntfy: the body is the message, everything else is in headers; the Host is the original one
    let url = format!("http://ntfy.test:{port}/topic-secret?k=v");
    let c = cfg(url.clone(), NotifyFormat::Ntfy, "tok", Some("http://asnb.test"));
    n.send(&c, &msg(Level::Error, Link::Run(7))).await.unwrap();
    let r = last();
    assert_eq!((r.method.as_str(), r.uri.as_str()), ("POST", "/topic-secret?k=v"));
    assert_eq!(r.body, b"boom. The active decisions stay until they expire.");
    assert_eq!(r.header("title"), Some("asn-blocker: run failed"));
    assert_eq!(r.header("priority"), Some("high"));
    assert_eq!(r.header("tags"), Some("rotating_light,shield"));
    assert_eq!(r.header("click"), Some("http://asnb.test/#/runs/7"));
    assert_eq!(r.header("authorization"), Some("Bearer tok"));
    assert_eq!(r.header("user-agent"), Some("asnb-test/1"));
    assert_eq!(r.header("host"), Some(format!("ntfy.test:{port}").as_str()));
    // no token, no public URL: no such headers; info level
    let c = cfg(url, NotifyFormat::Ntfy, "", None);
    n.send(&c, &msg(Level::Info, Link::Page("overview"))).await.unwrap();
    let r = last();
    assert_eq!(r.header("priority"), Some("default"));
    assert_eq!(r.header("tags"), Some("white_check_mark,shield"));
    assert!(r.header("click").is_none() && r.header("authorization").is_none());

    // gotify
    let url = format!("http://ntfy.test:{port}/message");
    let c = cfg(url.clone(), NotifyFormat::Gotify, "gt", Some("http://asnb.test"));
    let m = msg(Level::Warning, Link::Page("attackers"));
    n.send(&c, &m).await.unwrap();
    let r = last();
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("x-gotify-key"), Some("gt"));
    assert!(r.header("authorization").is_none());
    assert_eq!(
        r.json(),
        json!({"title": m.title, "message": m.message, "priority": 6,
               "extras": {"client::notification": {"click": {"url": "http://asnb.test/#/attackers"}}}})
    );
    n.send(&cfg(url.clone(), NotifyFormat::Gotify, "", None), &m)
        .await
        .unwrap();
    let r = last();
    assert_eq!(r.json(), json!({"title": m.title, "message": m.message, "priority": 6}));
    assert!(r.header("x-gotify-key").is_none());

    // webhook
    let c = cfg(url.clone(), NotifyFormat::Webhook, "wh", Some("http://asnb.test"));
    n.send(&c, &msg(Level::Info, Link::Run(3))).await.unwrap();
    let r = last();
    assert_eq!(r.header("authorization"), Some("Bearer wh"));
    assert_eq!(
        r.json(),
        json!({"title": "asn-blocker: run failed", "message": "boom. The active decisions stay until they expire.",
               "level": "info", "source": "asn-blocker", "url": "http://asnb.test/#/runs/3"})
    );
    n.send(
        &cfg(url, NotifyFormat::Webhook, "", None),
        &msg(Level::Error, Link::Run(3)),
    )
    .await
    .unwrap();
    assert_eq!(last().json()["url"], Value::Null);

    // errors never carry the URL path or the token
    let m = msg(Level::Error, Link::Run(1));
    let forbidden = cfg(
        format!("http://ntfy.test:{port}/forbidden/topic-secret"),
        NotifyFormat::Ntfy,
        "tok-secret",
        None,
    );
    let e = n.send(&forbidden, &m).await.unwrap_err().to_string();
    assert_eq!(
        e,
        "ntfy server answered HTTP 403 – check the access token and the topic's permissions"
    );
    let broken = cfg(
        format!("http://ntfy.test:{port}/broken"),
        NotifyFormat::Webhook,
        "",
        None,
    );
    assert_eq!(
        n.send(&broken, &m).await.unwrap_err().to_string(),
        "webhook server answered HTTP 500"
    );

    // a redirect is an error answer and is not followed
    let before = log.lock().unwrap().len();
    let redirect = cfg(
        format!("http://ntfy.test:{port}/redirect"),
        NotifyFormat::Gotify,
        "",
        None,
    );
    assert_eq!(
        n.send(&redirect, &m).await.unwrap_err().to_string(),
        "gotify server answered HTTP 302"
    );
    let seen: Vec<String> = log.lock().unwrap()[before..].iter().map(|r| r.uri.clone()).collect();
    assert_eq!(seen, vec!["/redirect"]);

    // the deadline (real sockets: no paused clock)
    let quick = notifier(vec![("ntfy.test", vec![local()])]).with_timeout(Duration::from_secs(1));
    let slow = cfg(
        format!("http://ntfy.test:{port}/slow/topic-secret"),
        NotifyFormat::Ntfy,
        "tok-secret",
        None,
    );
    let t = Instant::now();
    let e = quick.send(&slow, &m).await.unwrap_err().to_string();
    assert_eq!(e, "ntfy server not reachable: timeout");
    assert!(t.elapsed() < Duration::from_secs(4));

    // nothing listens: connect error, still without the URL
    let closed = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let down = cfg(
        format!("http://ntfy.test:{closed}/topic-secret"),
        NotifyFormat::Ntfy,
        "tok-secret",
        None,
    );
    let e = n.send(&down, &m).await.unwrap_err().to_string();
    assert_eq!(e, "ntfy server not reachable: connect");
}

#[tokio::test]
async fn target_safety() {
    let (port, log) = serve().await;
    let m = msg(Level::Error, Link::Run(1));
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    let n = notifier(vec![
        ("meta.test", vec![ip("169.254.1.1")]),
        ("mc.test", vec![ip("ff02::1")]),
        ("mixed.test", vec![local(), ip("169.254.169.254")]),
        ("mapped.test", vec![ip("::ffff:169.254.1.1")]),
        ("unspec.test", vec![ip("0.0.0.0")]),
        ("localhost", vec![local()]),
        ("multi.test", vec![local(), ip("10.255.255.1")]),
    ]);
    let to = |host: &str| cfg(format!("http://{host}:{port}/t"), NotifyFormat::Ntfy, "", None);
    for (host, shown, ip) in [
        ("169.254.1.1", "169.254.1.1", "169.254.1.1"),
        ("[ff02::1]", "ff02::1", "ff02::1"),
        ("meta.test", "meta.test", "169.254.1.1"),
        ("mc.test", "mc.test", "ff02::1"),
        ("mixed.test", "mixed.test", "169.254.169.254"),
        ("mapped.test", "mapped.test", "::ffff:169.254.1.1"),
        ("unspec.test", "unspec.test", "0.0.0.0"),
    ] {
        let e = n.send(&to(host), &m).await.unwrap_err().to_string();
        assert_eq!(
            e,
            format!("{shown} resolves to {ip}, which is not allowed as a notification target")
        );
    }
    let e = n.send(&to("nowhere.test"), &m).await.unwrap_err().to_string();
    assert_eq!(e, "nowhere.test cannot be resolved");
    assert!(log.lock().unwrap().is_empty(), "a refused target gets no request");

    // internal targets are fine, and the first address is the one used
    n.send(&to("localhost"), &m).await.unwrap();
    n.send(&to("multi.test"), &m).await.unwrap();
    n.send(&to("127.0.0.1"), &m).await.unwrap();
    let hosts: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.header("host").unwrap().to_owned())
        .collect();
    assert_eq!(
        hosts,
        vec![
            format!("localhost:{port}"),
            format!("multi.test:{port}"),
            format!("127.0.0.1:{port}")
        ]
    );

    // a resolver that never answers is cut off by the deadline
    let hang: Resolver = Arc::new(|_: &str| -> BoxFuture<'_, Vec<IpAddr>> { Box::pin(std::future::pending()) });
    let stuck = HttpNotifier::new("asnb-test/1")
        .unwrap()
        .with_resolver(hang)
        .with_timeout(Duration::from_secs(1));
    let t = Instant::now();
    let e = stuck.send(&to("hang.test"), &m).await.unwrap_err().to_string();
    assert_eq!(e, "hang.test cannot be resolved");
    assert!(t.elapsed() < Duration::from_secs(3));

    // the system resolver accepts localhost as a target (the connection itself fails: nothing listens on port 1)
    let sys = HttpNotifier::new("asnb-test/1").unwrap();
    let e = sys
        .send(&cfg("http://localhost:1/t".into(), NotifyFormat::Ntfy, "", None), &m)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(e, "ntfy server not reachable: connect");
}
