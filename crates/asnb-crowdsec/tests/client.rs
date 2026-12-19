#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asnb_crowdsec::{AlertQuery, DecisionType, Lapi, LapiClient, LapiError, format_utc};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

const T0: f64 = 1_800_000_000.0;

#[derive(Clone, Debug)]
struct Req {
    method: String,
    path: String,
    query: String,
    auth: Option<String>,
    ua: Option<String>,
    body: Vec<u8>,
}

struct Reply {
    status: u16,
    ctype: &'static str,
    body: String,
    delay: Duration,
}

fn json_reply(status: u16, v: Value) -> Reply {
    Reply {
        status,
        ctype: "application/json",
        body: v.to_string(),
        delay: Duration::ZERO,
    }
}

fn login_ok(n: usize, expire: Option<String>) -> Reply {
    let mut v = json!({"code": 200, "token": format!("tok-{n}")});
    if let Some(e) = expire {
        v["expire"] = json!(e);
    }
    json_reply(200, v)
}

struct Mock {
    url: String,
    log: Arc<Mutex<Vec<Req>>>,
    max_inflight: Arc<AtomicUsize>,
}

impl Mock {
    fn requests(&self) -> Vec<Req> {
        self.log.lock().unwrap().clone()
    }
    fn logins(&self) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.path == "/v1/watchers/login")
            .count()
    }
    fn others(&self) -> Vec<Req> {
        self.requests()
            .into_iter()
            .filter(|r| r.path != "/v1/watchers/login")
            .collect()
    }
}

type Handler = dyn Fn(&Req, usize) -> Reply + Send + Sync;

struct Shared {
    handler: Box<Handler>,
    log: Arc<Mutex<Vec<Req>>>,
    inflight: AtomicUsize,
    max_inflight: Arc<AtomicUsize>,
}

async fn handle(State(s): State<Arc<Shared>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let req = Req {
        method: method.to_string(),
        path: uri.path().to_owned(),
        query: uri.query().unwrap_or("").to_owned(),
        auth: headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        ua: headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body: body.to_vec(),
    };
    let n = {
        let mut log = s.log.lock().unwrap();
        log.push(req.clone());
        log.iter()
            .filter(|r| r.method == req.method && r.path == req.path)
            .count()
            - 1
    };
    let now = s.inflight.fetch_add(1, Ordering::SeqCst) + 1;
    s.max_inflight.fetch_max(now, Ordering::SeqCst);
    let reply = (s.handler)(&req, n);
    tokio::time::sleep(reply.delay).await;
    s.inflight.fetch_sub(1, Ordering::SeqCst);
    (
        StatusCode::from_u16(reply.status).unwrap(),
        [("content-type", reply.ctype)],
        reply.body,
    )
        .into_response()
}

/// `handler(request, n)`: n counts earlier requests with the same method and path.
async fn serve(handler: impl Fn(&Req, usize) -> Reply + Send + Sync + 'static) -> Mock {
    let log = Arc::new(Mutex::new(Vec::new()));
    let max_inflight = Arc::new(AtomicUsize::new(0));
    let shared = Arc::new(Shared {
        handler: Box::new(handler),
        log: log.clone(),
        inflight: AtomicUsize::new(0),
        max_inflight: max_inflight.clone(),
    });
    let app = Router::new().fallback(handle).with_state(shared);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Mock { url, log, max_inflight }
}

/// A server whose login always succeeds (token `tok-N`, N counting from 0) and whose other paths use `handler`.
async fn lapi(handler: impl Fn(&Req, usize) -> Reply + Send + Sync + 'static) -> Mock {
    serve(move |r, n| {
        if r.path == "/v1/watchers/login" {
            login_ok(n, Some(format_utc(T0 + 3000.0)))
        } else {
            handler(r, n)
        }
    })
    .await
}

type Now = Arc<Mutex<f64>>;

fn manual(c: LapiClient, start: f64) -> (LapiClient, Now) {
    let now = Arc::new(Mutex::new(start));
    let reader = now.clone();
    (c.with_clock(Arc::new(move || *reader.lock().unwrap())), now)
}

/// A client on a manual clock at T0, so no test depends on the real time.
fn client(m: &Mock) -> LapiClient {
    manual(LapiClient::new(&m.url, "machine", "pw").unwrap(), T0).0
}

fn empty_list() -> Reply {
    json_reply(200, json!([]))
}

#[tokio::test]
async fn login_uses_expire_from_the_response() {
    let m = serve(|r, n| {
        if r.path == "/v1/watchers/login" {
            login_ok(n, Some(format_utc(T0 + 120.0)))
        } else {
            empty_list()
        }
    })
    .await;
    let (c, now) = manual(client(&m), T0);
    c.alerts(AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 1,
    })
    .await
    .unwrap();
    assert_eq!(m.logins(), 1);
    assert_eq!(c.token_expires_at(), Some(T0 + 120.0));
    *now.lock().unwrap() = T0 + 59.0;
    c.alerts(AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 1,
    })
    .await
    .unwrap();
    assert_eq!(m.logins(), 1, "still valid 61 s before it expires");
    *now.lock().unwrap() = T0 + 61.0;
    c.alerts(AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 1,
    })
    .await
    .unwrap();
    assert_eq!(m.logins(), 2, "re-login 60 s before the expiry");
    assert_eq!(m.others().last().unwrap().auth.as_deref(), Some("Bearer tok-1"));
}

#[tokio::test]
async fn missing_or_bad_expire_falls_back_to_3000_seconds() {
    for expire in [None, Some("tomorrow".to_owned())] {
        let m = serve(move |r, n| {
            if r.path == "/v1/watchers/login" {
                login_ok(n, expire.clone())
            } else {
                empty_list()
            }
        })
        .await;
        let (c, now) = manual(client(&m), T0);
        c.list_own("r").await.unwrap();
        assert_eq!(c.token_expires_at(), Some(T0 + 3000.0));
        *now.lock().unwrap() = T0 + 2939.0;
        c.list_own("r").await.unwrap();
        assert_eq!(m.logins(), 1);
        *now.lock().unwrap() = T0 + 2941.0;
        c.list_own("r").await.unwrap();
        assert_eq!(m.logins(), 2);
    }
}

#[tokio::test]
async fn relogin_once_on_401() {
    let m = lapi(|_, n| {
        if n == 0 {
            json_reply(401, json!({"message": "token expired"}))
        } else {
            empty_list()
        }
    })
    .await;
    let c = client(&m);
    c.list_own("r").await.unwrap();
    assert_eq!(m.logins(), 2);
    let auth: Vec<_> = m.others().iter().map(|r| r.auth.clone().unwrap()).collect();
    assert_eq!(auth, ["Bearer tok-0", "Bearer tok-1"]);

    let m = lapi(|_, _| json_reply(401, json!({"message": "token expired"}))).await;
    let err = client(&m).list_own("r").await.unwrap_err();
    assert!(matches!(&err, LapiError::Status { code: 401, .. }), "{err:?}");
    assert_eq!(err.to_string(), "LAPI GET /alerts -> HTTP 401: token expired");
    assert_eq!(m.logins(), 2, "one retry, not a loop");
}

#[tokio::test]
async fn login_errors_do_not_reflect_the_body() {
    let m = serve(|_, _| Reply {
        status: 403,
        ctype: "text/plain",
        body: "secret".into(),
        delay: Duration::ZERO,
    })
    .await;
    let err = client(&m).test().await.unwrap_err();
    assert!(matches!(err, LapiError::LoginFailed(403)), "{err:?}");
    let text = err.to_string();
    assert_eq!(text, "LAPI login failed (HTTP 403) – check machine ID and password");
    assert!(!text.contains("secret"));

    let m = serve(|_, _| json_reply(200, json!({"code": 200}))).await;
    let err = client(&m).test().await.unwrap_err();
    assert!(matches!(err, LapiError::NoToken), "{err:?}");
    assert_eq!(
        err.to_string(),
        "LAPI login answered without a token – is this really a CrowdSec LAPI?"
    );
}

#[tokio::test]
async fn test_drops_the_token_logs_in_and_reads_one_alert() {
    let m = lapi(|_, _| empty_list()).await;
    let c = client(&m);
    c.test().await.unwrap();
    c.test().await.unwrap();
    assert_eq!(m.logins(), 2);
    let r = &m.others()[0];
    assert_eq!(
        (r.method.as_str(), r.path.as_str(), r.query.as_str()),
        ("GET", "/v1/alerts", "limit=1")
    );
    let login: Value = serde_json::from_slice(&m.requests()[0].body).unwrap();
    assert_eq!(
        login,
        json!({"machine_id": "machine", "password": "pw", "scenarios": []})
    );
}

#[tokio::test]
async fn add_sends_chunks_of_500_in_the_documented_shape() {
    let m = lapi(|_, _| json_reply(201, json!(["1"]))).await;
    let values: Vec<String> = (0..1001).map(|i| format!("11.{}.{}.0/24", i / 256, i % 256)).collect();
    client(&m)
        .add(
            &values,
            DecisionType::Ban,
            "asn-blocker ban",
            Duration::from_secs(604_800),
        )
        .await
        .unwrap();
    let posts = m.others();
    assert_eq!(posts.len(), 3);
    let sizes: Vec<usize> = posts
        .iter()
        .map(|p| {
            serde_json::from_slice::<Value>(&p.body).unwrap()[0]["decisions"]
                .as_array()
                .unwrap()
                .len()
        })
        .collect();
    assert_eq!(sizes, [500, 500, 1]);
    assert!(posts.iter().all(|p| p.method == "POST" && p.path == "/v1/alerts"));

    let body: Value = serde_json::from_slice(&posts[0].body).unwrap();
    let alerts = body.as_array().unwrap();
    assert_eq!(alerts.len(), 1, "an array of one alert");
    let a = &alerts[0];
    let stamp = a["start_at"].as_str().unwrap();
    assert_eq!(stamp.len(), 20);
    assert!(stamp.as_bytes()[10] == b'T' && stamp.ends_with('Z'), "{stamp}");
    assert_eq!(a["stop_at"], a["start_at"]);
    assert_eq!(a["created_at"], a["start_at"]);
    let mut expected = json!({
        "scenario": "asn-blocker ban", "scenario_hash": "", "scenario_version": "",
        "message": "asn-blocker ban: 500 ranges", "events": [], "events_count": 500,
        "capacity": 0, "leakspeed": "0", "simulated": false,
        "start_at": stamp, "stop_at": stamp, "created_at": stamp,
        "source": {"scope": "asn-blocker", "value": "asn-blocker ban"},
    });
    expected["decisions"] = a["decisions"].clone();
    assert_eq!(a, &expected);
    assert_eq!(
        a["decisions"][0],
        json!({"duration": "604800s", "origin": "cscli-import", "scenario": "asn-blocker ban",
               "scope": "Range", "type": "ban", "value": "11.0.0.0/24"})
    );
    let last: Value = serde_json::from_slice(&posts[2].body).unwrap();
    assert_eq!(last[0]["message"], "asn-blocker ban: 1 ranges");
    assert_eq!(last[0]["decisions"][0]["value"], "11.3.232.0/24");
}

#[tokio::test]
async fn add_without_values_sends_nothing_and_captcha_is_spelled_out() {
    let m = lapi(|_, _| json_reply(201, json!(["1"]))).await;
    let c = client(&m);
    c.add(&[], DecisionType::Ban, "r", Duration::from_secs(60))
        .await
        .unwrap();
    assert!(m.requests().is_empty(), "not even a login");
    c.add(
        &["1.0.0.0/8".to_owned()],
        DecisionType::Captcha,
        "r",
        Duration::from_secs(90),
    )
    .await
    .unwrap();
    let body: Value = serde_json::from_slice(&m.others()[0].body).unwrap();
    assert_eq!(body[0]["decisions"][0]["type"], "captcha");
    assert_eq!(body[0]["decisions"][0]["duration"], "90s");
}

fn alerts_body() -> Value {
    json!([
        {"id": 1, "source": {"scope": "asn-blocker", "value": "r"}, "decisions": [
            {"id": 11, "value": "1.0.0.0/24", "type": "ban", "scenario": "r", "duration": "10h0m0s", "origin": "cscli-import"},
            {"id": 12, "value": "2.0.0.0/24", "type": "captcha", "scenario": "r", "duration": "1h0m0s"},
            {"id": 13, "value": "3.0.0.0/24", "type": "ban", "scenario": "other", "duration": "10h0m0s"},
            {"id": 14, "value": "4.0.0.0/24", "type": "ban", "scenario": "r", "duration": "-5s"},
            {"id": 15, "value": "5.0.0.0/24", "type": "ban", "scenario": "r", "duration": "0s"},
        ]},
        {"id": 2, "source": {"scope": "crowdsec", "value": "x"}, "decisions": [
            {"id": 21, "value": "6.0.0.0/24", "type": "ban", "scenario": "r", "duration": "1h0m0s"},
        ]},
        {"id": 3, "decisions": [{"id": 31, "value": "7.0.0.0/24", "type": "ban", "scenario": "r", "duration": "1h"}]},
        {"id": 4, "source": {"scope": "asn-blocker"}, "decisions": null},
        "not an alert",
    ])
}

#[tokio::test]
async fn list_own_filters_like_python() {
    let m = lapi(|_, _| json_reply(200, alerts_body())).await;
    let (c, _) = manual(client(&m), T0);
    let got = c.list_own("r").await.unwrap();
    let summary: Vec<_> = got.iter().map(|d| (d.id, d.value.as_str(), d.kind, d.until)).collect();
    assert_eq!(
        summary,
        [
            (11, "1.0.0.0/24", Some(DecisionType::Ban), T0 + 36_000.0),
            (12, "2.0.0.0/24", Some(DecisionType::Captcha), T0 + 3600.0),
        ]
    );
    let r = &m.others()[0];
    assert_eq!(r.path, "/v1/alerts");
    for part in ["scenario=r", "has_active_decision=true", "limit=0"] {
        assert!(r.query.split('&').any(|p| p == part), "{} lacks {part}", r.query);
    }
}

#[tokio::test]
async fn foreign_ids_are_other_tools_manual_decisions() {
    let d = |id: i64, origin: &str, scenario: &str, duration: &str| json!({"id": id, "value": "1.0.0.0/24", "type": "ban", "origin": origin, "scenario": scenario, "duration": duration});
    let body = json!([
        {"source": {"scope": "crowdsec"}, "decisions": [
            d(1, "cscli", "r", "1h"), d(2, "cscli-import", "r", "1h"), d(3, "crowdsec", "r", "1h"),
            d(4, "cscli", "other", "1h"), d(5, "cscli", "r", "-1s"),
        ]},
        {"source": {"scope": "asn-blocker"}, "decisions": [d(6, "cscli-import", "r", "1h")]},
        {"decisions": null},
    ]);
    let m = lapi(move |_, _| json_reply(200, body.clone())).await;
    assert_eq!(client(&m).foreign_ids("r").await.unwrap(), [1, 2]);
    assert!(m.others()[0].query.split('&').any(|p| p == "scenario=r"));
}

#[tokio::test]
async fn list_own_treats_null_and_empty_bodies_as_empty() {
    for body in ["null", ""] {
        let m = lapi(move |_, _| Reply {
            status: 200,
            ctype: "application/json",
            body: body.into(),
            delay: Duration::ZERO,
        })
        .await;
        assert!(client(&m).list_own("r").await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn own_decision_without_id_value_or_type_is_malformed() {
    for missing in ["id", "value", "type"] {
        let mut d = json!({"id": 1, "value": "1.0.0.0/24", "type": "ban", "scenario": "r", "duration": "1h0m0s"});
        d.as_object_mut().unwrap().remove(missing);
        let body = json!([{"source": {"scope": "asn-blocker"}, "decisions": [d]}]);
        let m = lapi(move |_, _| json_reply(200, body.clone())).await;
        let err = client(&m).list_own("r").await.unwrap_err();
        assert!(
            matches!(&err, LapiError::Malformed(s) if s.contains(missing)),
            "{missing}: {err:?}"
        );
    }
}

#[tokio::test]
async fn html_instead_of_json_is_invalid_json() {
    let m = lapi(|_, _| Reply {
        status: 200,
        ctype: "text/html",
        body: "<html>hi</html>".into(),
        delay: Duration::ZERO,
    })
    .await;
    let err = client(&m).list_own("r").await.unwrap_err();
    assert!(
        matches!(&err, LapiError::InvalidJson { method, path } if method == "GET" && path == "/alerts"),
        "{err:?}"
    );
    assert_eq!(err.to_string(), "LAPI GET /alerts: invalid JSON response");
}

#[tokio::test]
async fn error_status_carries_the_cleaned_message_cut_to_200() {
    let long = format!("bad\u{7}{}", "x".repeat(300));
    let m = lapi(move |_, _| json_reply(500, json!({"message": long}))).await;
    let err = client(&m).list_own("r").await.unwrap_err();
    let LapiError::Status {
        method,
        path,
        code,
        message,
    } = &err
    else {
        panic!("{err:?}")
    };
    assert_eq!((method.as_str(), path.as_str(), *code), ("GET", "/alerts", 500));
    assert!(message.starts_with("bad?xxx") && message.ends_with('…'), "{message}");
    assert_eq!(message.chars().count(), 201);

    let m = lapi(|_, _| Reply {
        status: 502,
        ctype: "text/html",
        body: "<b>gateway</b>".into(),
        delay: Duration::ZERO,
    })
    .await;
    let err = client(&m).list_own("r").await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "LAPI GET /alerts -> HTTP 502",
        "no message, no reflected body"
    );
}

#[tokio::test]
async fn slow_lapi_hits_the_deadline() {
    let m = serve(|_, _| Reply {
        status: 200,
        ctype: "application/json",
        body: "{}".into(),
        delay: Duration::from_secs(5),
    })
    .await;
    let c = client(&m).with_timeout(Duration::from_secs(1)).unwrap();
    let t = Instant::now();
    let err = c.test().await.unwrap_err();
    assert!(matches!(err, LapiError::Unreachable { .. }), "{err:?}");
    assert!(err.to_string().ends_with(": timeout"), "{err}");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}

#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let c = LapiClient::new(&url, "m", "p").unwrap();
    let err = c.test().await.unwrap_err();
    assert!(matches!(err, LapiError::Unreachable { .. }), "{err:?}");
    assert_eq!(err.to_string(), format!("LAPI not reachable ({url}/v1): connect"));

    // userinfo of the configured URL are never shown
    let c = LapiClient::new(
        &format!("http://admin:hunter2@{}", url.trim_start_matches("http://")),
        "m",
        "p",
    )
    .unwrap();
    let text = c.test().await.unwrap_err().to_string();
    assert_eq!(text, format!("LAPI not reachable ({url}/v1): connect"));
    assert!(!text.contains("hunter2") && !text.contains("admin"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let m = lapi(|_, _| Reply {
        status: 302,
        ctype: "text/plain",
        body: String::new(),
        delay: Duration::ZERO,
    })
    .await;
    let err = client(&m).list_own("r").await.unwrap_err();
    assert!(matches!(err, LapiError::Status { code: 302, .. }), "{err:?}");
}

#[tokio::test]
async fn delete_ids_runs_eight_at_a_time() {
    let m = lapi(|_, _| Reply {
        status: 200,
        ctype: "application/json",
        body: r#"{"message":"1 deleted"}"#.into(),
        delay: Duration::from_millis(150),
    })
    .await;
    let ids: Vec<i64> = (1..=24).collect();
    client(&m).delete_ids(&ids).await.unwrap();
    let mut paths: Vec<String> = m.others().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    paths.sort();
    let mut want: Vec<String> = ids.iter().map(|i| format!("DELETE /v1/decisions/{i}")).collect();
    want.sort();
    assert_eq!(paths, want);
    assert_eq!(m.max_inflight.load(Ordering::SeqCst), 8);
    assert_eq!(m.logins(), 1, "parallel deletes share one login");
}

#[tokio::test]
async fn delete_ids_propagates_the_first_error() {
    let m = lapi(|r, _| {
        if r.path.ends_with("/3") {
            json_reply(500, json!({"message": "boom"}))
        } else {
            json_reply(200, json!({}))
        }
    })
    .await;
    let err = client(&m).delete_ids(&[1, 2, 3, 4]).await.unwrap_err();
    assert_eq!(err.to_string(), "LAPI DELETE /decisions/3 -> HTTP 500: boom");
    client(&m).delete_ids(&[]).await.unwrap();

    // 404: the decision is already gone, which is what the delete wanted; the others still go
    let m = lapi(|r, _| {
        if r.path.ends_with("/3") {
            json_reply(404, json!({"message": "not found"}))
        } else {
            json_reply(200, json!({}))
        }
    })
    .await;
    client(&m).delete_ids(&[1, 2, 3, 4]).await.unwrap();
    assert_eq!(m.others().len(), 4);
}

#[tokio::test]
async fn alerts_are_read_leniently() {
    let body = json!([
        1, null, "x", [],
        {"id": "x", "scenario": "s", "simulated": true, "start_at": "t0", "created_at": "t1",
         "source": {"scope": "Ip", "value": "1.2.3.4", "ip": "1.2.3.4", "as_number": "123", "as_name": "Net"}},
        {"id": 5, "source": {"as_number": 456}},
        {"id": 6.5},
    ]);
    let m = lapi(move |_, _| json_reply(200, body.clone())).await;
    let q = AlertQuery {
        since: Duration::from_secs(168 * 3600),
        until: Some(Duration::from_secs(90 * 60)),
        limit: 5000,
    };
    let got = client(&m).alerts(q).await.unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].id, None);
    assert_eq!(got[0].scenario, "s");
    assert!(got[0].simulated);
    assert_eq!(got[0].start_at.as_deref(), Some("t0"));
    assert_eq!(got[0].created_at.as_deref(), Some("t1"));
    assert_eq!(got[0].source.scope, "Ip");
    assert_eq!(got[0].source.value.as_deref(), Some("1.2.3.4"));
    assert_eq!(got[0].source.ip.as_deref(), Some("1.2.3.4"));
    assert_eq!(got[0].source.as_number.as_deref(), Some("123"));
    assert_eq!(got[0].source.as_name.as_deref(), Some("Net"));
    assert_eq!(got[1].id, Some(5));
    assert_eq!(got[1].scenario, "");
    assert_eq!(got[1].source.scope, "");
    assert_eq!(got[1].source.as_number.as_deref(), Some("456"));
    assert_eq!(got[2].id, None);
    let r = &m.others()[0];
    let parts: Vec<&str> = r.query.split('&').collect();
    for p in ["since=168h", "until=90m", "include_capi=false", "limit=5000"] {
        assert!(parts.contains(&p), "{} lacks {p}", r.query);
    }

    // a body over the limit is refused with a typed error; exactly the limit is fine
    let q = || AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 10,
    };
    let big = json!([1, null, "x".repeat(300), []]);
    let len = big.to_string().len(); // the login answer is smaller
    let m = lapi(move |_, _| json_reply(200, big.clone())).await;
    assert!(client(&m).with_max_body(len).alerts(q()).await.unwrap().is_empty());
    let err = client(&m).with_max_body(len - 1).alerts(q()).await.unwrap_err();
    assert!(
        matches!(err, LapiError::BodyTooLarge { limit } if limit == len - 1),
        "{err:?}"
    );
}

#[tokio::test]
async fn alerts_of_a_null_body_are_empty() {
    let m = lapi(|_, _| Reply {
        status: 200,
        ctype: "application/json",
        body: "null".into(),
        delay: Duration::ZERO,
    })
    .await;
    let q = AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 10,
    };
    assert!(client(&m).alerts(q).await.unwrap().is_empty());
    assert!(m.others()[0].query.contains("since=1h"));
    assert!(!m.others()[0].query.contains("until"));
}

#[tokio::test]
async fn delete_by_scenario_sums_nb_deleted() {
    let m = lapi(|r, _| {
        if r.query.contains("origin=cscli-import") {
            json_reply(200, json!({"nbDeleted": 3}))
        } else {
            json_reply(200, json!({"nbDeleted": "2"})) // the real LAPI sends a string
        }
    })
    .await;
    let n = client(&m)
        .delete_by_scenario("asn-blocker ban", &["cscli", "cscli-import"])
        .await
        .unwrap();
    assert_eq!(n, 5);
    let reqs = m.others();
    assert_eq!(reqs.len(), 2);
    assert!(reqs.iter().all(|r| r.method == "DELETE" && r.path == "/v1/decisions"));
    assert!(reqs[0].query.split('&').any(|p| p == "origin=cscli"));
    assert!(reqs[1].query.split('&').any(|p| p == "origin=cscli-import"));
    assert!(reqs[0].query.contains("scenario=asn-blocker"));
}

#[tokio::test]
async fn raw_alert_post_uses_the_token_and_relogs_in() {
    let m = lapi(|_, n| {
        if n == 0 {
            json_reply(401, json!({}))
        } else {
            json_reply(201, json!(["1"]))
        }
    })
    .await;
    let c = client(&m);
    c.post_alerts_raw(&json!([{"scenario": "x"}])).await.unwrap();
    assert_eq!(m.logins(), 2);
    let r = m.others().pop().unwrap();
    assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/v1/alerts"));
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap(),
        json!([{"scenario": "x"}])
    );
    assert!(c.token_expires_at().is_some());
}

#[tokio::test]
async fn token_expires_at_is_none_before_the_first_login() {
    let m = lapi(|_, _| empty_list()).await;
    assert_eq!(client(&m).token_expires_at(), None);
}

#[tokio::test]
async fn the_base_url_may_end_in_slashes() {
    let m = lapi(|_, _| empty_list()).await;
    let c = manual(
        LapiClient::new(&format!("{}//", m.url.trim_end_matches('/')), "m", "p").unwrap(),
        T0,
    )
    .0;
    c.list_own("r").await.unwrap();
    assert_eq!(m.others()[0].path, "/v1/alerts");
}

#[test]
fn a_bad_base_url_is_a_config_error_without_the_userinfo() {
    let err = LapiClient::new("http://admin:hunter2@exa mple.org", "m", "p")
        .err()
        .unwrap();
    assert!(matches!(&err, LapiError::Config(_)), "{err:?}");
    let text = err.to_string();
    assert!(!text.contains("hunter2") && !text.contains("admin"), "{text}");
}

#[tokio::test]
async fn the_login_sends_a_name_slash_version_user_agent() {
    let m = lapi(|_, _| empty_list()).await;
    client(&m).test().await.unwrap();
    let login = m
        .requests()
        .into_iter()
        .find(|r| r.path.ends_with("/watchers/login"))
        .unwrap();
    let ua = login.ua.unwrap();
    assert_eq!(ua, concat!("asn-blocker/", env!("CARGO_PKG_VERSION")));
    assert!(ua.starts_with("asn-blocker/") && !ua.contains(' '), "{ua}");
}
