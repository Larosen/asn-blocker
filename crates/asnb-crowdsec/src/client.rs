//! The LAPI client: machine login with a token that is renewed in time (and once on a 401), decisions written as
//! alerts, own decisions listed by alert scope, and the cleanup of foreign decisions by scenario and origin.

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asnb_net::clean;
use futures_core::future::BoxFuture;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Certificate, Client, Method, Response, StatusCode, Url};
use serde_json::{Value, json};

use crate::LapiError;
use crate::duration::{go_duration, parse_rfc3339};

/// Decisions per alert.
const BATCH: usize = 500;
const DELETE_PARALLEL: usize = 8;
/// Token lifetime when the login answer has no usable `expire`.
const DEFAULT_LIFETIME: f64 = 3000.0;
/// A token is renewed this long before it expires.
const RENEW_MARGIN: f64 = 60.0;
const TIMEOUT: Duration = Duration::from_secs(120);
const MESSAGE_LIMIT: usize = 200;
/// A response body larger than this is refused.
const MAX_BODY: usize = 256 * 1024 * 1024;
/// Alerts created by this app carry `source.scope = "asn-blocker"`.
pub const OWN_SOURCE: &str = "asn-blocker";
/// The origin of decisions added by hand or by scripts via cscli; also the one this app writes.
const ORIGIN: &str = "cscli-import";
/// Origins of decisions that people added with `cscli`.
pub const MANUAL_ORIGINS: [&str; 2] = ["cscli", "cscli-import"];

/// Seconds since the epoch.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionType {
    Ban,
    Captcha,
}

impl DecisionType {
    pub fn as_str(self) -> &'static str {
        match self {
            DecisionType::Ban => "ban",
            DecisionType::Captcha => "captcha",
        }
    }
}

/// A decision this app created and that is still active.
#[derive(Clone, Debug, PartialEq)]
pub struct OwnDecision {
    pub id: i64,
    pub value: String,
    /// `None`: a type this app does not write (it deletes such decisions as extra).
    pub kind: Option<DecisionType>,
    /// Seconds since the epoch.
    pub until: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertSource {
    pub scope: String,
    pub value: Option<String>,
    pub ip: Option<String>,
    pub as_number: Option<String>,
    pub as_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Alert {
    pub id: Option<i64>,
    pub scenario: String,
    pub simulated: bool,
    pub source: AlertSource,
    pub start_at: Option<String>,
    pub created_at: Option<String>,
    /// What the events asked for, as `GET /path`: at most [`MAX_PATHS`], each cut to [`MAX_PATH_CHARS`].
    pub paths: Vec<String>,
}

/// Paths kept per alert.
pub const MAX_PATHS: usize = 5;
/// Characters kept per path.
pub const MAX_PATH_CHARS: usize = 200;

#[derive(Clone, Copy, Debug)]
pub struct AlertQuery {
    /// How far back to look.
    pub since: Duration,
    pub until: Option<Duration>,
    pub limit: u32,
}

pub trait Lapi: Send + Sync {
    /// Login and `GET /alerts?limit=1`.
    fn test(&self) -> BoxFuture<'_, Result<(), LapiError>>;
    /// Writes one alert per chunk of 500 values (D-4.2).
    fn add<'a>(
        &'a self,
        values: &'a [String],
        kind: DecisionType,
        reason: &'a str,
        duration: Duration,
    ) -> BoxFuture<'a, Result<(), LapiError>>;
    /// The active decisions of `reason` that this app created (D-4.3).
    fn list_own<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<OwnDecision>, LapiError>>;
    /// One request per id, 8 in parallel; the first error wins.
    fn delete_ids<'a>(&'a self, ids: &'a [i64]) -> BoxFuture<'a, Result<(), LapiError>>;
    /// Recent alerts, newest first (D-4.5); entries that do not look like alerts are skipped.
    fn alerts(&self, q: AlertQuery) -> BoxFuture<'_, Result<Vec<Alert>, LapiError>>;
    /// Ids of the active decisions of `reason` that someone else created: their alert's scope is not this app's and
    /// their origin is one of [`MANUAL_ORIGINS`] (the adoption of spec §7.5). Own decisions are never listed.
    fn foreign_ids<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<i64>, LapiError>>;
    /// Deletes decisions of `scenario` with one of the `origins`; returns how many (D-4.6, adoption of spec §7.5).
    fn delete_by_scenario<'a>(
        &'a self,
        scenario: &'a str,
        origins: &'a [&'a str],
    ) -> BoxFuture<'a, Result<u64, LapiError>>;
}

struct Token {
    value: String,
    expires_at: f64,
}

pub struct LapiClient {
    base: String,
    /// `base` without userinfo, query and fragment: safe to show.
    public_base: String,
    machine_id: String,
    password: String,
    http: Client,
    max_body: usize,
    clock: Clock,
    token: Mutex<Option<Token>>,
    /// Held while logging in, so parallel requests share one login.
    login_gate: tokio::sync::Mutex<()>,
}

/// The transport failure as `Unreachable`: only a fixed word for the cause, nothing the server or URL could carry.
fn unreachable(e: &reqwest::Error, base: Option<&str>) -> LapiError {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_request() {
        "request"
    } else {
        "other"
    };
    LapiError::Unreachable {
        base: base.map(str::to_owned),
        kind,
    }
}

fn system_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// `name/version`, the form CrowdSec 1.8 requires of a login.
const USER_AGENT: &str = concat!("asn-blocker/", env!("CARGO_PKG_VERSION"));

fn build_http(timeout: Duration) -> Result<Client, LapiError> {
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| Certificate::from_der(der))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| LapiError::Config(format!("trust store: {e}")))?;
    Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .pool_max_idle_per_host(DELETE_PARALLEL)
        .tls_certs_only(roots)
        .build()
        .map_err(|e| LapiError::Config(format!("HTTP client: {e}")))
}

/// A Go duration for the `since`/`until` parameters.
fn go_format(d: Duration) -> String {
    let s = d.as_secs();
    match (s % 3600, s % 60) {
        (0, _) => format!("{}h", s / 3600),
        (_, 0) => format!("{}m", s / 60),
        _ => format!("{s}s"),
    }
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn opt_text(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_alert(v: &Value) -> Option<Alert> {
    v.as_object()?;
    let source = v.get("source").unwrap_or(&Value::Null);
    Some(Alert {
        id: v.get("id").and_then(Value::as_i64),
        scenario: text(v, "scenario"),
        simulated: v.get("simulated").and_then(Value::as_bool).unwrap_or(false),
        source: AlertSource {
            scope: text(source, "scope"),
            value: opt_text(source, "value"),
            ip: opt_text(source, "ip"),
            as_number: opt_text(source, "as_number"),
            as_name: opt_text(source, "as_name"),
        },
        start_at: opt_text(v, "start_at"),
        created_at: opt_text(v, "created_at"),
        paths: event_paths(v),
    })
}

/// The request lines of an alert's events: the meta `http_path` (or `target_uri`) with its `http_verb`.
fn event_paths(alert: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let events = alert
        .get("events")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for event in events {
        let meta = event
            .get("meta")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let find = |keys: &[&str]| {
            keys.iter().find_map(|k| {
                meta.iter().find_map(|m| {
                    (m.get("key").and_then(Value::as_str) == Some(*k))
                        .then(|| m.get("value").and_then(Value::as_str))
                        .flatten()
                        .filter(|v| !v.is_empty())
                })
            })
        };
        let Some(path) = find(&["http_path", "target_uri"]) else {
            continue;
        };
        let line = match find(&["http_verb"]) {
            Some(verb) => format!("{verb} {path}"),
            None => path.to_owned(),
        };
        let line: String = line.chars().filter(|c| !c.is_control()).take(MAX_PATH_CHARS).collect();
        if !out.contains(&line) {
            out.push(line);
        }
        if out.len() >= MAX_PATHS {
            break;
        }
    }
    out
}

fn own_decision(d: &Value, now: f64, remaining: f64) -> Result<OwnDecision, LapiError> {
    let missing = |what: &str| LapiError::Malformed(format!("LAPI decision without {what}"));
    let id = d.get("id").and_then(Value::as_i64).ok_or_else(|| missing("id"))?;
    let value = d.get("value").and_then(Value::as_str).ok_or_else(|| missing("value"))?;
    let kind = match d.get("type").and_then(Value::as_str).ok_or_else(|| missing("type"))? {
        "ban" => Some(DecisionType::Ban),
        "captcha" => Some(DecisionType::Captcha),
        _ => None,
    };
    Ok(OwnDecision {
        id,
        value: value.to_owned(),
        kind,
        until: now + remaining,
    })
}

fn alert_json(reason: &str, kind: DecisionType, values: &[String], duration: Duration, now: &str) -> Value {
    let decisions: Vec<Value> = values
        .iter()
        .map(|v| {
            json!({"duration": format!("{}s", duration.as_secs()), "origin": ORIGIN, "scenario": reason,
                   "scope": "Range", "type": kind.as_str(), "value": v})
        })
        .collect();
    json!({
        "scenario": reason, "scenario_hash": "", "scenario_version": "",
        "message": format!("{reason}: {} ranges", values.len()),
        "events": [], "events_count": values.len(), "capacity": 0, "leakspeed": "0", "simulated": false,
        "start_at": now, "stop_at": now, "created_at": now,
        "source": {"scope": OWN_SOURCE, "value": reason},
        "decisions": decisions,
    })
}

impl LapiClient {
    pub fn new(url: &str, machine_id: &str, password: &str) -> Result<Self, LapiError> {
        let base = format!("{}/v1", url.trim_end_matches('/'));
        let mut public = Url::parse(&base).map_err(|e| LapiError::Config(format!("invalid LAPI URL: {e}")))?;
        // these setters only fail for URLs that cannot carry userinfo, which then have none to hide
        let _ = public.set_username("");
        let _ = public.set_password(None);
        public.set_query(None);
        public.set_fragment(None);
        Ok(LapiClient {
            public_base: public.to_string(),
            base,
            machine_id: machine_id.to_owned(),
            password: password.to_owned(),
            http: build_http(TIMEOUT)?,
            max_body: MAX_BODY,
            clock: Arc::new(system_now),
            token: Mutex::new(None),
            login_gate: tokio::sync::Mutex::new(()),
        })
    }

    /// Replaces the clock that dates tokens and `until` values. For tests.
    #[doc(hidden)]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the 120 s deadline of a request. For tests.
    #[doc(hidden)]
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, LapiError> {
        self.http = build_http(timeout)?;
        Ok(self)
    }

    /// Replaces the 256 MiB limit of a response body. For tests.
    #[doc(hidden)]
    pub fn with_max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// `POST /alerts` with a caller-made body, authenticated like every request. For the live tests.
    #[doc(hidden)]
    pub async fn post_alerts_raw(&self, body: &Value) -> Result<(), LapiError> {
        self.request(Method::POST, "/alerts", &[], Some(body)).await.map(drop)
    }

    /// When the current token expires (seconds since the epoch), if there is one. For the live tests.
    #[doc(hidden)]
    pub fn token_expires_at(&self) -> Option<f64> {
        self.token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|t| t.expires_at)
    }

    fn now(&self) -> f64 {
        (self.clock)()
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, LapiError> {
        let mut url = Url::parse(&format!("{}{path}", self.base))
            .map_err(|e| LapiError::Config(format!("invalid LAPI URL: {e}")))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    /// The token while it is valid for another minute and was not rejected.
    fn current(&self, rejected: Option<&str>) -> Option<String> {
        let guard = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        let t = guard.as_ref()?;
        (self.now() < t.expires_at - RENEW_MARGIN && rejected != Some(t.value.as_str())).then(|| t.value.clone())
    }

    async fn token(&self, rejected: Option<&str>) -> Result<String, LapiError> {
        if let Some(t) = self.current(rejected) {
            return Ok(t);
        }
        let _gate = self.login_gate.lock().await;
        if let Some(t) = self.current(rejected) {
            return Ok(t); // another request logged in while this one waited
        }
        self.login().await
    }

    async fn login(&self) -> Result<String, LapiError> {
        let body = json!({"machine_id": self.machine_id, "password": self.password, "scenarios": []});
        let resp = self
            .http
            .post(self.url("/watchers/login", &[])?)
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| unreachable(&e, Some(&self.public_base)))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(LapiError::LoginFailed(status)); // the URL is user-configurable: never reflect the body
        }
        let bytes = read_body(resp, self.max_body, Some(&self.public_base)).await?;
        let answer: Value = serde_json::from_slice(&bytes).map_err(|_| LapiError::NoToken)?;
        let value = match answer.get("token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => t.to_owned(),
            _ => return Err(LapiError::NoToken),
        };
        let expires_at = answer
            .get("expire")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339)
            .unwrap_or_else(|| self.now() + DEFAULT_LIFETIME);
        tracing::debug!("LAPI login ok, token valid for {:.0} s", expires_at - self.now());
        *self.token.lock().unwrap_or_else(PoisonError::into_inner) = Some(Token {
            value: value.clone(),
            expires_at,
        });
        Ok(value)
    }

    /// One authenticated request; a 401 is answered with a new login and one retry.
    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Option<Value>, LapiError> {
        let url = self.url(path, query)?;
        let mut rejected: Option<String> = None;
        loop {
            let token = self.token(rejected.as_deref()).await?;
            let mut req = self.http.request(method.clone(), url.clone()).bearer_auth(&token);
            if let Some(b) = body {
                req = req.header(CONTENT_TYPE, "application/json").body(b.to_string());
            }
            let resp = req.send().await.map_err(|e| unreachable(&e, None))?;
            if resp.status() == StatusCode::UNAUTHORIZED && rejected.is_none() {
                tracing::debug!("LAPI answered 401, logging in again");
                rejected = Some(token);
                continue;
            }
            return finish(&method, path, resp, self.max_body).await;
        }
    }

    async fn test_connection(&self) -> Result<(), LapiError> {
        *self.token.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.token(None).await?;
        self.request(Method::GET, "/alerts", &[("limit", "1")], None)
            .await
            .map(drop)
    }

    async fn add_decisions(
        &self,
        values: &[String],
        kind: DecisionType,
        reason: &str,
        duration: Duration,
    ) -> Result<(), LapiError> {
        for chunk in values.chunks(BATCH) {
            let now = crate::duration::format_utc(system_now());
            let alert = alert_json(reason, kind, chunk, duration, &now);
            self.request(Method::POST, "/alerts", &[], Some(&json!([alert])))
                .await?;
        }
        Ok(())
    }

    async fn own_decisions(&self, reason: &str) -> Result<Vec<OwnDecision>, LapiError> {
        let query = [("scenario", reason), ("has_active_decision", "true"), ("limit", "0")];
        let answer = self.request(Method::GET, "/alerts", &query, None).await?;
        let alerts = match &answer {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Array(a)) => a,
            Some(_) => return Err(LapiError::Malformed("LAPI alerts answer is not a list".to_owned())),
        };
        let now = self.now();
        let mut out = Vec::new();
        for alert in alerts {
            let own = alert.pointer("/source/scope").and_then(Value::as_str) == Some(OWN_SOURCE);
            let decisions = alert.get("decisions").and_then(Value::as_array);
            for d in decisions.filter(|_| own).into_iter().flatten() {
                if d.get("scenario").and_then(Value::as_str) != Some(reason) {
                    continue;
                }
                let remaining = go_duration(d.get("duration").and_then(Value::as_str).unwrap_or_default());
                if remaining > 0.0 {
                    out.push(own_decision(d, now, remaining)?);
                }
            }
        }
        Ok(out)
    }

    async fn foreign_decisions(&self, reason: &str) -> Result<Vec<i64>, LapiError> {
        let query = [("scenario", reason), ("has_active_decision", "true"), ("limit", "0")];
        let answer = self.request(Method::GET, "/alerts", &query, None).await?;
        let alerts = match &answer {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Array(a)) => a,
            Some(_) => return Err(LapiError::Malformed("LAPI alerts answer is not a list".to_owned())),
        };
        let mut out = Vec::new();
        for alert in alerts {
            if alert.pointer("/source/scope").and_then(Value::as_str) == Some(OWN_SOURCE) {
                continue;
            }
            let decisions = alert.get("decisions").and_then(Value::as_array);
            for d in decisions.into_iter().flatten() {
                let origin = d.get("origin").and_then(Value::as_str).unwrap_or_default();
                let remaining = go_duration(d.get("duration").and_then(Value::as_str).unwrap_or_default());
                if d.get("scenario").and_then(Value::as_str) == Some(reason)
                    && MANUAL_ORIGINS.contains(&origin)
                    && remaining > 0.0
                    && let Some(id) = d.get("id").and_then(Value::as_i64)
                {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }

    async fn delete_all(&self, ids: &[i64]) -> Result<(), LapiError> {
        let next = Mutex::new(ids.iter());
        type Worker<'a> = Pin<Box<dyn std::future::Future<Output = Result<(), LapiError>> + Send + 'a>>;
        let mut workers: Vec<Option<Worker<'_>>> = (0..DELETE_PARALLEL.min(ids.len()))
            .map(|_| Some(Box::pin(self.delete_worker(&next)) as Worker<'_>))
            .collect();
        // dropping the workers on the first error cancels the rest
        poll_fn(|cx| {
            let mut pending = false;
            for slot in &mut workers {
                if let Some(w) = slot {
                    match w.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => *slot = None,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => pending = true,
                    }
                }
            }
            if pending { Poll::Pending } else { Poll::Ready(Ok(())) }
        })
        .await
    }

    async fn delete_worker(&self, next: &Mutex<std::slice::Iter<'_, i64>>) -> Result<(), LapiError> {
        loop {
            let id = next.lock().unwrap_or_else(PoisonError::into_inner).next().copied();
            let Some(id) = id else { return Ok(()) };
            match self
                .request(Method::DELETE, &format!("/decisions/{id}"), &[], None)
                .await
            {
                // already gone: what the delete wanted
                Err(LapiError::Status { code: 404, .. }) => {}
                other => {
                    other?;
                }
            }
        }
    }

    async fn recent_alerts(&self, q: AlertQuery) -> Result<Vec<Alert>, LapiError> {
        let since = go_format(q.since);
        let until = q.until.map(go_format);
        let limit = q.limit.to_string();
        let mut query = vec![("since", since.as_str())];
        if let Some(u) = &until {
            query.push(("until", u.as_str()));
        }
        query.push(("include_capi", "false"));
        query.push(("limit", limit.as_str()));
        let answer = self.request(Method::GET, "/alerts", &query, None).await?;
        Ok(match answer {
            Some(Value::Array(a)) => a.iter().filter_map(parse_alert).collect(),
            _ => Vec::new(),
        })
    }

    async fn delete_scenario(&self, scenario: &str, origins: &[&str]) -> Result<u64, LapiError> {
        let mut total = 0;
        for origin in origins {
            let answer = self
                .request(
                    Method::DELETE,
                    "/decisions",
                    &[("scenario", scenario), ("origin", origin)],
                    None,
                )
                .await?;
            total += answer.as_ref().and_then(|a| a.get("nbDeleted")).map_or(0, |n| match n {
                Value::Number(n) => n.as_u64().unwrap_or(0),
                Value::String(s) => s.trim().parse().unwrap_or(0),
                _ => 0,
            });
        }
        Ok(total)
    }
}

/// The body in chunks; more than `limit` bytes is an error, and the rest is not read.
async fn read_body(mut resp: Response, limit: usize, base: Option<&str>) -> Result<Vec<u8>, LapiError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| unreachable(&e, base))? {
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(LapiError::BodyTooLarge { limit });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Status check and body parsing of one answer (the Python `_req`, after the status line).
async fn finish(method: &Method, path: &str, resp: Response, max_body: usize) -> Result<Option<Value>, LapiError> {
    let code = resp.status().as_u16();
    let bytes = read_body(resp, max_body, None).await?;
    if code >= 300 {
        let message = match serde_json::from_slice::<Value>(&bytes)
            .ok()
            .as_ref()
            .and_then(|v| v.get("message"))
        {
            Some(Value::String(s)) => clean(s, MESSAGE_LIMIT),
            Some(Value::Null) | None => String::new(),
            Some(other) => clean(&other.to_string(), MESSAGE_LIMIT),
        };
        return Err(LapiError::Status {
            method: method.to_string(),
            path: path.to_owned(),
            code,
            message,
        });
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| LapiError::InvalidJson {
            method: method.to_string(),
            path: path.to_owned(),
        })
}

impl Lapi for LapiClient {
    fn test(&self) -> BoxFuture<'_, Result<(), LapiError>> {
        Box::pin(self.test_connection())
    }

    fn add<'a>(
        &'a self,
        values: &'a [String],
        kind: DecisionType,
        reason: &'a str,
        duration: Duration,
    ) -> BoxFuture<'a, Result<(), LapiError>> {
        Box::pin(self.add_decisions(values, kind, reason, duration))
    }

    fn list_own<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<OwnDecision>, LapiError>> {
        Box::pin(self.own_decisions(reason))
    }

    fn delete_ids<'a>(&'a self, ids: &'a [i64]) -> BoxFuture<'a, Result<(), LapiError>> {
        Box::pin(self.delete_all(ids))
    }

    fn alerts(&self, q: AlertQuery) -> BoxFuture<'_, Result<Vec<Alert>, LapiError>> {
        Box::pin(self.recent_alerts(q))
    }

    fn foreign_ids<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<i64>, LapiError>> {
        Box::pin(self.foreign_decisions(reason))
    }

    fn delete_by_scenario<'a>(
        &'a self,
        scenario: &'a str,
        origins: &'a [&'a str],
    ) -> BoxFuture<'a, Result<u64, LapiError>> {
        Box::pin(self.delete_scenario(scenario, origins))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod path_tests {
    use super::*;

    #[test]
    fn event_paths_pair_verb_and_path_dedupe_and_cap() {
        let ev = |verb: Option<&str>, path: &str| {
            let mut meta = vec![json!({"key": "http_path", "value": path})];
            if let Some(v) = verb {
                meta.push(json!({"key": "http_verb", "value": v}));
            }
            json!({"meta": meta})
        };
        let mut events = vec![ev(Some("GET"), "/.env"), ev(Some("GET"), "/.env"), ev(None, "/x\ny")];
        events.extend((0..10).map(|i| ev(Some("POST"), &format!("/p{i}"))));
        let alert = json!({"scenario": "s", "events": events});
        let paths = parse_alert(&alert).unwrap().paths;
        assert_eq!(paths.len(), MAX_PATHS);
        assert_eq!(&paths[..2], ["GET /.env", "/xy"]);
        assert!(parse_alert(&json!({"scenario": "s"})).unwrap().paths.is_empty());
    }
}
