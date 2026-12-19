//! The routes of OpenID Connect sign-in: `/auth/oidc/start` and `/auth/oidc/callback`.

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use asnb_net::clean;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{StoreError, audit};
use axum::Router;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::OidcError;
use super::http::{Request, send};
use super::provider::{Provider, discover};
use crate::auth::{COOKIE, LOCAL_PREFIX, cookie_value, sign_in, token_hash};
use crate::net;
use crate::pages::settings::finish_oidc_switch;
use crate::routes::setup::finish_oidc_setup;
use crate::util::{hex, random_token, unhex};
use crate::{AppState, WebError};

const STATE_COOKIE: &str = "asnb_oidc";
const STATE_TTL: f64 = 600.0;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/start", get(start))
        .route("/auth/oidc/callback", get(callback))
}

struct Cfg {
    mode: Option<AuthMode>,
    issuer: String,
    client_id: String,
    secret: String,
    scopes: String,
    username_claim: String,
    groups_claim: String,
    allowed_groups: Vec<String>,
    allowed_users: Vec<String>,
    allow_any: bool,
    public_url: String,
    server_secret: String,
}

async fn load(state: &AppState) -> Result<Cfg, WebError> {
    let cfg = state
        .db()
        .read(|c| -> Result<Cfg, StoreError> {
            Ok(Cfg {
                mode: settings::get_strict(c, &keys::AUTH_MODE)?,
                issuer: settings::get_strict(c, &keys::OIDC_ISSUER)?.unwrap_or_default(),
                client_id: settings::get_strict(c, &keys::OIDC_CLIENT_ID)?,
                secret: settings::get_strict(c, &keys::OIDC_CLIENT_SECRET)?,
                scopes: settings::get_strict(c, &keys::OIDC_SCOPES)?,
                username_claim: settings::get_strict(c, &keys::OIDC_USERNAME_CLAIM)?,
                groups_claim: settings::get_strict(c, &keys::OIDC_GROUPS_CLAIM)?,
                allowed_groups: settings::get_strict(c, &keys::OIDC_ALLOWED_GROUPS)?,
                allowed_users: settings::get_strict(c, &keys::OIDC_ALLOWED_USERS)?,
                allow_any: settings::get_strict(c, &keys::OIDC_ALLOW_ANY)?,
                public_url: settings::get_strict(c, &keys::PUBLIC_URL)?.unwrap_or_default(),
                server_secret: settings::get_strict(c, &keys::SERVER_SECRET)?.unwrap_or_default(),
            })
        })
        .await?;
    Ok(cfg)
}

impl Cfg {
    fn redirect_uri(&self) -> String {
        format!("{}/auth/oidc/callback", self.public_url.trim_end_matches('/'))
    }

    fn https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[derive(Template)]
#[template(path = "signin_error.html")]
struct ErrorPage<'a> {
    message: &'a str,
    fallback: bool,
}

fn status_of(e: &OidcError) -> StatusCode {
    match e {
        OidcError::Denied { .. } => StatusCode::FORBIDDEN,
        OidcError::Unreachable | OidcError::BadResponse | OidcError::WrongSecret => StatusCode::BAD_GATEWAY,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn error_page(e: &OidcError, fallback: bool, https: bool) -> Response {
    let message = e.to_string();
    let body = ErrorPage {
        message: &message,
        fallback,
    }
    .render()
    .unwrap_or_else(|_| message.clone());
    let mut r = (status_of(e), [("content-type", "text/html; charset=utf-8")], body).into_response();
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().append(SET_COOKIE, state_cookie("", 0, https));
    r
}

/// Audits a failed sign-in and renders the error page.
async fn fail(state: &AppState, parts: &Parts, cfg: &Cfg, e: OidcError) -> Result<Response, WebError> {
    let ip = client(state, parts).await;
    let (user, action) = match &e {
        OidcError::Denied { username } => (clean(username, 200), "login.denied"),
        _ => ("-".to_owned(), "login.failed"),
    };
    let now = state.engine().env().now();
    // Hits of a deployment that does not use OIDC are noise, and failures are audited once per address and window.
    let audited = match &e {
        OidcError::NotConfigured if cfg.mode != Some(AuthMode::Oidc) => false,
        OidcError::Denied { .. } => true,
        _ => state.auth().oidc_failure_unaudited(&ip, now),
    };
    if audited {
        let detail = json!({"ip": ip, "mode": "oidc", "reason": e.reason()});
        state
            .db()
            .write(move |tx| audit::record(tx, now, &user, action, Some(&detail)).map(|_| ()))
            .await?;
    }
    let fallback = state
        .db()
        .read(|c| settings::get_strict(c, &keys::OIDC_LOCAL_FALLBACK))
        .await
        .unwrap_or(false);
    Ok(error_page(&e, fallback, cfg.https()))
}

async fn client(state: &AppState, parts: &Parts) -> String {
    crate::routes::request_ip(state, parts).await
}

fn query(parts: &Parts) -> HashMap<String, String> {
    url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .into_owned()
        .collect()
}

fn mac(secret: &str, msg: &str) -> Result<Hmac<Sha256>, WebError> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .map_err(|e| WebError::Internal(format!("hmac key: {e}")))?;
    m.update(msg.as_bytes());
    Ok(m)
}

fn state_cookie(value: &str, max_age: u64, https: bool) -> HeaderValue {
    let secure = if https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{STATE_COOKIE}={value}; HttpOnly; Max-Age={max_age}; Path=/auth/oidc; SameSite=Lax{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("asnb_oidc=; Max-Age=0; Path=/auth/oidc"))
}

#[derive(Serialize, Deserialize)]
struct Pending {
    s: String,
    n: String,
    v: String,
    e: f64,
    #[serde(default)]
    u: bool,
    /// A switch from another mode to OIDC (sign-in settings).
    #[serde(default)]
    w: bool,
    /// Which sign-in may finish a pending setup or switch (see `OidcWindow`).
    #[serde(default)]
    b: String,
}

fn seal(secret: &str, p: &Pending) -> Result<String, WebError> {
    let body = B64.encode(serde_json::to_vec(p).map_err(|e| WebError::Internal(e.to_string()))?);
    let tag = hex(&mac(secret, &format!("oidc:{body}"))?.finalize().into_bytes());
    Ok(format!("{body}.{tag}"))
}

fn unseal(secret: &str, value: &str) -> Option<Pending> {
    if secret.is_empty() {
        return None;
    }
    let (body, tag) = value.split_once('.')?;
    let bytes = unhex(tag)?;
    mac(secret, &format!("oidc:{body}")).ok()?.verify_slice(&bytes).ok()?;
    serde_json::from_slice(&B64.decode(body).ok()?).ok()
}

async fn provider(state: &AppState, issuer: &str) -> Result<Arc<Provider>, OidcError> {
    if let Some(p) = state.oidc().cached(issuer).await {
        return Ok(p);
    }
    let p = Arc::new(discover(issuer).await?);
    state.oidc().store(issuer, p.clone()).await;
    Ok(p)
}

/// Counts the request against the per-address limit of the OIDC routes.
async fn throttle(state: &AppState, parts: &Parts, now: f64) -> Result<(), WebError> {
    let ip = client(state, parts).await;
    if let Err(locked) = state.auth().oidc_throttle.attempt(&ip, now) {
        if locked.audit {
            crate::routes::audit_row(
                state,
                "-",
                "login.locked",
                json!({"ip": clean(&ip, 200), "mode": "oidc"}),
            )
            .await?;
        }
        return Err(WebError::status(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign-in attempts, please try again later",
        ));
    }
    Ok(())
}

async fn start(State(state): State<AppState>, parts: Parts) -> Result<Response, WebError> {
    let cfg = load(&state).await?;
    let now = state.engine().env().now();
    throttle(&state, &parts, now).await?;
    let q = query(&parts);
    let nonce = random_token(18)?;
    // A setup belongs to the browser that posted the setup form, a switch to the administrator who saved it.
    let setup = q.get("setup").is_some_and(|v| v == "1")
        && cfg.mode.is_none()
        && crate::auth::pre_owner(&parts.headers).is_some_and(|o| state.auth().oidc_setup.claim(now, &o, &nonce));
    let switch = q.get("switch").is_some_and(|v| v == "1")
        && cfg.mode.is_some_and(|m| m != AuthMode::Oidc)
        && match crate::auth::identity_of(&state, &parts).await? {
            Some(id) => state
                .auth()
                .oidc_switch
                .claim(now, &crate::pages::settings::switch_owner(&id), &nonce),
            None => false,
        };
    if (cfg.mode != Some(AuthMode::Oidc) && !setup && !switch)
        || cfg.issuer.is_empty()
        || cfg.client_id.is_empty()
        || cfg.public_url.is_empty()
    {
        return fail(&state, &parts, &cfg, OidcError::NotConfigured).await;
    }
    if cfg.server_secret.is_empty() {
        return Err(WebError::Internal("server_secret is missing".to_owned()));
    }
    let p = match provider(&state, &cfg.issuer).await {
        Ok(p) => p,
        Err(e) => return fail(&state, &parts, &cfg, e).await,
    };
    let pending = Pending {
        s: random_token(18)?,
        n: random_token(18)?,
        v: random_token(32)?,
        e: state.engine().env().now() + STATE_TTL,
        u: setup,
        w: switch,
        b: nonce,
    };
    let challenge = B64.encode(Sha256::digest(pending.v.as_bytes()));
    let Ok(mut url) = url::Url::parse(&p.authorization_endpoint) else {
        return fail(&state, &parts, &cfg, OidcError::BadResponse).await;
    };
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &cfg.redirect_uri())
        .append_pair("scope", &cfg.scopes)
        .append_pair("state", &pending.s)
        .append_pair("nonce", &pending.n)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let cookie = state_cookie(&seal(&cfg.server_secret, &pending)?, 600, cfg.https());
    let mut r = Redirect::to(url.as_str()).into_response();
    r.headers_mut().append(SET_COOKIE, cookie);
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

struct Tokens {
    id_token: String,
    access_token: Option<String>,
}

async fn exchange(p: &Provider, cfg: &Cfg, code: &str, verifier: &str) -> Result<Tokens, OidcError> {
    let public = cfg.secret.is_empty();
    let basic = !public
        && (p.auth_methods.is_empty()
            || p.auth_methods.iter().any(|m| m == "client_secret_basic")
            || !p.auth_methods.iter().any(|m| m == "client_secret_post"));
    let mut form = vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("code".to_owned(), code.to_owned()),
        ("redirect_uri".to_owned(), cfg.redirect_uri()),
        ("code_verifier".to_owned(), verifier.to_owned()),
    ];
    if !basic {
        form.push(("client_id".to_owned(), cfg.client_id.clone()));
        if !public {
            form.push(("client_secret".to_owned(), cfg.secret.clone()));
        }
    }
    let r = send(Request {
        url: p.token_endpoint.clone(),
        basic: basic.then(|| (cfg.client_id.clone(), cfg.secret.clone())),
        bearer: None,
        form: Some(form),
    })
    .await?;
    let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    if r.status == 401 || body.get("error").and_then(Value::as_str) == Some("invalid_client") {
        return Err(OidcError::WrongSecret);
    }
    if r.status != 200 {
        return Err(OidcError::BadResponse);
    }
    let id_token = body
        .get("id_token")
        .and_then(Value::as_str)
        .ok_or(OidcError::BadResponse)?
        .to_owned();
    let access_token = body.get("access_token").and_then(Value::as_str).map(str::to_owned);
    Ok(Tokens { id_token, access_token })
}

fn claim_str(claims: &Value, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// An e-mail address counts only when the provider says it is verified.
fn email_verified(claims: &Value) -> bool {
    match claims.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// The claim `name` as text; `email` only when verified.
fn trusted_claim(claims: &Value, name: &str) -> Option<String> {
    if name == "email" && !email_verified(claims) {
        return None;
    }
    claim_str(claims, name)
}

fn username(cfg: &Cfg, claims: &Value) -> Option<String> {
    [cfg.username_claim.as_str(), "email", "sub"]
        .iter()
        .find_map(|c| trusted_claim(claims, c))
        .map(|u| clean(&u, 200))
        // The prefix marks local sessions: a provider user never gets it.
        .filter(|u| !u.starts_with(LOCAL_PREFIX))
}

fn groups(cfg: &Cfg, claims: &Value) -> Vec<String> {
    match claims.get(&cfg.groups_claim) {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn allowed(cfg: &Cfg, claims: &Value, user: &str) -> bool {
    if cfg.allow_any {
        return true;
    }
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let email = trusted_claim(claims, "email");
    if cfg
        .allowed_users
        .iter()
        .any(|u| same(u, user) || email.as_deref().is_some_and(|e| same(u, e)))
    {
        return true;
    }
    let have = groups(cfg, claims);
    cfg.allowed_groups.iter().any(|g| have.contains(g))
}

/// Fills claims the ID token lacks from the userinfo endpoint. Failures leave the claims as they are.
async fn add_userinfo(p: &Provider, cfg: &Cfg, access_token: Option<&str>, claims: &mut Value) {
    let needs_user = claim_str(claims, &cfg.username_claim).is_none();
    let needs_groups = !cfg.allowed_groups.is_empty() && claims.get(&cfg.groups_claim).is_none();
    let (Some(url), Some(token)) = (&p.userinfo_endpoint, access_token) else {
        return;
    };
    if !(needs_user || needs_groups) {
        return;
    }
    let Ok(r) = send(Request {
        url: url.clone(),
        basic: None,
        bearer: Some(token.to_owned()),
        form: None,
    })
    .await
    else {
        return;
    };
    let Ok(Value::Object(info)) = serde_json::from_slice::<Value>(&r.body) else {
        return;
    };
    if r.status != 200 || info.get("sub") != claims.get("sub") {
        return;
    }
    if let Some(obj) = claims.as_object_mut() {
        for (k, v) in info {
            obj.entry(k).or_insert(v);
        }
    }
}

async fn callback(State(state): State<AppState>, parts: Parts) -> Result<Response, WebError> {
    let cfg = load(&state).await?;
    let q = query(&parts);
    let now = state.engine().env().now();
    throttle(&state, &parts, now).await?;
    let result = complete(&state, &parts, &cfg, &q, now).await?;
    match result {
        Ok(r) => Ok(r),
        Err(e) => fail(&state, &parts, &cfg, e).await,
    }
}

async fn complete(
    state: &AppState,
    parts: &Parts,
    cfg: &Cfg,
    q: &HashMap<String, String>,
    now: f64,
) -> Result<Result<Response, OidcError>, WebError> {
    let Some(pending) = cookie_value(&parts.headers, STATE_COOKIE).and_then(|v| unseal(&cfg.server_secret, &v)) else {
        return Ok(Err(OidcError::StateMismatch));
    };
    let given = q.get("state").map_or("", String::as_str);
    if pending.e < now || given != pending.s || !state.oidc().spend(&pending.s, now, pending.e) {
        return Ok(Err(OidcError::StateMismatch));
    }
    if let Some(e) = q.get("error") {
        let text = q.get("error_description").unwrap_or(e);
        return Ok(Err(OidcError::Provider(clean(text, 200))));
    }
    let setup = pending.u && cfg.mode.is_none() && state.auth().oidc_setup.confirmed(now, &pending.b);
    let switch = pending.w && cfg.mode.is_some() && state.auth().oidc_switch.confirmed(now, &pending.b);
    if (cfg.mode != Some(AuthMode::Oidc) && !setup && !switch) || cfg.issuer.is_empty() || cfg.client_id.is_empty() {
        return Ok(Err(OidcError::NotConfigured));
    }
    let Some(code) = q.get("code").filter(|c| !c.is_empty()) else {
        return Ok(Err(OidcError::StateMismatch));
    };
    let p = match provider(state, &cfg.issuer).await {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let tokens = match exchange(&p, cfg, code, &pending.v).await {
        Ok(t) => t,
        Err(e) => return Ok(Err(e)),
    };
    let mut claims = match p.validate(&tokens.id_token, &cfg.client_id, &pending.n, now).await {
        Ok(c) => c,
        Err(e) => return Ok(Err(e)),
    };
    add_userinfo(&p, cfg, tokens.access_token.as_deref(), &mut claims).await;
    let Some(user) = username(cfg, &claims) else {
        return Ok(Err(OidcError::InvalidToken("no user name in the token")));
    };
    if !allowed(cfg, &claims, &user) {
        return Ok(Err(OidcError::Denied { username: user }));
    }
    if setup {
        finish_oidc_setup(state, &user).await?;
    } else if switch && cfg.mode != Some(AuthMode::Oidc) {
        finish_oidc_switch(state, &user).await?;
    }
    let https = cfg.https() || net::is_https(&parts.headers);
    let old = cookie_value(&parts.headers, COOKIE);
    let session = sign_in(state, &user, AuthMode::Oidc, old.as_deref(), https).await?;
    if let Some(token) = session
        .to_str()
        .ok()
        .and_then(|c| c.strip_prefix(&format!("{COOKIE}=")))
        .and_then(|c| c.split(';').next())
    {
        state.oidc().keep_hint(&token_hash(token), tokens.id_token);
    }
    let ip = client(state, parts).await;
    let (u, detail) = (user, json!({"ip": ip, "mode": "oidc"}));
    state
        .db()
        .write(move |tx| audit::record(tx, now, &u, "login", Some(&detail)).map(|_| ()))
        .await?;
    let mut r = Redirect::to("/").into_response();
    r.headers_mut().append(SET_COOKIE, session);
    r.headers_mut().append(SET_COOKIE, state_cookie("", 0, cfg.https()));
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(Ok(r))
}

/// Where to send the browser after our session ended: the provider's `end_session_endpoint` with the
/// `id_token_hint` kept for that session, or `None` when there is none. Call it before the session row is deleted.
pub async fn end_session_url(state: &AppState, session_hash: &str) -> Result<Option<String>, WebError> {
    let cfg = load(state).await?;
    if cfg.mode != Some(AuthMode::Oidc) || cfg.issuer.is_empty() {
        return Ok(None);
    }
    let hint = state.oidc().take_hint(session_hash);
    let Ok(p) = provider(state, &cfg.issuer).await else {
        return Ok(None);
    };
    let Some(endpoint) = &p.end_session_endpoint else {
        return Ok(None);
    };
    let Ok(mut url) = url::Url::parse(endpoint) else {
        return Ok(None);
    };
    {
        let mut qp = url.query_pairs_mut();
        if let Some(h) = &hint {
            qp.append_pair("id_token_hint", h);
        }
        qp.append_pair("client_id", &cfg.client_id);
        if !cfg.public_url.is_empty() {
            qp.append_pair("post_logout_redirect_uri", &cfg.public_url);
        }
    }
    Ok(Some(url.into()))
}
