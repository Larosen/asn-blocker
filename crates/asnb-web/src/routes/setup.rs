//! First-run setup in three modes, and the "No access" page (H-3.8, H-3.9).

use std::time::Duration;

use askama::Template;
use asnb_net::clean;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::auth::{
    self, Identity, MAX_PASSWORD, MIN_PASSWORD, SESSION_TTL, Subject, hash_password, peer_addr, session_cookie,
    token_hash, token_matches,
};
use crate::net::{self, Pool};
use crate::util::random_token;
use crate::{AppState, WebError};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/setup", get(setup_page).post(setup_post))
        .route("/no-access", get(no_access))
}

/// Header names that cannot carry the user name (H-3.10, H-8.9).
const RESERVED: [&str; 33] = [
    "host",
    "user-agent",
    "origin",
    "referer",
    "cookie",
    "authorization",
    "accept",
    "accept-language",
    "accept-encoding",
    "content-type",
    "content-length",
    "connection",
    "x-requested-with",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
    "forwarded",
    "via",
    "te",
    "upgrade",
    "cache-control",
    "pragma",
    "dnt",
    "proxy-authorization",
    "transfer-encoding",
    "expect",
    "range",
    "keep-alive",
    "true-client-ip",
    "cf-connecting-ip",
    "x-forwarded-server",
];

pub(crate) fn reserved(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    RESERVED.contains(&n.as_str()) || n.starts_with("sec-") || n.starts_with("if-")
}

pub(crate) fn unprocessable(message: impl Into<String>) -> WebError {
    WebError::status(StatusCode::UNPROCESSABLE_ENTITY, message)
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage<'a> {
    csrf: &'a str,
    peer_hint: &'a str,
}

#[derive(Template)]
#[template(path = "no_access.html")]
struct NoAccess<'a> {
    peer_ip: String,
    peer_name: Option<String>,
    trusted: bool,
    header_names: String,
    who: &'a str,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SetupForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    token: String,
    mode: String,
    user_header: String,
    trusted_proxies: String,
    username: String,
    password: String,
    public_url: String,
    oidc_issuer: String,
    oidc_client_id: String,
    oidc_client_secret: String,
    oidc_scopes: String,
    oidc_allowed_users: String,
    oidc_allowed_groups: String,
    oidc_groups_claim: String,
    oidc_allow_any: String,
    oidc_local_fallback: String,
}

pub(crate) fn lines(text: &str) -> Vec<String> {
    text.split(['\n', ','])
        .map(|s| clean(s.trim(), 200))
        .filter(|s| !s.is_empty())
        .collect()
}

async fn setup_page(State(state): State<AppState>, parts: Parts) -> Result<Response, WebError> {
    let mode = state.db().read(|c| settings::get_strict(c, &keys::AUTH_MODE)).await?;
    if mode.is_some() {
        return Ok(Redirect::to("/").into_response());
    }
    let addr = peer_addr(&parts);
    let name = state
        .net()
        .dns
        .reverse_name(addr, Duration::from_secs(1), Pool::Shared)
        .await;
    let hint = name.unwrap_or_else(|| asnb_net::unmap(addr).to_string());
    let (cookie, csrf) = auth::pre_cookie(&state, net::is_https(&parts.headers)).await?;
    let html = SetupPage {
        csrf: &csrf,
        peer_hint: &hint,
    }
    .render()
    .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    Ok(([(header::SET_COOKIE, cookie)], Html(html)).into_response())
}

pub(crate) fn valid_header_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(crate) fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

fn too_many() -> WebError {
    WebError::status(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many concurrent sign-in attempts, please try again",
    )
}

pub(crate) fn check_password(pw: &str) -> Result<(), WebError> {
    let n = pw.chars().count();
    if n < MIN_PASSWORD {
        return Err(unprocessable("Password: at least 12 characters"));
    }
    if n > MAX_PASSWORD {
        return Err(unprocessable("Password: at most 1024 characters"));
    }
    Ok(())
}

/// Hashes `pw` inside a hashing slot.
pub(crate) async fn hash_in_slot(state: &AppState, pw: String) -> Result<String, WebError> {
    let slot = state.auth().slots.try_take().ok_or_else(too_many)?;
    tokio::task::spawn_blocking(move || {
        let out = hash_password(&pw);
        drop(slot);
        out
    })
    .await
    .map_err(|e| WebError::Internal(format!("hashing task: {e}")))?
}

async fn setup_post(
    State(state): State<AppState>,
    parts: Parts,
    Form(f): Form<SetupForm>,
) -> Result<Response, WebError> {
    auth::check_unsafe(&state, &parts, Subject::Pre, Some(&f.csrf)).await?;
    let (mode, stored) = state
        .db()
        .read(|c| {
            Ok((
                settings::get_strict(c, &keys::AUTH_MODE)?,
                settings::get_strict(c, &keys::SETUP_TOKEN_HASH)?,
            ))
        })
        .await?;
    if mode.is_some() {
        return Err(already_set());
    }
    // Deliberately not throttled: 144 bits cannot be guessed.
    if !token_matches(stored.as_deref(), &f.token) {
        return Err(WebError::status(
            StatusCode::FORBIDDEN,
            "Wrong setup token (see the container log)",
        ));
    }
    match f.mode.as_str() {
        "proxy" => setup_proxy(&state, &parts, f).await,
        "local" => setup_local(&state, &parts, f).await,
        "oidc" => setup_oidc(&state, &parts, f).await,
        _ => Err(unprocessable("Choose a sign-in mode")),
    }
}

pub(crate) fn already_set() -> WebError {
    WebError::status(StatusCode::CONFLICT, "Already set up")
}

async fn setup_proxy(state: &AppState, parts: &Parts, f: SetupForm) -> Result<Response, WebError> {
    let header_name = if f.user_header.trim().is_empty() {
        "Remote-User".to_owned()
    } else {
        f.user_header.trim().to_owned()
    };
    if !valid_header_name(&header_name) {
        return Err(unprocessable("User header: 1 to 64 letters, digits and hyphens"));
    }
    if reserved(&header_name) {
        return Err(unprocessable(format!(
            "{header_name} cannot be used as username header"
        )));
    }
    let mut entries = Vec::new();
    for e in lines(&f.trusted_proxies) {
        entries.push(net::normalize_proxy(&e).map_err(unprocessable)?);
    }
    if entries.is_empty() {
        return Err(unprocessable(
            "At least one trusted proxy (container name, IP or CIDR) is required",
        ));
    }
    // The lock-out check: this request must pass the settings it is about to store.
    let trust = net::trust_from(state, entries.clone()).await;
    let peer = net::peer_with(&trust, peer_addr(parts));
    let mut values = parts.headers.get_all(header_name.as_str()).iter();
    let user = match (values.next(), values.next()) {
        (Some(v), None) => String::from_utf8_lossy(v.as_bytes()).trim().to_owned(),
        _ => String::new(),
    };
    if !peer.trusted || user.is_empty() {
        let with = if user.is_empty() { "without" } else { "with" };
        return Err(unprocessable(format!(
            "This request came from {} {with} header {header_name}. These settings would lock you out. Open the setup \
             through the reverse proxy with SSO.",
            peer.addr
        )));
    }
    let user = clean(&user, 200);
    let now = state.engine().env().now();
    let u = user.clone();
    let done = state
        .db()
        .write(move |tx| {
            if settings::get_strict(tx, &keys::AUTH_MODE)?.is_some() {
                return Ok(false);
            }
            settings::put(tx, &keys::SETUP_TOKEN_HASH, &None)?;
            settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Proxy))?;
            settings::put(tx, &keys::AUTH_USER_HEADER, &header_name)?;
            settings::put(tx, &keys::TRUSTED_PROXIES, &entries)?;
            audit::record(tx, now, &u, "setup.auth", Some(&serde_json::json!({"mode": "proxy"})))?;
            Ok(true)
        })
        .await?;
    if !done {
        return Err(already_set());
    }
    Ok(Redirect::to("/settings").into_response())
}

async fn setup_local(state: &AppState, parts: &Parts, f: SetupForm) -> Result<Response, WebError> {
    let username = if f.username.is_empty() {
        "admin".to_owned()
    } else {
        f.username.clone()
    };
    if !valid_username(&username) {
        return Err(unprocessable("Username: 1 to 64 letters, digits and . _ @ -"));
    }
    check_password(&f.password)?;
    let hash = hash_in_slot(state, f.password).await?;
    let token = random_token(32)?;
    let session_hash = token_hash(&token);
    let https = net::is_https(&parts.headers);
    let cookie = session_cookie(&token, 43_200, https)?;
    let now = state.engine().env().now();
    let u = username.clone();
    let done = state
        .db()
        .write(move |tx| {
            if settings::get_strict(tx, &keys::AUTH_MODE)?.is_some() {
                return Ok(false);
            }
            settings::put(tx, &keys::SETUP_TOKEN_HASH, &None)?;
            settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Local))?;
            settings::put(tx, &keys::LOCAL_USER, &u)?;
            settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(hash))?;
            sessions::create(tx, &session_hash, &u, now, SESSION_TTL)?;
            audit::record(tx, now, &u, "setup.auth", Some(&serde_json::json!({"mode": "local"})))?;
            Ok(true)
        })
        .await?;
    if !done {
        return Err(already_set());
    }
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to("/settings")).into_response())
}

/// A public URL as stored: an http(s) address without a trailing slash, or `None` when blank.
pub(crate) fn clean_public_url(text: &str) -> Result<Option<String>, WebError> {
    let url = text.trim().trim_end_matches('/');
    if url.is_empty() {
        return Ok(None);
    }
    let ok = url
        .split_once("://")
        .is_some_and(|(scheme, rest)| matches!(scheme, "http" | "https") && !rest.is_empty() && !rest.contains(' '));
    if !ok || url.chars().count() > 200 {
        return Err(unprocessable(
            "Public URL: an http(s) address such as https://asnb.example.org",
        ));
    }
    Ok(Some(url.to_owned()))
}

/// Refuses a public URL that the Origin of the current request would not pass: every later save would be rejected as
/// "Origin mismatch" and the administrator locked out.
pub(crate) async fn check_public_url_origin(state: &AppState, parts: &Parts, public_url: &str) -> Result<(), WebError> {
    if auth::origin_matches(state, parts, Some(public_url)).await {
        Ok(())
    } else {
        Err(unprocessable(
            "Public URL does not match the address this page was opened at. Open the UI at the public URL, or fix the URL.",
        ))
    }
}

/// Stores the OIDC settings and sends the browser through the sign-in. The mode stays unset until
/// [`finish_oidc_setup`] runs after the first successful sign-in.
async fn setup_oidc(state: &AppState, parts: &Parts, f: SetupForm) -> Result<Response, WebError> {
    let public_url = clean_public_url(&f.public_url)?
        .ok_or_else(|| unprocessable("Public URL is required for OpenID Connect (the redirect address)"))?;
    check_public_url_origin(state, parts, &public_url).await?;
    let issuer = f.oidc_issuer.trim().to_owned();
    let has_host = issuer
        .split_once("://")
        .is_some_and(|(scheme, rest)| matches!(scheme, "http" | "https") && !rest.is_empty());
    if !has_host {
        return Err(unprocessable("Issuer URL: an http(s) address is required"));
    }
    let client_id = f.oidc_client_id.trim().to_owned();
    if client_id.is_empty() {
        return Err(unprocessable("Client ID is required"));
    }
    let users = lines(&f.oidc_allowed_users);
    let groups = lines(&f.oidc_allowed_groups);
    let any = f.oidc_allow_any == "on";
    if users.is_empty() && groups.is_empty() && !any {
        return Err(unprocessable(
            "Add an allowed user or group, or tick that any account at this provider may sign in",
        ));
    }
    let fallback = f.oidc_local_fallback == "on";
    let local = if fallback {
        let username = if f.username.is_empty() {
            "admin".to_owned()
        } else {
            f.username.clone()
        };
        if !valid_username(&username) {
            return Err(unprocessable("Username: 1 to 64 letters, digits and . _ @ -"));
        }
        check_password(&f.password)?;
        Some((username, hash_in_slot(state, f.password.clone()).await?))
    } else {
        None
    };
    let scopes = if f.oidc_scopes.trim().is_empty() {
        "openid profile email".to_owned()
    } else {
        f.oidc_scopes.trim().to_owned()
    };
    let groups_claim = if f.oidc_groups_claim.trim().is_empty() {
        "groups".to_owned()
    } else {
        f.oidc_groups_claim.trim().to_owned()
    };
    let secret = f.oidc_client_secret;
    let now = state.engine().env().now();
    let done = state
        .db()
        .write(move |tx| {
            if settings::get_strict(tx, &keys::AUTH_MODE)?.is_some() {
                return Ok(false);
            }
            settings::put(tx, &keys::PUBLIC_URL, &Some(public_url))?;
            settings::put(tx, &keys::OIDC_ISSUER, &Some(issuer))?;
            settings::put(tx, &keys::OIDC_CLIENT_ID, &client_id)?;
            settings::put(tx, &keys::OIDC_CLIENT_SECRET, &secret)?;
            settings::put(tx, &keys::OIDC_SCOPES, &scopes)?;
            settings::put(tx, &keys::OIDC_GROUPS_CLAIM, &groups_claim)?;
            settings::put(tx, &keys::OIDC_ALLOWED_USERS, &users)?;
            settings::put(tx, &keys::OIDC_ALLOWED_GROUPS, &groups)?;
            settings::put(tx, &keys::OIDC_ALLOW_ANY, &any)?;
            settings::put(tx, &keys::OIDC_LOCAL_FALLBACK, &fallback)?;
            if let Some((user, hash)) = local {
                settings::put(tx, &keys::LOCAL_USER, &user)?;
                settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(hash))?;
            }
            audit::record(
                tx,
                now,
                "-",
                "setup.oidc_pending",
                Some(&serde_json::json!({"mode": "oidc"})),
            )?;
            Ok(true)
        })
        .await?;
    if !done {
        return Err(already_set());
    }
    state
        .auth()
        .oidc_setup
        .start(now, auth::pre_owner(&parts.headers).unwrap_or_default());
    Ok(Redirect::to("/auth/oidc/start?setup=1").into_response())
}

/// True while an OIDC setup was started within the last 30 minutes and is not finished.
pub fn oidc_setup_pending(state: &AppState) -> bool {
    state.auth().oidc_setup.open(state.engine().env().now())
}

/// Called by the OIDC callback after the first successful sign-in of a setup: sets the mode, ends the setup token and
/// audits `setup.auth {mode: oidc}` for `user`, in one transaction.
pub async fn finish_oidc_setup(state: &AppState, user: &str) -> Result<(), WebError> {
    let now = state.engine().env().now();
    if !state.auth().oidc_setup.open(now) {
        return Err(WebError::status(
            StatusCode::FORBIDDEN,
            "The setup has expired, please start it again",
        ));
    }
    let user = clean(user, 200);
    let done = state
        .db()
        .write(move |tx| {
            if settings::get_strict(tx, &keys::AUTH_MODE)?.is_some() {
                return Ok(false);
            }
            settings::put(tx, &keys::SETUP_TOKEN_HASH, &None)?;
            settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Oidc))?;
            audit::record(tx, now, &user, "setup.auth", Some(&serde_json::json!({"mode": "oidc"})))?;
            Ok(true)
        })
        .await?;
    if !done {
        return Err(already_set());
    }
    state.auth().oidc_setup.clear();
    Ok(())
}

async fn no_access(
    State(state): State<AppState>,
    parts: Parts,
    ident: Result<Identity, Response>,
) -> Result<Response, WebError> {
    let mode = state.db().read(|c| settings::get_strict(c, &keys::AUTH_MODE)).await?;
    match mode {
        None => return Ok(Redirect::to("/setup").into_response()),
        Some(AuthMode::Proxy) => {}
        Some(_) => return Ok(Redirect::to("/login").into_response()),
    }
    if ident.is_ok() {
        return Ok(Redirect::to("/").into_response());
    }
    let peer = net::peer(&state, peer_addr(&parts)).await;
    let name = state
        .net()
        .dns
        .reverse_name(peer.addr, Duration::from_secs(1), Pool::Shared)
        .await;
    let mut names: Vec<String> = parts
        .headers
        .keys()
        .map(|k| clean(&k.as_str().to_ascii_lowercase(), 64))
        .collect();
    names.sort();
    names.dedup();
    names.truncate(60);
    let ip = peer.addr.to_string();
    let html = NoAccess {
        peer_ip: ip.clone(),
        peer_name: name,
        trusted: peer.trusted,
        header_names: names.join(", "),
        who: &ip,
    }
    .render()
    .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    Ok((StatusCode::FORBIDDEN, Html(html)).into_response())
}
