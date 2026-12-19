//! CSRF: the Origin/Host check and a token per session (spec §8.4).

use asnb_store::settings::{self, AuthMode, keys};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::identity::{Identity, peer_addr};
use super::session::cookie_value;
use crate::net;
use crate::util::{hex, random_token, unhex};
use crate::{AppState, WebError};

type HmacSha256 = Hmac<Sha256>;

const PRE_COOKIE: &str = "asnb_pre";
const PRE_MAX_AGE: u64 = 600;
const DAY: f64 = 86_400.0;

/// Whose token an unsafe request must carry.
#[derive(Debug, Clone, Copy)]
pub enum Subject<'a> {
    Identity(&'a Identity),
    /// Before sign-in (setup, login): the `asnb_pre` cookie.
    Pre,
}

async fn secret(state: &AppState) -> Result<String, WebError> {
    state
        .db()
        .read(|c| settings::get_strict(c, &keys::SERVER_SECRET))
        .await?
        .ok_or_else(|| WebError::Internal("server_secret is missing".to_owned()))
}

fn mac(secret: &str, message: &str) -> Result<HmacSha256, WebError> {
    let mut m =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|e| WebError::Internal(format!("hmac key: {e}")))?;
    m.update(message.as_bytes());
    Ok(m)
}

fn tag(secret: &str, message: &str) -> Result<String, WebError> {
    Ok(hex(&mac(secret, message)?.finalize().into_bytes()))
}

fn verify(secret: &str, message: &str, given: &str) -> bool {
    unhex(given).is_some_and(|bytes| mac(secret, message).is_ok_and(|m| m.verify_slice(&bytes).is_ok()))
}

fn day(now: f64) -> u64 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let d = (now / DAY).floor().max(0.0) as u64;
    d
}

fn message(ident: &Identity, day: u64) -> String {
    match &ident.session_hash {
        Some(h) => format!("s:{h}"),
        None => format!("p:{}:{day}", ident.user),
    }
}

/// The token to put in pages (`<meta name="csrf-token">`) for `ident`.
pub async fn csrf_token(state: &AppState, ident: &Identity) -> Result<String, WebError> {
    let secret = secret(state).await?;
    let d = day(state.engine().env().now());
    tag(&secret, &message(ident, d))
}

/// A new pre-session: the `Set-Cookie` value and the token for the form.
pub async fn pre_cookie(state: &AppState, https: bool) -> Result<(HeaderValue, String), WebError> {
    let value = random_token(18)?;
    let token = pre_token(state, &value).await?;
    let secure = if https { "; Secure" } else { "" };
    let cookie = HeaderValue::from_str(&format!(
        "{PRE_COOKIE}={value}; HttpOnly; Max-Age={PRE_MAX_AGE}; Path=/; SameSite=Strict{secure}"
    ))
    .map_err(|e| WebError::Internal(format!("cookie: {e}")))?;
    Ok((cookie, token))
}

/// Who a pending OIDC setup belongs to: the hash of the `asnb_pre` cookie of the browser that posted the setup form.
pub(crate) fn pre_owner(headers: &axum::http::HeaderMap) -> Option<String> {
    cookie_value(headers, PRE_COOKIE).map(|v| super::token_hash(&v))
}

/// The form token for the pre-session cookie value `value`.
pub async fn pre_token(state: &AppState, value: &str) -> Result<String, WebError> {
    tag(&secret(state).await?, &format!("pre:{value}"))
}

fn forbidden(message: &str) -> WebError {
    WebError::status(StatusCode::FORBIDDEN, message)
}

/// `host[:port]` of an `Origin` or `public_url` value, lower case and without the default port of its scheme; `None`
/// without a scheme or host. The scheme is returned with it.
fn netloc(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let loc = rest.split(['/', '?', '#']).next().unwrap_or("");
    if loc.is_empty() || loc.contains('@') {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    Some((strip_default_port(&loc.to_ascii_lowercase(), &scheme), scheme))
}

fn strip_default_port(loc: &str, scheme: &str) -> String {
    let port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return loc.to_owned(),
    };
    loc.strip_suffix(port).unwrap_or(loc).to_owned()
}

/// The Origin/Host check and the token check of an unsafe request (POST, PUT, PATCH, DELETE). The token comes from
/// the `X-CSRF-Token` header, or from `form_token` (the `_csrf` field of a form).
pub async fn check_unsafe(
    state: &AppState,
    parts: &Parts,
    subject: Subject<'_>,
    form_token: Option<&str>,
) -> Result<(), WebError> {
    check_origin(state, parts).await?;
    let given = parts
        .headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .or(form_token)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| forbidden("Missing CSRF token"))?;
    let secret = secret(state).await?;
    let ok = match subject {
        Subject::Identity(ident) => {
            let today = day(state.engine().env().now());
            let mut ok = verify(&secret, &message(ident, today), given);
            if !ok && ident.session_hash.is_none() && ident.mode == AuthMode::Proxy {
                ok = today > 0 && verify(&secret, &message(ident, today - 1), given);
            }
            ok
        }
        Subject::Pre => {
            cookie_value(&parts.headers, PRE_COOKIE).is_some_and(|v| verify(&secret, &format!("pre:{v}"), given))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(forbidden("Invalid CSRF token"))
    }
}

async fn check_origin(state: &AppState, parts: &Parts) -> Result<(), WebError> {
    let public = state.db().read(|c| settings::get_strict(c, &keys::PUBLIC_URL)).await?;
    if origin_matches(state, parts, public.as_deref().filter(|u| !u.is_empty())).await {
        Ok(())
    } else {
        Err(forbidden("Origin mismatch"))
    }
}

/// Whether the request's `Origin` passes when `public_url` is the stored public URL (`None`: the Host rules apply).
/// A request without an `Origin` passes.
pub(crate) async fn origin_matches(state: &AppState, parts: &Parts, public_url: Option<&str>) -> bool {
    let Some(origin) = parts.headers.get(axum::http::header::ORIGIN) else {
        return true;
    };
    let origin = origin.to_str().unwrap_or("");
    if origin.is_empty() {
        return true;
    }
    let Some((origin, scheme)) = netloc(origin) else {
        return false;
    };
    let expected = if let Some(url) = public_url {
        netloc(url).map(|(loc, _)| loc)
    } else {
        let peer = net::peer(state, peer_addr(parts)).await;
        net::forwarded_host(&peer, &parts.headers)
            .or_else(|| {
                parts
                    .headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|h| h.split(',').next().unwrap_or("").trim().to_owned())
            })
            .map(|h| strip_default_port(&h.to_ascii_lowercase(), &scheme))
    };
    expected.is_some_and(|e| e == origin)
}
