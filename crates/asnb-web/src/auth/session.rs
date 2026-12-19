//! Session cookies. The stored hash is `sha256(token)` in hex, as 0.7.15 wrote it, so old sessions stay valid.

use asnb_store::sessions;
use asnb_store::settings::AuthMode;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use sha2::{Digest, Sha256};

use crate::util::{hex, random_token};
use crate::{AppState, WebError};

pub const COOKIE: &str = "asnb_session";
/// The session user of a local sign-in while OIDC is the mode (`oidc_local_fallback`). An OIDC user name never
/// starts with it.
pub const LOCAL_PREFIX: &str = "local:";
/// Twelve hours.
pub const SESSION_TTL: f64 = 43_200.0;

pub fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

/// The value of cookie `name`, if the request has it.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

pub(crate) fn session_cookie(value: &str, max_age: u64, https: bool) -> Result<HeaderValue, WebError> {
    let secure = if https { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; HttpOnly; Max-Age={max_age}; Path=/; SameSite=Strict{secure}"
    ))
    .map_err(|e| WebError::Internal(format!("cookie: {e}")))
}

/// Starts a session for `user` and returns the `Set-Cookie` value. The session the request came with (`old_cookie`,
/// the raw cookie token) is deleted in the same transaction.
pub async fn sign_in(
    state: &AppState,
    user: &str,
    mode: AuthMode,
    old_cookie: Option<&str>,
    https: bool,
) -> Result<HeaderValue, WebError> {
    sign_in_audited(state, user, mode, old_cookie, https, None).await
}

/// [`sign_in`] that also writes one audit row (`action`, detail) in the same transaction.
pub async fn sign_in_audited(
    state: &AppState,
    user: &str,
    mode: AuthMode,
    old_cookie: Option<&str>,
    https: bool,
    audit: Option<(&'static str, serde_json::Value)>,
) -> Result<HeaderValue, WebError> {
    if mode == AuthMode::Proxy {
        return Err(WebError::status(
            StatusCode::BAD_REQUEST,
            "Sessions are not used with proxy sign-in",
        ));
    }
    let token = random_token(32)?;
    let hash = token_hash(&token);
    let old = old_cookie.map(token_hash);
    let user = user.to_owned();
    let now = state.engine().env().now();
    state
        .db()
        .write(move |tx| {
            if let Some(old) = old {
                sessions::delete(tx, &old)?;
            }
            sessions::create(tx, &hash, &user, now, SESSION_TTL)?;
            if let Some((action, detail)) = audit {
                asnb_store::audit::record(tx, now, &user, action, Some(&detail))?;
            }
            Ok(())
        })
        .await?;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    session_cookie(&token, SESSION_TTL as u64, https)
}

/// The cookie that ends the browser's session: the same attributes with `Max-Age=0`.
pub fn sign_out_cookie(https: bool) -> HeaderValue {
    session_cookie("", 0, https).unwrap_or_else(|_| HeaderValue::from_static("asnb_session=; Max-Age=0; Path=/"))
}
