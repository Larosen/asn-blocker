//! `Identity`: who the request is from, resolved once per request from the mode in the database.

use std::net::{IpAddr, SocketAddr};

use asnb_net::clean;
use asnb_store::settings::{self, AuthMode, keys};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};

use super::session::{COOKIE, LOCAL_PREFIX, cookie_value, token_hash};
use crate::net;
use crate::{AppState, WebError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub mode: AuthMode,
    /// The hash of the session cookie (local and OIDC sign-in).
    pub session_hash: Option<String>,
}

/// Why a request has no identity.
enum Denied {
    Setup,
    Login,
    NoAccess,
}

/// The TCP peer. Without connection info (tests that call the router directly) it is the unspecified address, which
/// is never trusted.
pub(crate) fn peer_addr(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0.ip())
}

impl FromRequestParts<AppState> for Identity {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Identity, Response> {
        match resolve(state, parts).await {
            Ok(Ok(id)) => Ok(id),
            Ok(Err(denied)) => {
                let to = match denied {
                    Denied::Setup => "/setup",
                    Denied::Login => "/login",
                    Denied::NoAccess => "/no-access",
                };
                if parts.headers.get("hx-request").is_some_and(|v| v == "true") {
                    let mut r = (StatusCode::UNAUTHORIZED, "Sign-in required").into_response();
                    r.headers_mut().insert("hx-redirect", HeaderValue::from_static(to));
                    Err(r)
                } else {
                    Err(Redirect::to(to).into_response())
                }
            }
            Err(e) => Err(e.into_response()),
        }
    }
}

/// The identity of a request, or `None` when it has none.
pub(crate) async fn identity_of(state: &AppState, parts: &Parts) -> Result<Option<Identity>, WebError> {
    Ok(resolve(state, parts).await?.ok())
}

async fn resolve(state: &AppState, parts: &Parts) -> Result<Result<Identity, Denied>, WebError> {
    let (mode, header, fallback) = state
        .db()
        .read(|c| {
            Ok((
                settings::get_strict(c, &keys::AUTH_MODE)?,
                settings::get_strict(c, &keys::AUTH_USER_HEADER)?,
                settings::get_strict(c, &keys::OIDC_LOCAL_FALLBACK)?,
            ))
        })
        .await?;
    let Some(mode) = mode else {
        return Ok(Err(Denied::Setup));
    };
    match mode {
        AuthMode::Proxy => {
            let peer = net::peer(state, peer_addr(parts)).await;
            if !peer.trusted {
                return Ok(Err(Denied::NoAccess));
            }
            let mut lines = parts.headers.get_all(header.as_str()).iter();
            let user = match (lines.next(), lines.next()) {
                (Some(v), None) => String::from_utf8_lossy(v.as_bytes()).trim().to_owned(),
                _ => String::new(),
            };
            if user.is_empty() {
                return Ok(Err(Denied::NoAccess));
            }
            net::maybe_learn(state, peer.addr);
            Ok(Ok(Identity {
                user: clean(&user, 200),
                mode,
                session_hash: None,
            }))
        }
        AuthMode::Local | AuthMode::Oidc => {
            let Some(token) = cookie_value(&parts.headers, COOKIE) else {
                return Ok(Err(Denied::Login));
            };
            let hash = token_hash(&token);
            let now = state.engine().env().now();
            let h = hash.clone();
            let user = state
                .db()
                .read(move |c| asnb_store::sessions::user_for(c, &h, now))
                .await?;
            Ok(match user {
                // A local sign-in under OIDC counts only while the fallback is on.
                Some(user) if mode == AuthMode::Oidc && user.starts_with(LOCAL_PREFIX) => {
                    if fallback {
                        Ok(Identity {
                            user: user[LOCAL_PREFIX.len()..].to_owned(),
                            mode: AuthMode::Local,
                            session_hash: Some(hash),
                        })
                    } else {
                        Err(Denied::Login)
                    }
                }
                Some(user) => Ok(Identity {
                    user,
                    mode,
                    session_hash: Some(hash),
                }),
                None => Err(Denied::Login),
            })
        }
    }
}
