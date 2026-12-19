//! Local sign-in: login, logout and the password change (H-3.7).

use askama::Template;
use asnb_net::clean;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{audit, sessions};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use super::setup::valid_username;
use super::{audit_row, request_ip};
use crate::auth::{
    self, COOKIE, Identity, MAX_PASSWORD, MIN_PASSWORD, Subject, cookie_value, hash_password, token_hash,
    verify_password,
};
use crate::shell::{NavItem, Page};
use crate::{AppState, WebError, net};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login_page).post(login_post))
        .route("/logout", post(logout))
        .route("/account/password", get(account_page).post(account_post))
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    local: bool,
    oidc: bool,
    csrf: &'a str,
}

/// The page after an OIDC sign-out. The CSP's `form-action 'self'` also covers the redirect that follows a form
/// post, so the browser is sent on by a link and a meta refresh instead.
#[derive(Template)]
#[template(path = "logout_redirect.html")]
struct LogoutRedirect<'a> {
    url: &'a str,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountBody<'a> {
    csrf: &'a str,
}

#[derive(Deserialize)]
struct LoginForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
struct PasswordForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
}

fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

async fn login_page(State(state): State<AppState>, parts: Parts) -> Result<Response, WebError> {
    let mode = state.db().read(|c| settings::get_strict(c, &keys::AUTH_MODE)).await?;
    let Some(mode) = mode else {
        return Ok(Redirect::to("/setup").into_response());
    };
    let fallback = state
        .db()
        .read(|c| settings::get_strict(c, &keys::OIDC_LOCAL_FALLBACK))
        .await?;
    let oidc = mode == AuthMode::Oidc;
    if !(mode == AuthMode::Local || (oidc && fallback)) {
        let html = render(&LoginPage {
            local: false,
            oidc,
            csrf: "",
        })?;
        return Ok(Html(html).into_response());
    }
    let (cookie, csrf) = auth::pre_cookie(&state, net::is_https(&parts.headers)).await?;
    let html = render(&LoginPage {
        local: true,
        oidc,
        csrf: &csrf,
    })?;
    Ok(([(header::SET_COOKIE, cookie)], Html(html)).into_response())
}

fn too_many() -> WebError {
    WebError::status(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many concurrent sign-in attempts, please try again",
    )
}

async fn login_post(
    State(state): State<AppState>,
    parts: Parts,
    Form(f): Form<LoginForm>,
) -> Result<Response, WebError> {
    auth::check_unsafe(&state, &parts, Subject::Pre, Some(&f.csrf)).await?;
    let (mode, local_user, stored, fallback) = state
        .db()
        .read(|c| {
            Ok((
                settings::get_strict(c, &keys::AUTH_MODE)?,
                settings::get_strict(c, &keys::LOCAL_USER)?,
                settings::get_strict(c, &keys::LOCAL_PASSWORD_HASH)?,
                settings::get_strict(c, &keys::OIDC_LOCAL_FALLBACK)?,
            ))
        })
        .await?;
    if !(mode == Some(AuthMode::Local) || (mode == Some(AuthMode::Oidc) && fallback)) {
        return Err(WebError::status(
            StatusCode::BAD_REQUEST,
            "Local sign-in is not enabled",
        ));
    }
    if f.username.chars().count() > 64 || f.password.chars().count() > MAX_PASSWORD {
        return Err(WebError::status(StatusCode::UNPROCESSABLE_ENTITY, "Input too long"));
    }
    // The slot comes first: a flood that holds the slots cannot use up the admin's attempts.
    let slot = state.auth().slots.try_take().ok_or_else(too_many)?;
    let ip = request_ip(&state, &parts).await;
    let now = state.engine().env().now();
    let keys_used = match state.auth().throttle.attempt(&ip, now) {
        Ok(k) => k,
        Err(locked) => {
            if locked.audit {
                audit_row(&state, "-", "login.locked", serde_json::json!({"ip": clean(&ip, 200)})).await?;
            }
            return Err(WebError::status(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed attempts, please try again later",
            ));
        }
    };
    let password = f.password.clone();
    let password_ok = tokio::task::spawn_blocking(move || {
        let ok = verify_password(&password, stored.as_deref());
        drop(slot);
        ok
    })
    .await
    .map_err(|e| WebError::Internal(format!("hashing task: {e}")))?;
    let user_ok = auth::constant_eq(f.username.as_bytes(), local_user.as_bytes());
    if !(password_ok && user_ok) {
        // A password typed into the user name field must not reach the log: only a plausible user name is kept.
        let shown = if valid_username(&f.username) {
            f.username.as_str()
        } else {
            "(invalid)"
        };
        let detail = serde_json::json!({"ip": clean(&ip, 200), "user": shown});
        audit_row(&state, "-", "login.failed", detail).await?;
        return Err(WebError::status(StatusCode::UNAUTHORIZED, "Wrong username or password"));
    }
    state.auth().throttle.forgive(&keys_used);
    let old = cookie_value(&parts.headers, COOKIE);
    // Under OIDC the session is marked: it is a local sign-in, not a provider user of the same name.
    let session_user = if mode == Some(AuthMode::Oidc) {
        format!("{}{local_user}", auth::LOCAL_PREFIX)
    } else {
        local_user.clone()
    };
    let cookie = auth::sign_in_audited(
        &state,
        &session_user,
        AuthMode::Local,
        old.as_deref(),
        net::is_https(&parts.headers),
        Some(("login", serde_json::json!({"ip": clean(&ip, 200)}))),
    )
    .await?;
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response())
}

/// The form token check for logout: the session's own token. Without a live session nothing is deleted.
async fn logout(State(state): State<AppState>, parts: Parts, Form(f): Form<CsrfOnly>) -> Result<Response, WebError> {
    let https = net::is_https(&parts.headers);
    let clear = auth::sign_out_cookie(https);
    let Some(token) = cookie_value(&parts.headers, COOKIE) else {
        return Ok(([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response());
    };
    let hash = token_hash(&token);
    let now = state.engine().env().now();
    let h = hash.clone();
    let (user, mode) = state
        .db()
        .read(move |c| {
            Ok((
                sessions::user_for(c, &h, now)?,
                settings::get_strict(c, &keys::AUTH_MODE)?,
            ))
        })
        .await?;
    let mut leave = None;
    if let Some(user) = user {
        let local = user.starts_with(auth::LOCAL_PREFIX);
        let ident = Identity {
            user: user.clone(),
            mode: if local {
                AuthMode::Local
            } else {
                mode.unwrap_or(AuthMode::Local)
            },
            session_hash: Some(hash.clone()),
        };
        auth::check_unsafe(&state, &parts, Subject::Identity(&ident), Some(&f.csrf)).await?;
        if ident.mode == AuthMode::Oidc {
            leave = crate::oidc::end_session_url(&state, &hash).await.unwrap_or(None);
        }
        state
            .db()
            .write(move |tx| {
                sessions::delete(tx, &hash)?;
                audit::record(tx, now, &user, "logout", None).map(|_| ())
            })
            .await?;
    }
    match leave.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
        Some(url) => {
            let html = render(&LogoutRedirect { url: &url })?;
            Ok((
                [
                    (header::SET_COOKIE, clear),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                Html(html),
            )
                .into_response())
        }
        None => Ok(([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response()),
    }
}

#[derive(Deserialize)]
struct CsrfOnly {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

async fn account_page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    require_local(&ident)?;
    let csrf = auth::csrf_token(&state, &ident).await?;
    let body = render(&AccountBody { csrf: &csrf })?;
    let page = Page {
        title: "Change password".to_owned(),
        nav: NavItem::Settings,
        body,
        csrf,
        user: ident.user.clone(),
        sign_out: ident.session_hash.is_some(),
        version: state.cfg().version,
        demo: state.cfg().demo,
    };
    Ok(page.render_html()?.into_response())
}

fn require_local(ident: &Identity) -> Result<(), WebError> {
    if ident.mode == AuthMode::Local {
        Ok(())
    } else {
        Err(WebError::status(
            StatusCode::BAD_REQUEST,
            "Local sign-in is not enabled",
        ))
    }
}

async fn account_post(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<PasswordForm>,
) -> Result<Response, WebError> {
    auth::check_unsafe(&state, &parts, Subject::Identity(&ident), Some(&f.csrf)).await?;
    require_local(&ident)?;
    let new_len = f.new.chars().count();
    if !(MIN_PASSWORD..=MAX_PASSWORD).contains(&new_len) || f.current.chars().count() > MAX_PASSWORD {
        return Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Password: at least 12 characters",
        ));
    }
    let slot = state.auth().slots.try_take().ok_or_else(too_many)?;
    let now = state.engine().env().now();
    let bucket = format!("account:{}", ident.user);
    if state.auth().throttle.attempt(&bucket, now).is_err() {
        return Err(WebError::status(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed attempts, please try again later",
        ));
    }
    let stored = state
        .db()
        .read(|c| settings::get_strict(c, &keys::LOCAL_PASSWORD_HASH))
        .await?;
    let (current, new) = (f.current.clone(), f.new.clone());
    // Both hashes run inside the one slot.
    let hashed = tokio::task::spawn_blocking(move || {
        let out = if verify_password(&current, stored.as_deref()) {
            Some(hash_password(&new))
        } else {
            None
        };
        drop(slot);
        out
    })
    .await
    .map_err(|e| WebError::Internal(format!("hashing task: {e}")))?;
    let Some(new_hash) = hashed else {
        return Err(WebError::status(StatusCode::BAD_REQUEST, "Current password is wrong"));
    };
    let new_hash = new_hash?;
    state.auth().throttle.forgive(&[bucket]);
    let user = ident.user.clone();
    state
        .db()
        .write(move |tx| {
            settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(new_hash))?;
            sessions::delete_all(tx)?;
            audit::record(tx, now, &user, "account.password", None).map(|_| ())
        })
        .await?;
    let clear: HeaderValue = auth::sign_out_cookie(net::is_https(&parts.headers));
    Ok(([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response())
}
