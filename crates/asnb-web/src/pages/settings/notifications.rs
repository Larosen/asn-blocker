//! The Notifications tab: where run failures and watched-IP hits are sent, and a test before saving.

use askama::Template;
use asnb_engine::notify::NotifyConfig;
use asnb_net::clean;
use asnb_store::audit;
use asnb_store::settings::{self, NotifyFormat, keys};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{Tab, refuse, render, tab_page, unprocessable, with_toast};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::util::hex;
use crate::{AppState, WebError};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/notifications", get(page))
        .route("/settings/notifications/test", post(test))
        .route("/settings/notifications/save", post(save))
}

#[derive(Template)]
#[template(path = "settings_notifications.html")]
struct View {
    active: bool,
    url: String,
    format: &'static str,
    token_set: bool,
}

fn format_name(f: NotifyFormat) -> &'static str {
    match f {
        NotifyFormat::Ntfy => "ntfy",
        NotifyFormat::Gotify => "gotify",
        NotifyFormat::Webhook => "webhook",
    }
}

fn parse_format(s: &str) -> Option<NotifyFormat> {
    match s {
        "ntfy" => Some(NotifyFormat::Ntfy),
        "gotify" => Some(NotifyFormat::Gotify),
        "webhook" => Some(NotifyFormat::Webhook),
        _ => None,
    }
}

/// `scheme://host[:port]/***`: the part of a URL that is safe to show. The path and query can hold a secret.
pub(crate) fn mask(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?;
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            Some(format!("{}://{host}{port}/***", u.scheme()))
        })
        .unwrap_or_else(|| "***".to_owned())
}

/// Scheme, host and port: what must stay the same for a stored token to be sent to a new URL.
fn origin(url: &str) -> Option<(String, String, Option<u16>)> {
    let u = url::Url::parse(url).ok()?;
    Some((
        u.scheme().to_owned(),
        u.host_str()?.to_owned(),
        u.port_or_known_default(),
    ))
}

async fn fragment(state: &AppState) -> Result<String, WebError> {
    let view = state
        .db()
        .read(|c| {
            let url = settings::get(c, &keys::NOTIFY_URL)?;
            Ok(View {
                active: !url.is_empty(),
                url: if url.is_empty() { String::new() } else { mask(&url) },
                format: format_name(settings::get(c, &keys::NOTIFY_FORMAT)?),
                token_set: !settings::get(c, &keys::NOTIFY_TOKEN)?.is_empty(),
            })
        })
        .await?;
    render(&view)
}

async fn page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let html = fragment(&state).await?;
    tab_page(&state, &ident, Tab::Notifications, html).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    notify_url: String,
    notify_format: String,
    notify_token: String,
    remove_token: String,
}

/// The values a test or a save uses: the form, with the stored URL and token where the form leaves them out.
struct Effective {
    url: String,
    format: NotifyFormat,
    token: String,
    base: String,
}

impl Effective {
    fn fingerprint(&self) -> String {
        let text = format!(
            "{}\n{}\n{}\n{}",
            self.url,
            format_name(self.format),
            self.token,
            self.base
        );
        hex(&Sha256::digest(text.as_bytes()))
    }
}

async fn effective(state: &AppState, f: &Fields) -> Result<Result<Effective, String>, WebError> {
    let (stored_url, stored_token, base) = state
        .db()
        .read(|c| {
            Ok((
                settings::get(c, &keys::NOTIFY_URL)?,
                settings::get(c, &keys::NOTIFY_TOKEN)?,
                settings::get(c, &keys::PUBLIC_URL)?.unwrap_or_default(),
            ))
        })
        .await?;
    let Some(format) = parse_format(&f.notify_format) else {
        return Ok(Err("Choose a format".to_owned()));
    };
    let submitted = f.notify_url.trim();
    let url = if !stored_url.is_empty() && submitted == mask(&stored_url) {
        stored_url.clone()
    } else {
        submitted.to_owned()
    };
    if !url.is_empty() {
        let ok = url.chars().count() <= 500
            && !url.contains(char::is_whitespace)
            && url::Url::parse(&url).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        if !ok {
            return Ok(Err(
                "URL: use an http:// or https:// address, up to 500 characters".to_owned()
            ));
        }
    }
    let token = if f.remove_token == "on" || url.is_empty() {
        String::new()
    } else if !f.notify_token.is_empty() {
        if f.notify_token.chars().count() > 256 || !f.notify_token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Ok(Err(
                "Access token: printable characters without spaces, up to 256".to_owned()
            ));
        }
        f.notify_token.clone()
    } else if !stored_url.is_empty() && origin(&stored_url) == origin(&url) {
        stored_token
    } else {
        String::new()
    };
    Ok(Ok(Effective {
        url,
        format,
        token,
        base,
    }))
}

async fn test(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let now = state.engine().env().now();
    if !state.notify_gate().allow_test(now) {
        return Ok(refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many test notifications. Wait a minute.",
        ));
    }
    let e = match effective(&state, &f).await? {
        Ok(e) => e,
        Err(text) => return Ok(unprocessable(&text)),
    };
    if e.url.is_empty() {
        return Ok(unprocessable("Enter a notification URL first"));
    }
    let cfg = NotifyConfig {
        url: e.url.clone(),
        format: e.format,
        token: e.token.clone(),
        public_url: Some(e.base.clone()).filter(|b| !b.is_empty()),
    };
    match state.engine().send_test_notification(&cfg).await {
        Ok(()) => {
            state.notify_gate().remember(e.fingerprint(), now);
            let status = "<span class=\"tag ok\">Test delivered</span> You can save these settings now.";
            Ok(with_toast(
                status.to_owned(),
                json!({"text": "Test notification delivered"}),
            ))
        }
        Err(text) => {
            let text = clean(&text, 300);
            Ok(refuse(StatusCode::BAD_GATEWAY, &format!("Test failed: {text}")))
        }
    }
}

async fn save(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let e = match effective(&state, &f).await? {
        Ok(e) => e,
        Err(text) => return Ok(unprocessable(&text)),
    };
    let now = state.engine().env().now();
    if !e.url.is_empty() && !state.notify_gate().fresh(&e.fingerprint(), now) {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "Send a successful test notification with these settings first. Nothing was saved.",
        ));
    }
    let user = ident.user.clone();
    let detail = json!({
        "url": if e.url.is_empty() { String::new() } else { mask(&e.url) },
        "format": format_name(e.format),
        "token_set": !e.token.is_empty(),
    });
    state
        .db()
        .write(move |tx| {
            settings::put(tx, &keys::NOTIFY_URL, &e.url)?;
            settings::put(tx, &keys::NOTIFY_FORMAT, &e.format)?;
            settings::put(tx, &keys::NOTIFY_TOKEN, &e.token)?;
            audit::record(tx, now, &user, "notify.put", Some(&detail))?;
            Ok(())
        })
        .await?;
    let html = fragment(&state).await?;
    Ok(with_toast(html, json!({"text": "Saved"})).into_response())
}
