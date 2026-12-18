//! The Data tab: export and import, the routing table, the applied ranges and the cleanup of CrowdSec decisions.

use askama::Template;
use asnb_engine::maintenance::CleanupError;
use asnb_engine::routing::RefreshError;
use asnb_net::clean;
use asnb_store::audit;
use asnb_store::runs;
use asnb_store::settings::{self, keys};
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;

use super::{Tab, count, refuse, render, tab_page, unprocessable, with_toast};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::util::span_text;
use crate::{AppState, WebError};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/data", get(page))
        .route("/settings/data/routing", get(routing_status).post(routing_refresh))
        .route("/settings/data/cleanup", get(cleanup_form).post(cleanup))
        .route("/settings/data/cleanup/confirm", get(cleanup_confirm))
}

struct Routing {
    loaded: bool,
    prefixes: String,
    age: String,
    error: Option<String>,
    loading: bool,
}

#[derive(Template)]
#[template(path = "settings_routing.html")]
struct RoutingView {
    r: Routing,
}

#[derive(Template)]
#[template(path = "settings_cleanup.html")]
struct CleanupView {
    reason: String,
    /// The confirmation is open for `reason`.
    confirm: bool,
}

#[derive(Template)]
#[template(path = "settings_data.html")]
struct Data {
    routing: String,
    cleanup: String,
    ban: String,
    captcha: String,
    crowdsec: bool,
}

/// `1234567` as `1,234,567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

async fn routing_view(state: &AppState) -> Result<String, WebError> {
    let now = state.engine().env().now();
    let (updated, count, error) = state
        .db()
        .read(|c| {
            Ok((
                settings::get(c, &keys::ROUTES_UPDATED)?,
                settings::get(c, &keys::ROUTES_COUNT)?,
                settings::get(c, &keys::ROUTES_ERROR)?,
            ))
        })
        .await?;
    render(&RoutingView {
        r: Routing {
            loaded: updated.is_some(),
            prefixes: grouped(u64::try_from(count).unwrap_or(0)),
            age: updated.map(|t| span_text(now - t)).unwrap_or_default(),
            error: error.map(|e| clean(&e, 300)),
            loading: state.engine().routing_busy(),
        },
    })
}

fn cleanup_view(reason: &str, confirm: bool) -> Result<String, WebError> {
    render(&CleanupView {
        reason: clean(reason, 200),
        confirm,
    })
}

async fn page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let (counts, crowdsec) = state
        .db()
        .read(|c| {
            Ok((
                runs::applied_counts(c)?,
                settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
            ))
        })
        .await?;
    let html = render(&Data {
        routing: routing_view(&state).await?,
        cleanup: cleanup_view("", false)?,
        ban: count(counts.0, "range", "ranges"),
        captcha: count(counts.1, "range", "ranges"),
        crowdsec,
    })?;
    tab_page(&state, &ident, Tab::Data, html).await
}

async fn routing_status(State(state): State<AppState>, _ident: Identity) -> Result<Response, WebError> {
    Ok(Html(routing_view(&state).await?).into_response())
}

async fn routing_refresh(State(state): State<AppState>, ident: Identity, parts: Parts) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    match state.engine().start_routing_refresh(Some(&ident.user)).await {
        Ok(()) => Ok(with_toast(
            routing_view(&state).await?,
            json!({"text": "Loading the routing table. This takes about a minute."}),
        )),
        Err(RefreshError::Running) => Ok(refuse(
            StatusCode::CONFLICT,
            "The routing table is being loaded right now",
        )),
        Err(RefreshError::TooSoon) => Ok(refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "Tried a moment ago. Wait a few minutes.",
        )),
        Err(RefreshError::Failed(text)) => Ok(refuse(StatusCode::BAD_GATEWAY, &clean(&text, 300))),
        Err(RefreshError::Store(e)) => Err(e.into()),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Reason {
    reason: String,
}

fn check_reason(text: &str) -> Result<String, &'static str> {
    let reason = text.trim();
    if !(3..=200).contains(&reason.chars().count()) {
        return Err("The reason must have 3 to 200 characters");
    }
    Ok(reason.to_owned())
}

async fn cleanup_form(_ident: Identity) -> Result<Response, WebError> {
    Ok(Html(cleanup_view("", false)?).into_response())
}

async fn cleanup_confirm(_ident: Identity, Query(q): Query<Reason>) -> Result<Response, WebError> {
    let reason = match check_reason(&q.reason) {
        Ok(r) => r,
        Err(text) => return Ok(unprocessable(text)),
    };
    let own = asnb_engine::maintenance::OWN_REASONS
        .iter()
        .any(|r| *r == reason.to_lowercase());
    if own {
        return Ok(unprocessable(&CleanupError::Own.to_string()));
    }
    Ok(Html(cleanup_view(&reason, true)?).into_response())
}

async fn cleanup(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Reason>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let reason = match check_reason(&f.reason) {
        Ok(r) => r,
        Err(text) => return Ok(unprocessable(text)),
    };
    let deleted = match state.engine().delete_foreign_decisions(&reason).await {
        Ok(n) => n,
        Err(CleanupError::NotSetUp) => return Ok(refuse(StatusCode::CONFLICT, &CleanupError::NotSetUp.to_string())),
        Err(CleanupError::Own) => return Ok(unprocessable(&CleanupError::Own.to_string())),
        Err(CleanupError::Failed(text)) => return Ok(refuse(StatusCode::BAD_GATEWAY, &clean(&text, 300))),
        Err(CleanupError::Store(e)) => return Err(e.into()),
    };
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let detail = json!({"reason": clean(&reason, 200), "deleted": deleted});
    state
        .db()
        .write(move |tx| audit::record(tx, now, &user, "crowdsec.cleanup", Some(&detail)).map(|_| ()))
        .await?;
    Ok(with_toast(
        cleanup_view("", false)?,
        json!({"text": format!("{} removed", count(deleted, "decision", "decisions"))}),
    ))
}
