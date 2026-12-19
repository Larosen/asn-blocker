//! The Settings page: one tab per concern. Each tab module registers its own routes.

use askama::Template;
use axum::Router;
use axum::http::{HeaderName, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde_json::{Value, json};

use crate::auth::Identity;
use crate::shell::{NavItem, render_page};
use crate::util::toast_header;
use crate::{AppState, WebError};

mod access;
mod crowdsec;
mod data;
mod notifications;
mod schedule;

pub(crate) use access::{finish_oidc_switch, switch_owner};
pub(crate) use notifications::mask as mask_secret_url;

pub(super) const HX_TRIGGER: HeaderName = HeaderName::from_static("hx-trigger");

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .merge(schedule::routes())
        .merge(crowdsec::routes())
        .merge(access::routes())
        .merge(notifications::routes())
        .merge(data::routes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Schedule,
    Crowdsec,
    Access,
    Notifications,
    Data,
}

impl Tab {
    const ALL: [Tab; 5] = [Tab::Schedule, Tab::Crowdsec, Tab::Access, Tab::Notifications, Tab::Data];

    fn href(self) -> &'static str {
        match self {
            Tab::Schedule => "/settings",
            Tab::Crowdsec => "/settings/crowdsec",
            Tab::Access => "/settings/access",
            Tab::Notifications => "/settings/notifications",
            Tab::Data => "/settings/data",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Schedule => "Schedule & safety",
            Tab::Crowdsec => "CrowdSec",
            Tab::Access => "Sign-in & access",
            Tab::Notifications => "Notifications",
            Tab::Data => "Data",
        }
    }
}

struct TabLink {
    href: &'static str,
    label: &'static str,
    current: bool,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct Shell {
    tabs: Vec<TabLink>,
    content: String,
}

pub(super) fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

/// The Settings page with `content` (a rendered tab) under the tab bar.
pub(super) async fn tab_page(
    state: &AppState,
    ident: &Identity,
    tab: Tab,
    content: String,
) -> Result<Response, WebError> {
    let tabs = Tab::ALL
        .iter()
        .map(|t| TabLink {
            href: t.href(),
            label: t.label(),
            current: *t == tab,
        })
        .collect();
    let body = render(&Shell { tabs, content })?;
    render_page(state, ident, "Settings", NavItem::Settings, body).await
}

/// A refusal that the page shows as an error toast.
pub(super) fn refuse(status: StatusCode, text: &str) -> Response {
    (
        status,
        [(HX_TRIGGER, toast_header(&json!({"text": text, "kind": "error"})))],
        text.to_owned(),
    )
        .into_response()
}

/// A fragment with a toast.
pub(super) fn with_toast(html: String, toast: Value) -> Response {
    let mut r = Html(html).into_response();
    r.headers_mut().insert(HX_TRIGGER, toast_header(&toast));
    r
}

pub(super) fn unprocessable(text: &str) -> Response {
    refuse(StatusCode::UNPROCESSABLE_ENTITY, text)
}

/// `n` and the noun in the singular or plural: `1 decision`, `2 decisions`.
pub(super) fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
