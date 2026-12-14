//! The layout around every page, and the routes of the pages. Phase 5 replaces the stub bodies.

use askama::Template;
use asnb_store::settings::{self, keys};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;

use crate::{AppState, WebError};

/// The nav entry that is highlighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavItem {
    Overview,
    Networks,
    Allow,
    Attackers,
    Watched,
    Runs,
    Log,
    Settings,
}

/// One page inside the layout. `body` is HTML that was rendered by a template (already escaped).
#[derive(Template)]
#[template(path = "layout.html")]
pub struct Page {
    pub title: String,
    pub nav: NavItem,
    pub body: String,
    pub csrf: String,
    pub version: &'static str,
    pub demo: bool,
}

impl Page {
    fn cur(&self, item: NavItem) -> &'static str {
        if self.nav == item { " aria-current=\"page\"" } else { "" }
    }

    pub fn render_html(&self) -> Result<Html<String>, WebError> {
        self.render()
            .map(Html)
            .map_err(|e| WebError::Internal(format!("template: {e}")))
    }
}

#[derive(Template)]
#[template(path = "page_stub.html")]
struct Stub<'a> {
    name: &'a str,
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(|s| page(s, "Overview", NavItem::Overview)))
        .route("/rules/networks", get(|s| page(s, "Networks", NavItem::Networks)))
        .route("/rules/allow", get(|s| page(s, "Allow & protect", NavItem::Allow)))
        .route("/rules/allow/vpn", get(|s| page(s, "VPN providers", NavItem::Allow)))
        .route("/attackers", get(|s| page(s, "Attackers", NavItem::Attackers)))
        .route("/watched", get(|s| page(s, "Watched IPs", NavItem::Watched)))
        .route("/runs", get(|s| page(s, "Runs", NavItem::Runs)))
        .route("/runs/{id}", get(|s, _: Path<String>| page(s, "Run", NavItem::Runs)))
        .route("/log", get(|s| page(s, "Log", NavItem::Log)))
        .route("/settings", get(|s| page(s, "Settings", NavItem::Settings)))
        .route(
            "/settings/{tab}",
            get(|s, _: Path<String>| page(s, "Settings", NavItem::Settings)),
        )
}

/// Renders a stub page; before setup everything goes to `/setup`.
async fn page(State(state): State<AppState>, title: &'static str, nav: NavItem) -> Result<Response, WebError> {
    let mode = state.db().read(|c| settings::get_strict(c, &keys::AUTH_MODE)).await?;
    if mode.is_none() {
        return Ok(Redirect::to("/setup").into_response());
    }
    let body = Stub { name: title }
        .render()
        .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    let page = Page {
        title: title.to_owned(),
        nav,
        body,
        csrf: String::new(),
        version: state.cfg().version,
        demo: state.cfg().demo,
    };
    let mut r = page.render_html()?.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}
