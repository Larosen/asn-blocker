//! The layout around every page, and the routes of the pages that are still stubs.

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;

use crate::auth::Identity;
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
    pub user: String,
    pub sign_out: bool,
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
        .route(
            "/rules/allow",
            get(|s, i| page(s, i, "Allow & protect", NavItem::Allow)),
        )
        .route(
            "/rules/allow/vpn",
            get(|s, i| page(s, i, "VPN providers", NavItem::Allow)),
        )
        .route("/attackers", get(|s, i| page(s, i, "Attackers", NavItem::Attackers)))
        .route("/watched", get(|s, i| page(s, i, "Watched IPs", NavItem::Watched)))
        .route("/runs", get(|s, i| page(s, i, "Runs", NavItem::Runs)))
        .route(
            "/runs/{id}",
            get(|s, i, _: Path<String>| page(s, i, "Run", NavItem::Runs)),
        )
        .route("/log", get(|s, i| page(s, i, "Log", NavItem::Log)))
        .route("/settings", get(|s, i| page(s, i, "Settings", NavItem::Settings)))
        .route(
            "/settings/{tab}",
            get(|s, i, _: Path<String>| page(s, i, "Settings", NavItem::Settings)),
        )
}

/// Renders a stub page. The `Identity` extractor sends anonymous requests to setup, sign-in or "No access".
async fn page(
    State(state): State<AppState>,
    ident: Identity,
    title: &'static str,
    nav: NavItem,
) -> Result<Response, WebError> {
    let body = Stub { name: title }
        .render()
        .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    render_page(&state, &ident, title, nav, body).await
}

/// The one way a page is rendered: the layout around `body`, the CSRF token, `no-store`.
pub(crate) async fn render_page(
    state: &AppState,
    ident: &Identity,
    title: &str,
    nav: NavItem,
    body: String,
) -> Result<Response, WebError> {
    let page = Page {
        title: title.to_owned(),
        nav,
        body,
        csrf: crate::auth::csrf_token(state, ident).await?,
        user: ident.user.clone(),
        sign_out: ident.session_hash.is_some(),
        version: state.cfg().version,
        demo: state.cfg().demo,
    };
    let mut r = page.render_html()?.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}
