//! The layout around every page.

use askama::Template;
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};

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
