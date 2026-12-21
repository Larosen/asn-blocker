//! The layout around every page.

use askama::Template;
use asnb_store::policies::rules;
use asnb_store::runs::{self, RunStatus};
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::watch::{self, WatchStatus};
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
    Vpn,
    Attackers,
    Watched,
    Runs,
    Log,
    Settings,
}

/// The state shown next to the nav entries.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    rules: u64,
    recommended: usize,
    affected: usize,
    /// The last apply run did not succeed.
    run_problem: Option<&'static str>,
    crowdsec: bool,
}

impl Marks {
    /// Reads the state. The count of recommended networks is optional: without it the entry has no number.
    pub(crate) async fn load(state: &AppState) -> Result<Marks, WebError> {
        let now = state.engine().env().now();
        let recommended = state.engine().recommended_count().await.unwrap_or_else(|e| {
            tracing::warn!("nav: {e}");
            0
        });
        let marks = state
            .db()
            .read(move |c| {
                Ok(Marks {
                    rules: rules::count(c, now)?,
                    recommended,
                    affected: watch::list(c)?
                        .iter()
                        .filter(|w| matches!(w.last_status, Some(WatchStatus::Ban | WatchStatus::Captcha)))
                        .count(),
                    run_problem: runs::last_apply(c, false)?.and_then(|r| match r.status {
                        RunStatus::Failed => Some("failed"),
                        RunStatus::Blocked => Some("stopped"),
                        RunStatus::Running | RunStatus::Ok => None,
                    }),
                    crowdsec: settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
                })
            })
            .await?;
        Ok(marks)
    }

    fn networks(&self) -> String {
        let unit = if self.rules == 1 { "rule" } else { "rules" };
        mark("networks", "", self.rules, unit)
    }

    fn attackers(&self) -> String {
        mark("attackers", " warn", self.recommended as u64, "recommended")
    }

    fn watched(&self) -> String {
        mark("watched", " bad", self.affected as u64, "affected")
    }

    fn runs(&self) -> String {
        word("runs", " bad", self.run_problem)
    }

    fn settings(&self) -> String {
        word("settings", " warn", (!self.crowdsec).then_some("not connected"))
    }

    /// All marks as out-of-band swaps, for the live stream.
    pub(crate) fn oob(&self) -> String {
        [
            self.networks(),
            self.attackers(),
            self.watched(),
            self.runs(),
            self.settings(),
        ]
        .concat()
        .replace(" class=\"mark\"", " class=\"mark\" hx-swap-oob=\"true\"")
    }
}

/// A number with its unit for screen readers; empty at 0.
fn mark(id: &str, class: &str, n: u64, unit: &str) -> String {
    let inner = if n == 0 {
        String::new()
    } else {
        format!("<span class=\"count{class}\">{n}<span class=\"sr\"> {unit}</span></span>")
    };
    format!("<span id=\"nav-{id}\" class=\"mark\">{inner}</span>")
}

/// A fixed word; empty when there is nothing to say.
fn word(id: &str, class: &str, text: Option<&'static str>) -> String {
    let inner = text.map_or_else(String::new, |t| format!("<span class=\"count{class}\">{t}</span>"));
    format!("<span id=\"nav-{id}\" class=\"mark\">{inner}</span>")
}

/// One page inside the layout. `body` is HTML that was rendered by a template (already escaped).
#[derive(Template)]
#[template(path = "layout.html")]
struct Page {
    pub title: String,
    pub nav: NavItem,
    pub body: String,
    pub csrf: String,
    pub user: String,
    pub sign_out: bool,
    /// A local account: its password can be changed here.
    pub password: bool,
    pub version: &'static str,
    pub demo: bool,
    marks: Marks,
    /// The apply bar as it is now; the live stream keeps it current.
    bar: String,
}

impl Page {
    fn cur(&self, item: NavItem) -> &'static str {
        if self.nav == item { " aria-current=\"page\"" } else { "" }
    }

    /// Pages that the phone's tab bar reaches through "More".
    fn in_more(&self) -> bool {
        matches!(
            self.nav,
            NavItem::Allow | NavItem::Vpn | NavItem::Watched | NavItem::Log | NavItem::Settings
        )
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
    let marks = Marks::load(state).await?;
    let bar = crate::routes::events::current_bar(state).await?;
    let page = Page {
        title: title.to_owned(),
        nav,
        body,
        csrf: crate::auth::csrf_token(state, ident).await?,
        user: ident.user.clone(),
        sign_out: ident.session_hash.is_some(),
        password: ident.mode == AuthMode::Local,
        version: state.cfg().version,
        demo: state.cfg().demo,
        marks,
        bar,
    };
    let mut r = page.render_html()?.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}
