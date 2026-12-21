//! The Overview page: the map, the figures, what needs attention.

use askama::Template;
use asnb_net::clean;
use asnb_store::asn_names;
use asnb_store::policies::{exemptions, rules, vpn};
use asnb_store::runs::{self, RunStatus};
use asnb_store::settings::{self, keys};
use asnb_store::watch::{self, WatchStatus};
use axum::Router;
use axum::extract::State;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::get;

use super::{map, own};
use crate::auth::Identity;
use crate::shell::{NavItem, render_page};
use crate::util::{si, span_text, utc_text};
use crate::{AppState, WebError};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(overview))
        .route("/overview/map.bin", get(map::map_bin))
        .route("/overview/cell/{block}", get(map::cell))
}

struct Attention {
    text: String,
    href: Option<String>,
    link: &'static str,
    /// Something is broken or can lock the user out, not only waiting for a decision.
    bad: bool,
}

struct WatchRow {
    ip: String,
    note: String,
    class: &'static str,
    label: &'static str,
}

/// Everything read from the database for one render.
struct Facts {
    crowdsec: bool,
    interval: u32,
    routes_error: Option<String>,
    attackers_error: Option<String>,
    counts: (u64, u64),
    last: Option<runs::Run>,
    rules: u64,
    vpn: u64,
    exemptions: u64,
    names: u64,
    watched: Vec<watch::Watched>,
}

#[derive(Template)]
#[template(path = "overview.html")]
struct Overview {
    headline: String,
    summary: String,
    ban_ranges: u64,
    captcha_ranges: u64,
    last: String,
    last_sub: String,
    last_href: Option<String>,
    /// The /16 number of the user's own IPv4 address, for the marker on the map.
    own_block: Option<u16>,
    next: String,
    next_sub: String,
    attention: Vec<Attention>,
    rules: u64,
    vpn: u64,
    exemptions: u64,
    names: u64,
    watched: Vec<WatchRow>,
}

/// `1.2` for 1.23 %, `0.012` below 0.1 %.
fn percent(addresses: u64) -> String {
    let p = addresses as f64 / 4_294_967_296.0 * 100.0;
    if p < 0.1 { format!("{p:.3}") } else { format!("{p:.1}") }
}

async fn overview(State(state): State<AppState>, ident: Identity, parts: Parts) -> Result<Response, WebError> {
    let now = state.engine().env().now();
    let map = map::current(&state).await?;
    let facts = state
        .db()
        .read(move |c| {
            Ok(Facts {
                crowdsec: settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
                interval: settings::get(c, &keys::INTERVAL_HOURS)?,
                routes_error: settings::get(c, &keys::ROUTES_ERROR)?,
                attackers_error: settings::get(c, &keys::ATTACKERS_ERROR)?,
                counts: runs::applied_counts(c)?,
                last: runs::last_apply(c, false)?,
                rules: rules::count(c, now)?,
                vpn: vpn::count(c)?,
                exemptions: exemptions::count(c)?,
                names: asn_names::count(c)?,
                watched: watch::list(c)?,
            })
        })
        .await?;
    let next = state.engine().next_run().await?;
    let running = state.engine().events().current_run().is_some();
    let recommended = state.engine().recommended_count().await.unwrap_or_else(|e| {
        tracing::warn!("attackers hint: {e}");
        0
    });

    let (headline, summary) = if map.ban_addresses == 0 && map.captcha_addresses == 0 {
        (
            "Nothing blocked yet".to_owned(),
            "Add network rules and apply them. Blocked networks then light up on this map.".to_owned(),
        )
    } else {
        let mut text = format!(
            "{} addresses blocked and {} behind a captcha.",
            si(map.ban_addresses),
            si(map.captcha_addresses)
        );
        if map.v6_ranges > 0 {
            text.push_str(&format!(" {} IPv6 ranges are not shown.", map.v6_ranges));
        }
        (format!("{} %", percent(map.ban_addresses)), text)
    };

    let last_href = facts.last.as_ref().map(|r| format!("/runs/{}", r.id));
    let (last, last_sub) = match &facts.last {
        None => ("never applied".to_owned(), String::new()),
        Some(r) => {
            let label = match r.status {
                RunStatus::Running => "running",
                RunStatus::Ok => "succeeded",
                RunStatus::Failed => "failed",
                RunStatus::Blocked => "stopped",
            };
            (
                label.to_owned(),
                format!("{} ago · {}", span_text(now - r.started_at), clean(&r.triggered_by, 64)),
            )
        }
    };
    let every = format!("every {} h", facts.interval);
    let (next_label, next_sub) = match next {
        Some(t) if t > now => (
            format!("in {}", span_text(t - now)),
            format!("{} · {every}", utc_text(t)),
        ),
        Some(_) => ("due now".to_owned(), every),
        None if !facts.crowdsec => ("not scheduled".to_owned(), "CrowdSec not connected".to_owned()),
        None => (
            "not scheduled".to_owned(),
            format!("starts after the first apply · {every}"),
        ),
    };

    let mut attention = Vec::new();
    if !facts.crowdsec {
        attention.push(Attention {
            text: "CrowdSec is not connected. Rules cannot be applied.".to_owned(),
            href: Some("/settings/crowdsec".to_owned()),
            link: "Connect",
            bad: true,
        });
    }
    if let Some(r) = facts
        .last
        .as_ref()
        .filter(|r| !running && matches!(r.status, RunStatus::Failed | RunStatus::Blocked))
    {
        let mut what = if r.status == RunStatus::Failed {
            "The last run failed.".to_owned()
        } else {
            "The last run was stopped by a safety check.".to_owned()
        };
        let lapse = r
            .summary
            .as_ref()
            .filter(|_| r.status == RunStatus::Blocked)
            .and_then(|s| s.get("coverage_lapses_at"))
            .and_then(serde_json::Value::as_f64);
        if let Some(t) = lapse {
            what.push_str(&format!(
                " Coverage will lapse: the oldest active decision expires {}, before the next run.",
                if t > now {
                    format!("in {}", span_text(t - now))
                } else {
                    "now".to_owned()
                }
            ));
        }
        attention.push(Attention {
            text: what,
            href: Some(format!("/runs/{}", r.id)),
            link: "View run",
            bad: true,
        });
    }
    let own_ip = own::client_ip(&state, &parts).await;
    if let Some(ip) = own_ip
        && let Some(b) = own::applied_risk(&state, ip).await?
    {
        let by = if b == asnb_store::policies::Block::Ban {
            "Block"
        } else {
            "Captcha"
        };
        attention.push(Attention {
            text: format!("Your IP {ip} is affected by {by}. You can lock yourself out."),
            href: Some("/rules/allow".to_owned()),
            link: "Protect it",
            bad: true,
        });
    }
    if recommended > 0 {
        let text = if recommended == 1 {
            "One network keeps attacking this server. CrowdSec caught several of its IPs this week.".to_owned()
        } else {
            format!(
                "{recommended} networks keep attacking this server. CrowdSec caught several of their IPs this week."
            )
        };
        attention.push(Attention {
            text,
            href: Some("/attackers".to_owned()),
            link: "Review attackers",
            bad: false,
        });
    }
    for (what, error) in [
        ("Routing table", &facts.routes_error),
        ("Attackers", &facts.attackers_error),
    ] {
        if let Some(e) = error.as_deref().filter(|e| !e.is_empty()) {
            attention.push(Attention {
                text: format!("{what}: {}", clean(e, 200)),
                href: None,
                link: "",
                bad: true,
            });
        }
    }

    let watched = facts
        .watched
        .iter()
        .map(|w| {
            let (class, label) = match w.last_status {
                None => ("", "not checked yet"),
                Some(WatchStatus::Ban) => ("block", "Block"),
                Some(WatchStatus::Captcha) => ("captcha", "Captcha"),
                Some(WatchStatus::Clear) => ("ok", "clear"),
            };
            WatchRow {
                ip: clean(&w.ip, 64),
                note: clean(&w.note, 200),
                class,
                label,
            }
        })
        .collect();

    let body = Overview {
        headline,
        summary,
        ban_ranges: facts.counts.0,
        captcha_ranges: facts.counts.1,
        last,
        last_sub,
        last_href,
        own_block: own_ip.and_then(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(u16::from_be_bytes([v4.octets()[0], v4.octets()[1]])),
            std::net::IpAddr::V6(_) => None,
        }),
        next: next_label,
        next_sub,
        attention,
        rules: facts.rules,
        vpn: facts.vpn,
        exemptions: facts.exemptions,
        names: facts.names,
        watched,
    }
    .render()
    .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    render_page(&state, &ident, "Overview", NavItem::Overview, body).await
}
