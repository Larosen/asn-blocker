//! Check IP: what the applied state and the current rules do to one address, and why.

use std::net::IpAddr;

use askama::Template;
use asnb_engine::engine::CheckIp;
use asnb_engine::error::EngineError;
use asnb_engine::explain::Decision;
use asnb_net::{clean, unmap};
use asnb_store::policies::{Block, Effect, Source};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use axum::{Router, response::IntoResponse};
use serde::Deserialize;

use super::hxutil::{render, wants_fragment};
use crate::auth::Identity;
use crate::shell::{NavItem, render_page};
use crate::{AppState, WebError};

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/check", get(check))
}

#[derive(Deserialize, Default)]
struct Q {
    #[serde(default)]
    ip: String,
}

struct Origin {
    asn: u32,
    name: String,
    class: String,
    /// Tag class and label of an existing rule.
    rule: Option<(&'static str, &'static str)>,
}

struct Why {
    class: &'static str,
    effect: &'static str,
    label: String,
    note: String,
    via: String,
    locked: bool,
    wins: bool,
}

struct Vpn {
    name: String,
    country: String,
    href: String,
}

#[derive(Template)]
#[template(path = "check.html")]
struct View {
    /// The address as typed when it is not valid, else the normalised one.
    ip: String,
    error: Option<String>,
    status_class: &'static str,
    status: &'static str,
    global: bool,
    prefix: Option<String>,
    lookup_error: Option<String>,
    origins: Vec<Origin>,
    covered: Vec<(&'static str, String)>,
    exempt: Vec<String>,
    implicit: Vec<String>,
    why: Vec<Why>,
    capped: bool,
    pending: Option<&'static str>,
    problems: Vec<String>,
    vpn: Vec<Vpn>,
    dialog: bool,
}

fn rule_tag(b: Block) -> (&'static str, &'static str) {
    match b {
        Block::Ban => ("block", "Block"),
        Block::Captcha => ("captcha", "Captcha"),
    }
}

fn effect(e: Effect) -> (&'static str, &'static str) {
    match e {
        Effect::Ban => ("block", "Block"),
        Effect::Captcha => ("captcha", "Captcha"),
        Effect::Cap => ("captcha", "At most captcha"),
        Effect::Allow => ("ok", "Never blocked"),
    }
}

fn decision_text(d: Option<Decision>) -> &'static str {
    match d {
        Some(Decision::Ban) => "Block",
        Some(Decision::Captcha) => "Captcha",
        Some(Decision::Allow) => "Never blocked",
        None => "not affected",
    }
}

fn view(ip: IpAddr, c: &CheckIp, dialog: bool) -> View {
    let applied = if !c.exempt.is_empty() {
        Some(Decision::Allow)
    } else {
        c.status.map(|b| match b {
            Block::Ban => Decision::Ban,
            Block::Captcha => Decision::Captcha,
        })
    };
    let (status_class, status) = match applied {
        Some(Decision::Ban) => ("block", "Block"),
        Some(Decision::Captcha) => ("captcha", "Captcha"),
        Some(Decision::Allow) => ("ok", "Exempt"),
        None => ("", "not affected"),
    };
    let pending = (c.explain.decision != applied).then(|| decision_text(c.explain.decision));
    let mut covered = Vec::new();
    for r in &c.ranges.ban {
        covered.push(("Block", clean(r, 64)));
    }
    for r in &c.ranges.captcha {
        covered.push(("Captcha", clean(r, 64)));
    }
    let why = c
        .explain
        .matches
        .iter()
        .map(|m| {
            let p = &m.policy;
            let (class, eff) = effect(p.effect);
            let label = match p.source {
                Source::Asn if p.name.is_empty() => format!("AS{}", p.value),
                Source::Asn => format!("AS{} {}", p.value, p.name),
                Source::Vpn => p.value.replace(':', " "),
                Source::List if !p.name.is_empty() => p.name.clone(),
                _ => p.value.clone(),
            };
            Why {
                class,
                effect: eff,
                label: clean(&label, 120),
                note: clean(&p.note, 200),
                via: clean(&m.via, 80),
                locked: p.locked,
                wins: m.wins,
            }
        })
        .collect();
    View {
        ip: ip.to_string(),
        error: None,
        status_class,
        status,
        global: c.global,
        prefix: c.prefix.as_deref().map(|p| clean(p, 64)),
        lookup_error: c.lookup_error.as_deref().map(|e| clean(e, 200)),
        origins: c
            .asns
            .iter()
            .map(|a| Origin {
                asn: a.asn,
                name: clean(&a.name, 120),
                class: clean(&a.class, 40),
                rule: a.rule.map(rule_tag),
            })
            .collect(),
        covered,
        exempt: c.exempt.iter().map(|e| clean(e, 80)).collect(),
        implicit: c.explain.implicit.iter().map(|e| clean(e, 120)).collect(),
        why,
        capped: c.explain.capped,
        pending,
        problems: c.explain.problems.iter().map(|e| clean(e, 200)).collect(),
        vpn: c
            .vpn_near
            .iter()
            .map(|v| Vpn {
                name: clean(&v.name, 60),
                country: clean(&v.country, 60),
                href: format!("/rules/allow/vpn/{}", clean(&v.provider, 40)),
            })
            .collect(),
        dialog,
    }
}

fn invalid(text: &str, dialog: bool) -> View {
    View {
        ip: clean(text, 64),
        error: Some(format!("Not a valid IP address: {}", clean(text, 64))),
        status_class: "",
        status: "",
        global: false,
        prefix: None,
        lookup_error: None,
        origins: Vec::new(),
        covered: Vec::new(),
        exempt: Vec::new(),
        implicit: Vec::new(),
        why: Vec::new(),
        capped: false,
        pending: None,
        problems: Vec::new(),
        vpn: Vec::new(),
        dialog,
    }
}

async fn check(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Response, WebError> {
    let dialog = wants_fragment(&headers);
    let v = match q.ip.trim().parse::<IpAddr>() {
        Ok(ip) => {
            let ip = unmap(ip);
            let c = state.engine().explain(ip).await.map_err(|e| match e {
                EngineError::Store(s) => WebError::Store(s),
                other => WebError::Internal(format!("check ip: {other}")),
            })?;
            view(ip, &c, dialog)
        }
        Err(_) => invalid(&q.ip, dialog),
    };
    let body = render(&v)?;
    if dialog {
        return Ok(axum::response::Html(body).into_response());
    }
    render_page(&state, &ident, "Check IP", NavItem::Overview, body).await
}
