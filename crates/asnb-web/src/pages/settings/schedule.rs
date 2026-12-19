//! The Schedule & safety tab: how often runs start, how long decisions last, the sanity limit and the hard caps.

use askama::Template;
use asnb_store::audit;
use asnb_store::settings::{self, keys};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

use super::{Tab, render, tab_page, unprocessable, with_toast};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::{AppState, WebError};

const MAX_V6_UNITS: u64 = 1 << 48;
const MAX_V4_ADDRESSES: u64 = 1 << 32;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings", get(page))
        .route("/settings/schedule", post(save))
}

#[derive(Template)]
#[template(path = "settings_schedule.html")]
struct Schedule {
    interval: String,
    decision: String,
    sanity: String,
    ipv6: bool,
    max_ranges: String,
    max_v4: String,
    max_v6: String,
}

struct Values {
    interval: u32,
    decision: u32,
    sanity: u32,
    ipv6: bool,
    max_ranges: u64,
    max_v4: u64,
    max_v6: u64,
}

async fn load(state: &AppState) -> Result<Values, WebError> {
    Ok(state
        .db()
        .read(|c| {
            Ok(Values {
                interval: settings::get(c, &keys::INTERVAL_HOURS)?,
                decision: settings::get(c, &keys::DECISION_HOURS)?,
                sanity: settings::get(c, &keys::SANITY_PERCENT)?,
                ipv6: settings::get(c, &keys::INCLUDE_IPV6)?,
                max_ranges: settings::get(c, &keys::MAX_RANGES)?,
                max_v4: settings::get(c, &keys::MAX_V4_ADDRESSES)?,
                max_v6: settings::get(c, &keys::MAX_V6_UNITS)?,
            })
        })
        .await?)
}

fn fragment(v: &Values) -> Result<String, WebError> {
    render(&Schedule {
        interval: v.interval.to_string(),
        decision: v.decision.to_string(),
        sanity: v.sanity.to_string(),
        ipv6: v.ipv6,
        max_ranges: v.max_ranges.to_string(),
        max_v4: v.max_v4.to_string(),
        max_v6: v.max_v6.to_string(),
    })
}

async fn page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let html = fragment(&load(&state).await?)?;
    tab_page(&state, &ident, Tab::Schedule, html).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    interval_hours: String,
    decision_hours: String,
    sanity_percent: String,
    include_ipv6: String,
    max_ranges: String,
    max_v4_addresses: String,
    max_v6_units: String,
}

fn parse(f: &Fields) -> Result<Values, String> {
    let interval: u32 = ranged(&f.interval_hours, "Update interval", 6, 336)?;
    let decision: u32 = ranged(&f.decision_hours, "Decision lifetime", 24, 26_280)?;
    if decision < interval.saturating_mul(3) {
        return Err(
            "Decision lifetime must be at least three times the update interval: a shorter one renews every \
                    decision on every run"
                .to_owned(),
        );
    }
    Ok(Values {
        interval,
        decision,
        sanity: ranged(&f.sanity_percent, "Sanity limit", 5, 100)?,
        ipv6: f.include_ipv6 == "on",
        max_ranges: ranged(&f.max_ranges, "Range limit", 1, 10_000_000)?,
        max_v4: ranged(&f.max_v4_addresses, "IPv4 address limit", 1, MAX_V4_ADDRESSES)?,
        max_v6: ranged(&f.max_v6_units, "IPv6 limit", 1, MAX_V6_UNITS)?,
    })
}

fn ranged<T>(text: &str, name: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + Copy + std::fmt::Display,
{
    text.trim()
        .replace([',', '_'], "")
        .parse::<T>()
        .ok()
        .filter(|n| *n >= min && *n <= max)
        .ok_or_else(|| format!("{name} must be a whole number from {min} to {max}"))
}

async fn save(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let v = match parse(&f) {
        Ok(v) => v,
        Err(text) => return Ok(unprocessable(&text)),
    };
    let detail = json!({
        "interval_hours": v.interval,
        "decision_hours": v.decision,
        "sanity_percent": v.sanity,
        "include_ipv6": v.ipv6,
        "max_ranges": v.max_ranges,
        "max_v4_addresses": v.max_v4,
        "max_v6_units": v.max_v6,
    });
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let (i, d, s, six, r, a, u) = (
        v.interval,
        v.decision,
        v.sanity,
        v.ipv6,
        v.max_ranges,
        v.max_v4,
        v.max_v6,
    );
    state
        .db()
        .write(move |tx| {
            settings::put(tx, &keys::INTERVAL_HOURS, &i)?;
            settings::put(tx, &keys::DECISION_HOURS, &d)?;
            settings::put(tx, &keys::SANITY_PERCENT, &s)?;
            // A different address family changes what the next run computes.
            if settings::put(tx, &keys::INCLUDE_IPV6, &six)? {
                settings::bump_rev(tx)?;
            }
            settings::put(tx, &keys::MAX_RANGES, &r)?;
            settings::put(tx, &keys::MAX_V4_ADDRESSES, &a)?;
            settings::put(tx, &keys::MAX_V6_UNITS, &u)?;
            audit::record(tx, now, &user, "settings.put", Some(&detail))?;
            Ok(())
        })
        .await?;
    let html = fragment(&load(&state).await?)?;
    Ok(with_toast(html, json!({"text": "Saved"})).into_response())
}
