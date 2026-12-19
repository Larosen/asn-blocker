//! The Attackers page: networks whose IPs CrowdSec caught on this server, with rules and automatic rules.

use askama::Template;
use asnb_engine::attackers::{self as eng, Kind};
use asnb_engine::error::EngineError;
use asnb_net::clean;
use asnb_store::policies::protection::{self, ProtectMode};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin};
use asnb_store::settings::{self, AttackersAuto, keys};
use asnb_store::{asn_names, audit};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::{HeaderMap, request::Parts};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;
use serde_json::json;

use super::hxutil::with_toast;
use super::hxutil::{CLOSE_DIALOG, Dialog, DialogPost, count_of, dialog_response, refuse, render, wants_fragment};
use super::own;
use crate::auth::{Identity, Subject, check_unsafe};
use crate::shell::{NavItem, render_page};
use crate::util::{span_text, utc_text};
use crate::{AppState, WebError};

const DAY: f64 = 86_400.0;
/// Seconds between two manual collections.
const REFRESH_GAP: f64 = 30.0;
const PERIODS: [(u32, &str); 3] = [(7, "7 days"), (30, "30 days"), (90, "90 days")];
const LIFETIMES: [(u32, &str); 5] = [
    (0, "Permanent"),
    (7, "7 days"),
    (30, "30 days"),
    (90, "90 days"),
    (365, "365 days"),
];
const DEFAULT_LIFE: u32 = 30;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/attackers", get(page))
        .route("/attackers/refresh", post(refresh))
        .route("/attackers/auto", post(auto))
        .route("/attackers/rule", post(add))
        .route("/attackers/rule/{asn}/delete", post(remove))
        .route("/attackers/panel", get(panel_closed))
        .route("/attackers/{asn}/ips", get(ips))
        .route("/attackers/{asn}/confirm", get(consumer))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Opts {
    period: u32,
    life: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    period: u32,
    life: Option<u32>,
    asn: String,
    action: String,
    mode: String,
    days: u32,
    confirm: String,
    /// `1` once the user confirmed a rule for the network the request comes from.
    confirm_own: String,
}

struct Choice {
    value: u32,
    label: &'static str,
    on: bool,
}

struct Row {
    asn: u32,
    name: String,
    cc: String,
    class: String,
    consumer: bool,
    ips: u64,
    alerts: u64,
    last: String,
    last_abs: String,
    mostly: String,
    tag_class: &'static str,
    tag: String,
    reason: String,
    can_block: bool,
    can_captcha: bool,
}

#[derive(Template)]
#[template(path = "attackers_table.html")]
struct Table {
    period: u32,
    periods: Vec<Choice>,
    lifetimes: Vec<Choice>,
    rows: Vec<Row>,
    status: String,
    error: Option<String>,
    auto_mode: &'static str,
    auto_days: Vec<Choice>,
}

#[derive(Template)]
#[template(path = "attackers.html")]
struct Attackers {
    table: String,
}

struct IpRow {
    ip: String,
    alerts: u64,
    scenarios: String,
    paths: Vec<String>,
    last: String,
}

#[derive(Template)]
#[template(path = "attackers_ips.html")]
struct Ips {
    asn: u32,
    name: String,
    days: u32,
    rows: Vec<IpRow>,
}

fn period_of(p: u32) -> u32 {
    if PERIODS.iter().any(|(d, _)| *d == p) { p } else { 7 }
}

fn life_of(l: Option<u32>) -> Result<u32, WebError> {
    match l {
        None => Ok(DEFAULT_LIFE),
        Some(d) if LIFETIMES.iter().any(|(v, _)| *v == d) => Ok(d),
        Some(_) => Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a valid lifetime",
        )),
    }
}

fn parse_block(s: &str) -> Result<Block, WebError> {
    match s {
        "ban" => Ok(Block::Ban),
        "captcha" => Ok(Block::Captcha),
        _ => Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The action must be ban or captcha",
        )),
    }
}

fn block_value(b: Block) -> &'static str {
    match b {
        Block::Ban => "ban",
        Block::Captcha => "captcha",
    }
}

fn block_text(b: Block) -> &'static str {
    match b {
        Block::Ban => "Block",
        Block::Captcha => "Captcha",
    }
}

fn is_consumer(class: &str) -> bool {
    class.to_lowercase().contains("eyeball")
}

fn auto_value(m: Option<AttackersAuto>) -> &'static str {
    match m {
        None => "off",
        Some(AttackersAuto::Captcha) => "captcha",
        Some(AttackersAuto::Recommended) => "recommended",
    }
}

fn choices(list: &[(u32, &'static str)], current: u32) -> Vec<Choice> {
    list.iter()
        .map(|(value, label)| Choice {
            value: *value,
            label,
            on: *value == current,
        })
        .collect()
}

/// A scenario as CrowdSec names it (`crowdsecurity/ssh-bf`), without the collection.
fn short(scenario: &str) -> &str {
    scenario.rsplit('/').next().unwrap_or(scenario)
}

/// The `#att` fragment: controls, status, table and the automatic rules form.
async fn table(state: &AppState, period: u32, life: u32) -> Result<String, WebError> {
    let period = period_of(period);
    let now = state.engine().env().now();
    let report = state.engine().attackers_report(period).await.map_err(engine_error)?;
    let (auto, auto_days) = state
        .db()
        .read(|c| {
            Ok((
                settings::get(c, &keys::ATTACKERS_AUTO)?,
                settings::get(c, &keys::ATTACKERS_AUTO_DAYS)?,
            ))
        })
        .await?;
    let rows = report
        .rows
        .iter()
        .map(|r| {
            let (tag_class, tag) = match (r.recommendation.kind, r.recommendation.action) {
                (Kind::Active, Some(a)) => (class_of(a), block_text(a).to_owned()),
                (Kind::Protected, _) => ("", "Protected".to_owned()),
                (Kind::Recommend, Some(a)) => (class_of(a), format!("Recommended: {}", block_text(a))),
                _ => ("", "Watch".to_owned()),
            };
            let active = r.recommendation.kind == Kind::Active;
            let open = !active && !r.protected;
            Row {
                asn: r.asn,
                name: clean(&r.name, 200),
                cc: clean(&r.cc, 8),
                class: clean(&r.class, 40),
                consumer: is_consumer(&r.class),
                ips: r.ips,
                alerts: r.alerts,
                last: format!("{} ago", span_text(now - r.last_seen)),
                last_abs: utc_text(r.last_seen),
                mostly: r
                    .scenarios
                    .iter()
                    .take(2)
                    .map(|s| clean(short(&s.name), 40))
                    .collect::<Vec<_>>()
                    .join(", "),
                tag_class,
                tag,
                reason: clean(&r.recommendation.reason, 300),
                can_block: open && !r.capped,
                can_captcha: open,
            }
        })
        .collect();
    let status = match (report.updated, &report.history_since) {
        (Some(t), since) => {
            let mut s = format!("Updated {} ago", span_text(now - t));
            if let Some(d) = since {
                s.push_str(&format!(
                    " · history since {d}. CrowdSec keeps alerts for about a week, asn-blocker keeps a summary for 180 days."
                ));
            }
            s
        }
        (None, _) => {
            "Not collected yet. The first collection runs shortly after CrowdSec is connected, or press Update."
                .to_owned()
        }
    };
    render(&Table {
        period,
        periods: choices(&PERIODS, period),
        lifetimes: choices(&LIFETIMES, life),
        rows,
        status,
        error: report.error.map(|e| clean(&e, 300)),
        auto_mode: auto_value(auto),
        auto_days: choices(
            &[(7, "7 days"), (30, "30 days"), (90, "90 days")],
            if eng::AUTO_DAYS.contains(&auto_days) {
                auto_days
            } else {
                30
            },
        ),
    })
}

fn class_of(b: Block) -> &'static str {
    match b {
        Block::Ban => "block",
        Block::Captcha => "captcha",
    }
}

fn engine_error(e: EngineError) -> WebError {
    match e {
        EngineError::Store(s) => WebError::Store(s),
        other => WebError::Internal(format!("attackers: {other}")),
    }
}

async fn page(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Query(o): Query<Opts>,
) -> Result<Response, WebError> {
    let fragment = table(&state, o.period, life_of(o.life)?).await?;
    if wants_fragment(&headers) {
        return Ok(Html(fragment).into_response());
    }
    let body = render(&Attackers { table: fragment })?;
    render_page(&state, &ident, "Attackers", NavItem::Attackers, body).await
}

async fn panel_closed(_ident: Identity) -> Response {
    Html("").into_response()
}

async fn ips(
    State(state): State<AppState>,
    _ident: Identity,
    Path(asn): Path<u32>,
    Query(o): Query<Opts>,
) -> Result<Response, WebError> {
    let days = period_of(o.period);
    let now = state.engine().env().now();
    let list = state.engine().attacker_ips(asn, days).await.map_err(engine_error)?;
    let name = state
        .db()
        .read(move |c| Ok(asn_names::info(c, asn)?.map(|n| n.name)))
        .await?
        .unwrap_or_default();
    let rows = list
        .into_iter()
        .map(|i| IpRow {
            ip: clean(&i.ip, 64),
            alerts: i.alerts,
            scenarios: i
                .scenarios
                .iter()
                .map(|s| clean(short(s), 40))
                .collect::<Vec<_>>()
                .join(", "),
            paths: i.paths.iter().map(|p| clean(p, 200)).collect(),
            last: format!("{} ago", span_text(now - i.last_seen)),
        })
        .collect();
    let html = render(&Ips {
        asn,
        name: clean(&name, 200),
        days,
        rows,
    })?;
    Ok(Html(html).into_response())
}

/// The fragment after a write, with the dialog slot emptied.
async fn done(state: &AppState, f: &Fields, toast: serde_json::Value) -> Result<Response, WebError> {
    let mut html = table(state, f.period, life_of(f.life)?).await?;
    html.push_str(CLOSE_DIALOG);
    Ok(with_toast(html, &toast))
}

async fn refresh(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let now = state.engine().env().now();
    let updated = state.db().read(|c| settings::get(c, &keys::ATTACKERS_UPDATED)).await?;
    if updated.is_some_and(|t| now - t < REFRESH_GAP) {
        return Ok(refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "Updated a moment ago. Try again in 30 seconds.",
        ));
    }
    match state.engine().collect_attackers(&ident.user).await {
        Ok(n) => {
            let text = format!(
                "{} counted",
                count_of(usize::try_from(n).unwrap_or(usize::MAX), "new alert", "new alerts")
            );
            done(&state, &f, json!({"text": text})).await
        }
        Err(EngineError::NotSetUp) => Ok(refuse(StatusCode::CONFLICT, "CrowdSec is not connected yet.")),
        Err(EngineError::Lapi(e)) => Ok(refuse(
            StatusCode::BAD_GATEWAY,
            &format!("Could not read CrowdSec's alerts: {}", clean(&e.to_string(), 200)),
        )),
        Err(e) => Err(engine_error(e)),
    }
}

enum Put {
    Done,
    Protected,
    Consumer,
    Exists,
    /// A new rule for the network the request comes from.
    OwnNetwork,
}

async fn add(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let asn: u32 = f
        .asn
        .trim()
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| WebError::status(StatusCode::UNPROCESSABLE_ENTITY, "Not a valid AS number"))?;
    let action = parse_block(&f.action)?;
    let life = life_of(f.life)?;
    let confirmed = f.confirm == "1";
    // A rule for the network the request comes from can lock the user out of this page.
    let own_ip = if f.confirm_own == "1" {
        None
    } else {
        own::covers_own_network(&state, &parts, asn).await
    };
    let guard_own = own_ip.is_some();
    let now = state.engine().env().now();
    let user = ident.user.clone();
    let put = state
        .db()
        .write(move |tx| {
            let info = asn_names::info(tx, asn)?;
            let consumer = info.as_ref().is_some_and(|n| is_consumer(&n.class));
            if consumer && !confirmed {
                return Ok(Put::Consumer);
            }
            if rules::active(tx, now)?.contains_key(&asn) {
                return Ok(Put::Exists);
            }
            let exempt = protection::asns(tx, Some(ProtectMode::Exempt))?.contains(&asn);
            let capped = action == Block::Ban && protection::asns(tx, Some(ProtectMode::Captcha))?.contains(&asn);
            if exempt || capped {
                return Ok(Put::Protected);
            }
            if guard_own {
                return Ok(Put::OwnNetwork);
            }
            let name = info.map(|n| n.name).unwrap_or_default();
            let rule = NewAsnRule {
                asn,
                name: clean(&name, 200),
                action,
                note: "attacking network".to_owned(),
                origin: Origin::Manual,
                expires_at: (life > 0).then(|| now + f64::from(life) * DAY),
            };
            rules::upsert(tx, std::slice::from_ref(&rule), now)?;
            let detail = json!([{
                "asn": asn, "name": rule.name, "action": block_value(action), "note": rule.note,
                "expires_at": rule.expires_at,
            }]);
            audit::record(tx, now, &user, "asn.put", Some(&detail))?;
            Ok(Put::Done)
        })
        .await?;
    match put {
        Put::Protected => Ok(refuse(
            StatusCode::CONFLICT,
            "This network is protected. Rules for it are refused. Change it under Allow & protect.",
        )),
        Put::Consumer => Ok(refuse(
            StatusCode::CONFLICT,
            "This is a consumer network. Confirm before adding it.",
        )),
        Put::Exists => Ok(refuse(
            StatusCode::CONFLICT,
            "That network already has a rule. Reload the page.",
        )),
        Put::OwnNetwork => {
            let what = if action == Block::Ban { "Block" } else { "Captcha" };
            let mut vals = json!({"asn": asn.to_string(), "action": block_value(action), "confirm_own": "1"});
            if confirmed {
                vals["confirm"] = json!("1");
            }
            let d = Dialog {
                title: format!("{what} your own network?"),
                lines: vec![
                    format!(
                        "AS{asn} is the network you are connected from ({}).",
                        own_ip.map(|i| i.to_string()).unwrap_or_default()
                    ),
                    "A rule for it can lock you out of this page.".to_owned(),
                ],
                list: Vec::new(),
                link: None,
                post: Some(DialogPost {
                    url: "/attackers/rule".to_owned(),
                    vals: vals.to_string(),
                    label: format!("{what} anyway"),
                    danger: true,
                    target: "#att".to_owned(),
                    swap: "morph:outerHTML",
                    include: "#att-opts".to_owned(),
                }),
            };
            dialog_response(&d)
        }
        Put::Done => {
            let undo = json!({
                "url": format!("/attackers/rule/{asn}/delete"),
                "values": {"period": period_of(f.period).to_string(), "life": life.to_string()},
                "target": "#att",
            });
            done(
                &state,
                &f,
                json!({"text": format!("AS{asn} added as {}. It takes effect with the next run.", block_text(action)), "undo": undo}),
            )
            .await
        }
    }
}

async fn remove(
    State(state): State<AppState>,
    ident: Identity,
    Path(asn): Path<u32>,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let removed = state
        .db()
        .write(move |tx| {
            let found = rules::list(tx)?.iter().any(|r| r.asn == asn);
            if found {
                rules::delete(tx, &[asn])?;
                audit::record(tx, now, &user, "asn.delete", Some(&json!({"asn": asn})))?;
            }
            Ok(found)
        })
        .await?;
    if !removed {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That rule no longer exists. Reload the page.",
        ));
    }
    done(&state, &f, json!({"text": format!("AS{asn} removed")})).await
}

async fn consumer(
    State(state): State<AppState>,
    _ident: Identity,
    Path(asn): Path<u32>,
    Query(q): Query<Fields>,
) -> Result<Response, WebError> {
    let block = parse_block(&q.action)?;
    let info = state.db().read(move |c| asn_names::info(c, asn)).await?;
    let name = info.map(|n| n.name).unwrap_or_default();
    let d = Dialog {
        title: "Consumer network".to_owned(),
        lines: vec![format!(
            "AS{asn} {} is classified as an eyeball network (consumer ISP). Blocking it hits real visitors. Add anyway?",
            clean(&name, 100)
        )],
        list: Vec::new(),
        link: None,
        post: Some(DialogPost {
            url: "/attackers/rule".to_owned(),
            vals: json!({"asn": asn.to_string(), "action": block_value(block), "confirm": "1"}).to_string(),
            label: format!("{} anyway", block_text(block)),
            danger: block == Block::Ban,
            target: "#att".to_owned(),
            swap: "morph:outerHTML",
            include: "#att-opts".to_owned(),
        }),
    };
    Ok(Html(render(&d)?).into_response())
}

async fn auto(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let mode = match f.mode.as_str() {
        "off" => None,
        "captcha" => Some(AttackersAuto::Captcha),
        "recommended" => Some(AttackersAuto::Recommended),
        _ => {
            return Err(WebError::status(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The mode must be off, captcha or recommended",
            ));
        }
    };
    if !eng::AUTO_DAYS.contains(&f.days) {
        return Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a valid lifetime",
        ));
    }
    let before = state.db().read(|c| settings::get(c, &keys::ATTACKERS_AUTO)).await?;
    if before.is_none() && mode.is_some() && f.confirm != "1" {
        let what = if mode == Some(AttackersAuto::Captcha) {
            "a captcha rule"
        } else {
            "a rule with the recommended action"
        };
        let d = Dialog {
            title: "Add rules automatically?".to_owned(),
            lines: vec![
                format!(
                    "Each network that CrowdSec recommends gets {what} for {} days. The rule is applied right away.",
                    f.days
                ),
                "At most 10 networks are added per collection. Consumer, exempt and protected networks are never added. \
                 You get one notification per batch."
                    .to_owned(),
            ],
            list: Vec::new(),
            link: None,
            post: Some(DialogPost {
                url: "/attackers/auto".to_owned(),
                vals: json!({
                    "mode": f.mode, "days": f.days.to_string(), "confirm": "1",
                    "period": period_of(f.period).to_string(),
                    "life": life_of(f.life)?.to_string(),
                })
                .to_string(),
                label: "Switch on".to_owned(),
                danger: false,
                target: "#att".to_owned(),
                swap: "morph:outerHTML",
                include: String::new(),
            }),
        };
        return dialog_response(&d);
    }
    let added = state
        .engine()
        .set_auto(mode, f.days, &ident.user)
        .await
        .map_err(|e| match e {
            EngineError::Invalid(m) => WebError::status(StatusCode::UNPROCESSABLE_ENTITY, m),
            other => engine_error(other),
        })?;
    let text = if added > 0 {
        format!(
            "{} added. They take effect right away.",
            count_of(added, "network", "networks")
        )
    } else {
        "Saved".to_owned()
    };
    done(&state, &f, json!({"text": text})).await
}
