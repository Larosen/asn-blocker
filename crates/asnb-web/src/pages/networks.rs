//! The Networks page: ASN rules, search and the Spamhaus ASN-DROP list.

use askama::Template;
use asnb_net::clean;
use asnb_store::policies::lists;
use asnb_store::policies::protection::{self, ProtectMode};
use asnb_store::policies::rules::{self, AsnRule, NewAsnRule};
use asnb_store::policies::{Block, Origin};
use asnb_store::{asn_names, audit};
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use super::hxutil::{CLOSE_DIALOG, Dialog, DialogPost, dialog_response};
use super::own;
use crate::auth::{Identity, Subject, check_unsafe};
use crate::shell::{NavItem, render_page};
use crate::util::{span_text, toast_header};
use crate::{AppState, WebError};

const HX_TRIGGER: HeaderName = HeaderName::from_static("hx-trigger");
const DAY: f64 = 86_400.0;
/// Name-list hits shown under the search box.
const SEARCH_LIMIT: u32 = 10;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/rules/networks", get(page).post(add))
        .route("/rules/networks/search", get(search))
        .route("/rules/networks/spamhaus", post(spamhaus))
        .route("/rules/networks/{asn}", post(change))
        .route("/rules/networks/{asn}/delete", post(remove))
}

struct Row {
    asn: u32,
    name: String,
    ban: bool,
    /// `None` is a permanent rule.
    expires: Option<String>,
    note: String,
}

#[derive(Template)]
#[template(path = "networks_rows.html")]
struct Rules {
    q: String,
    rows: Vec<Row>,
    spamhaus: &'static str,
}

#[derive(Template)]
#[template(path = "networks.html")]
struct Networks {
    rules: String,
    q: String,
    /// A network to look up at once, and its search result.
    add: String,
    hits: String,
}

struct Hit {
    asn: u32,
    name: String,
    cc: String,
    /// The CSS class and label of an existing rule's action.
    rule: Option<(&'static str, &'static str)>,
}

#[derive(Template)]
#[template(path = "networks_search.html")]
struct Search {
    q: String,
    hits: Vec<Hit>,
    names: u64,
}

fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

fn block_text(b: Block) -> &'static str {
    match b {
        Block::Ban => "Block",
        Block::Captcha => "Captcha",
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

fn parse_asn(s: &str) -> Result<u32, WebError> {
    let t = s.trim().to_ascii_uppercase();
    if t.parse::<std::net::IpAddr>().is_ok() || t.parse::<asnb_net::IpNet>().is_ok() {
        return Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "IP and network rules cannot block or captcha. Use the AS number of the network, or exempt the address under Allow & protect.",
        ));
    }
    let digits = t.strip_prefix("AS").unwrap_or(&t);
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| WebError::status(StatusCode::UNPROCESSABLE_ENTITY, "Not a valid AS number"))
}

/// The fields of every write. Each handler reads the ones it needs.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    asn: String,
    action: String,
    /// `keep`, `0` (permanent) or a number of days.
    expires: String,
    /// The absolute end as epoch seconds, or `none`; used by Undo.
    until: String,
    note: Option<String>,
    name: String,
    /// Undo of a removal: where the rule came from.
    origin: String,
    effect: String,
    q: String,
    /// `1` once the user confirmed a rule for the network the request comes from.
    confirm_own: String,
}

#[derive(Deserialize, Default)]
struct Q {
    #[serde(default)]
    q: String,
    #[serde(default)]
    add: String,
}

fn htmx(headers: &HeaderMap) -> bool {
    headers.get("hx-request").is_some_and(|v| v == "true")
}

fn matches(r: &AsnRule, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let digits = q.strip_prefix("as").unwrap_or(&q);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && r.asn.to_string().contains(digits))
        || r.name.to_lowercase().contains(&q)
        || r.note.to_lowercase().contains(&q)
}

/// The `#rules` fragment: the Spamhaus row and the table, filtered by `q`.
async fn table(state: &AppState, q: &str) -> Result<String, WebError> {
    let now = state.engine().env().now();
    let (all, spam) = state.db().read(|c| Ok((rules::list(c)?, lists::spamhaus(c)?))).await?;
    let rows = all
        .iter()
        .filter(|r| matches(r, q))
        .map(|r| Row {
            asn: r.asn,
            name: clean(&r.name, 200),
            ban: r.action == Block::Ban,
            expires: r.expires_at.map(|t| {
                if t > now {
                    format!("in {}", span_text(t - now))
                } else {
                    "expired".to_owned()
                }
            }),
            note: clean(&r.note, 500),
        })
        .collect();
    render(&Rules {
        q: clean(q, 200),
        rows,
        spamhaus: spam.map_or("off", block_value),
    })
}

async fn page(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Response, WebError> {
    let rules = table(&state, &q.q).await?;
    if htmx(&headers) {
        return Ok(axum::response::Html(rules).into_response());
    }
    let body = render(&Networks {
        rules,
        q: clean(&q.q, 200),
        hits: hits(&state, &q.add).await?,
        add: clean(q.add.trim(), 200),
    })?;
    render_page(&state, &ident, "Networks", NavItem::Networks, body).await
}

async fn search(State(state): State<AppState>, _ident: Identity, Query(q): Query<Q>) -> Result<Response, WebError> {
    Ok(axum::response::Html(hits(&state, if q.add.is_empty() { &q.q } else { &q.add }).await?).into_response())
}

/// The networks of the name list that match `q`, with a button for each action or the rule there is.
async fn hits(state: &AppState, q: &str) -> Result<String, WebError> {
    let text = q.to_owned();
    let (found, existing, names) = state
        .db()
        .read(move |c| {
            Ok((
                asn_names::search(c, &text, SEARCH_LIMIT)?,
                rules::list(c)?,
                asn_names::count(c)?,
            ))
        })
        .await?;
    let hits = found
        .into_iter()
        .map(|n| Hit {
            rule: existing.iter().find(|r| r.asn == n.asn).map(|r| {
                (
                    if r.action == Block::Ban { "block" } else { "captcha" },
                    block_text(r.action),
                )
            }),
            asn: n.asn,
            name: clean(&n.name, 200),
            cc: clean(&n.cc, 8),
        })
        .collect();
    render(&Search {
        q: clean(q.trim(), 200),
        hits,
        names,
    })
}

/// A refusal the page shows as an error toast.
fn refuse(status: StatusCode, text: &str) -> Response {
    refuse_with(status, text, None)
}

/// [`refuse`] with a button in the toast that repeats the request.
fn refuse_with(status: StatusCode, text: &str, again: Option<Value>) -> Response {
    let mut toast = json!({"text": text, "kind": "error"});
    if let Some(again) = again {
        toast["undo"] = again;
    }
    (status, [(HX_TRIGGER, toast_header(&toast))], text.to_owned()).into_response()
}

/// The response with the dialog slot emptied (the confirmation that led here is answered).
async fn close_dialog(r: Response) -> Result<Response, WebError> {
    let (mut parts, body) = r.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(|e| WebError::Internal(format!("body: {e}")))?;
    let mut html = String::from_utf8_lossy(&bytes).into_owned();
    html.push_str(CLOSE_DIALOG);
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Ok((parts, html).into_response())
}

/// The fragment, with the toast in `HX-Trigger`.
async fn done(state: &AppState, q: &str, toast: Value) -> Result<Response, WebError> {
    let html = table(state, q).await?;
    let mut r = axum::response::Html(html).into_response();
    r.headers_mut().insert(HX_TRIGGER, toast_header(&toast));
    Ok(r)
}

const PROTECTED_TEXT: &str = "This network is protected. Rules for it are refused. Change it under Allow & protect.";

enum Put {
    /// Stored; the rule it replaced, if any.
    Done(Option<AsnRule>),
    Protected,
    Missing,
    /// The rule would be new and covers the network the request comes from.
    OwnNetwork,
}

/// `expires_at` of a form: Undo's `until`, else the days of `expires`, else (`keep`) the old value.
fn expiry(f: &Fields, now: f64, old: Option<f64>) -> Result<Option<f64>, WebError> {
    let bad = || WebError::status(StatusCode::UNPROCESSABLE_ENTITY, "Not a valid lifetime");
    match f.until.as_str() {
        "" => {}
        "none" => return Ok(None),
        t => {
            return t
                .parse::<f64>()
                .ok()
                .filter(|t| t.is_finite())
                .map(Some)
                .ok_or_else(bad);
        }
    }
    match f.expires.as_str() {
        "" | "keep" => Ok(old),
        "0" => Ok(None),
        d => {
            let days: u32 = d.parse().map_err(|_| bad())?;
            if matches!(days, 7 | 30 | 90 | 365) {
                Ok(Some(now + f64::from(days) * DAY))
            } else {
                Err(bad())
            }
        }
    }
}

fn until_value(t: Option<f64>) -> String {
    t.map_or_else(|| "none".to_owned(), |t| t.to_string())
}

fn rule_json(r: &NewAsnRule, confirmed_own: bool) -> Value {
    let mut v = json!({"asn": r.asn, "name": r.name, "action": block_value(r.action), "note": r.note, "expires_at": r.expires_at});
    if confirmed_own {
        v["confirmed_own_network"] = json!(true);
    }
    v
}

/// What a write does about the network the request comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Own {
    /// Not asked, or the rule changes an existing one.
    Ignore,
    /// A new rule for that network stops until the user confirms.
    Guard,
    /// The user confirmed.
    Confirmed,
}

async fn put(state: &AppState, user: &str, new: NewAsnRule, must_exist: bool, own: Own) -> Result<Put, WebError> {
    let now = state.engine().env().now();
    let user = user.to_owned();
    Ok(state
        .db()
        .write(move |tx| {
            let previous = rules::list(tx)?.into_iter().find(|r| r.asn == new.asn);
            let exists = previous.is_some();
            if must_exist && !exists {
                return Ok(Put::Missing);
            }
            if own == Own::Guard && !exists {
                return Ok(Put::OwnNetwork);
            }
            let exempt = protection::asns(tx, Some(ProtectMode::Exempt))?.contains(&new.asn);
            let capped =
                new.action == Block::Ban && protection::asns(tx, Some(ProtectMode::Captcha))?.contains(&new.asn);
            if exempt || capped {
                return Ok(Put::Protected);
            }
            rules::upsert(tx, std::slice::from_ref(&new), now)?;
            audit::record(
                tx,
                now,
                &user,
                "asn.put",
                Some(&json!([rule_json(&new, own == Own::Confirmed)])),
            )?;
            Ok(Put::Done(previous))
        })
        .await?)
}

/// The values that restore `old`, for Undo.
fn restore(old: &AsnRule) -> Value {
    json!({
        "action": block_value(old.action),
        "until": until_value(old.expires_at),
        "note": old.note,
    })
}

async fn add(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let asn = parse_asn(&f.asn)?;
    let action = parse_block(&f.action)?;
    let now = state.engine().env().now();
    let name = if f.name.is_empty() {
        state
            .db()
            .read(move |c| Ok(asn_names::info(c, asn)?.map(|n| n.name)))
            .await?
            .unwrap_or_default()
    } else {
        f.name.clone()
    };
    let new = NewAsnRule {
        asn,
        name: clean(&name, 200),
        action,
        note: clean(f.note.as_deref().unwrap_or(""), 500),
        origin: if f.origin.is_empty() {
            Origin::Manual
        } else {
            Origin::from(clean(&f.origin, 64))
        },
        expires_at: expiry(&f, now, None)?,
    };
    let (own, ip) = if f.confirm_own == "1" {
        (Own::Confirmed, None)
    } else {
        match own::covers_own_network(&state, &parts, asn).await {
            Some(ip) => (Own::Guard, Some(ip)),
            None => (Own::Ignore, None),
        }
    };
    let again = json!({
        "url": "/rules/networks",
        "label": if action == Block::Ban { "Block anyway" } else { "Captcha anyway" },
        "target": "#rules",
        "values": {
            "asn": asn.to_string(), "action": block_value(action), "name": f.name, "note": f.note.clone().unwrap_or_default(),
            "expires": f.expires, "until": f.until, "q": f.q, "confirm_own": "1",
        },
    });
    match put(&state, &ident.user, new, false, own).await? {
        Put::OwnNetwork => {
            let what = if action == Block::Ban { "Block" } else { "Captcha" };
            dialog_response(&Dialog {
                title: format!("{what} your own network?"),
                lines: vec![
                    format!(
                        "AS{asn} is the network you are connected from ({}).",
                        ip.map(|i| i.to_string()).unwrap_or_default()
                    ),
                    "A rule for it can lock you out of this page.".to_owned(),
                ],
                list: Vec::new(),
                link: None,
                post: Some(DialogPost {
                    url: "/rules/networks".to_owned(),
                    vals: again["values"].to_string(),
                    label: format!("{what} anyway"),
                    danger: true,
                    target: "#rules".to_owned(),
                    swap: "morph:outerHTML",
                    include: "#filter".to_owned(),
                }),
            })
        }
        Put::Protected => Ok(refuse(StatusCode::CONFLICT, PROTECTED_TEXT)),
        Put::Missing => Ok(refuse(StatusCode::CONFLICT, "That rule no longer exists.")),
        Put::Done(previous) => {
            // An add that replaced a rule goes back to that rule; a new rule goes away again.
            let undo = match &previous {
                Some(old) => {
                    let mut values = restore(old);
                    values["asn"] = json!(asn.to_string());
                    values["name"] = json!(old.name);
                    values["origin"] = json!(old.origin.as_str());
                    json!({"url": "/rules/networks", "values": values, "target": "#rules"})
                }
                None => json!({"url": format!("/rules/networks/{asn}/delete"), "target": "#rules"}),
            };
            let mut r = done(
                &state,
                &f.q,
                json!({"text": format!("AS{asn} added as {}", block_text(action)), "undo": undo}),
            )
            .await?;
            if f.confirm_own == "1" {
                r = close_dialog(r).await?;
            }
            Ok(r)
        }
    }
}

async fn change(
    State(state): State<AppState>,
    ident: Identity,
    Path(asn): Path<u32>,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let now = state.engine().env().now();
    let current = state
        .db()
        .read(move |c| Ok(rules::list(c)?.into_iter().find(|r| r.asn == asn)))
        .await?;
    let Some(old) = current else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That rule no longer exists. Reload the page.",
        ));
    };
    let action = if f.action.is_empty() {
        old.action
    } else {
        parse_block(&f.action)?
    };
    let expires_at = expiry(&f, now, old.expires_at)?;
    let new = NewAsnRule {
        asn,
        name: old.name.clone(),
        action,
        note: f.note.as_deref().map_or_else(|| old.note.clone(), |n| clean(n, 500)),
        origin: old.origin.clone(),
        expires_at,
    };
    let text = if f.note.is_some() {
        "Note saved".to_owned()
    } else if f.action.is_empty() && expires_at.is_none() {
        format!("AS{asn} is permanent")
    } else if f.action.is_empty() {
        format!("AS{asn} expires in {}", span_text(expires_at.unwrap_or(now) - now))
    } else {
        format!("AS{asn} set to {}", block_text(action))
    };
    match put(&state, &ident.user, new, true, Own::Ignore).await? {
        Put::OwnNetwork => Ok(refuse(
            StatusCode::CONFLICT,
            "That rule no longer exists. Reload the page.",
        )),
        Put::Protected => Ok(refuse(StatusCode::CONFLICT, PROTECTED_TEXT)),
        Put::Missing => Ok(refuse(
            StatusCode::CONFLICT,
            "That rule no longer exists. Reload the page.",
        )),
        Put::Done(_) => {
            let undo = json!({"url": format!("/rules/networks/{asn}"), "values": restore(&old), "target": "#rules"});
            done(&state, &f.q, json!({"text": text, "undo": undo})).await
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
    let now = state.engine().env().now();
    let user = ident.user.clone();
    let old = state
        .db()
        .write(move |tx| {
            let old = rules::list(tx)?.into_iter().find(|r| r.asn == asn);
            if old.is_some() {
                rules::delete(tx, &[asn])?;
                audit::record(tx, now, &user, "asn.delete", Some(&json!({"asn": asn})))?;
            }
            Ok(old)
        })
        .await?;
    let Some(old) = old else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That rule no longer exists. Reload the page.",
        ));
    };
    let mut values = restore(&old);
    values["asn"] = json!(asn.to_string());
    values["name"] = json!(old.name);
    values["origin"] = json!(old.origin.as_str());
    let undo = json!({"url": "/rules/networks", "values": values, "target": "#rules"});
    done(&state, &f.q, json!({"text": format!("AS{asn} removed"), "undo": undo})).await
}

async fn spamhaus(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let effect = match f.effect.as_str() {
        "off" => None,
        other => Some(parse_block(other)?),
    };
    let now = state.engine().env().now();
    let user = ident.user.clone();
    let old = state
        .db()
        .write(move |tx| {
            let old = lists::spamhaus(tx)?;
            lists::set_spamhaus(tx, effect, now)?;
            let detail = json!({"spamhaus_asndrop": effect.map(block_value)});
            audit::record(tx, now, &user, "settings.put", Some(&detail))?;
            Ok(old)
        })
        .await?;
    let text = match effect {
        None => "Spamhaus ASN-DROP is off".to_owned(),
        Some(b) => format!("Spamhaus ASN-DROP set to {}", block_text(b)),
    };
    let undo = json!({
        "url": "/rules/networks/spamhaus",
        "values": {"effect": old.map_or("off", block_value)},
        "target": "#rules",
    });
    done(&state, &f.q, json!({"text": text, "undo": undo})).await
}
