//! Allow & protect: protected addresses and ASNs, exempt ASNs and networks, and self-protection.

use std::net::IpAddr;

use askama::Template;
use asnb_engine::error::EngineError;
use asnb_net::{IpNet, clean, parse_lenient, unmap};
use asnb_store::asn_names;
use asnb_store::audit;
use asnb_store::policies::exemptions::{self, Exempt};
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::{self, Effect, Filter, Order, Origin, Source, rules, vpn};
use asnb_store::settings::bump_rev;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;
use serde_json::json;

use super::own;
use super::ui::{bad, done, refuse, render, undo};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::shell::{NavItem, render_page};
use crate::{AppState, WebError};

/// Shortest exempt network: a broken entry must not switch blocking off for a large part of the internet.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;
const TARGET: &str = "#allow";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/rules/allow", get(page))
        .route("/rules/allow/protect", post(protect))
        .route("/rules/allow/protect/mode", post(protect_mode))
        .route("/rules/allow/protect/delete", post(protect_delete))
        .route("/rules/allow/exempt", post(exempt_add))
        .route("/rules/allow/exempt/delete", post(exempt_delete))
}

struct SessionAsn {
    asn: u32,
    name: String,
    /// `at most captcha` or `never blocked` when the ASN is protected.
    tag: Option<&'static str>,
}

struct Session {
    ip: String,
    who: String,
    asns: Vec<SessionAsn>,
    /// The CSS class and label of what the applied state does to it.
    status: (&'static str, &'static str),
    protected: bool,
}

struct Prot {
    asn: bool,
    value: String,
    name: String,
    note: String,
    captcha: bool,
}

struct ExAsn {
    asn: u32,
    name: String,
    note: String,
}

struct ExNet {
    value: String,
    note: String,
}

#[derive(Template)]
#[template(path = "allow_body.html")]
struct Body {
    ssh_ok: bool,
    ssh_status: String,
    sessions: Vec<Session>,
    protected: Vec<Prot>,
    browser: Option<String>,
    asns: Vec<ExAsn>,
    nets: Vec<ExNet>,
    vpn: u64,
}

#[derive(Template)]
#[template(path = "allow.html")]
struct Allow {
    body: String,
}

fn mode_text(m: ProtectMode) -> &'static str {
    match m {
        ProtectMode::Exempt => "never blocked",
        ProtectMode::Captcha => "at most captcha",
    }
}

fn parse_mode(s: &str) -> Result<ProtectMode, WebError> {
    match s {
        "exempt" => Ok(ProtectMode::Exempt),
        "captcha" | "" => Ok(ProtectMode::Captcha),
        _ => Err(bad("The mode must be exempt or captcha")),
    }
}

fn parse_asn(s: &str) -> Result<u32, WebError> {
    let t = s.trim().to_ascii_uppercase();
    let digits = t.strip_prefix("AS").unwrap_or(&t);
    digits
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad("Not a valid AS number"))
}

fn parse_ip(s: &str) -> Result<IpAddr, WebError> {
    s.trim()
        .parse::<IpAddr>()
        .map(unmap)
        .map_err(|_| bad("Not a valid IP address"))
}

/// The `#allow` fragment.
async fn fragment(state: &AppState, parts: &Parts) -> Result<String, WebError> {
    let client = own::client_ip(state, parts).await;
    let view = state.engine().protect_overview(client).await.map_err(|e| {
        tracing::error!("protection overview: {e}");
        WebError::Internal(e.to_string())
    })?;
    let (asn_rows, net_rows, vpn_count, names) = state
        .db()
        .read(|c| {
            let asns = exemptions::asns(c)?;
            Ok((
                exemptions::list(c)?,
                exemptions::networks(c)?,
                vpn::count(c)?,
                asn_names::infos(c, &asns)?,
            ))
        })
        .await?;
    let protected_ips: Vec<IpAddr> = view
        .protected
        .iter()
        .filter(|r| r.kind == "ip")
        .filter_map(|r| r.value.parse::<IpAddr>().ok().map(unmap))
        .collect();
    let sessions = view
        .sessions
        .iter()
        .map(|s| Session {
            ip: s.ip.to_string(),
            who: clean(&format!("{}@{}", s.user, s.line), 128),
            asns: s
                .asns
                .iter()
                .map(|a| SessionAsn {
                    asn: a.asn,
                    name: clean(&a.name, 120),
                    tag: a.protected.map(|m| {
                        if m == "captcha" {
                            "at most captcha"
                        } else {
                            "never blocked"
                        }
                    }),
                })
                .collect(),
            status: match s.status {
                Some("ban") => ("block", "Block"),
                Some(_) => ("captcha", "Captcha"),
                None => ("ok", "not blocked"),
            },
            protected: protected_ips.contains(&unmap(s.ip)),
        })
        .collect();
    let protected = view
        .protected
        .iter()
        .map(|r| Prot {
            asn: r.kind == "asn",
            value: clean(&r.value, 64),
            name: clean(r.name.as_deref().unwrap_or(""), 120),
            note: clean(&r.note, 300),
            captcha: r.mode == "captcha",
        })
        .collect();
    let browser = view
        .client_ip
        .filter(|ip| !protected_ips.contains(&unmap(*ip)))
        .map(|ip| ip.to_string());
    let mut asns = Vec::new();
    let mut nets = Vec::new();
    for (e, note) in asn_rows {
        match e {
            Exempt::Asn(a) => asns.push(ExAsn {
                asn: a,
                name: clean(names.get(&a).map_or("", |n| n.name.as_str()), 120),
                note: clean(&note, 300),
            }),
            Exempt::Cidr(_) => {}
        }
    }
    for (net, note) in net_rows {
        nets.push(ExNet {
            value: net.to_string(),
            note: clean(&note, 300),
        });
    }
    render(&Body {
        ssh_ok: view.utmp == "ok",
        ssh_status: clean(&view.utmp, 200),
        sessions,
        protected,
        browser,
        asns,
        nets,
        vpn: vpn_count,
    })
}

async fn page(State(state): State<AppState>, ident: Identity, parts: Parts) -> Result<Response, WebError> {
    let body = render(&Allow {
        body: fragment(&state, &parts).await?,
    })?;
    render_page(&state, &ident, "Allow & protect", NavItem::Allow, body).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    ip: String,
    asn: String,
    /// `on` or `1` when the ASNs of the address are protected too.
    with_asn: String,
    mode: String,
    note: String,
    kind: String,
    value: String,
    /// Undo of a removal: where the exemption came from.
    origin: String,
}

async fn finish(state: &AppState, parts: &Parts, toast: serde_json::Value) -> Result<Response, WebError> {
    Ok(done(fragment(state, parts).await?, &toast))
}

fn engine_error(e: &EngineError) -> WebError {
    match e {
        EngineError::NotGlobal(ip) => bad(format!(
            "{ip} is not a public address. Protect the public address you are seen from instead."
        )),
        EngineError::Lookup(_) | EngineError::Source(_) => WebError::status(
            StatusCode::BAD_GATEWAY,
            format!(
                "The network of that address could not be looked up: {}",
                clean(&e.to_string(), 200)
            ),
        ),
        _ => WebError::Internal(e.to_string()),
    }
}

/// Protects an address (and, with `with_asn`, its ASNs), or an ASN alone.
async fn protect(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let mode = parse_mode(&f.mode)?;
    let note = clean(&f.note, 200);
    if f.ip.trim().is_empty() {
        return protect_asn(&state, &ident, &parts, &f.asn, &note, mode).await;
    }
    let ip = parse_ip(&f.ip)?;
    let with_asn = matches!(f.with_asn.as_str(), "on" | "1").then_some(mode);
    let result = state
        .engine()
        .protect_ip(ip, &note, with_asn, &ident.user)
        .await
        .map_err(|e| engine_error(&e))?;
    let text = if with_asn.is_none() {
        format!("{ip} protected")
    } else if result.asns.is_empty() {
        format!("{ip} protected. No network was found for it.")
    } else {
        let list: Vec<String> = result.asns.iter().map(|(a, _)| format!("AS{a}")).collect();
        format!("{ip} and {} protected ({})", list.join(", "), mode_text(mode))
    };
    let mut toast = json!({"text": text});
    if with_asn.is_none() {
        toast["undo"] = undo(
            "/rules/allow/protect/delete",
            TARGET,
            json!({"kind": "ip", "value": ip.to_string()}),
        );
    }
    finish(&state, &parts, toast).await
}

async fn protect_asn(
    state: &AppState,
    ident: &Identity,
    parts: &Parts,
    asn: &str,
    note: &str,
    mode: ProtectMode,
) -> Result<Response, WebError> {
    let asn = parse_asn(asn)?;
    let (now, user, note) = (state.engine().env().now(), ident.user.clone(), note.to_owned());
    let note = if note.is_empty() { format!("by {user}") } else { note };
    let touched = state
        .db()
        .write(move |tx| {
            let mut changed = protection::add_quiet(tx, &Protected::Asn(asn), &note, mode, now)?;
            let touched = rules::apply_protection_quiet(tx, &[asn], mode, now)?;
            changed |= !touched.is_empty();
            if changed {
                bump_rev(tx)?;
            }
            let detail = json!({"ip": null, "asns": [asn], "asn_mode": mode.as_str()});
            audit::record(tx, now, &user, "protect.add", Some(&detail))?;
            Ok(touched)
        })
        .await?;
    let mut text = format!("AS{asn} protected ({})", mode_text(mode));
    if !touched.is_empty() {
        text.push_str(". Its block rule was changed.");
    }
    finish(state, parts, json!({"text": text})).await
}

async fn protect_mode(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let asn = parse_asn(&f.asn)?;
    let mode = match f.mode.as_str() {
        "exempt" => ProtectMode::Exempt,
        "captcha" => ProtectMode::Captcha,
        _ => return Err(bad("The mode must be exempt or captcha")),
    };
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let old = state
        .db()
        .write(move |tx| {
            let old = protection::list(tx)?
                .into_iter()
                .find(|p| p.target == Protected::Asn(asn))
                .map(|p| p.mode);
            if old.is_none() || protection::set_mode(tx, asn, mode, now)?.is_none() {
                return Ok(None);
            }
            rules::apply_protection(tx, &[asn], mode, now)?;
            audit::record(
                tx,
                now,
                &user,
                "protect.mode",
                Some(&json!({"asn": asn, "mode": mode.as_str()})),
            )?;
            Ok(old)
        })
        .await?;
    let Some(old) = old else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That protection no longer exists. Reload the page.",
        ));
    };
    let text = format!("AS{asn}: {}. It takes effect with the next run.", mode_text(mode));
    let toast = json!({
        "text": text,
        "undo": undo("/rules/allow/protect/mode", TARGET, json!({"asn": asn.to_string(), "mode": old.as_str()})),
    });
    finish(&state, &parts, toast).await
}

async fn protect_delete(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let (target, shown) = match f.kind.as_str() {
        "ip" => {
            let ip = parse_ip(&f.value)?;
            (Protected::Ip(ip), ip.to_string())
        }
        "asn" => {
            let asn = parse_asn(&f.value)?;
            (Protected::Asn(asn), format!("AS{asn}"))
        }
        _ => return Err(bad("The kind must be ip or asn")),
    };
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let kind = f.kind.clone();
    let value = match target {
        Protected::Ip(ip) => ip.to_string(),
        Protected::Asn(a) => a.to_string(),
    };
    let old = state
        .db()
        .write(move |tx| {
            let old = protection::list(tx)?.into_iter().find(|p| match (p.target, target) {
                (Protected::Ip(a), Protected::Ip(b)) => unmap(a) == unmap(b),
                (a, b) => a == b,
            });
            if protection::delete(tx, &target)? == 0 {
                return Ok(None);
            }
            audit::record(
                tx,
                now,
                &user,
                "protect.delete",
                Some(&json!({"kind": kind, "value": value})),
            )?;
            Ok(old)
        })
        .await?;
    let Some(old) = old else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That protection no longer exists. Reload the page.",
        ));
    };
    let mut values = json!({"note": old.note});
    match target {
        Protected::Ip(ip) => values["ip"] = json!(ip.to_string()),
        Protected::Asn(a) => {
            values["asn"] = json!(a.to_string());
            values["mode"] = json!(old.mode.as_str());
        }
    }
    let toast = json!({
        "text": format!("{shown} is no longer protected"),
        "undo": undo("/rules/allow/protect", TARGET, values),
    });
    finish(&state, &parts, toast).await
}

/// The stored text of a network named by `s`, whatever its size (deleting an exemption must work for any value).
fn parsed_net(s: &str) -> Result<IpNet, WebError> {
    let nets = parse_lenient([s.trim()]);
    let Some(net) = nets.first().copied() else {
        return Err(bad(format!("Not an address or network: {}", clean(s, 64))));
    };
    Ok(net.trunc())
}

/// Refuses an exempt network that is too large (also used by the import).
pub(crate) fn check_exempt_size(net: &IpNet) -> Result<(), WebError> {
    let min = match net {
        IpNet::V4(_) => MIN_PREFIX_V4,
        IpNet::V6(_) => MIN_PREFIX_V6,
    };
    if net.prefix_len() < min {
        return Err(bad(format!("{net} is too large for an exemption (at most /{min})")));
    }
    Ok(())
}

/// The stored text of an exempt network to add, or why it is refused.
fn exempt_net(s: &str) -> Result<IpNet, WebError> {
    let net = parsed_net(s)?;
    check_exempt_size(&net)?;
    Ok(net)
}

/// Where the exemption `item` is stored: its source and value text.
fn exempt_key(item: &Exempt) -> (Source, String) {
    match item {
        Exempt::Asn(a) => (Source::Asn, a.to_string()),
        Exempt::Cidr(n) => (Source::Cidr, n.trunc().to_string()),
    }
}

/// The filter that finds the stored exemption at `key`.
fn exempt_filter(key: &(Source, String)) -> Filter<'_> {
    Filter {
        source: Some(key.0),
        value: Some(&key.1),
        effects: Some(&[Effect::Allow]),
        locked: Some(false),
        active_at: None,
    }
}

async fn exempt_add(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let (item, kind, value, shown) = match f.kind.as_str() {
        "asn" => {
            let a = parse_asn(&f.value)?;
            (Exempt::Asn(a), "asn", a.to_string(), format!("AS{a}"))
        }
        "cidr" => {
            let n = exempt_net(&f.value)?;
            (Exempt::Cidr(n), "cidr", n.to_string(), n.to_string())
        }
        _ => return Err(bad("The kind must be asn or cidr")),
    };
    let note = clean(&f.note, 300);
    let origin = if f.origin.is_empty() {
        Origin::Manual
    } else {
        Origin::from(clean(&f.origin, 64))
    };
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let key = exempt_key(&item);
    let row = (item, note);
    let detail = json!({"kind": kind, "value": value});
    let previous = state
        .db()
        .write(move |tx| {
            let previous = policies::list(tx, &exempt_filter(&key), Order::Id)?.into_iter().next();
            exemptions::add(tx, &[row], origin, now)?;
            audit::record(tx, now, &user, "exemption.add", Some(&detail))?;
            Ok(previous)
        })
        .await?;
    // An add that replaced an exemption goes back to it; a new one goes away again.
    let undo = match previous {
        Some(old) => undo(
            "/rules/allow/exempt",
            TARGET,
            json!({"kind": kind, "value": value, "note": old.note, "origin": old.origin.as_str()}),
        ),
        None => undo(
            "/rules/allow/exempt/delete",
            TARGET,
            json!({"kind": kind, "value": value}),
        ),
    };
    let toast = json!({
        "text": format!("{shown} is exempt. It takes effect with the next run."),
        "undo": undo,
    });
    finish(&state, &parts, toast).await
}

async fn exempt_delete(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let (item, kind, value, shown) = match f.kind.as_str() {
        "asn" => {
            let a = parse_asn(&f.value)?;
            (Exempt::Asn(a), "asn", a.to_string(), format!("AS{a}"))
        }
        "cidr" => {
            let n = parsed_net(&f.value)?;
            (Exempt::Cidr(n), "cidr", n.to_string(), n.to_string())
        }
        _ => return Err(bad("The kind must be asn or cidr")),
    };
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let (k, v) = (kind, value.clone());
    let key = exempt_key(&item);
    let old = state
        .db()
        .write(move |tx| {
            let old = policies::list(tx, &exempt_filter(&key), Order::Id)?.into_iter().next();
            if exemptions::delete(tx, &item)? == 0 {
                return Ok(None);
            }
            audit::record(
                tx,
                now,
                &user,
                "exemption.delete",
                Some(&json!({"kind": k, "value": v})),
            )?;
            Ok(old)
        })
        .await?;
    let Some(old) = old else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That exemption no longer exists. Reload the page.",
        ));
    };
    let toast = json!({
        "text": format!("{shown} is no longer exempt"),
        "undo": undo("/rules/allow/exempt", TARGET, json!({"kind": kind, "value": value, "note": old.note, "origin": old.origin.as_str()})),
    });
    finish(&state, &parts, toast).await
}
