//! VPN providers: which countries' server addresses are cut out of the blocks.

use askama::Template;
use asnb_engine::lookup::Mode;
use asnb_net::clean;
use asnb_sources::vpn::{self, PROVIDERS, Provider};
use asnb_store::audit;
use asnb_store::policies::vpn as selections;
use asnb_store::settings::{VpnMode, get_strict, keys};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use super::ui::{bad, done, plural, render, undo};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::shell::{NavItem, render_page};
use crate::{AppState, WebError};

const TARGET: &str = "#vpn";
const MAX_COUNTRIES: usize = 300;
const CONTINENTS: [(&str, &str); 8] = [
    ("EU", "Europe"),
    ("NA", "North America"),
    ("SA", "South America"),
    ("AS", "Asia"),
    ("OC", "Oceania"),
    ("AF", "Africa"),
    ("AN", "Antarctica"),
    ("", "Other"),
];

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/rules/allow/vpn", get(page_default))
        .route("/rules/allow/vpn/{id}", get(page).post(save))
        .route("/rules/allow/vpn/{id}/countries", get(countries_fragment))
}

struct Prov {
    id: &'static str,
    name: &'static str,
    count: usize,
    current: bool,
}

struct Cty {
    code: String,
    name: String,
    servers: u32,
    checked: bool,
}

struct Group {
    name: &'static str,
    countries: Vec<Cty>,
    selected: usize,
}

#[derive(Template)]
#[template(path = "vpn_countries.html")]
struct Countries<'a> {
    id: &'a str,
    net: bool,
    selected: usize,
    /// The page asks for the list itself.
    pending: bool,
    error: Option<String>,
    groups: Vec<Group>,
    /// Selected codes that the provider's list does not have; kept when saving.
    extra: Vec<String>,
}

#[derive(Template)]
#[template(path = "vpn_body.html")]
struct Body {
    providers: Vec<Prov>,
    name: &'static str,
    note: &'static str,
    exit: Option<(u32, String)>,
    countries: String,
}

#[derive(Template)]
#[template(path = "vpn.html")]
struct Vpn {
    body: String,
}

fn find(id: &str) -> Result<&'static Provider, WebError> {
    vpn::provider(id).ok_or_else(|| WebError::status(StatusCode::NOT_FOUND, "Unknown VPN provider"))
}

fn lookup_text(e: &impl std::fmt::Display) -> String {
    clean(&e.to_string(), 200)
}

/// The country form of `p`; `mode` says whether the list may be downloaded.
async fn countries(state: &AppState, p: &'static Provider, mode: Mode) -> Result<String, WebError> {
    let (sel, net) = state
        .db()
        .read(move |c| {
            let sel = selections::selections(c)?.remove(p.id).unwrap_or_default();
            let net = get_strict(c, &keys::VPN_MODES)?.get(p.id) == Some(&VpnMode::Net);
            Ok((sel, net))
        })
        .await?;
    let mut view = Countries {
        id: p.id,
        net,
        selected: sel.len(),
        pending: false,
        error: None,
        groups: Vec::new(),
        extra: Vec::new(),
    };
    match state.engine().lookup().vpn_list(p, mode).await {
        Err(_) if mode == Mode::LocalOnly => view.pending = true,
        Err(e) => view.error = Some(lookup_text(&e)),
        Ok(found) => {
            let all = vpn::countries(&found.entries);
            view.extra = sel
                .iter()
                .filter(|cc| !all.iter().any(|c| &c.code == *cc))
                .cloned()
                .collect();
            view.groups = CONTINENTS
                .iter()
                .filter_map(|(code, name)| {
                    let countries: Vec<Cty> = all
                        .iter()
                        .filter(|c| c.continent == *code)
                        .map(|c| Cty {
                            checked: sel.contains(&c.code),
                            code: c.code.clone(),
                            name: clean(&c.name, 60),
                            servers: c.servers,
                        })
                        .collect();
                    let selected = countries.iter().filter(|c| c.checked).count();
                    (!countries.is_empty()).then_some(Group {
                        name,
                        countries,
                        selected,
                    })
                })
                .collect();
        }
    }
    render(&view)
}

async fn body(state: &AppState, p: &'static Provider, mode: Mode) -> Result<String, WebError> {
    let sel = state.db().read(selections::selections).await?;
    let providers = PROVIDERS
        .iter()
        .map(|q| Prov {
            id: q.id,
            name: q.name,
            count: sel.get(q.id).map_or(0, Vec::len),
            current: q.id == p.id,
        })
        .collect();
    let exit = match p.exit_asn {
        Some(a) => {
            let name = state
                .db()
                .read(move |c| Ok(asnb_store::asn_names::info(c, a)?.map(|n| n.name)))
                .await?;
            Some((a, clean(&name.unwrap_or_default(), 120)))
        }
        None => None,
    };
    render(&Body {
        providers,
        name: p.name,
        note: p.note,
        exit,
        countries: countries(state, p, mode).await?,
    })
}

async fn render_vpn(state: &AppState, ident: &Identity, p: &'static Provider) -> Result<Response, WebError> {
    let html = render(&Vpn {
        body: body(state, p, Mode::LocalOnly).await?,
    })?;
    render_page(state, ident, "VPN providers", NavItem::Allow, html).await
}

async fn page_default(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    render_vpn(&state, &ident, &PROVIDERS[0]).await
}

async fn page(State(state): State<AppState>, ident: Identity, Path(id): Path<String>) -> Result<Response, WebError> {
    render_vpn(&state, &ident, find(&id)?).await
}

async fn countries_fragment(
    State(state): State<AppState>,
    _ident: Identity,
    Path(id): Path<String>,
) -> Result<Response, WebError> {
    Ok(Html(countries(&state, find(&id)?, Mode::Cached).await?).into_response())
}

/// The selected country codes and mode of a form body. `country` repeats, so the body is read by hand.
fn parse_form(bytes: &[u8]) -> Result<(Vec<String>, VpnMode, bool), WebError> {
    let mut codes = Vec::new();
    let (mut mode, mut clear) = (VpnMode::Exact, false);
    for (k, v) in url::form_urlencoded::parse(bytes) {
        match k.as_ref() {
            "country" => {
                let cc = v.trim().to_ascii_uppercase();
                if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                    return Err(bad("Country codes must have two letters"));
                }
                codes.push(cc);
            }
            "mode" => {
                mode = match v.as_ref() {
                    "exact" => VpnMode::Exact,
                    "net" => VpnMode::Net,
                    _ => return Err(bad("The mode must be exact or net")),
                }
            }
            "clear" => clear = v == "1",
            _ => {}
        }
    }
    codes.sort();
    codes.dedup();
    if codes.len() > MAX_COUNTRIES {
        return Err(bad(format!("At most {MAX_COUNTRIES} countries")));
    }
    Ok((codes, mode, clear))
}

fn mode_value(m: VpnMode) -> &'static str {
    match m {
        VpnMode::Exact => "exact",
        VpnMode::Net => "net",
    }
}

async fn save(
    State(state): State<AppState>,
    ident: Identity,
    Path(id): Path<String>,
    parts: Parts,
    bytes: Bytes,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let p = find(&id)?;
    let (mut codes, mode, clear) = parse_form(&bytes)?;
    if clear {
        codes.clear();
    }
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let provider = p.id;
    let new = codes.clone();
    let old = state
        .db()
        .write(move |tx| {
            let old = (
                selections::selections(tx)?.remove(provider).unwrap_or_default(),
                get_strict(tx, &keys::VPN_MODES)?
                    .get(provider)
                    .copied()
                    .unwrap_or(VpnMode::Exact),
            );
            selections::select(tx, provider, &new, mode, now)?;
            let detail = json!({"provider": provider, "countries": new, "mode": mode_value(mode)});
            audit::record(tx, now, &user, "vpn.put", Some(&detail))?;
            Ok(old)
        })
        .await?;
    let text = if codes.is_empty() {
        format!("{}: no countries selected", p.name)
    } else {
        format!("{}: {} saved", p.name, plural(codes.len(), "country", "countries"))
    };
    let toast = json!({
        "text": text,
        "undo": undo(
            &format!("/rules/allow/vpn/{}", p.id),
            TARGET,
            json!({"mode": mode_value(old.1), "country": old.0}),
        ),
    });
    Ok(done(body(&state, p, Mode::LocalOnly).await?, &toast))
}
