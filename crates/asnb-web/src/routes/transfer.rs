//! Export and import of the rules (docs/export-format.md).

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_engine::lookup::Mode;
use asnb_net::{clean, is_global_addr};
use asnb_store::policies::exemptions::{self, Exempt};
use asnb_store::policies::protection::{self, ProtectMode};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::vpn;
use asnb_store::policies::{Block, Origin, lists};
use asnb_store::settings::{self, VpnMode, keys};
use asnb_store::{asn_names, audit, watch};
use axum::Router;
use axum::extract::{Multipart, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::{Identity, Subject, check_unsafe};
use crate::routes::request_ip;
use crate::{AppState, WebError};

const MAX_ASNS: usize = 5000;
const MAX_WATCH: usize = 1000;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/export", get(export))
        .route("/import", post(import))
}

#[derive(Serialize)]
struct Export {
    version: u8,
    asns: Vec<ExportAsn>,
    vpn: Vec<ExportVpn>,
    vpn_modes: BTreeMap<String, VpnMode>,
    lists: BTreeMap<&'static str, Value>,
    exemptions: Vec<ExportExempt>,
    watch: Vec<ExportWatch>,
}

#[derive(Serialize)]
struct ExportAsn {
    asn: u32,
    name: String,
    action: &'static str,
    note: String,
    expires_at: Option<f64>,
    origin: String,
}

#[derive(Serialize)]
struct ExportVpn {
    provider: String,
    country: String,
}

#[derive(Serialize)]
struct ExportExempt {
    kind: &'static str,
    value: String,
    note: String,
}

#[derive(Serialize)]
struct ExportWatch {
    ip: String,
    note: String,
}

async fn export(State(state): State<AppState>, _ident: Identity) -> Result<Response, WebError> {
    let doc = state
        .db()
        .read(|c| {
            let asns = rules::list(c)?
                .into_iter()
                .map(|r| ExportAsn {
                    asn: r.asn,
                    name: r.name,
                    action: r.action.as_str(),
                    note: r.note,
                    expires_at: r.expires_at,
                    origin: r.origin.as_str().to_owned(),
                })
                .collect();
            let vpn = vpn::selections(c)?
                .into_iter()
                .flat_map(|(provider, ccs)| {
                    ccs.into_iter().map(move |country| ExportVpn {
                        provider: provider.clone(),
                        country,
                    })
                })
                .collect();
            let mut lists = BTreeMap::new();
            if let Some(b) = lists::spamhaus(c)? {
                lists.insert("spamhaus_asndrop", json!({"action": b.as_str()}));
            }
            let exemptions = exemptions::list(c)?
                .into_iter()
                .map(|(e, note)| match e {
                    Exempt::Asn(n) => ExportExempt {
                        kind: "asn",
                        value: n.to_string(),
                        note,
                    },
                    Exempt::Cidr(net) => ExportExempt {
                        kind: "cidr",
                        value: net.trunc().to_string(),
                        note,
                    },
                })
                .collect();
            let watch = watch::list(c)?
                .into_iter()
                .map(|w| ExportWatch { ip: w.ip, note: w.note })
                .collect();
            Ok(Export {
                version: 2,
                asns,
                vpn,
                vpn_modes: settings::get_strict(c, &keys::VPN_MODES)?,
                lists,
                exemptions,
                watch,
            })
        })
        .await?;
    let body = serde_json::to_string(&doc).map_err(|e| WebError::Internal(format!("export: {e}")))?;
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response())
}

#[derive(Deserialize)]
struct Doc {
    version: Value,
    #[serde(default)]
    asns: Vec<AsnIn>,
    #[serde(default)]
    vpn: Vec<VpnIn>,
    #[serde(default)]
    vpn_modes: Option<BTreeMap<String, VpnMode>>,
    #[serde(default)]
    exemptions: Vec<ExemptIn>,
    #[serde(default)]
    watch: Vec<WatchIn>,
    #[serde(default)]
    lists: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct AsnIn {
    asn: u64,
    #[serde(default)]
    name: String,
    action: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    expires_at: Option<f64>,
}

#[derive(Deserialize)]
struct VpnIn {
    provider: String,
    country: String,
}

#[derive(Deserialize)]
struct ExemptIn {
    kind: String,
    value: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct WatchIn {
    ip: String,
    #[serde(default)]
    note: String,
}

fn bad(message: impl Into<String>) -> WebError {
    WebError::status(StatusCode::BAD_REQUEST, message)
}

fn too_long(what: &str, text: &str, max: usize) -> Result<(), WebError> {
    if text.chars().count() > max {
        return Err(bad(format!("{what} is longer than {max} characters")));
    }
    Ok(())
}

/// What a valid file holds, ready to write.
struct Plan {
    rules: Vec<NewAsnRule>,
    exemptions: Vec<(Exempt, String)>,
    watch: Vec<(IpAddr, String)>,
    pairs: Vec<(String, String)>,
    modes: BTreeMap<String, VpnMode>,
    spamhaus: Option<Block>,
}

fn block(action: &str) -> Option<Block> {
    match action {
        "ban" => Some(Block::Ban),
        "captcha" => Some(Block::Captcha),
        _ => None,
    }
}

const IP_RULE: &str = "IP rules cannot block or captcha. Block the network or its AS instead.";

/// Checks the whole file; nothing is written before this passes.
fn validate(bytes: &[u8]) -> Result<Plan, WebError> {
    let doc: Doc = serde_json::from_slice(bytes)
        .map_err(|e| bad(format!("Invalid import file: {}", clean(&e.to_string(), 200))))?;
    let version = doc.version.as_f64().filter(|v| *v == 1.0 || *v == 2.0);
    if version.is_none() {
        return Err(bad("Unsupported export version (1 and 2 are supported)"));
    }
    // Single addresses can be exempt or watched, never blocked: the engine would ignore such a rule.
    let ip_list = ["ips", "ip_rules"].iter().any(|k| {
        doc.other
            .get(*k)
            .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
    });
    if ip_list {
        return Err(bad(IP_RULE));
    }
    if doc
        .exemptions
        .iter()
        .any(|e| e.kind == "ip" && e.action.as_deref().is_some_and(|a| block(a).is_some()))
    {
        return Err(bad(IP_RULE));
    }
    if doc.asns.len() > MAX_ASNS || doc.vpn.len() > MAX_ASNS || doc.exemptions.len() > MAX_ASNS {
        return Err(bad(format!("At most {MAX_ASNS} entries per list")));
    }
    if doc.watch.len() > MAX_WATCH {
        return Err(bad(format!("At most {MAX_WATCH} watched addresses")));
    }
    let mut rules = Vec::new();
    for a in &doc.asns {
        let asn = u32::try_from(a.asn)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| bad(format!("Invalid ASN: {}", a.asn)))?;
        let action = block(&a.action).ok_or_else(|| bad(format!("Invalid action for AS{asn}")))?;
        too_long("An ASN name", &a.name, 200)?;
        too_long("An ASN note", &a.note, 500)?;
        if a.expires_at.is_some_and(|x| !(x > 0.0 && x < 4_102_444_800.0)) {
            return Err(bad(format!("Invalid expiry for AS{asn}")));
        }
        rules.push(NewAsnRule {
            asn,
            name: a.name.clone(),
            action,
            note: a.note.clone(),
            origin: Origin::Import,
            expires_at: a.expires_at,
        });
    }
    let mut exemptions = Vec::new();
    for e in &doc.exemptions {
        too_long("An exemption value", &e.value, 64)?;
        too_long("An exemption note", &e.note, 300)?;
        let item = match e.kind.as_str() {
            "asn" => e.value.trim().parse::<u32>().ok().filter(|n| *n > 0).map(Exempt::Asn),
            "cidr" => asnb_net::parse_lenient([e.value.as_str()])
                .into_iter()
                .next()
                .map(Exempt::Cidr),
            _ => None,
        };
        let item = item.ok_or_else(|| bad(format!("Invalid: {}", clean(&e.value, 64))))?;
        // The same limit as the Allow page: one broken line must not exempt a large part of the internet.
        if let Exempt::Cidr(net) = &item {
            crate::pages::allow::check_exempt_size(net)?;
        }
        exemptions.push((item, e.note.clone()));
    }
    let mut watch = Vec::new();
    for w in &doc.watch {
        too_long("A watch note", &w.note, 300)?;
        let ip =
            w.ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| bad(format!("Not a valid IP: {}", clean(&w.ip, 64))))?;
        watch.push((ip, w.note.clone()));
    }
    let mut pairs = Vec::new();
    for v in &doc.vpn {
        too_long("A VPN provider", &v.provider, 64)?;
        too_long("A VPN country", &v.country, 8)?;
        let country = v.country.to_ascii_uppercase();
        let known = asnb_sources::vpn::provider(&v.provider).is_some();
        if known && country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()) {
            pairs.push((v.provider.clone(), country));
        }
    }
    let modes = doc
        .vpn_modes
        .unwrap_or_default()
        .into_iter()
        .filter(|(p, _)| asnb_sources::vpn::provider(p).is_some())
        .collect();
    let spamhaus = doc
        .lists
        .as_ref()
        .and_then(|l| l.get("spamhaus_asndrop"))
        .and_then(|v| v.get("action"))
        .and_then(Value::as_str)
        .and_then(block);
    Ok(Plan {
        rules,
        exemptions,
        watch,
        pairs,
        modes,
        spamhaus,
    })
}

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

async fn import(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    mut multipart: Multipart,
) -> Result<Response, WebError> {
    let (mut file, mut confirm, mut csrf) = (None, false, None);
    while let Some(field) = multipart.next_field().await.map_err(|_| bad("Invalid upload"))? {
        match field.name().unwrap_or("") {
            "file" => {
                file = Some(
                    field
                        .bytes()
                        .await
                        .map_err(|_| bad("The file is too large or damaged"))?,
                )
            }
            "confirm_own" => confirm = truthy(&field.text().await.map_err(|_| bad("Invalid upload"))?),
            "_csrf" => csrf = Some(field.text().await.map_err(|_| bad("Invalid upload"))?),
            _ => {}
        }
    }
    check_unsafe(&state, &parts, Subject::Identity(&ident), csrf.as_deref()).await?;
    let file = file.ok_or_else(|| bad("No file was uploaded"))?;
    let plan = validate(&file)?;

    // Self-protection: protected ASNs cannot be blocked.
    let asns: Vec<u32> = plan.rules.iter().map(|r| r.asn).collect();
    let (exempt, captcha_only, ruled) = state
        .db()
        .read(|c| {
            Ok((
                protection::asns(c, Some(ProtectMode::Exempt))?,
                protection::asns(c, Some(ProtectMode::Captcha))?,
                rules::list(c)?.into_iter().map(|r| r.asn).collect::<Vec<_>>(),
            ))
        })
        .await?;
    let hit: Vec<String> = asns
        .iter()
        .filter(|a| exempt.contains(a))
        .map(|a| format!("AS{a}"))
        .collect();
    if !hit.is_empty() {
        return Err(bad(format!(
            "Self-protection: {} is protected and cannot be blocked",
            hit.join(", ")
        )));
    }
    let hit: Vec<String> = plan
        .rules
        .iter()
        .filter(|r| r.action == Block::Ban && captcha_only.contains(&r.asn))
        .map(|r| format!("AS{}", r.asn))
        .collect();
    if !hit.is_empty() {
        return Err(bad(format!(
            "Self-protection: {} is protected against bans – use Captcha",
            hit.join(", ")
        )));
    }

    // Own network: only ASNs without a rule count.
    let ip_text = request_ip(&state, &parts).await;
    if let Ok(ip) = ip_text.parse::<IpAddr>().map(asnb_net::unmap)
        && !confirm
        && is_global_addr(ip)
        && let Ok(info) = state.engine().lookup().ip_info(ip, Mode::Cached).await
    {
        let mut own: Vec<u32> = info
            .asns
            .into_iter()
            .filter(|a| asns.contains(a) && !ruled.contains(a))
            .collect();
        own.sort_unstable();
        if let Some(first) = own.first() {
            return Err(WebError::status(
                StatusCode::CONFLICT,
                format!(
                    "AS{first} is the network you are connected from ({ip}). Blocking it can lock you out of this page. Repeat the import with the confirmation to go on."
                ),
            ));
        }
    }

    let (user, now) = (ident.user.clone(), state.engine().env().now());
    let summary = format!(
        "Imported: {} network rules, {} exemptions, {} VPN countries, {} watched IPs",
        plan.rules.len(),
        plan.exemptions.len(),
        plan.pairs.len(),
        plan.watch.len()
    );
    let counts = json!({
        "asns": plan.rules.len(),
        "exemptions": plan.exemptions.len(),
        "watch": plan.watch.len(),
        "vpn": plan.pairs.len(),
        "confirmed_own_network": confirm,
    });
    state
        .db()
        .write(move |tx| {
            let mut rows = plan.rules;
            let missing: Vec<u32> = rows.iter().filter(|r| r.name.is_empty()).map(|r| r.asn).collect();
            if !missing.is_empty() {
                let names = asn_names::infos(tx, &missing)?;
                for r in rows.iter_mut().filter(|r| r.name.is_empty()) {
                    if let Some(n) = names.get(&r.asn) {
                        r.name.clone_from(&n.name);
                    }
                }
            }
            rules::upsert(tx, &rows, now)?;
            exemptions::add(tx, &plan.exemptions, Origin::Import, now)?;
            watch::add(tx, &plan.watch)?;
            vpn::add(tx, &plan.pairs, &plan.modes, Origin::Import, now)?;
            if let Some(b) = plan.spamhaus {
                lists::set_spamhaus(tx, Some(b), now)?;
            }
            audit::record(tx, now, &user, "import", Some(&counts))?;
            Ok(())
        })
        .await?;
    let mut reply = (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        "{\"ok\":true}",
    )
        .into_response();
    if parts.headers.get("hx-request").is_some_and(|v| v == "true") {
        reply.headers_mut().insert(
            axum::http::HeaderName::from_static("hx-trigger"),
            crate::util::toast_header(&json!({"text": summary})),
        );
    }
    Ok(reply)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn message(json: &str) -> String {
        match validate(json.as_bytes()) {
            Ok(_) => String::new(),
            Err(WebError::Status(_, m)) => m,
            Err(_) => "other".to_owned(),
        }
    }

    #[test]
    fn import_rejects_ip_rules_that_block() {
        assert_eq!(message(r#"{"version":2,"asns":[{"asn":64500,"action":"ban"}]}"#), "");
        assert_eq!(message(r#"{"version":2,"ips":[]}"#), "");
        assert_eq!(
            message(r#"{"version":2,"ips":[{"ip":"192.0.2.1","action":"ban"}]}"#),
            IP_RULE
        );
        assert_eq!(
            message(r#"{"version":2,"ip_rules":[{"ip":"192.0.2.1","action":"captcha"}]}"#),
            IP_RULE
        );
        assert_eq!(
            message(r#"{"version":2,"exemptions":[{"kind":"ip","value":"192.0.2.1","action":"ban"}]}"#),
            IP_RULE
        );
        // an ip exemption without a blocking action is still not a valid kind
        assert!(message(r#"{"version":2,"exemptions":[{"kind":"ip","value":"192.0.2.1"}]}"#).starts_with("Invalid"));
    }
}
