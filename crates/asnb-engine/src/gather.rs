//! All I/O of an evaluation: reads the policies and settings and loads the data they need, as [`Inputs`].
//!
//! `Fresh` and `Cached` fail closed: data that cannot be loaded is an error. `LocalOnly` (Check IP) never touches the
//! network; data that is not at hand becomes a line in `problems` and the policy that needs it contributes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use asnb_sources::vpn::{self, VpnEntry};
use asnb_sources::{SourceError, Sources};
use asnb_store::policies::{Effect, Filter, Order, Policy, Source, list, lists};
use asnb_store::settings::{self, keys};
use asnb_store::{Db, asn_names};

use crate::env::Env;
use crate::error::{EngineError, LookupError};
use crate::inputs::{DropEntry, Inputs, VpnIps};
use crate::lookup::{Lookup, Mode};

/// What gathering needs.
#[derive(Clone)]
pub struct Parts {
    pub db: Db,
    pub lookup: Lookup,
    pub sources: Arc<dyn Sources>,
    pub env: Env,
}

fn asn_of(p: &Policy) -> Option<u32> {
    p.value.trim().parse().ok()
}

/// An error in a mode that must have the data; in `LocalOnly` a problem that the caller records.
fn missing(mode: Mode, problems: &mut Vec<String>, e: LookupError) -> Result<(), EngineError> {
    match (mode, e) {
        (Mode::LocalOnly, LookupError::NotLoaded(what)) => {
            problems.push(format!("{what} not loaded yet"));
            Ok(())
        }
        (_, e) => Err(e.into()),
    }
}

pub async fn gather(parts: &Parts, mode: Mode) -> Result<Inputs, EngineError> {
    let now = parts.env.now();
    let (policies, include_ipv6, vpn_modes) = parts
        .db
        .read(move |c| {
            let f = Filter {
                active_at: Some(now),
                ..Filter::default()
            };
            Ok((
                list(c, &f, Order::SourceValue)?,
                settings::get(c, &keys::INCLUDE_IPV6)?,
                settings::get(c, &keys::VPN_MODES)?,
            ))
        })
        .await?;
    let routing = parts.lookup.routing_status().await?;
    let mut problems: Vec<String> = Vec::new();

    let vpn = gather_vpn(parts, &policies, mode, &mut problems).await?;

    let list_on = policies.iter().any(|p| {
        p.source == Source::List && p.value == lists::SPAMHAUS && matches!(p.effect, Effect::Ban | Effect::Captcha)
    });
    let mut spamhaus = None;
    if list_on {
        match parts.lookup.spamhaus(mode).await {
            Ok(rows) => {
                spamhaus = Some(
                    rows.into_iter()
                        .map(|d| DropEntry {
                            asn: d.asn,
                            name: d.name,
                            cc: d.cc,
                        })
                        .collect::<Vec<_>>(),
                );
            }
            Err(e) => missing(mode, &mut problems, e)?,
        }
    }

    // every ASN that the evaluation looks at
    let asn_with = |effects: &[Effect], locked: bool| -> BTreeSet<u32> {
        policies
            .iter()
            .filter(|p| p.source == Source::Asn && p.locked == locked && effects.contains(&p.effect))
            .filter_map(asn_of)
            .collect()
    };
    let exempt = asn_with(&[Effect::Allow], false);
    let guarded: BTreeSet<u32> = asn_with(&[Effect::Allow], true)
        .into_iter()
        .chain(asn_with(&[Effect::Cap], true))
        .chain(asn_with(&[Effect::Cap], false))
        .collect();
    let mut rule_asns: BTreeSet<u32> = asn_with(&[Effect::Ban, Effect::Captcha], false);
    rule_asns.extend(spamhaus.iter().flatten().map(|d| d.asn));
    let must_have: BTreeSet<u32> = exempt.union(&guarded).copied().collect();
    let wanted: Vec<u32> = must_have.union(&rule_asns).copied().collect();
    let mut prefixes = load_prefixes(parts, &wanted, mode, &mut problems).await?;
    if mode == Mode::LocalOnly {
        // an exemption without prefixes would stop a run; here it is only reported
        for a in &must_have {
            if prefixes.get(a).is_some_and(Vec::is_empty) {
                prefixes.remove(a);
                problems.push(format!("AS{a}: no prefixes"));
            }
        }
    }

    let named: Vec<u32> = policies
        .iter()
        .filter(|p| p.source == Source::Asn && !p.locked && matches!(p.effect, Effect::Ban | Effect::Captcha))
        .filter(|p| p.name.is_empty())
        .filter_map(asn_of)
        .collect();
    let names = parts
        .db
        .read(move |c| asn_names::infos(c, &named))
        .await?
        .into_iter()
        .map(|(a, n)| (a, n.name))
        .collect();

    Ok(Inputs {
        now,
        include_ipv6,
        vpn_modes,
        policies,
        prefixes,
        vpn,
        spamhaus,
        sessions: parts.env.sessions(),
        routing,
        asn_names: names,
        problems,
    })
}

async fn load_prefixes(
    parts: &Parts,
    asns: &[u32],
    mode: Mode,
    problems: &mut Vec<String>,
) -> Result<BTreeMap<u32, Vec<String>>, EngineError> {
    if asns.is_empty() {
        return Ok(BTreeMap::new());
    }
    match parts.lookup.prefixes_many(asns, mode).await {
        Ok(found) => Ok(found),
        Err(LookupError::NotLoaded(_)) if mode == Mode::LocalOnly => {
            // some are missing: take what is there, one by one
            let mut out = BTreeMap::new();
            for a in asns {
                match parts.lookup.prefixes_many(&[*a], mode).await {
                    Ok(found) => out.extend(found),
                    Err(LookupError::NotLoaded(_)) => problems.push(format!("AS{a}: prefixes not loaded yet")),
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(out)
        }
        Err(e) => Err(e.into()),
    }
}

async fn gather_vpn(
    parts: &Parts,
    policies: &[Policy],
    mode: Mode,
    problems: &mut Vec<String>,
) -> Result<BTreeMap<String, VpnIps>, EngineError> {
    let mut selected: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for p in policies
        .iter()
        .filter(|p| p.source == Source::Vpn && p.effect == Effect::Allow)
    {
        let (provider, cc) = p.value.split_once(':').unwrap_or((&p.value, ""));
        selected.entry(provider).or_default().insert(cc);
    }
    let mut out = BTreeMap::new();
    for (id, countries) in selected {
        let Some(provider) = vpn::provider(id) else {
            let text = format!("Unknown VPN provider {id} – remove it under VPN exemptions");
            if mode == Mode::LocalOnly {
                problems.push(text);
                continue;
            }
            return Err(SourceError::Invalid(text).into());
        };
        let list = match parts.lookup.vpn_list(provider, mode).await {
            Ok(l) => l,
            Err(e) => {
                missing(mode, problems, e)?;
                continue;
            }
        };
        let mut by_country = BTreeMap::new();
        for cc in countries {
            // without the network, hostnames cannot be resolved: only the addresses in the list count
            let entries: Vec<VpnEntry> = if mode == Mode::LocalOnly {
                list.entries
                    .iter()
                    .filter(|e| e.value.trim().parse::<std::net::IpAddr>().is_ok())
                    .cloned()
                    .collect()
            } else {
                list.entries.clone()
            };
            let ips = vpn::ips(parts.sources.as_ref(), provider, &entries, cc).await?;
            let skipped = mode == Mode::LocalOnly
                && list
                    .entries
                    .iter()
                    .any(|e| e.cc.eq_ignore_ascii_case(cc) && e.value.trim().parse::<std::net::IpAddr>().is_err());
            if skipped {
                problems.push(format!(
                    "{} {cc}: server addresses are hostnames and not resolved here",
                    provider.name
                ));
            }
            if ips.is_empty() {
                if skipped {
                    continue;
                }
                let text = format!(
                    "{} {cc}: no server IPs found – the provider no longer lists this country; remove it under VPN exemptions",
                    provider.name
                );
                if mode == Mode::LocalOnly {
                    problems.push(text);
                    continue;
                }
                return Err(SourceError::Invalid(text).into());
            }
            by_country.insert(cc.to_owned(), ips);
        }
        out.insert(
            id.to_owned(),
            VpnIps {
                name: provider.name.to_owned(),
                by_country,
            },
        );
    }
    Ok(out)
}
