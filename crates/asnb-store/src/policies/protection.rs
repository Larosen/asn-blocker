//! Self-protection: addresses that are never blocked, and ASNs that are never blocked (`Exempt`) or at most get a
//! captcha (`Captcha`). The locked policies.

use std::collections::BTreeSet;
use std::net::IpAddr;

use asnb_net::unmap;
use rusqlite::{Connection, Transaction};

use super::{
    Effect, Filter, NewPolicy, Order, Origin, Source, asn_of, delete as delete_policies, delete_raw,
    list as list_policies, net_of,
};
use crate::StoreError;
use crate::settings::bump_rev;

/// What a protected ASN gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectMode {
    /// Never blocked.
    Exempt,
    /// At most behind a captcha, never banned.
    Captcha,
}

impl ProtectMode {
    fn effect(self) -> Effect {
        match self {
            ProtectMode::Exempt => Effect::Allow,
            ProtectMode::Captcha => Effect::Cap,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ProtectMode::Exempt => "exempt",
            ProtectMode::Captcha => "captcha",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protected {
    Ip(IpAddr),
    Asn(u32),
}

impl Protected {
    fn source(&self) -> Source {
        match self {
            Protected::Ip(_) => Source::Ip,
            Protected::Asn(_) => Source::Asn,
        }
    }

    /// The stored text; an IPv4-mapped IPv6 address is stored as IPv4.
    fn value(&self) -> String {
        match self {
            Protected::Ip(ip) => unmap(*ip).to_string(),
            Protected::Asn(asn) => asn.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Protection {
    pub target: Protected,
    pub note: String,
    pub created: f64,
    pub mode: ProtectMode,
}

fn locked<'a>(source: Source) -> Filter<'a> {
    Filter {
        source: Some(source),
        locked: Some(true),
        ..Filter::default()
    }
}

/// An `ip` value as stored (parsed leniently, not changed: a legacy `::ffff:1.2.3.4` stays as written).
fn ip_of(p: &super::Policy) -> Option<IpAddr> {
    net_of(p).map(|n| n.addr())
}

/// Protected ASNs, then protected addresses.
pub fn list(c: &Connection) -> Result<Vec<Protection>, StoreError> {
    let mut out = Vec::new();
    for p in list_policies(c, &locked(Source::Asn), Order::SourceValue)? {
        out.push(Protection {
            target: Protected::Asn(asn_of(&p)?),
            mode: if p.effect == Effect::Cap {
                ProtectMode::Captcha
            } else {
                ProtectMode::Exempt
            },
            note: p.note,
            created: p.created,
        });
    }
    for p in list_policies(c, &locked(Source::Ip), Order::SourceValue)? {
        if let Some(ip) = ip_of(&p) {
            out.push(Protection {
                target: Protected::Ip(ip),
                mode: ProtectMode::Exempt,
                note: p.note,
                created: p.created,
            });
        }
    }
    Ok(out)
}

pub fn ips(c: &Connection) -> Result<Vec<(IpAddr, String)>, StoreError> {
    let f = Filter {
        effects: Some(&[Effect::Allow]),
        ..locked(Source::Ip)
    };
    let ips = list_policies(c, &f, Order::SourceValue)?
        .into_iter()
        .filter_map(|p| ip_of(&p).map(|ip| (ip, p.note)))
        .collect::<Vec<_>>();
    Ok(ips)
}

/// Protected ASNs, optionally only those with `mode`.
pub fn asns(c: &Connection, mode: Option<ProtectMode>) -> Result<BTreeSet<u32>, StoreError> {
    let effects = mode.map_or(vec![Effect::Allow, Effect::Cap], |m| vec![m.effect()]);
    let f = Filter {
        effects: Some(&effects),
        ..locked(Source::Asn)
    };
    list_policies(c, &f, Order::SourceValue)?.iter().map(asn_of).collect()
}

/// Protects an address or an ASN, replacing any protection it had (one per target, whichever mode; an address has
/// no mode and is always exempt). Old and new rows change in this transaction, so the target is never unprotected in
/// between. Returns whether anything changed.
pub fn add(
    tx: &Transaction<'_>,
    target: &Protected,
    note: &str,
    mode: ProtectMode,
    now: f64,
) -> Result<bool, StoreError> {
    let changed = add_quiet(tx, target, note, mode, now)?;
    if changed {
        bump_rev(tx)?;
    }
    Ok(changed)
}

/// [`add`] without bumping `config_rev`: the caller bumps once for several changes.
pub fn add_quiet(
    tx: &Transaction<'_>,
    target: &Protected,
    note: &str,
    mode: ProtectMode,
    now: f64,
) -> Result<bool, StoreError> {
    let effect = match target {
        Protected::Asn(_) => mode.effect(),
        Protected::Ip(_) => Effect::Allow,
    };
    replace(tx, target, effect, note, now)
}

/// Makes the locked row `(target, effect)` the only locked row of the target (Python deleted every locked row of the
/// target first). Returns whether anything changed.
fn replace(tx: &Transaction<'_>, target: &Protected, effect: Effect, note: &str, now: f64) -> Result<bool, StoreError> {
    let value = target.value();
    let others: Vec<Effect> = [Effect::Ban, Effect::Captcha, Effect::Cap, Effect::Allow]
        .into_iter()
        .filter(|e| *e != effect)
        .collect();
    let mut changed = delete_raw(
        tx,
        &Filter {
            value: Some(&value),
            effects: Some(&others),
            ..locked(target.source())
        },
    )? > 0;
    let row = NewPolicy {
        source: target.source(),
        value,
        effect,
        locked: true,
        name: String::new(),
        note: note.to_owned(),
        origin: Origin::Manual,
        expires_at: None,
    };
    changed |= super::upsert_raw(tx, &[row], now)?.changed() > 0;
    Ok(changed)
}

/// Changes the mode of a protected ASN, keeping its note. `None`: it is not protected. `Some(changed)` otherwise.
pub fn set_mode(tx: &Transaction<'_>, asn: u32, mode: ProtectMode, now: f64) -> Result<Option<bool>, StoreError> {
    let value = asn.to_string();
    let f = Filter {
        value: Some(&value),
        ..locked(Source::Asn)
    };
    let Some(current) = super::first(tx, &f)? else {
        return Ok(None);
    };
    if current.effect == mode.effect() {
        return Ok(Some(false));
    }
    if replace(tx, &Protected::Asn(asn), mode.effect(), &current.note, now)? {
        bump_rev(tx)?;
    }
    Ok(Some(true))
}

pub fn delete(tx: &Transaction<'_>, target: &Protected) -> Result<usize, StoreError> {
    let value = target.value();
    delete_policies(
        tx,
        &Filter {
            value: Some(&value),
            ..locked(target.source())
        },
    )
}
