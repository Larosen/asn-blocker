//! ASN rules: ban or captcha per ASN, optionally with a lifetime. The unlocked block policies of source `asn`.

use std::collections::BTreeMap;

use rusqlite::{Connection, Transaction};

use super::protection::ProtectMode;
use super::{
    Block, Effect, Filter, NewPolicy, Order, Origin, Policy, Source, Upserted, asn_of, block_of,
    count as count_policies, delete_raw, expire as expire_policies, list as list_policies, set_effect_raw,
    upsert as upsert_policies,
};
use crate::StoreError;
use crate::settings::bump_rev;

const BLOCKS: [Effect; 2] = [Effect::Ban, Effect::Captcha];

#[derive(Debug, Clone, PartialEq)]
pub struct AsnRule {
    pub asn: u32,
    pub name: String,
    pub action: Block,
    pub note: String,
    pub origin: Origin,
    pub updated: f64,
    pub expires_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewAsnRule {
    pub asn: u32,
    pub name: String,
    pub action: Block,
    pub note: String,
    pub origin: Origin,
    pub expires_at: Option<f64>,
}

fn filter<'a>(active_at: Option<f64>) -> Filter<'a> {
    Filter {
        source: Some(Source::Asn),
        effects: Some(&BLOCKS),
        locked: Some(false),
        active_at,
        ..Filter::default()
    }
}

fn rule(p: Policy) -> Result<AsnRule, StoreError> {
    Ok(AsnRule {
        asn: asn_of(&p)?,
        action: block_of(&p)?,
        name: p.name,
        note: p.note,
        origin: p.origin,
        updated: p.updated,
        expires_at: p.expires_at,
    })
}

fn rules_of(c: &Connection, active_at: Option<f64>) -> Result<Vec<AsnRule>, StoreError> {
    list_policies(c, &filter(active_at), Order::SourceValue)?
        .into_iter()
        .map(rule)
        .collect()
}

/// All rules, expired ones too, sorted by ASN.
pub fn list(c: &Connection) -> Result<Vec<AsnRule>, StoreError> {
    let mut rules = rules_of(c, None)?;
    rules.sort_by_key(|r| r.asn);
    Ok(rules)
}

/// The rules that have not expired at `now`, by ASN: an expired rule no longer counts even before [`expire`] has
/// removed it.
pub fn active(c: &Connection, now: f64) -> Result<BTreeMap<u32, AsnRule>, StoreError> {
    Ok(rules_of(c, Some(now))?.into_iter().map(|r| (r.asn, r)).collect())
}

/// How many rules have not expired at `now`.
pub fn count(c: &Connection, now: f64) -> Result<u64, StoreError> {
    count_policies(c, &filter(Some(now)))
}

/// Stores the rules; one replaces the rule of the same ASN.
pub fn upsert(tx: &Transaction<'_>, rules: &[NewAsnRule], now: f64) -> Result<Upserted, StoreError> {
    let rows: Vec<NewPolicy> = rules
        .iter()
        .map(|r| NewPolicy {
            source: Source::Asn,
            value: r.asn.to_string(),
            effect: r.action.into(),
            locked: false,
            name: r.name.clone(),
            note: r.note.clone(),
            origin: r.origin.clone(),
            expires_at: r.expires_at,
        })
        .collect();
    upsert_policies(tx, &rows, now)
}

/// Removes the rules of these ASNs; returns how many existed. Bumps `config_rev` once if any did.
pub fn delete(tx: &Transaction<'_>, asns: &[u32]) -> Result<usize, StoreError> {
    let mut n = 0;
    for asn in asns {
        let value = asn.to_string();
        n += delete_raw(
            tx,
            &Filter {
                value: Some(&value),
                ..filter(None)
            },
        )?;
    }
    if n > 0 {
        bump_rev(tx)?;
    }
    Ok(n)
}

/// Removes every policy whose time is up; returns the ASN rules among them.
pub fn expire(tx: &Transaction<'_>, now: f64) -> Result<Vec<(u32, String, Block)>, StoreError> {
    let mut out = Vec::new();
    for p in expire_policies(tx, now)? {
        if p.source == Source::Asn && BLOCKS.contains(&p.effect) {
            out.push((asn_of(&p)?, p.name.clone(), block_of(&p)?));
        }
    }
    Ok(out)
}

/// `Exempt` (never blocked) removes the rules of these ASNs, `Captcha` (at most captcha) turns ban into captcha.
/// Returns the ASNs whose rule changed.
pub fn apply_protection(
    tx: &Transaction<'_>,
    asns: &[u32],
    mode: ProtectMode,
    now: f64,
) -> Result<Vec<u32>, StoreError> {
    let changed = apply_protection_quiet(tx, asns, mode, now)?;
    if !changed.is_empty() {
        bump_rev(tx)?;
    }
    Ok(changed)
}

/// [`apply_protection`] without bumping `config_rev`: the caller bumps once for several changes.
pub fn apply_protection_quiet(
    tx: &Transaction<'_>,
    asns: &[u32],
    mode: ProtectMode,
    now: f64,
) -> Result<Vec<u32>, StoreError> {
    let mut changed = Vec::new();
    for &asn in asns {
        let value = asn.to_string();
        let n = match mode {
            ProtectMode::Exempt => delete_raw(
                tx,
                &Filter {
                    value: Some(&value),
                    ..filter(None)
                },
            )?,
            ProtectMode::Captcha => set_effect_raw(
                tx,
                &Filter {
                    value: Some(&value),
                    effects: Some(&[Effect::Ban]),
                    ..filter(None)
                },
                Effect::Captcha,
                now,
            )?,
        };
        if n > 0 {
            changed.push(asn);
        }
    }
    Ok(changed)
}
