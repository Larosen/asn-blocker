//! VPN exemptions: the selected countries per provider (allow policies of source `vpn`, value `provider:CC`). Whether
//! exact server addresses or their /24 (/64) are exempt is a setting per provider (`vpn_modes`).

use std::collections::BTreeMap;

use rusqlite::{Connection, Transaction};

use super::{
    Effect, Filter, NewPolicy, Order, Origin, Source, count as count_policies, delete_raw, list as list_policies,
    upsert_raw,
};
use crate::StoreError;
use crate::settings::{VpnMode, bump_rev, get_strict, keys::VPN_MODES, put};

fn filter<'a>() -> Filter<'a> {
    Filter {
        source: Some(Source::Vpn),
        effects: Some(&[Effect::Allow]),
        ..Filter::default()
    }
}

/// `{provider: [country codes]}`, both sorted.
pub fn selections(c: &Connection) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in list_policies(c, &filter(), Order::SourceValue)? {
        let (provider, cc) = p.value.split_once(':').unwrap_or((&p.value, ""));
        out.entry(provider.to_owned()).or_default().push(cc.to_owned());
    }
    for ccs in out.values_mut() {
        ccs.sort();
    }
    Ok(out)
}

pub fn count(c: &Connection) -> Result<u64, StoreError> {
    count_policies(c, &filter())
}

fn new_row(provider: &str, cc: &str, origin: &Origin) -> NewPolicy {
    NewPolicy {
        source: Source::Vpn,
        value: format!("{provider}:{cc}"),
        effect: Effect::Allow,
        locked: false,
        name: String::new(),
        note: String::new(),
        origin: origin.clone(),
        expires_at: None,
    }
}

/// Makes `countries` the selection of `provider` and sets its mode. Returns whether anything changed; `config_rev`
/// is bumped once then.
pub fn select(
    tx: &Transaction<'_>,
    provider: &str,
    countries: &[String],
    mode: VpnMode,
    now: f64,
) -> Result<bool, StoreError> {
    let have = selections(tx)?.remove(provider).unwrap_or_default();
    let mut changed = false;
    for cc in have.iter().filter(|cc| !countries.contains(cc)) {
        let value = format!("{provider}:{cc}");
        let f = Filter {
            value: Some(&value),
            ..filter()
        };
        changed |= delete_raw(tx, &f)? > 0;
    }
    let add: Vec<NewPolicy> = countries
        .iter()
        .filter(|cc| !have.contains(cc))
        .map(|cc| new_row(provider, cc, &Origin::Manual))
        .collect();
    changed |= upsert_raw(tx, &add, now)?.changed() > 0;
    let mut modes = get_strict(tx, &VPN_MODES)?;
    modes.insert(provider.to_owned(), mode);
    changed |= put(tx, &VPN_MODES, &modes)?;
    if changed {
        bump_rev(tx)?;
    }
    Ok(changed)
}

/// Import: adds the `(provider, country)` pairs that are not selected yet and merges `modes` into the stored ones.
/// Returns how many pairs were added.
pub fn add(
    tx: &Transaction<'_>,
    pairs: &[(String, String)],
    modes: &BTreeMap<String, VpnMode>,
    origin: Origin,
    now: f64,
) -> Result<usize, StoreError> {
    let have = selections(tx)?;
    let rows: Vec<NewPolicy> = pairs
        .iter()
        .filter(|(p, cc)| !have.get(p).is_some_and(|ccs| ccs.contains(cc)))
        .map(|(p, cc)| new_row(p, cc, &origin))
        .collect();
    let done = upsert_raw(tx, &rows, now)?;
    let mut stored = get_strict(tx, &VPN_MODES)?;
    stored.extend(modes.iter().map(|(k, v)| (k.clone(), *v)));
    let modes_changed = put(tx, &VPN_MODES, &stored)?;
    if done.changed() > 0 || modes_changed {
        bump_rev(tx)?;
    }
    Ok(done.inserted)
}
