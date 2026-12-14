//! Reconciling the desired ranges with CrowdSec's own decisions, and decision lifetimes (pure).

use std::collections::{BTreeMap, BTreeSet};

use asnb_crowdsec::OwnDecision;

use crate::env::Env;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Values that need a new decision (new ranges and renewals), in desired order.
    pub add: Vec<String>,
    /// Ids of every decision of a range that is no longer wanted.
    pub delete: Vec<i64>,
    /// How many of `add` are renewals.
    pub refreshed: usize,
    /// Wanted ranges without any decision.
    pub new: BTreeSet<String>,
    /// Ranges with decisions that are no longer wanted.
    pub removed: BTreeSet<String>,
}

/// A range whose newest decision ends before `refresh_before` gets a new decision; the old one expires on its own.
pub fn diff(desired: &[String], current: &[OwnDecision], refresh_before: f64) -> Diff {
    let mut by_value: BTreeMap<&str, Vec<&OwnDecision>> = BTreeMap::new();
    for d in current {
        by_value.entry(d.value.as_str()).or_default().push(d);
    }
    let want: BTreeSet<&str> = desired.iter().map(String::as_str).collect();
    let mut out = Diff::default();
    for v in desired {
        let newest = by_value
            .get(v.as_str())
            .and_then(|ds| ds.iter().map(|d| d.until).reduce(f64::max));
        match newest {
            None => {
                out.add.push(v.clone());
                out.new.insert(v.clone());
            }
            Some(until) if until < refresh_before => {
                out.add.push(v.clone());
                out.refreshed += 1;
            }
            Some(_) => {}
        }
    }
    for (v, ds) in &by_value {
        if !want.contains(v) {
            out.delete.extend(ds.iter().map(|d| d.id));
            out.removed.insert((*v).to_owned());
        }
    }
    out
}

/// One lifetime in seconds per value, between `base` and `base - spread` (at least three intervals are kept), rounded
/// down to whole hours when the spread allows it. Values with equal lifetimes are grouped, longest first, in input
/// order within a group.
pub fn lifetimes(values: &[String], base: f64, interval: f64, env: &Env) -> Vec<(u64, Vec<String>)> {
    let spread = (0.2 * base).min(base - 3.0 * interval).max(0.0);
    let mut groups: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for v in values {
        let raw = (base - spread * env.random()).max(0.0).floor();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let mut secs = raw as u64;
        if spread >= 3600.0 {
            secs = secs / 3600 * 3600;
            // Rounding must not push a draw above the lower end (base - spread) down to it.
            if raw > (base - spread).floor() && (secs as f64) <= base - spread {
                secs = (secs + 3600).min(base as u64);
            }
        }
        groups.entry(secs).or_default().push(v.clone());
    }
    groups.into_iter().rev().collect()
}
