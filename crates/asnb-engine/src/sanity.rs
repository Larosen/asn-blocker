//! The sanity check before an apply (pure).

use asnb_net::{parse_lenient, v4_addresses, v6_units};
use asnb_store::runs::Ranges;

/// Hard limits, from the settings `MAX_RANGES`, `MAX_V4_ADDRESSES` and `MAX_V6_UNITS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub max_ranges: u64,
    pub max_v4: u64,
    pub max_v6_units: u64,
}

/// The summary of the stopped run the user reviewed and confirmed. A missing `v4`/`v6` (old summaries) is `None` and
/// is not compared; `Some(0)` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirmed {
    pub run_id: i64,
    pub ban: u64,
    pub captcha: u64,
    pub v4: Option<u64>,
    pub v6: Option<u64>,
}

const CONFIRM_TOLERANCE_PERCENT: u128 = 5;
const GROWS_FROM_ZERO: u128 = 1 << 24;

fn commas(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn space(r: &Ranges) -> (u64, u128) {
    let nets = parse_lenient(r.ban.iter().chain(&r.captcha).map(String::as_str));
    (v4_addresses(&nets), v6_units(&nets))
}

#[allow(clippy::cast_precision_loss)]
fn pct(before: u128, after: u128) -> f64 {
    before.abs_diff(after) as f64 / before as f64 * 100.0
}

fn drifted(now: u128, then: u128) -> bool {
    now.abs_diff(then) * 100 > then.max(1) * CONFIRM_TOLERANCE_PERCENT
}

/// Reasons to stop an apply; empty when it may go ahead.
///
/// A confirmed run whose numbers are all within 5 % skips the relative checks only; the hard caps and the zero check
/// always apply. One that drifted goes through every check again, and is stopped only if it trips one itself.
pub fn check(
    desired: &Ranges,
    prev: &Ranges,
    percent: u32,
    caps: &Caps,
    rules_exist: bool,
    confirmed: Option<&Confirmed>,
) -> Vec<String> {
    let new = (desired.ban.len() + desired.captcha.len()) as u128;
    let prev_n = (prev.ban.len() + prev.captcha.len()) as u128;
    let (v4, v6) = space(desired);
    let (v4, v6) = (u128::from(v4), v6);

    let mut changed = Vec::new();
    let mut relative = true;
    if let Some(c) = confirmed {
        for (t, now, then) in [
            ("ban", desired.ban.len() as u128, u128::from(c.ban)),
            ("captcha", desired.captcha.len() as u128, u128::from(c.captcha)),
        ] {
            if drifted(now, then) {
                changed.push(format!(
                    "{t} ranges changed from {} to {} since the run you confirmed",
                    commas(then),
                    commas(now)
                ));
            }
        }
        for (label, now, then) in [("IPv4", v4, c.v4), ("IPv6", v6, c.v6)] {
            let Some(then) = then.map(u128::from) else { continue };
            if drifted(now, then) {
                changed.push(format!(
                    "{label} address space changed from {} to {} since the run you confirmed",
                    commas(then),
                    commas(now)
                ));
            }
        }
        relative = !changed.is_empty();
    }

    let mut reasons = Vec::new();
    if new > u128::from(caps.max_ranges) {
        reasons.push(format!(
            "{} ranges would be pushed, more than the limit of {}",
            commas(new),
            commas(u128::from(caps.max_ranges))
        ));
    }
    if v4 > u128::from(caps.max_v4) {
        #[allow(clippy::cast_precision_loss)]
        let share = v4 as f64 / 4_294_967_296.0 * 100.0;
        reasons.push(format!(
            "{} IPv4 addresses would be blocked ({share:.1}% of IPv4), more than the limit of {}",
            commas(v4),
            commas(u128::from(caps.max_v4))
        ));
    }
    if v6 > u128::from(caps.max_v6_units) {
        reasons.push(format!(
            "{} IPv6 /48 networks would be blocked, more than the limit of {}",
            commas(v6),
            commas(u128::from(caps.max_v6_units))
        ));
    }
    if new == 0 && rules_exist {
        reasons.push("Rules exist, but 0 ranges computed".to_owned());
    }
    if relative && prev_n > 0 {
        let (pv4, pv6) = space(prev);
        let limit = f64::from(percent);
        for (label, before, after) in [
            ("IPv4 address space", u128::from(pv4), v4),
            ("IPv6 address space", pv6, v6),
        ] {
            if before > 0 && pct(before, after) > limit {
                reasons.push(format!(
                    "Blocked {label} changes by {:.0} % ({} -> {}), limit {percent} %",
                    pct(before, after),
                    commas(before),
                    commas(after)
                ));
            }
            if before == 0 && after > GROWS_FROM_ZERO {
                if label.starts_with("IPv4") {
                    reasons.push(format!("Blocked {label} grows from 0 to {} addresses", commas(after)));
                } else {
                    reasons.push(format!(
                        "Blocked {label} grows from 0 to {} /48 networks (IPv6 newly enabled)",
                        commas(after)
                    ));
                }
            }
        }
        if prev_n > 0 && pct(prev_n, new) > limit {
            reasons.push(format!(
                "Range count changes by {:.0} % ({} -> {}), limit {percent} %",
                pct(prev_n, new),
                commas(prev_n),
                commas(new)
            ));
        }
    }
    if reasons.is_empty() {
        return Vec::new();
    }
    changed.extend(reasons);
    changed
}
