//! The attacker history: one row per attacking IP and UTC day (`attack_ips`), and the reports built from it.
//!
//! Windows are given as `since_day` (`YYYY-MM-DD`, from [`crate::day::days_before`]) instead of SQLite's
//! `date('now', …)`, so the store never reads the clock.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::StoreError;

/// Scenarios kept per row.
const MAX_SCENARIOS: usize = 20;
/// Scenarios shown per IP by [`ips_of`].
const SHOWN_SCENARIOS: usize = 5;
/// Paths kept per row and shown per IP.
const MAX_PATHS: usize = 20;
const SHOWN_PATHS: usize = 10;

/// What one IP did on one day, as collected in one go.
#[derive(Debug, Clone, PartialEq)]
pub struct DayHit {
    /// `YYYY-MM-DD`, UTC.
    pub day: String,
    pub ip: IpAddr,
    pub asn: Option<u32>,
    /// Empty when unknown.
    pub as_name: String,
    pub alerts: u64,
    pub scenarios: BTreeSet<String>,
    /// Request lines such as `GET /wp-login.php`; empty when the alerts carried none.
    pub paths: BTreeSet<String>,
    pub last_seen: f64,
}

/// One IP of a network: `(ip, alerts, last_seen, first scenarios, first paths)`.
pub type IpRow = (String, u64, f64, Vec<String>, Vec<String>);

/// One attacking network over a window.
#[derive(Debug, Clone, PartialEq)]
pub struct AsnActivity {
    pub asn: u32,
    pub as_name: String,
    pub ips: u64,
    pub alerts: u64,
    pub last_seen: f64,
    pub first_day: String,
}

/// JSON text of a scenario list the way Python's `json.dumps` writes it (`", "` between items).
fn scenarios_json(names: &BTreeSet<String>) -> Result<String, StoreError> {
    let mut out = String::from("[");
    for (i, n) in names.iter().take(MAX_SCENARIOS).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&serde_json::to_string(n)?);
    }
    out.push(']');
    Ok(out)
}

/// JSON text of a list of strings, the first `max` of them.
fn list_json(names: &BTreeSet<String>, max: usize) -> Result<String, StoreError> {
    Ok(serde_json::to_string(&names.iter().take(max).collect::<Vec<_>>())?)
}

/// Adds hits to the history: alerts add up, scenarios are the union with the stored ones (sorted, the first 20), the
/// last sighting is the later one, and a known ASN or name is never replaced by an unknown one.
pub fn record(tx: &Transaction<'_>, hits: &[DayHit]) -> Result<(), StoreError> {
    let mut old = tx.prepare_cached("SELECT scenarios, paths FROM attack_ips WHERE day=? AND ip=?")?;
    let mut upsert = tx.prepare_cached(
        "INSERT INTO attack_ips(day, ip, asn, as_name, alerts, scenarios, paths, last_seen) VALUES(?,?,?,?,?,?,?,?) \
         ON CONFLICT(day, ip) DO UPDATE SET alerts=alerts+excluded.alerts, scenarios=excluded.scenarios, paths=excluded.paths, \
         last_seen=max(last_seen, excluded.last_seen), asn=coalesce(excluded.asn, asn), \
         as_name=CASE WHEN excluded.as_name<>'' THEN excluded.as_name ELSE as_name END",
    )?;
    for h in hits {
        let ip = h.ip.to_string();
        let mut names = h.scenarios.clone();
        let mut paths = h.paths.clone();
        if let Some((stored, stored_paths)) = old
            .query_row(params![h.day, ip], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?
        {
            match serde_json::from_str::<Vec<String>>(&stored) {
                Ok(old) => names.extend(old),
                Err(_) => tracing::warn!(day = %h.day, ip = %ip, "stored scenarios do not parse; replaced"),
            }
            match serde_json::from_str::<Vec<String>>(&stored_paths) {
                Ok(old) => paths.extend(old),
                Err(_) => tracing::warn!(day = %h.day, ip = %ip, "stored paths do not parse; replaced"),
            }
        }
        upsert.execute(params![
            h.day,
            ip,
            h.asn,
            h.as_name,
            i64::try_from(h.alerts).unwrap_or(i64::MAX),
            scenarios_json(&names)?,
            list_json(&paths, MAX_PATHS)?,
            h.last_seen
        ])?;
    }
    Ok(())
}

/// IPs whose ASN is not known yet, at most `limit`.
pub fn unresolved_ips(c: &Connection, limit: usize) -> Result<Vec<String>, StoreError> {
    let mut st = c.prepare_cached("SELECT DISTINCT ip FROM attack_ips WHERE asn IS NULL LIMIT ?")?;
    let rows = st.query_map([limit_i64(limit)], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Gives every row of `ip` that has no ASN yet this one. Returns the number of rows changed.
pub fn backfill(tx: &Transaction<'_>, ip: &str, asn: u32) -> Result<usize, StoreError> {
    Ok(tx
        .prepare_cached("UPDATE attack_ips SET asn=? WHERE ip=? AND asn IS NULL")?
        .execute(params![asn, ip])?)
}

/// `(asn, attacking IPs)` of the networks with at least `min_ips` distinct IPs since `since_day`, busiest first.
pub fn active_asns(c: &Connection, since_day: &str, min_ips: u64, limit: usize) -> Result<Vec<(u32, u64)>, StoreError> {
    let mut st = c.prepare_cached(
        "SELECT asn, count(DISTINCT ip) n FROM attack_ips WHERE asn IS NOT NULL AND day >= ? \
         GROUP BY asn HAVING n >= ? ORDER BY n DESC, asn LIMIT ?",
    )?;
    let rows = st.query_map(
        params![since_day, i64::try_from(min_ips).unwrap_or(i64::MAX), limit_i64(limit)],
        |r| Ok((r.get(0)?, count(r, 1)?)),
    )?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The networks with attacks since `since_day`, most IPs first, then most alerts.
pub fn report(c: &Connection, since_day: &str, limit: usize) -> Result<Vec<AsnActivity>, StoreError> {
    let mut st = c.prepare_cached(
        "SELECT asn, max(as_name), count(DISTINCT ip) ips, sum(alerts) alerts, max(last_seen), min(day) \
         FROM attack_ips WHERE asn IS NOT NULL AND day >= ? \
         GROUP BY asn ORDER BY ips DESC, alerts DESC, asn LIMIT ?",
    )?;
    let rows = st.query_map(params![since_day, limit_i64(limit)], |r| {
        Ok(AsnActivity {
            asn: r.get(0)?,
            as_name: r.get(1)?,
            ips: count(r, 2)?,
            alerts: count(r, 3)?,
            last_seen: r.get(4)?,
            first_day: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// How many (IP, day) rows named each scenario, per network, since `since_day`.
pub fn scenario_counts(c: &Connection, since_day: &str) -> Result<BTreeMap<u32, BTreeMap<String, u64>>, StoreError> {
    let mut st = c.prepare_cached("SELECT asn, scenarios FROM attack_ips WHERE asn IS NOT NULL AND day >= ?")?;
    let rows: Vec<(u32, String)> = st
        .query_map([since_day], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut out: BTreeMap<u32, BTreeMap<String, u64>> = BTreeMap::new();
    for (asn, json) in rows {
        let Some(list) = parse_scenarios(&json) else {
            continue;
        };
        let per_asn = out.entry(asn).or_default();
        for name in list {
            *per_asn.entry(name).or_default() += 1;
        }
    }
    Ok(out)
}

/// The IPs of one network since `since_day`, most alerts first: `(ip, alerts, last_seen, first 5 scenarios)`.
pub fn ips_of(c: &Connection, asn: u32, since_day: &str, limit: usize) -> Result<Vec<IpRow>, StoreError> {
    let mut st = c.prepare_cached(
        "SELECT ip, sum(alerts) alerts, max(last_seen), json_group_array(scenarios), json_group_array(paths) FROM attack_ips \
         WHERE asn=? AND day >= ? GROUP BY ip ORDER BY alerts DESC, ip LIMIT ?",
    )?;
    let rows: Vec<(String, u64, f64, String, String)> = st
        .query_map(params![asn, since_day, limit_i64(limit)], |r| {
            Ok((r.get(0)?, count(r, 1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (ip, alerts, last_seen, rows_json, paths_json) in rows {
        let mut names = BTreeSet::new();
        // an array of the rows' own JSON texts, so a name containing any character stays whole
        for part in serde_json::from_str::<Vec<String>>(&rows_json)? {
            names.extend(parse_scenarios(&part).unwrap_or_default());
        }
        let mut seen = BTreeSet::new();
        for part in serde_json::from_str::<Vec<String>>(&paths_json)? {
            seen.extend(parse_scenarios(&part).unwrap_or_default());
        }
        out.push((
            ip,
            alerts,
            last_seen,
            names.into_iter().take(SHOWN_SCENARIOS).collect(),
            seen.into_iter().take(SHOWN_PATHS).collect(),
        ));
    }
    Ok(out)
}

/// The scenarios of a stored row; a row that does not parse is skipped with a warning.
fn parse_scenarios(json: &str) -> Option<Vec<String>> {
    match serde_json::from_str(json) {
        Ok(v) => Some(v),
        Err(_) => {
            tracing::warn!("stored scenarios do not parse; row skipped");
            None
        }
    }
}

/// The oldest day in the history.
pub fn first_day(c: &Connection) -> Result<Option<String>, StoreError> {
    Ok(c.query_row("SELECT min(day) FROM attack_ips", [], |r| r.get(0))?)
}

fn limit_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// A non-negative SQL count or sum.
fn count(r: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    Ok(u64::try_from(r.get::<_, i64>(i)?).unwrap_or(0))
}
