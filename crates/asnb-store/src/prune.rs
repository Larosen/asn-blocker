//! Bounded growth: what the daily clean-up deletes (inventory S-6.2).

use rusqlite::Transaction;

use crate::StoreError;
use crate::day::days_before;

const CACHE_MAX_AGE: f64 = 7.0 * 86_400.0;
const AUDIT_KEEP: i64 = 20_000;
const ATTACK_DAYS: u32 = 180;

/// How many rows each table lost.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pruned {
    pub cache: usize,
    pub audit: usize,
    pub attack_ips: usize,
    pub sessions: usize,
}

/// Deletes cache entries older than 7 days, audit rows beyond the newest 20,000, attack rows of days before the last
/// 180 and expired sessions.
pub fn prune(tx: &Transaction<'_>, now: f64) -> Result<Pruned, StoreError> {
    Ok(Pruned {
        cache: tx.execute("DELETE FROM cache WHERE fetched_at < ?", [now - CACHE_MAX_AGE])?,
        audit: tx.execute(
            "DELETE FROM audit_log WHERE id <= (SELECT max(id) FROM audit_log) - ?",
            [AUDIT_KEEP],
        )?,
        attack_ips: tx.execute("DELETE FROM attack_ips WHERE day < ?", [days_before(now, ATTACK_DAYS)])?,
        sessions: tx.execute("DELETE FROM sessions WHERE expires < ?", [now])?,
    })
}
