//! Password hashing: `scrypt$<salt hex>$<hash hex>` with N=2^15, r=8, p=1 and 64 bytes, as 0.7.15 wrote it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use scrypt::Params;

use crate::WebError;
use crate::util::{hex, unhex};

/// Longest accepted password, in code points.
pub const MAX_PASSWORD: usize = 1024;
/// Shortest new password, in code points.
pub const MIN_PASSWORD: usize = 12;

const LOG_N: u8 = 15;
const OUT: usize = 64;
const SALT: usize = 16;

fn derive(pw: &str, salt: &[u8]) -> Option<[u8; OUT]> {
    let params = Params::new(LOG_N, 8, 1).ok()?;
    let mut out = [0_u8; OUT];
    scrypt::scrypt(pw.as_bytes(), salt, &params, &mut out).ok()?;
    Some(out)
}

/// A new stored hash for `pw` with a random salt. Takes about 100 ms: call it from `spawn_blocking`.
pub fn hash_password(pw: &str) -> Result<String, WebError> {
    let mut salt = [0_u8; SALT];
    getrandom::fill(&mut salt).map_err(|e| WebError::Internal(format!("no random numbers: {e}")))?;
    let out = derive(pw, &salt).ok_or_else(|| WebError::Internal("scrypt failed".to_owned()))?;
    Ok(format!("scrypt${}${}", hex(&salt), hex(&out)))
}

fn dummy() -> String {
    format!("scrypt${}${}", "00".repeat(SALT), "00".repeat(OUT))
}

/// Constant work: scrypt always runs, against a dummy hash when nothing is stored. False for a malformed hash.
pub fn verify_password(pw: &str, stored: Option<&str>) -> bool {
    let fallback = dummy();
    let text = stored.unwrap_or(&fallback);
    let mut parts = text.split('$');
    let (Some("scrypt"), Some(salt), Some(want), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(salt) = unhex(salt) else { return false };
    let Some(calc) = derive(pw, &salt) else { return false };
    let calc = hex(&calc);
    stored.is_some() && constant_eq(calc.as_bytes(), want.as_bytes())
}

pub(crate) fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Two concurrent hashes at most. A slot is taken without waiting, before an attempt is counted.
#[derive(Debug, Clone)]
pub struct HashSlots {
    used: Arc<AtomicUsize>,
}

const SLOTS: usize = 2;

/// Holds one slot until dropped.
#[derive(Debug)]
pub struct SlotGuard {
    used: Arc<AtomicUsize>,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.used.fetch_sub(1, Ordering::AcqRel);
    }
}

impl HashSlots {
    pub fn new() -> HashSlots {
        HashSlots {
            used: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// A free slot, or `None` when both are taken.
    pub fn try_take(&self) -> Option<SlotGuard> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < SLOTS).then_some(n + 1))
            .ok()
            .map(|_| SlotGuard {
                used: Arc::clone(&self.used),
            })
    }
}

impl Default for HashSlots {
    fn default() -> HashSlots {
        HashSlots::new()
    }
}
