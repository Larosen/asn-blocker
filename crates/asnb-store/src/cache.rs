//! The `cache` table: JSON values fetched from outside, with the time they were stored. Losing it only makes the next
//! lookups slower. The key helpers are the keys of the inventory (S-6.1).

use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::StoreError;

/// The cached Spamhaus ASN-DROP list.
pub const SPAMHAUS_KEY: &str = "spamhaus_asndrop";

/// Announced prefixes of an ASN (RIPEstat fallback only).
pub fn prefixes_key(asn: u32) -> String {
    format!("prefixes:{asn}")
}

/// Origin ASNs and prefix of an address.
pub fn ipinfo_key(ip: IpAddr) -> String {
    format!("ipinfo:{ip}")
}

/// Registered holder of an address block.
pub fn holder_key(ip: IpAddr) -> String {
    format!("holder:{ip}")
}

/// The server list of a VPN provider id.
pub fn vpn_key(provider: &str) -> String {
    format!("vpn:{provider}")
}

/// IPv4 size of an ASN's announced prefixes.
pub fn asnsize_key(asn: u32) -> String {
    format!("asnsize:{asn}")
}

/// The value under `key` if it was stored less than `max_age` seconds before `now` (`f64::INFINITY`: any age). A
/// value that does not parse as `T` reads as absent, with a warning naming the key.
pub fn get<T: DeserializeOwned>(c: &Connection, key: &str, max_age: f64, now: f64) -> Result<Option<T>, StoreError> {
    let row: Option<(String, f64)> = c
        .query_row("SELECT value, fetched_at FROM cache WHERE key=?", [key], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((text, fetched_at)) = row else {
        return Ok(None);
    };
    if now - fetched_at >= max_age {
        return Ok(None);
    }
    match serde_json::from_str(&text) {
        Ok(v) => Ok(Some(v)),
        Err(_) => {
            tracing::warn!(key, "cached value does not parse; ignored");
            Ok(None)
        }
    }
}

/// Stores `value` under `key` as of `now`, replacing the old one.
pub fn put<T: Serialize>(tx: &Transaction<'_>, key: &str, value: &T, now: f64) -> Result<(), StoreError> {
    let text = serde_json::to_string(value)?;
    tx.execute(
        "INSERT OR REPLACE INTO cache(key, value, fetched_at) VALUES(?, ?, ?)",
        (key, text, now),
    )?;
    Ok(())
}
