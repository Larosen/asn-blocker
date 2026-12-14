//! Typed access to the `settings` table. Values are JSON text; databases written by Python hold `json.dumps` output
//! (`", "` and `": "` separators), which is read as any other JSON. Writes are compact.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock, PoisonError};

use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::error::Category;

use crate::StoreError;

/// A settings key with its type and the default used while no row exists.
pub struct Key<T> {
    pub name: &'static str,
    default: fn() -> T,
}

impl<T> Key<T> {
    pub const fn new(name: &'static str, default: fn() -> T) -> Self {
        Key { name, default }
    }

    /// The value used while the key has no row (or an undecodable one).
    pub fn default_value(&self) -> T {
        (self.default)()
    }
}

/// Sign-in mode. `null` (not set up) is `None` of `Option<AuthMode>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    Proxy,
    Local,
    Oidc,
}

/// CrowdSec backend. `null` (not connected) is `None` of `Option<CrowdsecMode>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CrowdsecMode {
    Lapi,
}

/// How a VPN provider's servers are blocked; a missing provider means `Exact`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnMode {
    Exact,
    Net,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyFormat {
    Ntfy,
    Gotify,
    Webhook,
}

/// Automatic rules from attackers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttackersAuto {
    Captcha,
    Recommended,
}

/// One constant per settings key.
pub mod keys {
    use super::{AttackersAuto, AuthMode, CrowdsecMode, Key, NotifyFormat, VpnMode};
    use std::collections::BTreeMap;

    pub const AUTH_MODE: Key<Option<AuthMode>> = Key::new("auth_mode", || None);
    pub const AUTH_USER_HEADER: Key<String> = Key::new("auth_user_header", || "Remote-User".to_owned());
    pub const TRUSTED_PROXIES: Key<Vec<String>> = Key::new("trusted_proxies", Vec::new);
    pub const LOCAL_USER: Key<String> = Key::new("local_user", || "admin".to_owned());
    pub const LOCAL_PASSWORD_HASH: Key<Option<String>> = Key::new("local_password_hash", || None);
    pub const SETUP_TOKEN_HASH: Key<Option<String>> = Key::new("setup_token_hash", || None);
    pub const CROWDSEC_MODE: Key<Option<CrowdsecMode>> = Key::new("crowdsec_mode", || None);
    pub const LAPI_URL: Key<String> = Key::new("lapi_url", || "http://crowdsec:8080".to_owned());
    pub const LAPI_MACHINE_ID: Key<String> = Key::new("lapi_machine_id", String::new);
    pub const LAPI_PASSWORD: Key<String> = Key::new("lapi_password", String::new);
    pub const INTERVAL_HOURS: Key<u32> = Key::new("interval_hours", || 48);
    pub const DECISION_HOURS: Key<u32> = Key::new("decision_hours", || 168);
    pub const INCLUDE_IPV6: Key<bool> = Key::new("include_ipv6", || false);
    pub const SANITY_PERCENT: Key<u32> = Key::new("sanity_percent", || 30);
    pub const VPN_MODES: Key<BTreeMap<String, VpnMode>> = Key::new("vpn_modes", BTreeMap::new);
    pub const NOTIFY_URL: Key<String> = Key::new("notify_url", String::new);
    pub const NOTIFY_FORMAT: Key<NotifyFormat> = Key::new("notify_format", || NotifyFormat::Ntfy);
    pub const NOTIFY_TOKEN: Key<String> = Key::new("notify_token", String::new);
    pub const PUBLIC_URL: Key<Option<String>> = Key::new("public_url", || None);
    pub const CONFIG_REV: Key<i64> = Key::new("config_rev", || 0);
    pub const APPLIED_REV: Key<i64> = Key::new("applied_rev", || 0);
    /// The run the stored plan snapshot belongs to (`runs::save_plan`); `None` while there is none.
    pub const PLAN_RUN: Key<Option<i64>> = Key::new("plan_run", || None);
    pub const ATTACKERS_LAST_ID: Key<i64> = Key::new("attackers_last_id", || 0);
    pub const ATTACKERS_UPDATED: Key<Option<f64>> = Key::new("attackers_updated", || None);
    pub const ATTACKERS_ERROR: Key<Option<String>> = Key::new("attackers_error", || None);
    pub const ATTACKERS_NOTIFIED: Key<BTreeMap<String, f64>> = Key::new("attackers_notified", BTreeMap::new);
    pub const ATTACKERS_AUTO: Key<Option<AttackersAuto>> = Key::new("attackers_auto", || None);
    pub const ATTACKERS_AUTO_DAYS: Key<u32> = Key::new("attackers_auto_days", || 30);
    pub const ATTACKERS_AUTO_ADDED: Key<BTreeMap<String, f64>> = Key::new("attackers_auto_added", BTreeMap::new);
    pub const ROUTES_UPDATED: Key<Option<f64>> = Key::new("routes_updated", || None);
    pub const ROUTES_COUNT: Key<i64> = Key::new("routes_count", || 0);
    pub const ROUTES_TRIED: Key<Option<f64>> = Key::new("routes_tried", || None);
    pub const ROUTES_ERROR: Key<Option<String>> = Key::new("routes_error", || None);
    /// Python used a missing value as 0.
    pub const ASN_NAMES_UPDATED: Key<f64> = Key::new("asn_names_updated", || 0.0);
    pub const MIGRATED_V1: Key<bool> = Key::new("migrated_v1", || false);

    // Introduced by migration 6. `server_secret` is filled there (64 lower-case hex chars).
    pub const SERVER_SECRET: Key<Option<String>> = Key::new("server_secret", || None);
    pub const MAX_RANGES: Key<u64> = Key::new("max_ranges", || 150_000);
    pub const MAX_V4_ADDRESSES: Key<u64> = Key::new("max_v4_addresses", || 536_870_912);
    pub const MAX_V6_UNITS: Key<u64> = Key::new("max_v6_units", || 68_719_476_736);
    pub const ADOPT_CSCLI_DECISIONS: Key<bool> = Key::new("adopt_cscli_decisions", || false);
    pub const OIDC_ISSUER: Key<Option<String>> = Key::new("oidc_issuer", || None);
    pub const OIDC_CLIENT_ID: Key<String> = Key::new("oidc_client_id", String::new);
    pub const OIDC_CLIENT_SECRET: Key<String> = Key::new("oidc_client_secret", String::new);
    pub const OIDC_SCOPES: Key<String> = Key::new("oidc_scopes", || "openid profile email".to_owned());
    pub const OIDC_USERNAME_CLAIM: Key<String> = Key::new("oidc_username_claim", || "preferred_username".to_owned());
    pub const OIDC_GROUPS_CLAIM: Key<String> = Key::new("oidc_groups_claim", || "groups".to_owned());
    pub const OIDC_ALLOWED_GROUPS: Key<Vec<String>> = Key::new("oidc_allowed_groups", Vec::new);
    pub const OIDC_ALLOWED_USERS: Key<Vec<String>> = Key::new("oidc_allowed_users", Vec::new);
    pub const OIDC_ALLOW_ANY: Key<bool> = Key::new("oidc_allow_any", || false);
    pub const OIDC_LOCAL_FALLBACK: Key<bool> = Key::new("oidc_local_fallback", || false);
}

fn stored(c: &Connection, name: &str) -> Result<Option<String>, StoreError> {
    Ok(
        c.query_row("SELECT value FROM settings WHERE key=?1", [name], |r| r.get(0))
            .optional()?,
    )
}

/// What kind of decoding error it was, without serde's message: that can quote the stored value (`invalid type:
/// string "…"`), and a setting can be a secret.
fn problem(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        Category::Syntax | Category::Eof => "not JSON",
        Category::Data => "wrong type or value",
        Category::Io => "read error",
    }
}

/// Logs the first undecodable value of each key in this process; later ones stay quiet. Only the key and the kind of
/// error, never the value.
fn warn_once(name: &'static str, e: &serde_json::Error) {
    static SEEN: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let first = SEEN
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(name);
    if first {
        tracing::warn!(
            key = name,
            error = problem(e),
            "stored setting cannot be decoded; using the default"
        );
    }
}

/// The stored value, or the default when there is no row or the row cannot be decoded (a warning is logged once per
/// key and process).
pub fn get<T: DeserializeOwned>(c: &Connection, key: &Key<T>) -> Result<T, StoreError> {
    let Some(text) = stored(c, key.name)? else {
        return Ok(key.default_value());
    };
    match serde_json::from_str(&text) {
        Ok(v) => Ok(v),
        Err(e) => {
            warn_once(key.name, &e);
            Ok(key.default_value())
        }
    }
}

/// The stored value, or the default when there is no row; a row that cannot be decoded is an error
/// ([`StoreError::Invalid`], naming the key, not the value). For settings where the default would be the wrong answer
/// to a damaged row, such as `auth_mode`.
pub fn get_strict<T: DeserializeOwned>(c: &Connection, key: &Key<T>) -> Result<T, StoreError> {
    let Some(text) = stored(c, key.name)? else {
        return Ok(key.default_value());
    };
    serde_json::from_str(&text).map_err(|e| {
        StoreError::Invalid(format!(
            "the stored setting {} cannot be decoded ({})",
            key.name,
            problem(&e)
        ))
    })
}

/// Stores `value` as compact JSON. Returns `false` and writes nothing when the stored value (compared as parsed JSON,
/// whatever its formatting) already equals it; an absent row counts as different.
pub fn put<T: Serialize>(tx: &Transaction<'_>, key: &Key<T>, value: &T) -> Result<bool, StoreError> {
    let new = serde_json::to_value(value)?;
    if let Some(old) = stored(tx, key.name)?
        && serde_json::from_str::<serde_json::Value>(&old).is_ok_and(|old| old == new)
    {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key.name, serde_json::to_string(&new)?),
    )?;
    Ok(true)
}

/// `config_rev += 1`; returns the new value.
pub fn bump_rev(tx: &Transaction<'_>) -> Result<i64, StoreError> {
    let next = get(tx, &keys::CONFIG_REV)?.saturating_add(1);
    put(tx, &keys::CONFIG_REV, &next)?;
    Ok(next)
}
