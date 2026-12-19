//! Step 6, the first migration of the Rust version (spec §7.2), in one transaction:
//!
//! 1. CrowdSec's Docker-socket mode, which 0.8 no longer has (§7.5), becomes "not connected", and the decisions
//!    `cscli` wrote are marked for adoption by the first LAPI apply; `docker_container` goes in every mode.
//! 2. A random `server_secret` (CSRF tokens, OIDC state cookies), unless there is one.
//! 3. The `plan_snapshot` table.
//! 4. Old audit rows: notification URLs masked as Python masks them today (S-8.4), the legacy action
//!    `proxy.names_learned` renamed (S-8.5).
//! 5. The local account's secrets when the sign-in mode is not local (S-8.16).
//! 6. The decision duration raised to 3 × the run interval where it is shorter (D-11.5).
//! 7. The hard limits raised to the last applied state plus 10 % where that state is already above them (§7.6).
//!
//! Only these rows are written: the other settings of 0.8 (OIDC, unraised limits) stay absent and read as their code
//! defaults. Like the steps before it this step is frozen: key names and defaults are literals here, not
//! `crate::settings::keys`, so a later change of a default does not change what it did; a test checks that they still
//! equal today's keys.

use std::fmt;

use rusqlite::Transaction;
use rusqlite::params;
use rusqlite::types::ValueRef;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use super::legacy::{decoded, delete, put, put_if_absent};
use crate::StoreError;

const CROWDSEC_MODE: &str = "crowdsec_mode";
const DOCKER_CONTAINER: &str = "docker_container";
const ADOPT_CSCLI_DECISIONS: &str = "adopt_cscli_decisions";
const SERVER_SECRET: &str = "server_secret";
const AUTH_MODE: &str = "auth_mode";
const LOCAL_USER: &str = "local_user";
const LOCAL_PASSWORD_HASH: &str = "local_password_hash";
/// Key and default.
const INTERVAL_HOURS: (&str, u32) = ("interval_hours", 48);
const DECISION_HOURS: (&str, u32) = ("decision_hours", 168);

/// A hard limit of a run (D-11.3) with its default and the words of its note.
struct Cap {
    key: &'static str,
    default: u64,
    label: &'static str,
    unit: &'static str,
}

const MAX_RANGES: Cap = Cap {
    key: "max_ranges",
    default: 150_000,
    label: "Range limit",
    unit: "ranges",
};
const MAX_V4_ADDRESSES: Cap = Cap {
    key: "max_v4_addresses",
    default: 536_870_912, // 2^29
    label: "IPv4 address limit",
    unit: "IPv4 addresses",
};
const MAX_V6_UNITS: Cap = Cap {
    key: "max_v6_units",
    default: 68_719_476_736, // 2^36 /48 networks
    label: "IPv6 limit",
    unit: "IPv6 /48 networks",
};

const PLAN_SNAPSHOT: &str = "CREATE TABLE plan_snapshot (run_id INTEGER NOT NULL, type TEXT NOT NULL, \
                             value TEXT NOT NULL, PRIMARY KEY (run_id, type, value)) WITHOUT ROWID";

const DOCKER_NOTE: &str = "CrowdSec was connected through the Docker socket, which 0.8 no longer supports. Set up the \
                           LAPI connection in Settings → CrowdSec.";

pub(super) fn rust_release(tx: &Transaction<'_>, notes: &mut Vec<String>) -> Result<(), StoreError> {
    docker_mode(tx, notes)?;
    server_secret(tx)?;
    tx.execute_batch(PLAN_SNAPSHOT)?;
    audit_log(tx)?;
    dead_secrets(tx)?;
    decision_hours(tx, notes)?;
    caps(tx, notes)
}

/// Docker mode → `null`, with the adoption flag (spec §7.5) and a note.
fn docker_mode(tx: &Transaction<'_>, notes: &mut Vec<String>) -> Result<(), StoreError> {
    if decoded::<String>(tx, CROWDSEC_MODE)?.as_deref() == Some("docker") {
        put(tx, CROWDSEC_MODE, "null")?;
        put(tx, ADOPT_CSCLI_DECISIONS, "true")?;
        notes.push(DOCKER_NOTE.to_owned());
    }
    delete(tx, DOCKER_CONTAINER) // means nothing without Docker mode
}

/// 32 random bytes from the operating system, as 64 lower-case hex digits.
fn server_secret(tx: &Transaction<'_>) -> Result<(), StoreError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| StoreError::Invalid(format!("the operating system gave no random numbers: {e}")))?;
    let mut json = String::with_capacity(66);
    json.push('"');
    for b in bytes {
        json.push(char::from(HEX[usize::from(b >> 4)]));
        json.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    json.push('"');
    put_if_absent(tx, SERVER_SECRET, &json)
}

/// S-8.4 and S-8.5. A detail that is not text, not JSON or not an object is left as it is.
fn audit_log(tx: &Transaction<'_>) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE audit_log SET action='proxy.name_learned' WHERE action='proxy.names_learned'",
        [],
    )?;
    let details: Vec<(i64, Vec<u8>)> = tx
        .prepare("SELECT id, detail FROM audit_log WHERE typeof(detail)='text'")?
        .query_map([], |r| {
            let detail = match r.get_ref(1)? {
                ValueRef::Text(t) => t.to_vec(),
                _ => Vec::new(),
            };
            Ok((r.get(0)?, detail))
        })?
        .collect::<Result<_, _>>()?;
    let mut update = tx.prepare("UPDATE audit_log SET detail=?1 WHERE id=?2")?;
    for (id, detail) in details {
        if let Some(masked) = masked_detail(&detail)? {
            update.execute(params![masked, id])?;
        }
    }
    Ok(())
}

/// The detail with each top-level `notify_url` that is an http(s) URL masked (the 0.2–0.5 `settings.put` detail is the
/// flat settings form, so that is the only place Python wrote one), laid out as Python's
/// `json.dumps(detail, ensure_ascii=False)` lays it out; member order and the other members' text stay as written.
/// `None` when nothing changes, also for text that is not a JSON object.
fn masked_detail(detail: &[u8]) -> Result<Option<String>, StoreError> {
    let Ok(Members(mut members)) = serde_json::from_slice::<Members>(detail) else {
        return Ok(None);
    };
    let mut changed = false;
    for (key, value) in &mut members {
        if key != "notify_url" {
            continue;
        }
        let Ok(url) = serde_json::from_str::<String>(value.get()) else {
            continue;
        };
        if let Some(masked) = mask(&url)
            && masked != url
        {
            *value = RawValue::from_string(serde_json::to_string(&masked)?)?;
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    let mut out = String::from("{");
    for (i, (key, value)) in members.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        // serde_json escapes strings exactly as json.dumps(ensure_ascii=False) does
        out.push_str(&serde_json::to_string(key)?);
        out.push_str(": ");
        out.push_str(value.get());
    }
    out.push('}');
    Ok(Some(out))
}

/// The members of a JSON object in written order (duplicates included), each value as its original text.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InOrder;
        impl<'de> Visitor<'de> for InOrder {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(InOrder)
    }
}

/// Python's `notify.mask(url)` (app/notify.py, httpx 0.29) for http(s) URLs: `scheme://host[:port]/***`. Userinfo,
/// path, query and fragment are dropped; scheme and host are lower-cased; an IPv6 host loses its brackets and keeps
/// its spelling (httpx's `URL.host`); a port loses leading zeros and is left out when it is 0 or the scheme's default.
/// `None` for anything that is not an http(s) URL: it is left as it is.
///
/// Where httpx differs, no secret is kept either: a port that is not a number (httpx raised) is dropped, and a
/// non-ASCII host is lower-cased instead of IDNA-encoded (httpx writes `www.bücher.example` as
/// `www.xn--bcher-kva.example` and decodes a host that starts with `xn--`).
fn mask(url: &str) -> Option<String> {
    // without a scheme the text is read as host and path
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => {
            let first = url.split(['/', '?', '#']).next().unwrap_or_default();
            if url.is_empty() || url.contains(char::is_whitespace) || first.ends_with(':') {
                return None;
            }
            (None, url)
        }
    };
    let default_port = match scheme.as_deref() {
        Some("http") => "80",
        Some("https") => "443",
        None => "",
        Some(_) => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_userinfo, rest)| rest);
    let (host, port) = match host_port.strip_prefix('[').and_then(|h| h.rsplit_once(']')) {
        Some((v6, after)) => (v6.to_owned(), after.strip_prefix(':').unwrap_or(after)),
        None => {
            let (host, port) = host_port.split_once(':').unwrap_or((host_port, ""));
            (host.to_lowercase(), port)
        }
    };
    let port = port.trim_start_matches('0');
    let port = if port.is_empty() || port == default_port || !port.bytes().all(|b| b.is_ascii_digit()) {
        String::new()
    } else {
        format!(":{port}")
    };
    let scheme = scheme.map(|s| format!("{s}://")).unwrap_or_default();
    Some(format!("{scheme}{host}{port}/***"))
}

/// S-8.16: a local account is dead data unless the sign-in mode is local.
fn dead_secrets(tx: &Transaction<'_>) -> Result<(), StoreError> {
    if decoded::<String>(tx, AUTH_MODE)?.as_deref() != Some("local") {
        delete(tx, LOCAL_PASSWORD_HASH)?;
        delete(tx, LOCAL_USER)?;
    }
    Ok(())
}

/// D-11.5 (ruling R10): the values as 0.8 reads them, the defaults where there is none.
fn decision_hours(tx: &Transaction<'_>, notes: &mut Vec<String>) -> Result<(), StoreError> {
    let interval = decoded::<u32>(tx, INTERVAL_HOURS.0)?.unwrap_or(INTERVAL_HOURS.1);
    let decision = decoded::<u32>(tx, DECISION_HOURS.0)?.unwrap_or(DECISION_HOURS.1);
    let floor = interval.saturating_mul(3);
    if decision < floor {
        put(tx, DECISION_HOURS.0, &floor.to_string())?;
        notes.push(format!(
            "Decision duration raised from {decision} to {floor} hours, three times the run interval of {interval} \
             hours: with a shorter one every run renewed every decision. Change it in Settings → Schedule & safety."
        ));
    }
    Ok(())
}

/// Spec §7.6: the number of rows in `applied` (both types) and their IPv4 addresses and IPv6 /48 networks against the
/// limits; each one the state is above becomes `ceil(value × 1.1)`, in integers.
fn caps(tx: &Transaction<'_>, notes: &mut Vec<String>) -> Result<(), StoreError> {
    let values: Vec<String> = tx
        .prepare("SELECT value FROM applied")?
        .query_map([], |r| {
            Ok(match r.get_ref(0)? {
                ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                _ => String::new(), // no network; still a row
            })
        })?
        .collect::<Result<_, _>>()?;
    let nets = asnb_net::parse_lenient(values.iter().map(String::as_str));
    let state = [
        (MAX_RANGES, u128::try_from(values.len()).unwrap_or(u128::MAX)),
        (MAX_V4_ADDRESSES, u128::from(asnb_net::v4_addresses(&nets))),
        (MAX_V6_UNITS, asnb_net::v6_units(&nets)),
    ];
    for (cap, value) in state {
        let limit = decoded::<u64>(tx, cap.key)?.unwrap_or(cap.default);
        if value <= u128::from(limit) {
            continue;
        }
        let raised = u64::try_from(value.saturating_mul(11).div_ceil(10)).unwrap_or(u64::MAX);
        put(tx, cap.key, &raised.to_string())?;
        notes.push(format!(
            "{} raised from {} to {}: the last applied state has {} {}, and runs above the limit are stopped. Change it \
             in Settings → Schedule & safety.",
            cap.label,
            grouped(limit.into()),
            grouped(raised.into()),
            grouped(value),
            cap.unit
        ));
    }
    Ok(())
}

/// `150000` → `150,000`.
fn grouped(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::settings::{AuthMode, CrowdsecMode, keys};

    /// R15: this step keeps its own literals (it must not change when a default changes later); when they no longer
    /// equal today's keys, the change of the key needs a new step, not an edit of this one.
    #[test]
    fn literals_match_todays_settings_keys() {
        assert_eq!(CROWDSEC_MODE, keys::CROWDSEC_MODE.name);
        assert_eq!(ADOPT_CSCLI_DECISIONS, keys::ADOPT_CSCLI_DECISIONS.name);
        assert!(!keys::ADOPT_CSCLI_DECISIONS.default_value());
        assert_eq!(SERVER_SECRET, keys::SERVER_SECRET.name);
        assert_eq!(keys::SERVER_SECRET.default_value(), None);
        assert_eq!(AUTH_MODE, keys::AUTH_MODE.name);
        assert_eq!(LOCAL_USER, keys::LOCAL_USER.name);
        assert_eq!(LOCAL_PASSWORD_HASH, keys::LOCAL_PASSWORD_HASH.name);
        assert_eq!(
            INTERVAL_HOURS,
            (keys::INTERVAL_HOURS.name, keys::INTERVAL_HOURS.default_value())
        );
        assert_eq!(
            DECISION_HOURS,
            (keys::DECISION_HOURS.name, keys::DECISION_HOURS.default_value())
        );
        for (cap, key) in [
            (MAX_RANGES, keys::MAX_RANGES),
            (MAX_V4_ADDRESSES, keys::MAX_V4_ADDRESSES),
            (MAX_V6_UNITS, keys::MAX_V6_UNITS),
        ] {
            assert_eq!((cap.key, cap.default), (key.name, key.default_value()));
        }

        // the JSON this step writes and compares reads as today's types
        assert_eq!(serde_json::from_str::<Option<CrowdsecMode>>("null").unwrap(), None);
        assert!(
            serde_json::from_str::<CrowdsecMode>(r#""docker""#).is_err(),
            "Docker mode is gone"
        );
        assert!(serde_json::from_str::<bool>("true").unwrap());
        assert_eq!(serde_json::to_string(&AuthMode::Local).unwrap(), r#""local""#);
        assert_eq!(serde_json::from_str::<u64>("165110").unwrap(), 165_110);
    }

    #[test]
    fn mask_writes_what_python_writes() {
        // Expected values: app/notify.py mask() with httpx 0.29.0 (requirements.txt).
        let cases = [
            ("https://ntfy.example/secret-topic", "https://ntfy.example/***"),
            (
                "https://user:pass@ntfy.example:8443/topic?auth=abc#frag",
                "https://ntfy.example:8443/***",
            ),
            ("https://a@b@ntfy.example/x", "https://ntfy.example/***"),
            ("https://@ntfy.example/x", "https://ntfy.example/***"),
            ("https://ntfy.example/a@b", "https://ntfy.example/***"),
            ("https://ntfy.example?a@b", "https://ntfy.example/***"),
            ("http://ntfy.example:80/x", "http://ntfy.example/***"),
            ("https://ntfy.example:443/x", "https://ntfy.example/***"),
            ("http://ntfy.example:443/x", "http://ntfy.example:443/***"),
            ("http://ntfy.example:0080/x", "http://ntfy.example/***"),
            ("https://ntfy.example:08443/x", "https://ntfy.example:8443/***"),
            ("https://ntfy.example:0/x", "https://ntfy.example/***"),
            ("https://ntfy.example:/x", "https://ntfy.example/***"),
            ("https://ntfy.example:65536/x", "https://ntfy.example:65536/***"),
            ("HTTPS://NTFY.Example/Topic", "https://ntfy.example/***"),
            ("https://NTFY.EXAMPLE:443", "https://ntfy.example/***"),
            ("https://ntfy.example", "https://ntfy.example/***"),
            ("https://ntfy.example?x=1", "https://ntfy.example/***"),
            ("https://ntfy.example:443?x", "https://ntfy.example/***"),
            ("https://ntfy.example#f", "https://ntfy.example/***"),
            ("https://ntfy.example/***", "https://ntfy.example/***"),
            ("http://192.0.2.1:8080/abc", "http://192.0.2.1:8080/***"),
            ("http://[::1]:8080/x", "http://::1:8080/***"),
            ("https://[::1]/x", "https://::1/***"),
            ("http://[2001:DB8::1]/x", "http://2001:DB8::1/***"),
            ("https://user@[::1]:80/x", "https://::1:80/***"),
            ("https://u:p@[2001:db8::1]:8443/x?y#z", "https://2001:db8::1:8443/***"),
            ("https://[::ffff:192.0.2.1]/x", "https://::ffff:192.0.2.1/***"),
            ("https://bücher.example/x", "https://bücher.example/***"),
            ("https://ÄÖÜ.example/x", "https://äöü.example/***"),
            ("https://a_b.example/x", "https://a_b.example/***"),
            ("https://h@/x", "https:///***"),
            ("https://", "https:///***"),
            ("ntfy.example/secret-topic", "ntfy.example/***"),
            ("user:pass@NTFY.example:8443/topic?auth=abc", "ntfy.example:8443/***"),
            ("ntfy.example", "ntfy.example/***"),
            ("ntfy.example/***", "ntfy.example/***"),
        ];
        for (url, want) in cases {
            assert_eq!(mask(url).as_deref(), Some(want), "{url}");
        }
    }

    #[test]
    fn mask_leaves_what_is_not_an_http_url() {
        for value in ["", "not a url", "ftp://ntfy.example/x", "see https://h/x", "https:/h/x"] {
            assert_eq!(mask(value), None, "{value}");
        }
        // where httpx raised (a port that is not a number), the secret still goes
        assert_eq!(mask("https://h:abc/secret").as_deref(), Some("https://h/***"));
        assert_eq!(mask("https://h:1:2/secret").as_deref(), Some("https://h/***"));
    }

    #[test]
    fn masked_detail_keeps_everything_else() {
        let detail = |s: &str| masked_detail(s.as_bytes()).unwrap();
        // Python's json.dumps layout; member order and the other members' text as written
        assert_eq!(
            detail(r#"{"interval_hours": 48, "notify_url": "https://u:p@h.example/t?k=1", "x": 1.0e+16, "l": ["ü"]}"#)
                .as_deref(),
            Some(r#"{"interval_hours": 48, "notify_url": "https://h.example/***", "x": 1.0e+16, "l": ["ü"]}"#)
        );
        assert_eq!(
            detail(r#" {"notify_url":"https://h.example/t","n":{"a" : 1}} "#).as_deref(),
            Some(r#"{"notify_url": "https://h.example/***", "n": {"a" : 1}}"#)
        );
        assert_eq!(
            detail(r#"{"notify_url": "https://h/t", "notify_url": "https://g/s"}"#).as_deref(),
            Some(r#"{"notify_url": "https://h/***", "notify_url": "https://g/***"}"#)
        );
        // nothing to change
        for same in [
            r#"{"notify_url": "https://ntfy.example/***"}"#,
            r#"{"notify_url": ""}"#,
            r#"{"notify_url": null}"#,
            r#"{"notify_url": ["https://h/s"]}"#,
            r#"{"url": "https://h/s"}"#,
            r#"{}"#,
            r#"["https://h/s"]"#,
            r#""https://h/s""#,
            "null",
            r#"{"notify_url": "https://h/s""#,
            "not json",
            "",
        ] {
            assert_eq!(detail(same), None, "{same}");
        }
        assert_eq!(masked_detail(b"{\"notify_url\": \"https://h/\xFF\"}").unwrap(), None);
    }

    #[test]
    fn grouped_numbers() {
        let cases = [
            (0, "0"),
            (999, "999"),
            (1_000, "1,000"),
            (150_000, "150,000"),
            (68_719_476_736, "68,719,476,736"),
        ];
        for (n, want) in cases {
            assert_eq!(grouped(n), want);
        }
    }
}
