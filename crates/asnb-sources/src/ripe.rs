//! RIPEstat (`stat.ripe.net/data`): the fallback when the local routing table is missing, and the source of holders and
//! name search. These functions read one decoded response (`{"data": {...}}`); the request is the caller's. They follow
//! Python's `sources.py` where it works and return an empty result or an error where Python would crash on a response of
//! the wrong shape (D-11.16).

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use crate::SourceError;

pub const BASE: &str = "https://stat.ripe.net/data";
/// The `sourceapp` query parameter RIPE asks every client to send.
pub const APP: &str = "asn-blocker";

/// `https://stat.ripe.net/data/{endpoint}/data.json`; the query is `resource=…&sourceapp=asn-blocker`.
pub fn url(endpoint: &str) -> String {
    format!("{BASE}/{endpoint}/data.json")
}

/// `network-info`: the ASNs announcing an address and the most specific announced prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpInfo {
    pub asns: Vec<u32>,
    pub prefix: String,
}

/// A hit of `searchcomplete`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameHit {
    pub asn: u32,
    pub name: String,
}

/// The `data` object of a response (`Null` if there is none, so every lookup below finds nothing).
fn data(body: &Value) -> &Value {
    body.get("data").unwrap_or(&Value::Null)
}

fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

/// `announced-prefixes` of an ASN: the distinct `prefix` strings, sorted, not validated. `prefixes` missing, null or not
/// a list is an error (Python: `"AS{asn}: invalid response from RIPEstat"`, or a crash if `data` is not an object).
pub fn announced_prefixes(asn: u32, body: &Value) -> Result<Vec<String>, SourceError> {
    let Some(Value::Array(prefixes)) = data(body).get("prefixes") else {
        return Err(SourceError::Invalid(format!("AS{asn}: invalid response from RIPEstat")));
    };
    let set: BTreeSet<&str> = prefixes
        .iter()
        .filter_map(|p| p.get("prefix").and_then(Value::as_str))
        .collect();
    Ok(set.into_iter().map(str::to_string).collect())
}

/// An ASN written as `[0-9]{1,10}` (text, or a JSON integer), in `1..2^32`; leading zeros are fine.
fn asn_digits(digits: &str) -> Option<u32> {
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|&a| a > 0)
}

/// What Python's `str(v)` gives for a value that can be a number: text as is, integers in decimal; everything else
/// (floats, booleans, null, lists) cannot be all digits.
fn digit_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) if n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

/// Python's `str(v)` for the value of a WHOIS field.
fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        other => other.to_string(),
    }
}

/// `str(v or "")`: the empty string for null, `false`, `0`, `""` and empty containers.
fn py_str_or_empty(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null | Value::Bool(false)) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(Value::Array(a)) if a.is_empty() => String::new(),
        Some(Value::Object(o)) if o.is_empty() => String::new(),
        Some(other) => py_str(other),
    }
}

fn head(s: &str, chars: usize) -> String {
    s.chars().take(chars).collect()
}

/// `network-info` of an address: `asns` (every element that reads as an ASN in `1..2^32`, text or number, in order, not
/// deduplicated) and `prefix` (at most 64 characters).
pub fn network_info(body: &Value) -> IpInfo {
    let d = data(body);
    IpInfo {
        asns: array(d, "asns")
            .iter()
            .filter_map(|a| asn_digits(&digit_text(a)?))
            .collect(),
        prefix: head(&py_str_or_empty(d.get("prefix")), 64),
    }
}

/// The registered holder from a `whois` response: of the fields `organization`, `orgname`, `org-name`, `descr`,
/// `netname` (keys in any case) the first one with a value, in that order; for a key that occurs several times, its first
/// occurrence counts even if empty. At most 200 characters; empty if nothing is found.
pub fn whois_holder(body: &Value) -> String {
    const KEYS: [&str; 5] = ["organization", "orgname", "org-name", "descr", "netname"];
    let mut found: HashMap<String, String> = HashMap::new();
    for rec in array(data(body), "records") {
        for r in rec.as_array().map_or(&[][..], Vec::as_slice) {
            let Some(key) = r.get("key").and_then(Value::as_str).map(str::to_lowercase) else {
                continue;
            };
            if KEYS.contains(&key.as_str()) {
                let value = r.get("value").map_or_else(String::new, py_str);
                found.entry(key).or_insert_with(|| head(&value, 200));
            }
        }
    }
    KEYS.iter()
        .find_map(|k| found.remove(*k).filter(|v| !v.is_empty()))
        .unwrap_or_default()
}

/// The `ASNs` suggestions of a `searchcomplete` response, at most `limit`. A `value` of `13335`, `AS13335` or `as13335`
/// (1 to 10 digits, in `1..2^32`) makes a hit; its name is `description`, else `label`, else empty.
pub fn search_complete(body: &Value, limit: usize) -> Vec<NameHit> {
    let mut out = Vec::new();
    for cat in array(data(body), "categories") {
        if cat.get("category").and_then(Value::as_str) != Some("ASNs") {
            continue;
        }
        for s in array(cat, "suggestions") {
            let Some(value) = s.get("value").and_then(digit_text) else {
                continue;
            };
            let upper = value.to_uppercase();
            let Some(asn) = asn_digits(upper.strip_prefix("AS").unwrap_or(&upper)) else {
                continue;
            };
            let name = ["description", "label"]
                .iter()
                .filter_map(|k| s.get(*k).and_then(Value::as_str))
                .find(|t| !t.is_empty())
                .unwrap_or_default();
            out.push(NameHit {
                asn,
                name: name.to_string(),
            });
        }
    }
    out.truncate(limit);
    out
}

/// The holder from an `as-overview` response, `None` if it is missing or empty.
pub fn as_overview_holder(body: &Value) -> Option<String> {
    data(body)
        .get("holder")
        .and_then(Value::as_str)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
}
