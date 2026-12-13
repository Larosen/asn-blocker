//! The server list of each provider as `(cc, country, value)` rows (Python `Provider.fetch`), unfiltered.
//!
//! Python reads a payload with `.get()` and iteration and lets any `AttributeError`, `TypeError`, `KeyError` or
//! `ValueError` through; `Provider.entries` turns that into "unexpected server list format". Here the same payload
//! shapes give the same error, with a fixed word instead of the exception name: `missing key` (Python's
//! `KeyError`, which only NordVPN's `locations[0]` on an object can raise), `wrong type` (an object where a list is
//! expected and so on) and `not JSON`.

use std::io::Cursor;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};

use super::country::{country_code, country_name};
use super::registry::{Format, Provider};
use crate::SourceError;

/// `(cc, country name, ip or hostname)`; any of them may be empty here.
pub type Row = (String, String, String);

const MISSING_KEY: &str = "missing key";
const WRONG_TYPE: &str = "wrong type";
const NOT_JSON: &str = "not JSON";
const MAX_ZIP_ENTRIES: u16 = 20_000;

fn format_error(name: &str, kind: &str) -> SourceError {
    SourceError::Invalid(format!("{name}: unexpected server list format ({kind})"))
}

/// The rows of a provider's payload (the body of its URL). `Format::IpVanish` is not a payload format: its list comes
/// from [`ipvanish_names`] and [`ipvanish_rows`], so this returns a format error for it.
pub fn parse(p: &Provider, body: &[u8]) -> Result<Vec<Row>, SourceError> {
    let kind = match p.format {
        Format::Gluetun(_) => return parse_gluetun(p.name, body),
        Format::IpVanish => WRONG_TYPE,
        Format::AirVpn => match airvpn(body) {
            Ok(rows) => return Ok(rows),
            Err(kind) => kind,
        },
        Format::Pia => match pia(body) {
            Ok(rows) => return Ok(rows),
            Err(kind) => kind,
        },
        format => match serde_json::from_slice::<Value>(body) {
            Err(_) => NOT_JSON,
            Ok(data) => match json_rows(format, &data) {
                Ok(rows) => return Ok(rows),
                Err(kind) => kind,
            },
        },
    };
    Err(format_error(p.name, kind))
}

/// Python's `Gluetun.fetch`: the rows of one file of the gluetun project's server data. `name` is the provider name
/// for error messages (Task 9's IPVanish fallback calls this with `"IPVanish"`).
pub fn parse_gluetun(name: &str, body: &[u8]) -> Result<Vec<Row>, SourceError> {
    let data: Value = serde_json::from_slice(body).map_err(|_| format_error(name, NOT_JSON))?;
    gluetun(&data).map_err(|kind| format_error(name, kind))
}

type Parsed<T> = Result<T, &'static str>;

// --- reading a JSON value the way the Python code does --------------------------------------------------------------

fn object(v: &Value) -> Parsed<&Map<String, Value>> {
    v.as_object().ok_or(WRONG_TYPE)
}

/// What a `for x in v` loop sees: a list; an empty object or string has nothing to iterate, anything else fails.
fn items(v: &Value) -> Parsed<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        Value::Object(o) if o.is_empty() => Ok(&[]),
        Value::String(s) if s.is_empty() => Ok(&[]),
        _ => Err(WRONG_TYPE),
    }
}

/// `o.get(key, [])` iterated: a missing key is an empty list, `null` is not.
fn list<'a>(o: &'a Map<String, Value>, key: &str) -> Parsed<&'a [Value]> {
    o.get(key).map_or(Ok(&[]), items)
}

/// `o.get(key) or []` iterated: a missing key and every falsy value are an empty list.
fn list_or_empty<'a>(o: &'a Map<String, Value>, key: &str) -> Parsed<&'a [Value]> {
    match o.get(key) {
        None => Ok(&[]),
        Some(v) if !truthy(v) => Ok(&[]),
        Some(v) => items(v),
    }
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python `str(v)` for the scalars a server list can hold. Lists and objects are a format error here (Python would
/// print them and the entry would be dropped as nonsense later).
fn text(v: &Value) -> Parsed<String> {
    match v {
        Value::Null => Ok("None".into()),
        Value::Bool(true) => Ok("True".into()),
        Value::Bool(false) => Ok("False".into()),
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) => Ok(s.clone()),
        _ => Err(WRONG_TYPE),
    }
}

/// `o.get(key, "")` as text (Python `str(...)`, so `null` is `None`).
fn field(o: &Map<String, Value>, key: &str) -> Parsed<String> {
    o.get(key).map_or(Ok(String::new()), text)
}

/// A cell that Python drops when it is falsy (`if v`, and `entries` drops an empty cc or value): falsy is "".
fn cell(v: Option<&Value>) -> Parsed<String> {
    match v {
        Some(v) if truthy(v) => text(v),
        _ => Ok(String::new()),
    }
}

fn row(cc: String, country: String, value: String) -> Row {
    (cc, country, value)
}

fn json_rows(format: Format, data: &Value) -> Parsed<Vec<Row>> {
    match format {
        Format::NordVpn => nordvpn(data),
        Format::Mullvad => mullvad(data),
        Format::Surfshark => surfshark(data),
        Format::Ivpn => ivpn(data),
        Format::ProtonVpn => protonvpn(data),
        Format::Windscribe => windscribe(data),
        Format::Privado => privado(data),
        Format::Ovpn => ovpn(data),
        Format::Gluetun(_) => gluetun(data),
        Format::Pia | Format::AirVpn | Format::IpVanish => Err(WRONG_TYPE),
    }
}

// --- providers -----------------------------------------------------------------------------------------------------

fn nordvpn(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for s in items(data)? {
        let s = object(s)?;
        // loc = (s.get("locations") or [{}])[0].get("country") or {}
        let first = match s.get("locations") {
            Some(Value::Object(o)) if !o.is_empty() => return Err(MISSING_KEY), // {...}[0]
            Some(l) if truthy(l) => Some(object(items(l)?.first().ok_or(WRONG_TYPE)?)?),
            _ => None,
        };
        let loc = first.and_then(|f| f.get("country")).filter(|c| truthy(c));
        let (cc, name) = match loc {
            Some(c) => {
                let c = object(c)?;
                (cell(c.get("code"))?, field(c, "name")?)
            }
            None => (String::new(), String::new()),
        };
        let mut values = vec![cell(s.get("station"))?];
        for i in list_or_empty(s, "ips")? {
            let ip = match object(i)?.get("ip") {
                Some(v) if truthy(v) => object(v)?.get("ip"),
                _ => None,
            };
            values.push(cell(ip)?);
        }
        out.extend(
            values
                .into_iter()
                .filter(|v| !v.is_empty())
                .map(|v| row(cc.clone(), name.clone(), v)),
        );
    }
    Ok(out)
}

fn mullvad(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for r in items(data)? {
        let r = object(r)?;
        for key in ["ipv4_addr_in", "ipv6_addr_in"] {
            let v = cell(r.get(key))?;
            if !v.is_empty() {
                out.push(row(cell(r.get("country_code"))?, field(r, "country_name")?, v));
            }
        }
    }
    Ok(out)
}

fn surfshark(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for c in items(data)? {
        let c = object(c)?;
        out.push(row(
            cell(c.get("countryCode"))?,
            field(c, "country")?,
            cell(c.get("connectionName"))?,
        ));
    }
    Ok(out)
}

fn ivpn(data: &Value) -> Parsed<Vec<Row>> {
    let data = object(data)?;
    let mut out = Vec::new();
    for proto in ["wireguard", "openvpn"] {
        for g in list(data, proto)? {
            let g = object(g)?;
            for h in list(g, "hosts")? {
                out.push(row(
                    cell(g.get("country_code"))?,
                    field(g, "country")?,
                    cell(object(h)?.get("host"))?,
                ));
            }
        }
    }
    Ok(out)
}

/// The JSON is the first line of the text; the rest is a signature.
fn pia(body: &[u8]) -> Parsed<Vec<Row>> {
    let text_body = String::from_utf8_lossy(body);
    let first = text_body.split('\n').next().unwrap_or_default();
    let data: Value = serde_json::from_str(first).map_err(|_| NOT_JSON)?;
    let mut out = Vec::new();
    for r in list(object(&data)?, "regions")? {
        let r = object(r)?;
        let servers = match r.get("servers") {
            Some(s) if truthy(s) => object(s)?.values().collect(),
            _ => Vec::new(),
        };
        for group in servers {
            for s in items(group)? {
                out.push(row(
                    field(r, "country")?,
                    field(r, "name")?,
                    cell(object(s)?.get("ip"))?,
                ));
            }
        }
    }
    Ok(out)
}

/// An object whose keys keep the order of the payload (serde_json's `Map` sorts them; Python's `dict` does not).
struct Ordered(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Ordered, A::Error> {
                let mut pairs = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, Value>()? {
                    // a repeated key keeps its first position and takes the last value, as in a Python dict
                    match pairs.iter_mut().find(|(have, _)| *have == k) {
                        Some(slot) => slot.1 = v,
                        None => pairs.push((k, v)),
                    }
                }
                Ok(Ordered(pairs))
            }
        }
        d.deserialize_map(V)
    }
}

/// Each server's `ip_v4_in*` and `ip_v6_in*` keys in the order of the payload.
fn airvpn(body: &[u8]) -> Parsed<Vec<Row>> {
    #[derive(Deserialize)]
    struct Status {
        #[serde(default)]
        servers: Vec<Ordered>,
    }
    let status: Status = serde_json::from_slice(body).map_err(|e| if e.is_data() { WRONG_TYPE } else { NOT_JSON })?;
    let mut out = Vec::new();
    for Ordered(server) in status.servers {
        let get = |key: &str| server.iter().find(|(k, _)| k == key).map(|(_, v)| v);
        for (k, v) in &server {
            if (k.starts_with("ip_v4_in") || k.starts_with("ip_v6_in")) && truthy(v) {
                out.push(row(
                    cell(get("country_code"))?,
                    get("country_name").map_or(Ok(String::new()), text)?,
                    text(v)?,
                ));
            }
        }
    }
    Ok(out)
}

fn protonvpn(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for lg in list(object(data)?, "LogicalServers")? {
        let lg = object(lg)?;
        let exit = field(lg, "ExitCountry")?;
        let name = country_name(&exit).unwrap_or_default();
        for s in list_or_empty(lg, "Servers")? {
            out.push(row(
                exit.to_uppercase(),
                name.to_string(),
                cell(object(s)?.get("ExitIP"))?,
            ));
        }
    }
    Ok(out)
}

fn windscribe(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for loc in list(object(data)?, "data")? {
        let loc = object(loc)?;
        let cc = field(loc, "country_code")?.to_uppercase();
        for g in list_or_empty(loc, "groups")? {
            for n in list_or_empty(object(g)?, "nodes")? {
                let n = object(n)?;
                for key in ["ip", "ip2", "ip3"] {
                    let v = cell(n.get(key))?;
                    if !v.is_empty() {
                        out.push(row(
                            cc.clone(),
                            country_name(&cc).map_or_else(|| cc.clone(), str::to_string),
                            v,
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn ovpn(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for d in list(object(data)?, "datacenters")? {
        let d = object(d)?;
        for s in list_or_empty(d, "servers")? {
            out.push(row(
                field(d, "country")?.to_uppercase(),
                field(d, "country_name")?,
                cell(object(s)?.get("ip"))?,
            ));
        }
    }
    Ok(out)
}

fn privado(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for s in list(object(data)?, "servers")? {
        let s = object(s)?;
        // _cc(s.get("country")): None and falsy values are ""
        let country = match s.get("country") {
            Some(v) if truthy(v) => text(v)?,
            _ => String::new(),
        };
        let cc = country_code(&[&country]);
        let name = country_name(&cc).unwrap_or_default().to_string();
        out.push(row(cc, name, cell(s.get("ip"))?));
    }
    Ok(out)
}

fn gluetun(data: &Value) -> Parsed<Vec<Row>> {
    let mut out = Vec::new();
    for s in list(object(data)?, "servers")? {
        let s = object(s)?;
        // name = country or region or ""
        let name = match (s.get("country"), s.get("region")) {
            (Some(c), _) if truthy(c) => text(c)?,
            (_, Some(r)) if truthy(r) => text(r)?,
            _ => String::new(),
        };
        let cc = country_code(&[&name, &format!("{name} {}", field(s, "city")?)]);
        let name = country_name(&cc).map_or(name, str::to_string);
        for ip in list_or_empty(s, "ips")? {
            out.push(row(cc.clone(), name.clone(), cell(Some(ip))?));
        }
    }
    Ok(out)
}

// --- IPVanish ------------------------------------------------------------------------------------------------------

/// The file names in IPVanish's configs.zip, in the order of the central directory. Only the directory is read, nothing
/// is decompressed: the end-of-central-directory record must exist and announce at most 20,000 entries.
pub fn ipvanish_names(zip: &[u8]) -> Result<Vec<String>, SourceError> {
    const EOCD: &[u8] = b"PK\x05\x06";
    let bad = |why: &str| SourceError::Invalid(why.to_string());
    let eocd = zip
        .windows(EOCD.len())
        .rposition(|w| w == EOCD)
        .ok_or_else(|| bad("missing directory or too many entries"))?;
    let count = zip
        .get(eocd + 10..eocd + 12)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .filter(|&n| n <= MAX_ZIP_ENTRIES)
        .ok_or_else(|| bad("missing directory or too many entries"))?;
    let archive = zip::ZipArchive::new(Cursor::new(zip)).map_err(|e| bad(&asnb_net::clean(&e.to_string(), 120)))?;
    (0..usize::from(count).min(archive.len()))
        .map(|i| match archive.name_for_index(i) {
            Some(Ok(name)) => Ok(name.into_owned()),
            _ => Err(bad("unreadable file name")),
        })
        .collect()
}

/// The rows for the file names that match `ipvanish-XX-<anything>-<group>-<letter><digits>.ovpn`:
/// `ipvanish-DE-Frankfurt-fra-a01.ovpn` is `("DE", "Germany", "fra-a01.ipvanish.com")`.
pub fn ipvanish_rows(names: &[String]) -> Vec<Row> {
    names.iter().filter_map(|n| ipvanish_row(n)).collect()
}

/// Python: `re.match(r"ipvanish-([A-Z]{2})-.*-([a-z0-9]+-[a-z]\d+)\.ovpn$", name)`. `$` also matches before one final
/// newline, and `.` does not match a newline.
fn ipvanish_row(name: &str) -> Option<Row> {
    let s = name.strip_suffix('\n').unwrap_or(name);
    if s.contains('\n') {
        return None;
    }
    let rest = s.strip_prefix("ipvanish-")?;
    let cc = rest.get(..2).filter(|c| c.bytes().all(|b| b.is_ascii_uppercase()))?;
    let rest = rest.get(2..)?.strip_prefix('-')?;
    let body = rest.strip_suffix(".ovpn")?;
    // `.*-` then the group: the group is the text after the second-to-last "-", it has exactly one "-" itself
    let last = body.rfind('-')?;
    let (head, tail) = (&body[..last], &body[last + 1..]);
    let digits = tail.strip_prefix(|c: char| c.is_ascii_lowercase())?;
    // Python's `\d` also matches other Unicode digits; real file names do not have them
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prev = head.rfind('-')?;
    let group = &head[prev + 1..];
    if group.is_empty() || !group.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return None;
    }
    Some((
        cc.to_string(),
        country_name(cc).unwrap_or(cc).to_string(),
        format!("{group}-{tail}.ipvanish.com"),
    ))
}
