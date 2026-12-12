//! Steps 1–5, the schema history of the Python releases (app/db.py, inventory S-3.3), and the import of the 0.1.0
//! prototype's `config.json` (S-3.6). They do what the Python code does, row for row: values are carried over with
//! the type and bytes they had, in rowid order, through the same SQL.

use std::fs;
use std::path::Path;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::StoreError;

/// Step 1, `BASE_SCHEMA` of app/db.py verbatim. Every statement is `IF NOT EXISTS`: on a version-0 database it only
/// adds the tables that are missing and leaves existing ones as they are.
const BASE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS asn_rules (
  asn INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL CHECK (action IN ('ban','captcha')),
  note TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS vpn_rules (provider TEXT NOT NULL, country TEXT NOT NULL, PRIMARY KEY (provider, country));
CREATE TABLE IF NOT EXISTS exemptions (
  kind TEXT NOT NULL CHECK (kind IN ('asn','cidr')), value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, value));
-- Self-protection: IPs/ASNs that must never be blocked
CREATE TABLE IF NOT EXISTS protected (kind TEXT NOT NULL CHECK (kind IN ('asn','ip')), value TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created REAL NOT NULL DEFAULT 0, PRIMARY KEY (kind, value));
CREATE TABLE IF NOT EXISTS watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, log TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS run_changes_run ON run_changes(run_id);
-- last applied target state (for IP checker, downloads, lockout warning)
CREATE TABLE IF NOT EXISTS applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
-- exemptions with their origin from the last run
CREATE TABLE IF NOT EXISTS exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
-- Attackers seen by CrowdSec's own detections, one row per IP and day (CrowdSec itself keeps alerts ~7 days)
CREATE TABLE IF NOT EXISTS attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
CREATE INDEX IF NOT EXISTS attack_ips_asn ON attack_ips(asn, day);
"#;

const POLICIES_TABLE: &str = "CREATE TABLE policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL CHECK (source IN ('asn','cidr','ip','vpn','list')),
      value TEXT NOT NULL,
      effect TEXT NOT NULL CHECK (effect IN ('ban','captcha','cap','allow')),
      locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
      name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'manual',
      created REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0, expires_at REAL)";
const POLICIES_ONE_PER_KIND: &str = "CREATE UNIQUE INDEX policies_one_per_kind ON policies(source, value, locked, \
     CASE WHEN effect IN ('ban','captcha') THEN 'block' ELSE effect END)";
const POLICIES_EFFECT: &str = "CREATE INDEX policies_effect ON policies(effect, source)";
const INSERT_POLICY: &str = "INSERT OR IGNORE INTO policies(source, value, effect, locked, name, note, origin, created, \
     updated, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)";

/// A column value as stored. Text stays bytes (even if it is not UTF-8), so nothing is re-encoded on the way.
#[derive(Debug, Clone, PartialEq)]
enum Raw {
    Null,
    Integer(i64),
    Real(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl Raw {
    fn read(v: ValueRef<'_>) -> Raw {
        match v {
            ValueRef::Null => Raw::Null,
            ValueRef::Integer(i) => Raw::Integer(i),
            ValueRef::Real(f) => Raw::Real(f),
            ValueRef::Text(t) => Raw::Text(t.to_vec()),
            ValueRef::Blob(b) => Raw::Blob(b.to_vec()),
        }
    }

    fn sql(&self) -> ValueRef<'_> {
        match self {
            Raw::Null => ValueRef::Null,
            Raw::Integer(i) => ValueRef::Integer(*i),
            Raw::Real(f) => ValueRef::Real(*f),
            Raw::Text(t) => ValueRef::Text(t),
            Raw::Blob(b) => ValueRef::Blob(b),
        }
    }

    fn is_text(&self, s: &str) -> bool {
        matches!(self, Raw::Text(t) if t == s.as_bytes())
    }

    /// The value as Python's `str()` writes it, as bytes. Text and blobs (Python would have failed on a blob) are
    /// taken as they are; TEXT columns hold nothing else.
    fn text(&self) -> Vec<u8> {
        match self {
            Raw::Text(t) | Raw::Blob(t) => t.clone(),
            Raw::Integer(i) => i.to_string().into_bytes(),
            Raw::Real(f) => format!("{f:?}").into_bytes(),
            Raw::Null => b"None".to_vec(),
        }
    }

    /// For notes.
    fn show(&self) -> String {
        String::from_utf8_lossy(&self.text()).into_owned()
    }
}

fn text(t: &[u8]) -> ValueRef<'_> {
    ValueRef::Text(t)
}

/// All rows of a query with `N` columns.
fn rows<const N: usize>(conn: &Connection, sql: &str) -> Result<Vec<[Raw; N]>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let mut query = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = query.next()? {
        let mut values = [const { Raw::Null }; N];
        for (i, v) in values.iter_mut().enumerate() {
            *v = Raw::read(row.get_ref(i)?);
        }
        out.push(values);
    }
    Ok(out)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, StoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names.iter().any(|n| n == column))
}

/// Step 1: base schema.
pub(super) fn base_schema(tx: &Transaction<'_>, _notes: &mut Vec<String>) -> Result<(), StoreError> {
    Ok(tx.execute_batch(BASE_SCHEMA)?)
}

/// Step 2: self-protection mode per ASN; 'exempt' = never blocked, 'captcha' = may get a captcha, never banned.
/// Databases upgraded by 0.7.3–0.7.5 already have the column (without the CHECK): nothing to do.
pub(super) fn protection_mode(tx: &Transaction<'_>, _notes: &mut Vec<String>) -> Result<(), StoreError> {
    if !has_column(tx, "protected", "mode")? {
        tx.execute_batch(
            "ALTER TABLE protected ADD COLUMN mode TEXT NOT NULL DEFAULT 'exempt' CHECK (mode IN ('exempt','captcha'))",
        )?;
    }
    Ok(())
}

/// Step 3: lifetime of ASN rules; NULL = permanent.
pub(super) fn rule_lifetime(tx: &Transaction<'_>, _notes: &mut Vec<String>) -> Result<(), StoreError> {
    if !has_column(tx, "asn_rules", "expires_at")? {
        tx.execute_batch("ALTER TABLE asn_rules ADD COLUMN expires_at REAL")?;
    }
    Ok(())
}

/// Step 4: every rule in one `policies` table – ASN rules, exemptions, VPN exemptions, self-protection and Spamhaus
/// ASN-DROP – then the legacy tables are dropped. `config_rev` is not bumped: the rules do not change.
pub(super) fn policies(tx: &Transaction<'_>, notes: &mut Vec<String>) -> Result<(), StoreError> {
    tx.execute_batch(POLICIES_TABLE)?;
    tx.execute_batch(POLICIES_ONE_PER_KIND)?;
    tx.execute_batch(POLICIES_EFFECT)?;

    let mut ins = tx.prepare(INSERT_POLICY)?;
    // INSERT OR IGNORE skips a row that violates a constraint, as Python's did; such a row is named in a note.
    let mut insert = |values: [ValueRef<'_>; 10], what: &dyn Fn() -> String| -> Result<(), StoreError> {
        if ins.execute(params_from_iter(values))? == 0 {
            notes.push(format!(
                "step 4: {} was not carried over into policies (it violates a constraint)",
                what()
            ));
        }
        Ok(())
    };
    let zero = ValueRef::Integer(0);

    let sql = "SELECT asn, action, name, note, source, updated_at, expires_at FROM asn_rules ORDER BY rowid";
    for [asn, action, name, note, source, updated_at, expires_at] in rows::<7>(tx, sql)? {
        let value = asn.text();
        insert(
            [
                text(b"asn"),
                text(&value),
                action.sql(),
                zero,
                name.sql(),
                note.sql(),
                source.sql(),
                updated_at.sql(),
                updated_at.sql(),
                expires_at.sql(),
            ],
            &|| format!("asn_rules row AS{}", asn.show()),
        )?;
    }
    for [kind, value, note] in rows::<3>(tx, "SELECT kind, value, note FROM exemptions ORDER BY rowid")? {
        insert(
            [
                kind.sql(),
                value.sql(),
                text(b"allow"),
                zero,
                text(b""),
                note.sql(),
                text(b"manual"),
                zero,
                zero,
                ValueRef::Null,
            ],
            &|| format!("exemptions row {} {}", kind.show(), value.show()),
        )?;
    }
    for [provider, country] in rows::<2>(tx, "SELECT provider, country FROM vpn_rules ORDER BY rowid")? {
        let value = [provider.text(), b":".to_vec(), country.text()].concat();
        insert(
            [
                text(b"vpn"),
                text(&value),
                text(b"allow"),
                zero,
                text(b""),
                text(b""),
                text(b"manual"),
                zero,
                zero,
                ValueRef::Null,
            ],
            &|| format!("vpn_rules row {}:{}", provider.show(), country.show()),
        )?;
    }
    let sql = "SELECT kind, value, note, created, mode FROM protected ORDER BY rowid";
    for [kind, value, note, created, mode] in rows::<5>(tx, sql)? {
        let effect: &[u8] = if kind.is_text("asn") && mode.is_text("captcha") {
            b"cap"
        } else {
            b"allow"
        };
        insert(
            [
                kind.sql(),
                value.sql(),
                text(effect),
                ValueRef::Integer(1),
                text(b""),
                note.sql(),
                text(b"manual"),
                created.sql(),
                created.sql(),
                ValueRef::Null,
            ],
            &|| format!("protected row {} {}", kind.show(), value.show()),
        )?;
    }
    // The setting is JSON: '"ban"', '"captcha"' or 'null' (off).
    let spamhaus = tx
        .query_row("SELECT value FROM settings WHERE key='spamhaus_asndrop'", [], |r| {
            r.get_ref(0).map(Raw::read)
        })
        .optional()?;
    if let Some(raw) = spamhaus {
        match serde_json::from_slice::<Value>(&raw.text()) {
            Ok(Value::String(effect)) if effect == "ban" || effect == "captcha" => insert(
                [
                    text(b"list"),
                    text(b"spamhaus-asndrop"),
                    text(effect.as_bytes()),
                    zero,
                    text(b"Spamhaus ASN-DROP"),
                    text(b""),
                    text(b"manual"),
                    zero,
                    zero,
                    ValueRef::Null,
                ],
                &|| "the Spamhaus ASN-DROP setting".to_owned(),
            )?,
            Ok(_) => {}
            // Python stopped here (json.loads raised) and the app did not start.
            Err(_) => notes.push(format!(
                "step 4: settings.spamhaus_asndrop is not JSON ({}); it was removed without a Spamhaus policy",
                raw.show()
            )),
        }
    }
    drop(ins);
    tx.execute_batch(
        "DELETE FROM settings WHERE key='spamhaus_asndrop';
         DROP TABLE asn_rules; DROP TABLE exemptions; DROP TABLE vpn_rules; DROP TABLE protected;",
    )?;
    Ok(())
}

/// Step 5: an append-only run log (one row per line) instead of the rewritten `runs.log`, plus phase and progress.
/// A log is split on "\n" only, `seq` from 0; an empty log gives no rows, a trailing newline a last empty line.
pub(super) fn run_log(tx: &Transaction<'_>, _notes: &mut Vec<String>) -> Result<(), StoreError> {
    tx.execute_batch(
        "CREATE TABLE run_log (run_id INTEGER NOT NULL, seq INTEGER NOT NULL, line TEXT NOT NULL, \
         PRIMARY KEY (run_id, seq)) WITHOUT ROWID",
    )?;
    let logs = rows::<2>(tx, "SELECT id, log FROM runs WHERE log != ''")?;
    let mut ins = tx.prepare("INSERT INTO run_log VALUES(?,?,?)")?;
    for [id, log] in &logs {
        for (seq, line) in (0_i64..).zip(log.text().split(|b| *b == b'\n')) {
            ins.execute(params![id.sql(), seq, ValueRef::Text(line)])?;
        }
    }
    drop(ins);
    tx.execute_batch(
        "ALTER TABLE runs DROP COLUMN log;
         ALTER TABLE runs ADD COLUMN phase TEXT;
         ALTER TABLE runs ADD COLUMN progress REAL;",
    )?;
    Ok(())
}

// --- Prototype import ---------------------------------------------------------------------------------------------

/// A policy as `policies.upsert` of app/store/policies.py takes it (never locked, no lifetime).
struct Policy {
    source: &'static str,
    value: String,
    effect: &'static str,
    name: Raw,
    note: Raw,
    origin: &'static str,
}

const NOTHING: Raw = Raw::Text(Vec::new());

/// The prototype (0.1.0) kept its rules in `DATA_DIR/config.json`. Like Python's `_migrate_prototype` this runs on
/// every start and does nothing without that file or once `settings.migrated_v1` is set; a file that is not valid
/// JSON is left for the next start. Unlike Python, which raised on the first invalid entry so that the app did not
/// start (S-8.14), invalid entries are skipped, each with a note. Returns the notes. Needs schema 4 or later.
///
/// `now` becomes `created`/`updated` of the imported policies.
pub fn import_prototype(conn: &mut Connection, data_dir: &Path, now: f64) -> Result<Vec<String>, StoreError> {
    let path = data_dir.join("config.json");
    let mut notes = Vec::new();
    if !path.exists() || migrated(conn)? == Some(true) {
        return Ok(notes);
    }
    let cfg = match fs::read(&path).map(|b| serde_json::from_slice::<Value>(&b)) {
        Ok(Ok(Value::Object(cfg))) => cfg,
        Ok(Ok(_)) => {
            notes.push(format!("{}: not a JSON object, nothing imported", path.display()));
            return Ok(notes);
        }
        Ok(Err(e)) => {
            notes.push(format!(
                "{}: not valid JSON ({e}), it is read again at the next start",
                path.display()
            ));
            return Ok(notes);
        }
        Err(e) => {
            notes.push(format!("{}: {e}, it is read again at the next start", path.display()));
            return Ok(notes);
        }
    };
    let policies = prototype_policies(&cfg, &mut notes);

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match migrated(&tx)? {
        Some(false) => {}
        Some(true) => return Ok(notes), // imported meanwhile by another process
        None => {
            notes.push("settings.migrated_v1 is not JSON; config.json is not imported".to_owned());
            return Ok(notes);
        }
    }
    for p in &policies {
        upsert(&tx, p, now)?;
    }
    bump_rev(&tx)?; // policies.upsert bumps once ...
    put(
        &tx,
        "include_ipv6",
        if truthy(cfg.get("include_ipv6")) {
            "true"
        } else {
            "false"
        },
    )?;
    if truthy(cfg.get("widen_vpn_ips")) {
        put(
            &tx,
            "vpn_modes",
            r#"{"nordvpn": "net", "mullvad": "net", "surfshark": "net"}"#,
        )?;
    }
    put(&tx, "migrated_v1", "true")?;
    bump_rev(&tx)?; // ... and _migrate_prototype once more
    tx.commit()?;
    Ok(notes)
}

/// `settings.migrated_v1` as Python's truth test sees it; `None` if the stored value is not JSON.
fn migrated(conn: &Connection) -> Result<Option<bool>, StoreError> {
    let raw = conn
        .query_row("SELECT value FROM settings WHERE key='migrated_v1'", [], |r| {
            r.get_ref(0).map(Raw::read)
        })
        .optional()?;
    Ok(match raw {
        None => Some(false),
        Some(raw) => serde_json::from_slice::<Value>(&raw.text())
            .ok()
            .map(|v| truthy(Some(&v))),
    })
}

/// The rows Python's `_migrate_prototype` hands to `policies.upsert`, in the same order and with the values Python
/// stores (`str(value)`). Skipped, each with a note: what made Python raise (so that nothing was imported and the app
/// did not start), and AS numbers that `int()` rejects (Python stored them, then every reader failed on
/// `int(value)`).
fn prototype_policies(cfg: &Map<String, Value>, notes: &mut Vec<String>) -> Vec<Policy> {
    let mut out = Vec::new();
    for (i, a) in list(cfg, "asns", notes).iter().enumerate() {
        let skip = |why: String| format!("config.json: asns[{i}] skipped: {why}");
        let Some(asn) = a.get("asn") else {
            notes.push(skip(format!("{a} has no \"asn\"")));
            continue;
        };
        let Some(value) = asn_text(asn) else {
            notes.push(skip(format!("\"asn\" {asn} is not an AS number")));
            continue;
        };
        let action = a.get("action");
        let Some(effect) = EFFECTS.into_iter().find(|e| action.and_then(Value::as_str) == Some(*e)) else {
            let action = action.map_or_else(|| "missing".to_owned(), Value::to_string);
            notes.push(skip(format!("action {action} is not one of {}", EFFECTS.join(", "))));
            continue;
        };
        let (Some(name), Some(note)) = (py_text(a.get("name")), py_text(a.get("note"))) else {
            notes.push(skip(
                "name or note is a list, an object or an integer above 64 bits".to_owned(),
            ));
            continue;
        };
        out.push(Policy {
            source: "asn",
            value,
            effect,
            name,
            note,
            origin: "import",
        });
    }
    for (i, v) in list(cfg, "vpn_whitelist", notes).iter().enumerate() {
        // f"{v['provider']}:{v['country']}"
        match (v.get("provider").and_then(py_str), v.get("country").and_then(py_str)) {
            (Some(provider), Some(country)) => out.push(allow("vpn", format!("{provider}:{country}"))),
            _ => notes.push(format!(
                "config.json: vpn_whitelist[{i}] skipped: {v} needs \"provider\" and \"country\" (not a list or object)"
            )),
        }
    }
    for (i, a) in list(cfg, "exempt_asns", notes).iter().enumerate() {
        match asn_text(a) {
            Some(value) => out.push(allow("asn", value)),
            None => notes.push(format!(
                "config.json: exempt_asns[{i}] skipped: {a} is not an AS number"
            )),
        }
    }
    for (i, n) in list(cfg, "manual_exempt", notes).iter().enumerate() {
        match py_str(n) {
            Some(cidr) => out.push(allow("cidr", cidr)), // as given, not normalised (as in Python)
            None => notes.push(format!(
                "config.json: manual_exempt[{i}] skipped: {n} is a list or object"
            )),
        }
    }
    out
}

/// `EFFECTS` of app/store/policies.py: what `upsert` accepts.
const EFFECTS: [&str; 4] = ["ban", "captcha", "cap", "allow"];

fn allow(source: &'static str, value: String) -> Policy {
    Policy {
        source,
        value,
        effect: "allow",
        name: NOTHING,
        note: NOTHING,
        origin: "manual",
    }
}

/// `cfg.get(key, [])` as Python iterates it: an empty string or object gives nothing, like an empty list; any other
/// non-list made Python raise.
fn list<'a>(cfg: &'a Map<String, Value>, key: &str, notes: &mut Vec<String>) -> &'a [Value] {
    match cfg.get(key) {
        None => &[],
        Some(Value::Array(items)) => items,
        Some(Value::String(s)) if s.is_empty() => &[],
        Some(Value::Object(o)) if o.is_empty() => &[],
        Some(other) => {
            notes.push(format!("config.json: {key} skipped: {other} is not a list"));
            &[]
        }
    }
}

/// Python's `str()` of a decoded JSON value; `None` for a list or object, whose `repr` (insertion order, Python's
/// quoting and printability rules) is not reproduced.
fn py_str(v: &Value) -> Option<String> {
    Some(match v {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => py_float(f),
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => return None,
    })
}

/// Python's `repr(float)`: the shortest round-trip digits, exponent form below 1e-4 and from 1e16 on, written
/// `1e+16`, `2.5e-05`. Rust's `{:?}` uses the same digits and limits, written `1e16`, `2.5e-5`.
fn py_float(f: f64) -> String {
    let s = format!("{f:?}");
    match s.split_once('e') {
        Some((mantissa, exp)) => {
            let (sign, digits) = match exp.strip_prefix('-') {
                Some(digits) => ('-', digits),
                None => ('+', exp),
            };
            format!("{mantissa}e{sign}{digits:0>2}")
        }
        None => s,
    }
}

/// The AS number Python stored, `str(value)`, if Python's `int()` takes it: an integer, or a string in any form
/// `int()` reads ("065000", " 65000", "+65_000", other scripts' digits). Everything else is `None`.
fn asn_text(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) if !n.is_f64() => Some(n.to_string()),
        Value::String(s) if int_accepts(s) => Some(s.clone()),
        _ => None,
    }
}

/// Whether Python's `int(s)` (base 10) succeeds. CPython first maps non-ASCII white space to ' ' and Unicode decimal
/// digits to ASCII digits (any other non-ASCII character fails), then reads ASCII white space, an optional sign,
/// digits with single underscores between them, ASCII white space; more than 4300 digits fail.
fn int_accepts(s: &str) -> bool {
    let mut ascii = Vec::with_capacity(s.len());
    for c in s.chars() {
        match u8::try_from(c) {
            Ok(b) if b < 0x7f => ascii.push(b),
            _ if c.is_whitespace() => ascii.push(b' '),
            _ => match decimal_digit(c) {
                Some(d) => ascii.push(b'0' + d),
                None => return false,
            },
        }
    }
    let is_space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut body = ascii.as_slice();
    while let [first, rest @ ..] = body
        && is_space(first)
    {
        body = rest;
    }
    while let [rest @ .., last] = body
        && is_space(last)
    {
        body = rest;
    }
    if let [b'+' | b'-', rest @ ..] = body {
        body = rest;
    }
    let (mut digits, mut after_digit) = (0_usize, false);
    for b in body {
        match b {
            b'0'..=b'9' => (digits, after_digit) = (digits + 1, true),
            b'_' if after_digit => after_digit = false,
            _ => return false,
        }
    }
    after_digit && digits <= 4300
}

/// The value of a non-ASCII Unicode decimal digit.
fn decimal_digit(c: char) -> Option<u8> {
    let c = u32::from(c);
    DECIMAL_ZEROS
        .iter()
        .find_map(|zero| c.checked_sub(*zero).filter(|d| *d < 10))
        .and_then(|d| u8::try_from(d).ok())
}

/// The zero of every run of ten non-ASCII decimal digits, from the Unicode 15.1 data of Python 3.13:
/// `[c for c in range(0x80, 0x110000) if unicodedata.decimal(chr(c), None) == 0]`.
const DECIMAL_ZEROS: [u32; 67] = [
    0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0, 0xf20,
    0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0,
    0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0,
    0x11450, 0x114d0, 0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60,
    0x16ac0, 0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950, 0x1fbf0,
];

/// Python's `value or ""` as sqlite3 binds it into a TEXT column: text as is, false values as "", `true` as 1 and
/// numbers as numbers (the column then stores their text). A non-empty list or object cannot be bound: `None`.
fn py_text(v: Option<&Value>) -> Option<Raw> {
    if !truthy(v) {
        return Some(NOTHING);
    }
    match v? {
        Value::String(s) => Some(Raw::Text(s.as_bytes().to_vec())),
        Value::Bool(_) => Some(Raw::Integer(1)),
        Value::Number(n) if n.is_f64() => n.as_f64().map(Raw::Real),
        Value::Number(n) => n.as_i64().map(Raw::Integer),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// Python's truth test of a decoded JSON value (`None` = key missing).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `policies.upsert` for one row: replaces the policy of the same source, value, kind (ban and captcha are one kind)
/// and locked state, keeping its `created`, or inserts a new one.
fn upsert(tx: &Transaction<'_>, p: &Policy, now: f64) -> Result<(), StoreError> {
    let old: Option<i64> = if matches!(p.effect, "ban" | "captcha") {
        let sql = "SELECT id FROM policies WHERE source=?1 AND value=?2 AND locked=0 AND effect IN ('ban','captcha')";
        tx.query_row(sql, params![p.source, p.value], |r| r.get(0)).optional()?
    } else {
        let sql = "SELECT id FROM policies WHERE source=?1 AND value=?2 AND locked=0 AND effect=?3";
        tx.query_row(sql, params![p.source, p.value, p.effect], |r| r.get(0))
            .optional()?
    };
    match old {
        Some(id) => tx.execute(
            "UPDATE policies SET effect=?1, name=?2, note=?3, origin=?4, updated=?5, expires_at=NULL WHERE id=?6",
            params![p.effect, p.name.sql(), p.note.sql(), p.origin, now, id],
        )?,
        None => tx.execute(
            "INSERT INTO policies(source, value, locked, effect, name, note, origin, updated, expires_at, created) \
             VALUES(?1, ?2, 0, ?3, ?4, ?5, ?6, ?7, NULL, ?7)",
            params![p.source, p.value, p.effect, p.name.sql(), p.note.sql(), p.origin, now],
        )?,
    };
    Ok(())
}

/// `db.bump_rev`: `config_rev = (config_rev or 0) + 1`.
fn bump_rev(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let raw = tx
        .query_row("SELECT value FROM settings WHERE key='config_rev'", [], |r| {
            r.get_ref(0).map(Raw::read)
        })
        .optional()?;
    let current = match raw {
        None => Value::Null,
        Some(raw) => serde_json::from_slice(&raw.text())?,
    };
    let next = if !truthy(Some(&current)) {
        Value::from(1)
    } else {
        match &current {
            Value::Bool(_) => Value::from(2), // True + 1
            Value::Number(n) if n.is_f64() => n.as_f64().map_or(Value::Null, |f| Value::from(f + 1.0)),
            Value::Number(n) => match (n.as_i64(), n.as_u64()) {
                (Some(i), _) if i < i64::MAX => Value::from(i + 1),
                (_, Some(u)) if u < u64::MAX => Value::from(u + 1),
                _ => Value::Null,
            },
            _ => Value::Null,
        }
    };
    if next.is_null() {
        return Err(StoreError::Invalid(format!(
            "settings.config_rev is {current}, not a revision number"
        )));
    }
    put(tx, "config_rev", &next.to_string())
}

// --- Settings rows, for every step -------------------------------------------------------------------------------
// Frozen with the migrations (they must not change when the runtime settings API in crate::settings does).

/// `db.put`: the value is JSON text.
pub(super) fn put(tx: &Transaction<'_>, key: &str, json: &str) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [key, json],
    )?;
    Ok(())
}

/// Stores `json` only if `key` has no row.
pub(super) fn put_if_absent(tx: &Transaction<'_>, key: &str, json: &str) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO NOTHING",
        [key, json],
    )?;
    Ok(())
}

pub(super) fn delete(tx: &Transaction<'_>, key: &str) -> Result<(), StoreError> {
    tx.execute("DELETE FROM settings WHERE key=?1", [key])?;
    Ok(())
}

/// The stored value decoded as `T`, as the runtime reads it in 1.0; `None` when there is no row or it does not decode
/// (the runtime then uses the default).
pub(super) fn decoded<T: DeserializeOwned>(conn: &Connection, key: &str) -> Result<Option<T>, StoreError> {
    let raw = conn
        .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
            r.get_ref(0).map(Raw::read)
        })
        .optional()?;
    Ok(raw.and_then(|raw| serde_json::from_slice(&raw.text()).ok()))
}
