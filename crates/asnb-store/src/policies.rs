//! The `policies` table: every rule in one place. This module holds the model and the generic operations; the
//! facades in the submodules say what the application means by them ([`rules`], [`exemptions`], [`vpn`],
//! [`protection`], [`lists`]).
//!
//! Every call that changes at least one row bumps `config_rev` exactly once, in the same transaction, however many
//! rows it changed. A call that changes nothing (an upsert of identical rows, a delete or set_effect that matches no
//! row) writes nothing and does not bump.

use rusqlite::types::Value;
use rusqlite::{Connection, Row, Transaction, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::settings::bump_rev;

pub mod exemptions;
pub mod lists;
pub mod protection;
pub mod rules;
pub mod vpn;

const COLUMNS: &str = "id, source, value, effect, locked, name, note, origin, created, updated, expires_at";

/// What kind of network a policy names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// An AS number (`'24940'`).
    Asn,
    /// A network in canonical text.
    Cidr,
    /// One address.
    Ip,
    /// `'provider:CC'`.
    Vpn,
    /// A maintained list (`'spamhaus-asndrop'`).
    List,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Asn => "asn",
            Source::Cidr => "cidr",
            Source::Ip => "ip",
            Source::Vpn => "vpn",
            Source::List => "list",
        }
    }

    fn parse(s: &str) -> Option<Source> {
        Some(match s {
            "asn" => Source::Asn,
            "cidr" => Source::Cidr,
            "ip" => Source::Ip,
            "vpn" => Source::Vpn,
            "list" => Source::List,
            _ => return None,
        })
    }
}

/// What a policy does. Precedence per address: allow > cap > ban > captcha ([`Effect::rank`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Ban,
    Captcha,
    /// At most captcha: never banned.
    Cap,
    /// Never blocked.
    Allow,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Ban => "ban",
            Effect::Captcha => "captcha",
            Effect::Cap => "cap",
            Effect::Allow => "allow",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Effect::Allow => 3,
            Effect::Cap => 2,
            Effect::Ban => 1,
            Effect::Captcha => 0,
        }
    }

    fn parse(s: &str) -> Option<Effect> {
        Some(match s {
            "ban" => Effect::Ban,
            "captcha" => Effect::Captcha,
            "cap" => Effect::Cap,
            "allow" => Effect::Allow,
            _ => return None,
        })
    }

    /// Ban and captcha replace each other (one policy per source, value and locked state); cap and allow are their
    /// own groups. Mirrors the CASE of the `policies_one_per_kind` index.
    fn group(self) -> &'static [Effect] {
        match self {
            Effect::Ban | Effect::Captcha => &[Effect::Ban, Effect::Captcha],
            Effect::Cap => &[Effect::Cap],
            Effect::Allow => &[Effect::Allow],
        }
    }
}

/// The effects that block: what an ASN rule or a list can be set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Ban,
    Captcha,
}

impl Block {
    pub fn as_str(self) -> &'static str {
        Effect::from(self).as_str()
    }
}

impl From<Block> for Effect {
    fn from(b: Block) -> Effect {
        match b {
            Block::Ban => Effect::Ban,
            Block::Captcha => Effect::Captcha,
        }
    }
}

/// Where a policy came from. The API exposes it as the rule's "source".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Origin {
    Manual,
    /// The prototype `config.json` import.
    Import,
    /// Automatic rules from attackers.
    Attackers,
    /// Anything else found in the column.
    Other(String),
}

impl Origin {
    pub fn as_str(&self) -> &str {
        match self {
            Origin::Manual => "manual",
            Origin::Import => "import",
            Origin::Attackers => "attackers",
            Origin::Other(s) => s,
        }
    }

    fn parse(s: String) -> Origin {
        match s.as_str() {
            "manual" => Origin::Manual,
            "import" => Origin::Import,
            "attackers" => Origin::Attackers,
            _ => Origin::Other(s),
        }
    }
}

impl From<String> for Origin {
    fn from(s: String) -> Origin {
        Origin::parse(s)
    }
}

impl From<Origin> for String {
    fn from(o: Origin) -> String {
        o.as_str().to_owned()
    }
}

/// A stored policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub id: i64,
    pub source: Source,
    pub value: String,
    pub effect: Effect,
    pub locked: bool,
    pub name: String,
    pub note: String,
    pub origin: Origin,
    pub created: f64,
    pub updated: f64,
    pub expires_at: Option<f64>,
}

/// A policy to store; `created` and `updated` are set by [`upsert`].
#[derive(Debug, Clone, PartialEq)]
pub struct NewPolicy {
    pub source: Source,
    pub value: String,
    pub effect: Effect,
    pub locked: bool,
    pub name: String,
    pub note: String,
    pub origin: Origin,
    pub expires_at: Option<f64>,
}

/// Which policies to list, count, delete or change. Every field that is set must match.
#[derive(Debug, Default, Clone, Copy)]
pub struct Filter<'a> {
    pub source: Option<Source>,
    pub value: Option<&'a str>,
    pub effects: Option<&'a [Effect]>,
    pub locked: Option<bool>,
    /// `Some(now)` keeps only the policies that have not expired at `now`.
    pub active_at: Option<f64>,
}

/// The order of [`list`]: by source and value as text (as Python did), or by id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    SourceValue,
    Id,
}

/// What [`upsert`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Upserted {
    pub inserted: usize,
    pub updated: usize,
    pub unchanged: usize,
}

impl Upserted {
    /// Rows written.
    pub fn changed(&self) -> usize {
        self.inserted + self.updated
    }
}

/// The WHERE clause (fixed fragments) and its parameters.
fn clause(f: &Filter<'_>) -> (String, Vec<Value>) {
    let mut parts: Vec<String> = Vec::new();
    let mut args: Vec<Value> = Vec::new();
    if let Some(s) = f.source {
        parts.push("source=?".to_owned());
        args.push(Value::Text(s.as_str().to_owned()));
    }
    if let Some(v) = f.value {
        parts.push("value=?".to_owned());
        args.push(Value::Text(v.to_owned()));
    }
    if let Some(effects) = f.effects {
        parts.push(format!("effect IN ({})", vec!["?"; effects.len()].join(",")));
        args.extend(effects.iter().map(|e| Value::Text(e.as_str().to_owned())));
    }
    if let Some(l) = f.locked {
        parts.push("locked=?".to_owned());
        args.push(Value::Integer(i64::from(l)));
    }
    if let Some(now) = f.active_at {
        parts.push("(expires_at IS NULL OR expires_at > ?)".to_owned());
        args.push(Value::Real(now));
    }
    if parts.is_empty() {
        (String::new(), args)
    } else {
        (format!(" WHERE {}", parts.join(" AND ")), args)
    }
}

fn bad(id: i64, column: &str, value: &str) -> StoreError {
    StoreError::Invalid(format!("policy {id}: {column} {value:?} is not valid"))
}

fn read(r: &Row<'_>) -> rusqlite::Result<Result<Policy, StoreError>> {
    let id: i64 = r.get(0)?;
    let source: String = r.get(1)?;
    let effect: String = r.get(3)?;
    let locked: i64 = r.get(4)?;
    let origin: String = r.get(7)?;
    let policy = (|| {
        Ok(Policy {
            id,
            source: Source::parse(&source).ok_or_else(|| bad(id, "source", &source))?,
            value: r.get(2)?,
            effect: Effect::parse(&effect).ok_or_else(|| bad(id, "effect", &effect))?,
            locked: locked != 0,
            name: r.get(5)?,
            note: r.get(6)?,
            origin: Origin::parse(origin),
            created: r.get(8)?,
            updated: r.get(9)?,
            expires_at: r.get(10)?,
        })
    })();
    Ok(policy)
}

fn query(c: &Connection, sql: &str, args: Vec<Value>) -> Result<Vec<Policy>, StoreError> {
    let mut stmt = c.prepare(sql)?;
    let rows = stmt.query_map(params_from_iter(args), read)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row??);
    }
    Ok(out)
}

/// The policies matching `f`.
pub fn list(c: &Connection, f: &Filter<'_>, order: Order) -> Result<Vec<Policy>, StoreError> {
    let (wh, args) = clause(f);
    let order = match order {
        Order::SourceValue => "source, value",
        Order::Id => "id",
    };
    query(c, &format!("SELECT {COLUMNS} FROM policies{wh} ORDER BY {order}"), args)
}

/// How many policies match `f`.
pub fn count(c: &Connection, f: &Filter<'_>) -> Result<u64, StoreError> {
    let (wh, args) = clause(f);
    let n: i64 = c.query_row(
        &format!("SELECT count(*) FROM policies{wh}"),
        params_from_iter(args),
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// [`upsert`] without the `config_rev` bump, for facades that write more than policies in one step.
pub(crate) fn upsert_raw(tx: &Transaction<'_>, rows: &[NewPolicy], now: f64) -> Result<Upserted, StoreError> {
    if let Some(r) = rows.iter().find(|r| r.expires_at.is_some_and(|t| !t.is_finite())) {
        return Err(StoreError::Invalid(format!(
            "policy {} {}: expires_at must be a finite number",
            r.source.as_str(),
            r.value
        )));
    }
    let mut done = Upserted::default();
    for r in rows {
        let (wh, mut args) = clause(&Filter {
            source: Some(r.source),
            value: Some(&r.value),
            effects: Some(r.effect.group()),
            locked: Some(r.locked),
            active_at: None,
        });
        let old = query(
            tx,
            &format!("SELECT {COLUMNS} FROM policies{wh}"),
            std::mem::take(&mut args),
        )?
        .into_iter()
        .next();
        match old {
            Some(old) => {
                if old.effect == r.effect
                    && old.name == r.name
                    && old.note == r.note
                    && old.origin == r.origin
                    && old.expires_at == r.expires_at
                {
                    done.unchanged += 1;
                    continue;
                }
                tx.execute(
                    "UPDATE policies SET effect=?, name=?, note=?, origin=?, updated=?, expires_at=? WHERE id=?",
                    (
                        r.effect.as_str(),
                        &r.name,
                        &r.note,
                        r.origin.as_str(),
                        now,
                        r.expires_at,
                        old.id,
                    ),
                )?;
                done.updated += 1;
            }
            None => {
                tx.execute(
                    "INSERT INTO policies(source, value, locked, effect, name, note, origin, updated, expires_at, \
                     created) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        r.source.as_str(),
                        &r.value,
                        i64::from(r.locked),
                        r.effect.as_str(),
                        &r.name,
                        &r.note,
                        r.origin.as_str(),
                        now,
                        r.expires_at,
                        now,
                    ),
                )?;
                done.inserted += 1;
            }
        }
    }
    Ok(done)
}

/// Stores `rows`. A row replaces the one of the same `(source, value, locked)` and effect group (ban and captcha are
/// one group) and keeps its `created`. A row that is identical in effect, name, note, origin and `expires_at` is not
/// written. `config_rev` is bumped once if anything was written.
pub fn upsert(tx: &Transaction<'_>, rows: &[NewPolicy], now: f64) -> Result<Upserted, StoreError> {
    let done = upsert_raw(tx, rows, now)?;
    if done.changed() > 0 {
        bump_rev(tx)?;
    }
    Ok(done)
}

pub(crate) fn delete_raw(tx: &Transaction<'_>, f: &Filter<'_>) -> Result<usize, StoreError> {
    let (wh, args) = clause(f);
    Ok(tx.execute(&format!("DELETE FROM policies{wh}"), params_from_iter(args))?)
}

/// Deletes the policies matching `f`; returns how many. Bumps `config_rev` only if some were.
pub fn delete(tx: &Transaction<'_>, f: &Filter<'_>) -> Result<usize, StoreError> {
    let n = delete_raw(tx, f)?;
    if n > 0 {
        bump_rev(tx)?;
    }
    Ok(n)
}

pub(crate) fn set_effect_raw(
    tx: &Transaction<'_>,
    f: &Filter<'_>,
    effect: Effect,
    now: f64,
) -> Result<usize, StoreError> {
    let (wh, mut args) = clause(f);
    let wh = if wh.is_empty() {
        " WHERE effect<>?".to_owned()
    } else {
        format!("{wh} AND effect<>?")
    };
    args.insert(0, Value::Text(effect.as_str().to_owned()));
    args.insert(1, Value::Real(now));
    args.push(Value::Text(effect.as_str().to_owned()));
    Ok(tx.execute(
        &format!("UPDATE policies SET effect=?, updated=?{wh}"),
        params_from_iter(args),
    )?)
}

/// Sets the effect of the policies matching `f` that do not have it yet (ban to captcha, for example); returns how
/// many changed. Bumps `config_rev` only if some did.
pub fn set_effect(tx: &Transaction<'_>, f: &Filter<'_>, effect: Effect, now: f64) -> Result<usize, StoreError> {
    let n = set_effect_raw(tx, f, effect, now)?;
    if n > 0 {
        bump_rev(tx)?;
    }
    Ok(n)
}

/// Deletes the policy with this id (also one whose value no facade can read); returns 0 or 1. Bumps `config_rev`
/// only if it existed.
pub fn delete_by_id(tx: &Transaction<'_>, id: i64) -> Result<usize, StoreError> {
    let n = tx.execute("DELETE FROM policies WHERE id=?", [id])?;
    if n > 0 {
        bump_rev(tx)?;
    }
    Ok(n)
}

/// Deletes every policy with `expires_at <= now` and returns them. Bumps `config_rev` once if there were any.
pub fn expire(tx: &Transaction<'_>, now: f64) -> Result<Vec<Policy>, StoreError> {
    let gone = query(
        tx,
        &format!("SELECT {COLUMNS} FROM policies WHERE expires_at <= ? ORDER BY id"),
        vec![Value::Real(now)],
    )?;
    for p in &gone {
        tx.execute("DELETE FROM policies WHERE id=?", [p.id])?;
    }
    if !gone.is_empty() {
        bump_rev(tx)?;
    }
    Ok(gone)
}

/// The first policy matching `f`, if any.
pub(crate) fn first(c: &Connection, f: &Filter<'_>) -> Result<Option<Policy>, StoreError> {
    Ok(list(c, f, Order::Id)?.into_iter().next())
}

pub(crate) fn asn_of(p: &Policy) -> Result<u32, StoreError> {
    // Python read stored values with `int()`: " 65001\n" and "+65_001" are 65001
    let (negative, digits) = crate::pyint::parse(&p.value).ok_or_else(|| bad(p.id, "asn value", &p.value))?;
    let digits = digits.trim_start_matches('0');
    let value = if digits.is_empty() {
        Some(0)
    } else {
        digits.parse::<u32>().ok()
    };
    value
        .filter(|v| !negative || *v == 0)
        .ok_or_else(|| bad(p.id, "asn value", &p.value))
}

pub(crate) fn block_of(p: &Policy) -> Result<Block, StoreError> {
    match p.effect {
        Effect::Ban => Ok(Block::Ban),
        Effect::Captcha => Ok(Block::Captcha),
        _ => Err(bad(p.id, "effect", p.effect.as_str())),
    }
}

/// Lenient parse of an `ip`/`cidr` value. A value that does not parse is skipped with a warning naming the policy
/// (Python's `netset.parse` dropped such values silently, so what is blocked stays the same); the row stays visible
/// through [`list`] and can be removed with [`delete_by_id`].
pub(crate) fn net_of(p: &Policy) -> Option<asnb_net::IpNet> {
    let net = asnb_net::parse_lenient([p.value.as_str()]).into_iter().next();
    if net.is_none() {
        tracing::warn!(
            policy = p.id,
            source = p.source.as_str(),
            "stored network value does not parse; ignored"
        );
    }
    net
}
