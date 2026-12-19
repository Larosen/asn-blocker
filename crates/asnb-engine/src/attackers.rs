//! Attackers: which networks CrowdSec's own detections keep catching, and which of them to block as a whole (D-6).
//!
//! CrowdSec keeps alerts for about a week, so every collection adds the new alerts to a compact history (one row per
//! attacking IP and day). Only real local detections count: community blocklists, manual decisions and this app's own
//! alerts are left out. Collections page through the alerts down to the last stored alert id.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use asnb_crowdsec::{Alert, AlertQuery, parse_rfc3339};
use asnb_net::{clean, collapse, is_global_addr, parse_lenient, unmap, v4_addresses};
use asnb_store::attackers::{self as history, DayHit};
use asnb_store::day::{days_before, utc_day};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin, exemptions, protection};
use asnb_store::settings::{self, AttackersAuto, keys};
use asnb_store::{StoreError, asn_names, audit, cache};
use rusqlite::Connection;
use serde::{Serialize, Serializer};
use serde_json::json;
use tokio::time::{Instant, timeout_at};

use crate::engine::{Engine, SCHEDULER_USER, load_lapi};
use crate::error::{EngineError, LookupError};
use crate::events::Event;
use crate::lookup::Mode;
use crate::notify::{Level, Link, Message, NotifyConfig, send_logged};

/// RIPE lookups per collection for alerts without ASN enrichment …
pub const MAX_LOOKUPS: usize = 200;
/// … and at most this long for them (the rest follows next time).
pub const LOOKUP_BUDGET: Duration = Duration::from_secs(20);
/// Attacking IPs before a whole network is recommended.
pub const MIN_IPS: u64 = 5;
/// IPv4 addresses (about 4 M) from which a network is "large": captcha, not block.
pub const LARGE: u64 = 1 << 22;
pub const WINDOWS: [u32; 3] = [7, 30, 90];
/// A network that keeps being recommended is reported again after this many seconds.
pub const NOTIFY_AGAIN: f64 = 30.0 * 86_400.0;
/// Lifetimes of automatic rules in days.
pub const AUTO_DAYS: [u32; 3] = [7, 30, 90];
/// Automatic rules added per collection at most.
pub const MAX_AUTO: usize = 10;
/// Alerts asked for per request.
pub const PAGE: u32 = 5000;
/// Requests per collection at most (500 k alerts).
const MAX_PAGES: usize = 100;
const SIZE_TTL: f64 = 7.0 * 86_400.0;
/// Networks whose size is fetched per collection.
const SIZE_ASNS: usize = 30;
const REPORT_LIMIT: usize = 100;
const IPS_LIMIT: usize = 500;
const FIRST_HOURS: u64 = 168;
/// After an id reset, alerts from this long before the last collection on still count.
const RESET_MARGIN: f64 = 60.0;

/// What the engine keeps in memory for the attackers feature.
#[derive(Default)]
pub(crate) struct State {
    collecting: tokio::sync::Mutex<()>,
    /// Held by whoever adds automatic rules or notifies, so a collection and `set_auto` do not both do it.
    acting: tokio::sync::Mutex<()>,
    added: Mutex<Vec<u32>>,
    recommended: Mutex<Option<(CountKey, usize)>>,
}

/// What `recommended_count` depends on: the last collection, the rules, and the day with the SSH sessions.
type CountKey = (Option<f64>, i64, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Already has a rule.
    Active,
    /// Protected or exempt: never blocked.
    Protected,
    /// Not enough to act on.
    Watch,
    Recommend,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Recommendation {
    pub kind: Kind,
    /// The rule (`Active`) or the recommended action (`Recommend`).
    #[serde(serialize_with = "block_text", skip_serializing_if = "Option::is_none")]
    pub action: Option<Block>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScenarioCount {
    pub name: String,
    pub n: u64,
}

/// One attacking network.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub asn: u32,
    pub name: String,
    pub class: String,
    pub cc: String,
    /// Distinct attacking IPs in the window.
    pub ips: u64,
    pub alerts: u64,
    pub last_seen: f64,
    pub first_day: String,
    /// IPv4 addresses announced, when known.
    pub size: Option<u64>,
    /// The active rule.
    #[serde(serialize_with = "block_text")]
    pub rule: Option<Block>,
    /// Protected or exempt.
    pub protected: bool,
    /// Holds an SSH session, a protected address or an exempt network: never blocked either.
    pub holds_self: bool,
    /// Protected against bans (at most captcha).
    pub capped: bool,
    pub scenarios: Vec<ScenarioCount>,
    pub recommendation: Recommendation,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub days: u32,
    pub rows: Vec<Row>,
    pub history_since: Option<String>,
    pub updated: Option<f64>,
    pub error: Option<String>,
    /// Rows with a recommendation.
    pub recommended: usize,
}

/// One attacking IP of a network.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AttackerIp {
    pub ip: String,
    pub alerts: u64,
    pub last_seen: f64,
    pub scenarios: Vec<String>,
    pub paths: Vec<String>,
}

fn block_text<S: Serializer>(b: &Option<Block>, s: S) -> Result<S::Ok, S::Error> {
    b.map(Block::as_str).serialize(s)
}

fn window(days: u32) -> u32 {
    if WINDOWS.contains(&days) { days } else { 7 }
}

/// The wording of a block in notifications and logs.
fn act(b: Block) -> &'static str {
    match b {
        Block::Ban => "block",
        Block::Captcha => "captcha",
    }
}

fn plural(n: usize) -> &'static str {
    if n > 1 { "s" } else { "" }
}

/// `author/name`, both made of `[A-Za-z0-9_.-]`: a real detection scenario. CAPI ("update : +15000/-0 IPs"), manual
/// decisions and this app's own alerts do not match.
fn scenario_ok(s: &str) -> bool {
    let word = |w: &str, max: usize| {
        (1..=max).contains(&w.len())
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    s.split_once('/').is_some_and(|(a, n)| word(a, 64) && word(n, 128))
}

/// The alert's own time text: `start_at`, else `created_at`.
fn stamp_text(a: &Alert) -> Option<&str> {
    [&a.start_at, &a.created_at]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|t| !t.is_empty())
}

/// The time the alert was created (by which CrowdSec orders them), else its start.
fn created_text(a: &Alert) -> Option<&str> {
    [&a.created_at, &a.start_at]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|t| !t.is_empty())
}

/// An alert that counts, with its fields checked.
struct Counted {
    ip: IpAddr,
    asn: Option<u32>,
    name: String,
    scenario: String,
    paths: Vec<String>,
    ts: f64,
}

fn counted(a: &Alert, now: f64) -> Option<Counted> {
    let src = &a.source;
    if a.simulated || src.scope.to_lowercase() != "ip" || !scenario_ok(&a.scenario) {
        return None;
    }
    let text = [&src.value, &src.ip].into_iter().flatten().find(|t| !t.is_empty())?;
    let ip = unmap(text.trim().parse::<IpAddr>().ok()?);
    if !is_global_addr(ip) {
        return None;
    }
    let asn = src
        .as_number
        .as_deref()
        .filter(|n| (1..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n > 0);
    Some(Counted {
        ip,
        asn,
        name: clean(src.as_name.as_deref().unwrap_or_default(), 120),
        scenario: a.scenario.clone(),
        paths: a.paths.iter().map(|p| clean(p, 200)).collect(),
        ts: stamp_text(a).and_then(parse_rfc3339).unwrap_or(now),
    })
}

/// ASN lookups of one collection.
struct Lookups {
    memo: BTreeMap<IpAddr, Option<u32>>,
    budget: Duration,
    deadline: Option<Instant>,
}

impl Lookups {
    fn new(budget: Duration) -> Lookups {
        Lookups {
            memo: BTreeMap::new(),
            budget,
            deadline: None,
        }
    }

    /// The time is up at this instant. The budget starts with the first lookup.
    fn deadline(&mut self) -> Instant {
        let budget = self.budget;
        *self.deadline.get_or_insert_with(|| Instant::now() + budget)
    }
}

impl Engine {
    /// Adds the alerts since the last collection to the history. Returns the number of counted alerts; 0 while a
    /// collection is already running.
    pub async fn collect_attackers(&self, user: &str) -> Result<u64, EngineError> {
        self.collect_attackers_within(user, LOOKUP_BUDGET).await
    }

    /// [`Engine::collect_attackers`] with `budget` as the time for ASN lookups.
    pub async fn collect_attackers_within(&self, user: &str, budget: Duration) -> Result<u64, EngineError> {
        let Ok(_guard) = self.inner.attackers.collecting.try_lock() else {
            return Ok(0);
        };
        if user != SCHEDULER_USER {
            let (now, user) = (self.inner.env.now(), user.to_owned());
            self.inner
                .db
                .write(move |tx| audit::record(tx, now, &user, "attackers.refresh", None))
                .await?;
        }
        let mut lookups = Lookups::new(budget);
        let counted = match self.collect_inner(&mut lookups).await {
            Ok(n) => n,
            Err(e @ (EngineError::Lapi(_) | EngineError::NotSetUp)) => {
                let text = clean(&e.to_string(), 300);
                let stored = self
                    .inner
                    .db
                    .write(move |tx| settings::put(tx, &keys::ATTACKERS_ERROR, &Some(text)).map(drop))
                    .await;
                if let Err(s) = stored {
                    tracing::warn!("Attackers: could not store the error: {s}");
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.backfill(&mut lookups).await?;
        self.fetch_sizes(&mut lookups).await?;
        self.auto_rules().await?;
        self.notify_new().await?;
        Ok(counted)
    }

    /// Pages through the alerts and stores what counts.
    async fn collect_inner(&self, lookups: &mut Lookups) -> Result<u64, EngineError> {
        let inner = &self.inner;
        let now = inner.env.now();
        let (mode, cfg, mut last_id, updated) = inner
            .db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::CROWDSEC_MODE)?,
                    load_lapi(c)?,
                    settings::get(c, &keys::ATTACKERS_LAST_ID)?,
                    settings::get(c, &keys::ATTACKERS_UPDATED)?,
                ))
            })
            .await?;
        if mode.is_none() {
            return Err(EngineError::NotSetUp);
        }
        let lapi = (inner.lapi)(&cfg)?;
        let hours = match updated {
            None => FIRST_HOURS,
            Some(t) => ((((now - t) / 3600.0) as i64 + 2).clamp(2, FIRST_HOURS as i64)) as u64,
        };
        let since = Duration::from_secs(hours * 3600);

        let mut rows: BTreeMap<(String, IpAddr), DayHit> = BTreeMap::new();
        let (mut n_counted, mut newest) = (0u64, last_id);
        let mut until: Option<Duration> = None;
        let mut seen: HashSet<i64> = HashSet::new();
        let mut reset = false;
        let mut capped = true;
        for page_no in 0..MAX_PAGES {
            let page = lapi
                .alerts(AlertQuery {
                    since,
                    until,
                    limit: PAGE,
                })
                .await?;
            if page.is_empty() {
                capped = false;
                break;
            }
            if page_no == 0 && page.iter().filter_map(|a| a.id).max().is_some_and(|top| top < last_id) {
                // CrowdSec restarted its ids: only what is newer than the last collection is new to us
                (reset, last_id, newest) = (true, 0, 0);
            }
            let (mut reached, mut fresh) = (false, 0usize);
            let mut oldest: Option<f64> = None;
            for a in &page {
                if let Some(t) = created_text(a).and_then(parse_rfc3339) {
                    oldest = Some(oldest.map_or(t, |o| o.min(t)));
                }
                let Some(aid) = a.id else { continue };
                if !seen.insert(aid) {
                    continue; // the alert at the edge of the previous page
                }
                fresh += 1;
                newest = newest.max(aid);
                if aid <= last_id {
                    reached = true;
                    continue;
                }
                let Some(c) = counted(a, now) else { continue };
                if reset && updated.is_some_and(|u| c.ts <= u - RESET_MARGIN) {
                    continue;
                }
                let key = (utc_day(c.ts), c.ip);
                let known = rows.get(&key).and_then(|h| h.asn);
                let asn = match c.asn.or(known) {
                    Some(asn) => Some(asn),
                    None => self.asn_of(c.ip, lookups).await?,
                };
                let hit = rows.entry(key).or_insert_with_key(|(day, ip)| DayHit {
                    day: day.clone(),
                    ip: *ip,
                    asn: None,
                    as_name: String::new(),
                    alerts: 0,
                    scenarios: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    last_seen: 0.0,
                });
                hit.asn = hit.asn.or(asn);
                if hit.as_name.is_empty() {
                    hit.as_name = c.name;
                }
                hit.alerts += 1;
                hit.scenarios.insert(c.scenario);
                hit.paths.extend(c.paths);
                hit.last_seen = hit.last_seen.max(c.ts);
                n_counted += 1;
            }
            let full = page.len() >= PAGE as usize;
            let Some(oldest) = oldest.filter(|_| !reached && full) else {
                capped = false;
                break;
            };
            // Alerts come by creation time and `until` filters on their start, which is never later, so what is not
            // fetched yet has a start before the oldest creation seen here.
            let edge = (now - oldest).max(0.0).floor() as u64;
            until = Some(Duration::from_secs(if fresh == 0 {
                tracing::warn!("Attackers: a full page of alerts from one second; the rest of that second is skipped");
                edge.max(until.map_or(0, |u| u.as_secs())) + 1
            } else {
                edge
            }));
        }
        if capped {
            tracing::warn!(
                "Attackers: stopped after {MAX_PAGES} pages of alerts; older alerts in the window are not counted"
            );
        }

        let hits: Vec<DayHit> = rows.into_values().collect();
        let ips = hits.iter().map(|h| h.ip).collect::<BTreeSet<_>>().len();
        let stored_at = inner.env.now();
        inner
            .db
            .write(move |tx| {
                history::record(tx, &hits)?;
                settings::put(tx, &keys::ATTACKERS_LAST_ID, &newest)?;
                settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(stored_at))?;
                settings::put(tx, &keys::ATTACKERS_ERROR, &None)?;
                Ok(())
            })
            .await?;
        inner.events.changed();
        if n_counted > 0 {
            tracing::info!("Attackers: {n_counted} new alerts from {ips} IPs");
        }
        Ok(n_counted)
    }

    /// The origin ASN of an address, from the lookups of this collection or RIPE; `None` when unknown or when the
    /// budget is used up.
    async fn asn_of(&self, ip: IpAddr, l: &mut Lookups) -> Result<Option<u32>, EngineError> {
        if let Some(known) = l.memo.get(&ip) {
            return Ok(*known);
        }
        let deadline = l.deadline();
        if l.memo.len() >= MAX_LOOKUPS || Instant::now() >= deadline {
            return Ok(None);
        }
        let asn = match timeout_at(deadline, self.inner.lookup.ip_info(ip, Mode::Cached)).await {
            Ok(Ok(info)) => info.asns.first().copied().filter(|a| *a > 0),
            Ok(Err(LookupError::Store(e))) => return Err(e.into()),
            Ok(Err(_)) | Err(_) => None,
        };
        l.memo.insert(ip, asn);
        Ok(asn)
    }

    /// IPs whose ASN could not be looked up in time get it now.
    async fn backfill(&self, l: &mut Lookups) -> Result<(), EngineError> {
        let ips = self.inner.db.read(|c| history::unresolved_ips(c, MAX_LOOKUPS)).await?;
        for text in ips {
            if Instant::now() >= l.deadline() {
                break;
            }
            let Ok(ip) = text.parse::<IpAddr>() else { continue };
            if l.memo.contains_key(&ip) {
                continue; // asked for a moment ago
            }
            if let Some(asn) = self.asn_of(ip, l).await? {
                self.inner.db.write(move |tx| history::backfill(tx, &text, asn)).await?;
            }
        }
        Ok(())
    }

    /// Network sizes for the most active ASNs, so recommendations can tell a small hoster from a giant cloud.
    async fn fetch_sizes(&self, l: &mut Lookups) -> Result<(), EngineError> {
        let now = self.inner.env.now();
        let since = days_before(now, 30);
        let top = self
            .inner
            .db
            .read(move |c| history::active_asns(c, &since, 2, SIZE_ASNS))
            .await?;
        for (asn, _) in top {
            let known: Option<u64> = self
                .inner
                .db
                .read(move |c| cache::get(c, &cache::asnsize_key(asn), SIZE_TTL, now))
                .await?;
            if known.is_some() {
                continue;
            }
            let deadline = l.deadline();
            if Instant::now() >= deadline {
                break;
            }
            let prefixes = match timeout_at(deadline, self.inner.lookup.prefixes_many(&[asn], Mode::Cached)).await {
                Ok(Ok(mut p)) => p.remove(&asn).unwrap_or_default(),
                Ok(Err(LookupError::Store(e))) => return Err(e.into()),
                Ok(Err(_)) => continue,
                Err(_) => break,
            };
            let nets = collapse(parse_lenient(prefixes.iter().map(String::as_str)));
            let size = v4_addresses(&nets);
            self.inner
                .db
                .write(move |tx| cache::put(tx, &cache::asnsize_key(asn), &size, now))
                .await?;
        }
        Ok(())
    }

    /// The networks that keep attacking over the last `days` (7, 30 or 90; anything else is 7), with a recommendation
    /// for each.
    pub async fn attackers_report(&self, days: u32) -> Result<Report, EngineError> {
        let (days, now) = (window(days), self.inner.env.now());
        let own = self.own_asns().await?;
        Ok(self.inner.db.read(move |c| build_report(c, days, now, &own)).await?)
    }

    /// The networks of the active SSH sessions, protected addresses and exempt networks, from the local routing
    /// table: banning one of them could cut off the administrator.
    async fn own_asns(&self) -> Result<BTreeSet<u32>, EngineError> {
        let mut ips: Vec<IpAddr> = self.inner.env.sessions().iter().map(|s| unmap(s.ip)).collect();
        let (own_ips, nets) = self
            .inner
            .db
            .read(|c| Ok((protection::ips(c)?, exemptions::networks(c)?)))
            .await?;
        ips.extend(own_ips.into_iter().map(|(ip, _)| unmap(ip)));
        ips.extend(nets.into_iter().map(|(n, _)| n.addr()));
        ips.sort_unstable();
        ips.dedup();
        let mut asns = BTreeSet::new();
        for ip in ips {
            match self.inner.lookup.ip_info(ip, Mode::LocalOnly).await {
                Ok(info) => asns.extend(info.asns.into_iter().filter(|a| *a > 0)),
                Err(LookupError::Store(e)) => return Err(e.into()),
                Err(_) => {}
            }
        }
        Ok(asns)
    }

    /// The attacking IPs of one network.
    pub async fn attacker_ips(&self, asn: u32, days: u32) -> Result<Vec<AttackerIp>, EngineError> {
        let since = days_before(self.inner.env.now(), window(days) - 1);
        let rows = self
            .inner
            .db
            .read(move |c| history::ips_of(c, asn, &since, IPS_LIMIT))
            .await?;
        Ok(rows
            .into_iter()
            .map(|(ip, alerts, last_seen, scenarios, paths)| AttackerIp {
                ip,
                alerts,
                last_seen,
                scenarios,
                paths,
            })
            .collect())
    }

    /// `attackers_report(7).recommended` for the overview, which loads often: only recomputed when the history, the
    /// rules or the day changed.
    pub async fn recommended_count(&self) -> Result<usize, EngineError> {
        let now = self.inner.env.now();
        let sessions = crate::run::session_key(&self.inner.env.sessions());
        let key: CountKey = self
            .inner
            .db
            .read(move |c| {
                Ok((
                    settings::get(c, &keys::ATTACKERS_UPDATED)?,
                    settings::get(c, &keys::CONFIG_REV)?,
                    format!("{}|{sessions}", utc_day(now)),
                ))
            })
            .await?;
        let cached = self.inner.attackers.recommended.lock().map_or(None, |g| g.clone());
        if let Some((k, n)) = cached
            && k == key
        {
            return Ok(n);
        }
        let n = self.attackers_report(7).await?.recommended;
        if let Ok(mut g) = self.inner.attackers.recommended.lock() {
            *g = Some((key, n));
        }
        Ok(n)
    }

    /// Switches automatic rules on (`Some`) or off and sets their lifetime in days (one of [`AUTO_DAYS`], otherwise
    /// `EngineError::Invalid`), then acts on the current recommendations. Returns the number of rules added.
    pub async fn set_auto(&self, mode: Option<AttackersAuto>, days: u32, user: &str) -> Result<usize, EngineError> {
        if !AUTO_DAYS.contains(&days) {
            return Err(EngineError::Invalid(format!("days must be one of {AUTO_DAYS:?}")));
        }
        let (user, now) = (user.to_owned(), self.inner.env.now());
        self.inner
            .db
            .write(move |tx| {
                settings::put(tx, &keys::ATTACKERS_AUTO, &mode)?;
                settings::put(tx, &keys::ATTACKERS_AUTO_DAYS, &days)?;
                let mode = mode.map(|m| match m {
                    AttackersAuto::Captcha => "captcha",
                    AttackersAuto::Recommended => "recommended",
                });
                audit::record(
                    tx,
                    now,
                    &user,
                    "attackers.auto.put",
                    Some(&json!({"mode": mode, "days": days})),
                )?;
                Ok(())
            })
            .await?;
        self.auto_rules().await
    }

    /// The ASNs of the automatic rules added since the last call (the scheduler applies them right away).
    pub fn take_auto_added(&self) -> Vec<u32> {
        match self.inner.attackers.added.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        }
    }

    /// Turns recommendations into rules with a lifetime, if switched on. A network whose automatic rule was removed
    /// before it expired is left alone for the rest of that lifetime.
    async fn auto_rules(&self) -> Result<usize, EngineError> {
        let inner = &self.inner;
        let _acting = inner.attackers.acting.lock().await;
        let now = inner.env.now();
        let (mode, days, done) = inner
            .db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::ATTACKERS_AUTO)?,
                    settings::get(c, &keys::ATTACKERS_AUTO_DAYS)?,
                    settings::get(c, &keys::ATTACKERS_AUTO_ADDED)?,
                ))
            })
            .await?;
        let Some(mode) = mode else { return Ok(0) };
        let days = if AUTO_DAYS.contains(&days) { days } else { 7 };
        let life = f64::from(days) * 86_400.0;
        let mut done: BTreeMap<String, f64> = done.into_iter().filter(|(_, t)| now - t < life).collect();
        let report = self.attackers_report(7).await?;
        let new: Vec<&Row> = report
            .rows
            .iter()
            .filter(|r| {
                // a network of unknown size may be a giant: never an automatic rule
                r.recommendation.kind == Kind::Recommend && r.size.is_some() && !done.contains_key(&r.asn.to_string())
            })
            .take(MAX_AUTO)
            .collect();
        if new.is_empty() {
            inner
                .db
                .write(move |tx| settings::put(tx, &keys::ATTACKERS_AUTO_ADDED, &done).map(drop))
                .await?;
            return Ok(0);
        }
        let expires_at = now + life;
        let new_rules: Vec<NewAsnRule> = new
            .iter()
            .map(|r| NewAsnRule {
                asn: r.asn,
                name: r.name.clone(),
                action: match mode {
                    AttackersAuto::Captcha => Block::Captcha,
                    AttackersAuto::Recommended => r.recommendation.action.unwrap_or(Block::Ban),
                },
                note: format!("automatic: {}", r.recommendation.reason),
                origin: Origin::Attackers,
                expires_at: Some(expires_at),
            })
            .collect();
        for r in &new_rules {
            done.insert(r.asn.to_string(), now);
        }
        let detail: Vec<_> = new_rules
            .iter()
            .map(|r| json!({"asn": r.asn, "action": r.action.as_str(), "expires_at": expires_at}))
            .collect();
        let (stored, ids) = (new_rules.clone(), new_rules.iter().map(|r| r.asn).collect::<Vec<_>>());
        let rev = inner
            .db
            .write(move |tx| {
                rules::upsert(tx, &stored, now)?;
                settings::put(tx, &keys::ATTACKERS_AUTO_ADDED, &done)?;
                let mut notified = settings::get(tx, &keys::ATTACKERS_NOTIFIED)?;
                notified.extend(stored.iter().map(|r| (r.asn.to_string(), now)));
                settings::put(tx, &keys::ATTACKERS_NOTIFIED, &notified)?;
                audit::record(tx, now, "automatic", "attackers.auto", Some(&json!(detail)))?;
                settings::get(tx, &keys::CONFIG_REV)
            })
            .await?;
        inner.events.emit(Event::ConfigChanged { rev });
        for r in &new_rules {
            tracing::info!(
                "Attackers: AS{} {} -> {} automatically, for {days} days",
                r.asn,
                r.name,
                act(r.action)
            );
        }
        let lines: Vec<String> = new_rules
            .iter()
            .map(|r| format!("AS{} {} – {}", r.asn, name_or_unknown(&r.name), act(r.action)))
            .collect();
        self.notify(Message {
            title: format!(
                "asn-blocker: {} attacking network{} added automatically",
                new_rules.len(),
                plural(new_rules.len())
            ),
            message: format!(
                "{}\nThe rules expire after {days} days. Removing one under ASNs keeps it off for that long.",
                lines.join("\n")
            ),
            level: Level::Warning,
            link: Link::Page("asns"),
        })
        .await?;
        if let Ok(mut g) = inner.attackers.added.lock() {
            g.extend(ids);
        }
        Ok(new_rules.len())
    }

    /// One notification when networks newly qualify for a recommendation (each again after 30 days at the earliest).
    async fn notify_new(&self) -> Result<(), EngineError> {
        let _acting = self.inner.attackers.acting.lock().await;
        let now = self.inner.env.now();
        let (cfg, seen) = self
            .inner
            .db
            .read(|c| Ok((NotifyConfig::load(c)?, settings::get(c, &keys::ATTACKERS_NOTIFIED)?)))
            .await?;
        let Some(cfg) = cfg else { return Ok(()) };
        let mut seen: BTreeMap<String, f64> = seen.into_iter().filter(|(_, t)| now - t < NOTIFY_AGAIN).collect();
        let report = self.attackers_report(7).await?;
        let new: Vec<&Row> = report
            .rows
            .iter()
            .filter(|r| r.recommendation.kind == Kind::Recommend && !seen.contains_key(&r.asn.to_string()))
            .collect();
        if !new.is_empty() {
            let lines: Vec<String> = new
                .iter()
                .take(10)
                .map(|r| {
                    let action = r.recommendation.action.map_or("", act);
                    format!(
                        "AS{} {}: {} attacking IPs – {action}",
                        r.asn,
                        name_or_unknown(&r.name),
                        r.ips
                    )
                })
                .collect();
            let more = if new.len() > 10 {
                format!("\n… and {} more", new.len() - 10)
            } else {
                String::new()
            };
            let m = Message {
                title: format!("asn-blocker: {} network{} keep attacking", new.len(), plural(new.len())),
                message: format!("{}{more}\nReview them under Attackers.", lines.join("\n")),
                level: Level::Warning,
                link: Link::Page("attackers"),
            };
            send_logged(self.inner.notifier.as_ref(), &cfg, &m).await;
            seen.extend(new.iter().map(|r| (r.asn.to_string(), now)));
        }
        self.inner
            .db
            .write(move |tx| settings::put(tx, &keys::ATTACKERS_NOTIFIED, &seen).map(drop))
            .await?;
        Ok(())
    }

    /// Sends `m` if notifications are on.
    async fn notify(&self, m: Message) -> Result<(), EngineError> {
        if let Some(cfg) = self.inner.db.read(NotifyConfig::load).await? {
            send_logged(self.inner.notifier.as_ref(), &cfg, &m).await;
        }
        Ok(())
    }
}

fn name_or_unknown(name: &str) -> &str {
    if name.is_empty() { "?" } else { name }
}

fn recommend(row: &Row, days: u32) -> Recommendation {
    let top = row
        .scenarios
        .first()
        .and_then(|s| s.name.rsplit('/').next())
        .unwrap_or_default();
    let mut why = format!("{} attacking IPs in {days} days", row.ips);
    if !top.is_empty() {
        why.push_str(&format!(", mostly {top}"));
    }
    let class = row.class.to_lowercase();
    let rec = |kind, action, reason: String| Recommendation { kind, action, reason };
    if let Some(rule) = row.rule {
        return rec(Kind::Active, Some(rule), "Already a rule".to_owned());
    }
    if row.holds_self {
        return rec(
            Kind::Protected,
            None,
            "Holds an SSH session, a protected address or an exempt network – never blocked".to_owned(),
        );
    }
    if row.protected {
        return rec(
            Kind::Protected,
            None,
            "Protected or exempted – never blocked".to_owned(),
        );
    }
    if class.contains("eyeball") {
        return rec(
            Kind::Watch,
            None,
            format!("Consumer network – blocking it would hit real visitors; {why}"),
        );
    }
    // without the names list the network may be an eyeball one: never recommend a ban on a guess
    if class.is_empty() || class == "unknown" {
        return rec(
            Kind::Watch,
            None,
            format!("Network type unknown (names not loaded) – not recommended; {why}"),
        );
    }
    if row.ips < MIN_IPS {
        return rec(Kind::Watch, None, why);
    }
    let captcha = |note: &str| rec(Kind::Recommend, Some(Block::Captcha), format!("{why}; {note}"));
    if row.capped {
        return captcha("protected against bans – at most captcha");
    }
    let Some(size) = row.size else {
        return captcha("network size unknown – at most captcha");
    };
    if size >= LARGE {
        return captcha("large network with legitimate services");
    }
    if class.contains("carrier") || class.contains("transit") {
        return captcha("transit network");
    }
    rec(Kind::Recommend, Some(Block::Ban), why)
}

fn build_report(c: &Connection, days: u32, now: f64, own: &BTreeSet<u32>) -> Result<Report, StoreError> {
    let since = days_before(now, days - 1);
    let activity = history::report(c, &since, REPORT_LIMIT)?;
    let mut scenarios = history::scenario_counts(c, &since)?;
    let rules = rules::active(c, now)?;
    let asns: Vec<u32> = activity.iter().map(|a| a.asn).collect();
    let names = asn_names::infos(c, &asns)?;
    let mut shielded = protection::asns(c, Some(protection::ProtectMode::Exempt))?;
    shielded.extend(asnb_store::policies::exemptions::asns(c)?);
    let capped = protection::asns(c, Some(protection::ProtectMode::Captcha))?;
    let mut rows = Vec::with_capacity(activity.len());
    for a in activity {
        let n = names.get(&a.asn);
        let mut top: Vec<ScenarioCount> = scenarios
            .remove(&a.asn)
            .unwrap_or_default()
            .into_iter()
            .map(|(name, n)| ScenarioCount { name, n })
            .collect();
        top.sort_by(|x, y| y.n.cmp(&x.n).then_with(|| x.name.cmp(&y.name)));
        top.truncate(3);
        let known = n.map(|n| n.name.clone()).filter(|s| !s.is_empty());
        let mut row = Row {
            asn: a.asn,
            name: known.unwrap_or(a.as_name),
            class: n.map(|n| n.class.clone()).unwrap_or_default(),
            cc: n.map(|n| n.cc.clone()).unwrap_or_default(),
            ips: a.ips,
            alerts: a.alerts,
            last_seen: a.last_seen,
            first_day: a.first_day,
            size: cache::get(c, &cache::asnsize_key(a.asn), SIZE_TTL, now)?,
            rule: rules.get(&a.asn).map(|r| r.action),
            protected: shielded.contains(&a.asn),
            holds_self: own.contains(&a.asn),
            capped: capped.contains(&a.asn),
            scenarios: top,
            recommendation: Recommendation {
                kind: Kind::Watch,
                action: None,
                reason: String::new(),
            },
        };
        row.recommendation = recommend(&row, days);
        rows.push(row);
    }
    let recommended = rows.iter().filter(|r| r.recommendation.kind == Kind::Recommend).count();
    Ok(Report {
        days,
        rows,
        history_since: history::first_day(c)?,
        updated: settings::get(c, &keys::ATTACKERS_UPDATED)?,
        error: settings::get(c, &keys::ATTACKERS_ERROR)?,
        recommended,
    })
}
