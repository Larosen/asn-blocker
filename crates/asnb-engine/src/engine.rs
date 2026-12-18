//! The engine: runs, preview and Check IP on top of the store, the data sources, CrowdSec and the notifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use asnb_crowdsec::{Lapi, LapiError};
use asnb_net::{IpNet, containing, is_global_addr, parse_lenient, unmap};
use asnb_sources::Sources;
use asnb_sources::vpn::PROVIDERS;
use asnb_store::policies::protection::ProtectMode;
use asnb_store::policies::{Block, Effect, Source};
use asnb_store::routes::Routes;
use asnb_store::settings::{self, VpnMode, keys};
use asnb_store::{Db, StoreError, asn_names, audit, runs};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::env::Env;
use crate::error::{EngineError, LookupError};
use crate::evaluate::evaluate;
use crate::events::{Events, RunState};
use crate::explain::{Explanation, explain};
use crate::gather::{Parts, gather};
use crate::lookup::{Lookup, Mode};
use crate::notify::{Deduper, Notifier};
use crate::preview::PreviewEntry;
use crate::run::Aftermath;
use crate::selfprotect::{self, ProtectView, Protected};

/// The user name of runs and audit rows that the scheduler causes.
pub const SCHEDULER_USER: &str = "scheduler";

/// The saved LAPI connection. `Debug` hides the password.
#[derive(Clone, PartialEq, Eq)]
pub struct LapiConfig {
    pub url: String,
    pub machine_id: String,
    pub password: String,
}

impl fmt::Debug for LapiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LapiConfig")
            .field("url", &self.url)
            .field("machine_id", &self.machine_id)
            .finish_non_exhaustive()
    }
}

/// The saved LAPI connection settings.
pub(crate) fn load_lapi(c: &rusqlite::Connection) -> Result<LapiConfig, StoreError> {
    Ok(LapiConfig {
        url: settings::get(c, &keys::LAPI_URL)?,
        machine_id: settings::get(c, &keys::LAPI_MACHINE_ID)?,
        password: settings::get(c, &keys::LAPI_PASSWORD)?,
    })
}

/// Builds the CrowdSec client for the saved connection.
pub type LapiFactory = Arc<dyn Fn(&LapiConfig) -> Result<Arc<dyn Lapi>, LapiError> + Send + Sync>;

pub struct EngineParts {
    pub db: Db,
    pub routes: Arc<Routes>,
    pub sources: Arc<dyn Sources>,
    pub lapi: LapiFactory,
    pub notifier: Arc<dyn Notifier>,
    pub env: Env,
    pub events: Events,
    pub user_agent: String,
}

/// Why a run did not start. The texts are shown to the user (D-1.1).
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("A run is already in progress")]
    Busy,
    #[error("CrowdSec connection is not set up yet")]
    NotSetUp,
    #[error("Only the latest stopped run can be confirmed")]
    NotLatestBlocked,
    #[error("The configuration changed since this preview – start a new preview")]
    PlanOutdated,
    #[error("The preview is more than an hour old – start a new preview")]
    PlanTooOld,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A run that was accepted and is about to start.
pub(crate) struct Job {
    pub run_id: i64,
    pub kind: runs::RunKind,
    pub user: String,
    /// The stopped run the user confirmed, with its summary.
    pub confirmed: Option<(i64, Value)>,
    /// The stored plan of a preview that is applied as it is.
    /// Run id, the config rev it was computed for, and its ranges.
    pub plan: Option<(i64, i64, runs::Ranges)>,
}

pub(crate) struct Inner {
    pub db: Db,
    pub lookup: Lookup,
    pub sources: Arc<dyn Sources>,
    pub lapi: LapiFactory,
    pub notifier: Arc<dyn Notifier>,
    pub env: Env,
    pub events: Events,
    pub dedup: Deduper,
    pub attackers: crate::attackers::State,
    pub user_agent: String,
    pub bg: crate::scheduler::Background,
    running: AtomicBool,
    /// Runs whose notifications are still going out.
    announcing: AtomicUsize,
    idle: Notify,
    pub preview: tokio::sync::Mutex<Option<PreviewEntry>>,
}

/// Counts a run whose notifications are going out; on drop (also in a panic) the count goes down and waiters wake.
struct Announcing(Engine);

impl Announcing {
    fn new(engine: &Engine) -> Announcing {
        engine.inner.announcing.fetch_add(1, Ordering::AcqRel);
        Announcing(engine.clone())
    }
}

impl Drop for Announcing {
    fn drop(&mut self) {
        self.0.inner.announcing.fetch_sub(1, Ordering::AcqRel);
        self.0.inner.idle.notify_waiters();
    }
}

/// Holds the run lock; releases it when dropped, wherever the holder ends.
struct RunLock(Engine);

impl Drop for RunLock {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone)]
pub struct Engine {
    pub(crate) inner: Arc<Inner>,
}

/// An origin ASN with the rule that applies to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnInfo {
    pub asn: u32,
    pub name: String,
    pub class: String,
    pub rule: Option<Block>,
}

/// A VPN provider with servers next to the checked address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnNear {
    pub provider: String,
    pub name: String,
    pub country: String,
    pub selected: bool,
    pub mode: VpnMode,
}

/// The applied ranges that contain the address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedHits {
    pub ban: Vec<String>,
    pub captcha: Vec<String>,
}

/// The answer of Check IP (D-2.7).
#[derive(Debug, Clone, PartialEq)]
pub struct CheckIp {
    /// Unmapped.
    pub ip: IpAddr,
    /// In the last applied state.
    pub status: Option<Block>,
    pub ranges: AppliedHits,
    pub exempt: Vec<String>,
    pub asns: Vec<AsnInfo>,
    pub global: bool,
    pub prefix: Option<String>,
    pub lookup_error: Option<String>,
    pub vpn_near: Vec<VpnNear>,
    /// From the current policies, on local data only.
    pub explain: Explanation,
}

impl Engine {
    pub fn new(p: EngineParts) -> Engine {
        let bg = crate::scheduler::Background::new(p.routes.clone());
        let lookup = Lookup::new(p.db.clone(), p.routes, p.sources.clone(), p.env.clone());
        Engine {
            inner: Arc::new(Inner {
                db: p.db,
                lookup,
                sources: p.sources,
                lapi: p.lapi,
                notifier: p.notifier,
                env: p.env,
                events: p.events,
                dedup: Deduper::new(),
                attackers: crate::attackers::State::default(),
                user_agent: p.user_agent,
                bg,
                running: AtomicBool::new(false),
                announcing: AtomicUsize::new(0),
                idle: Notify::new(),
                preview: tokio::sync::Mutex::new(None),
            }),
        }
    }

    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    pub fn env(&self) -> &Env {
        &self.inner.env
    }

    pub fn events(&self) -> &Events {
        &self.inner.events
    }

    pub fn lookup(&self) -> &Lookup {
        &self.inner.lookup
    }

    pub fn user_agent(&self) -> &str {
        &self.inner.user_agent
    }

    pub(crate) fn parts(&self) -> Parts {
        Parts {
            db: self.inner.db.clone(),
            lookup: self.inner.lookup.clone(),
            sources: self.inner.sources.clone(),
            env: self.inner.env.clone(),
        }
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::Acquire)
    }

    /// Waits until no run is in progress and its notifications are out.
    pub async fn wait_idle(&self) {
        loop {
            let notified = self.inner.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_running() && self.inner.announcing.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    fn release(&self) {
        self.inner.running.store(false, Ordering::Release);
        self.inner.idle.notify_waiters();
    }

    /// Marks the runs that a restart interrupted as failed. Returns their ids.
    pub async fn startup(&self) -> Result<Vec<i64>, StoreError> {
        let line = format!(
            "{} ERROR: interrupted by a restart",
            self.inner.env.local_hms(self.inner.env.now())
        );
        let now = self.inner.env.now();
        let ids = self
            .inner
            .db
            .write(move |tx| runs::mark_interrupted(tx, now, &line))
            .await?;
        if !ids.is_empty() {
            self.inner.events.changed();
        }
        Ok(ids)
    }

    /// Starts a run in its own task and returns its id. `confirm`: the stopped run the user reviewed (it must be the
    /// latest apply run). `from_plan`: the plan run whose stored ranges are applied as they are, if the configuration
    /// has not changed since.
    pub async fn start_run(
        &self,
        kind: runs::RunKind,
        user: &str,
        confirm: Option<i64>,
        from_plan: Option<i64>,
    ) -> Result<i64, StartError> {
        if self
            .inner
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(StartError::Busy);
        }
        let lock = RunLock(self.clone());
        // The rest runs in its own task: a caller that gives up (its future is dropped) neither leaves the lock set
        // nor leaves a run row that nobody works on.
        let (engine, user) = (self.clone(), user.to_owned());
        tokio::spawn(async move {
            let job = engine.accept(kind, &user, confirm, from_plan).await?;
            let id = job.run_id;
            engine.inner.events.run_state(Some(RunState {
                id,
                kind,
                phase: runs::Phase::Sources,
                progress: Some(0.0),
            }));
            let worker = engine.clone();
            tokio::spawn(async move {
                let _lock = lock;
                let inner = worker.clone();
                let done = tokio::spawn(async move { inner.run_job(job).await }).await;
                let aftermath = match done {
                    Ok(a) => Some(a),
                    Err(e) => worker.abandon(id, kind, &e.to_string()).await,
                };
                worker.inner.events.run_state(None);
                // the run is over: a slow notifier does not keep it "running"
                let _announcing = Announcing::new(&worker);
                drop(_lock);
                if let Some(a) = aftermath {
                    worker.announce(a).await;
                }
            });
            Ok(id)
        })
        .await
        .unwrap_or_else(|e| {
            Err(StartError::Store(StoreError::Invalid(format!(
                "start task failed: {e}"
            ))))
        })
    }

    async fn accept(
        &self,
        kind: runs::RunKind,
        user: &str,
        confirm: Option<i64>,
        from_plan: Option<i64>,
    ) -> Result<Job, StartError> {
        let (user, now) = (user.to_owned(), self.inner.env.now());
        let apply = kind == runs::RunKind::Apply;
        let sessions = crate::run::session_key(&self.inner.env.sessions());
        self.inner
            .db
            .write(move |tx| {
                if apply && settings::get(tx, &keys::CROWDSEC_MODE)?.is_none() {
                    return Ok(Err(StartError::NotSetUp));
                }
                let mut confirmed = None;
                if let Some(id) = confirm.filter(|_| apply) {
                    match runs::last_apply(tx, false)? {
                        Some(r) if r.id == id && r.status == runs::RunStatus::Blocked => {
                            confirmed = Some((id, r.summary.unwrap_or_else(|| json!({}))));
                        }
                        _ => return Ok(Err(StartError::NotLatestBlocked)),
                    }
                }
                let mut plan = None;
                if let Some(id) = from_plan.filter(|_| apply) {
                    let rev = settings::get(tx, &keys::CONFIG_REV)?;
                    let include_ipv6 = settings::get(tx, &keys::INCLUDE_IPV6)?;
                    let vpn_modes = settings::get(tx, &keys::VPN_MODES)?;
                    let run = runs::get(tx, id)?.map(|d| d.run);
                    if run
                        .as_ref()
                        .is_some_and(|r| now - r.finished_at.unwrap_or(r.started_at) >= crate::preview::MAX_AGE)
                    {
                        return Ok(Err(StartError::PlanTooOld));
                    }
                    let summary = run
                        .filter(|r| r.kind == runs::RunKind::Plan && r.status == runs::RunStatus::Ok)
                        .and_then(|r| r.summary);
                    let planned_at = summary.as_ref().and_then(|s| s.get("rev").and_then(Value::as_i64));
                    // an SSH session that opened since is not exempt in the plan
                    let same_sessions = summary.as_ref().and_then(|s| s.get("sessions").and_then(Value::as_str))
                        == Some(sessions.as_str());
                    // settings that evaluation reads and that do not bump the revision
                    let same_settings = summary.as_ref().is_some_and(|s| {
                        s.get("include_ipv6").and_then(Value::as_bool) == Some(include_ipv6)
                            && s.get("vpn_modes") == Some(&json!(vpn_modes))
                    });
                    match (
                        planned_at == Some(rev) && same_sessions && same_settings,
                        runs::load_plan(tx, id)?,
                    ) {
                        (true, Some(ranges)) => plan = Some((id, rev, ranges)),
                        _ => return Ok(Err(StartError::PlanOutdated)),
                    }
                }
                let run_id = runs::create(tx, kind, &user, now)?;
                if apply && user != SCHEDULER_USER {
                    let mut detail = serde_json::Map::new();
                    if let Some(c) = confirm {
                        detail.insert("confirmed_run".to_owned(), json!(c));
                    }
                    if let Some(p) = from_plan {
                        detail.insert("plan_run".to_owned(), json!(p));
                    }
                    let detail = (!detail.is_empty()).then_some(Value::Object(detail));
                    audit::record(tx, now, &user, "run.apply", detail.as_ref())?;
                }
                Ok(Ok(Job {
                    run_id,
                    kind,
                    user,
                    confirmed,
                    plan,
                }))
            })
            .await?
    }

    /// The worker task died (a panic): the run ends as failed. Returns what to announce, like a failed run.
    async fn abandon(&self, id: i64, kind: runs::RunKind, why: &str) -> Option<Aftermath> {
        tracing::error!(run_id = id, "run task failed: {why}");
        let line = format!(
            "{} ERROR (unexpected): the run task stopped",
            self.inner.env.local_hms(self.inner.env.now())
        );
        let now = self.inner.env.now();
        let result = self
            .inner
            .db
            .write(move |tx| {
                let running = runs::get(tx, id)?.is_some_and(|d| d.run.status == runs::RunStatus::Running);
                if running {
                    runs::append_log(tx, id, &line)?;
                    runs::finish(tx, id, runs::RunStatus::Failed, &json!({}), now)?;
                }
                Ok(running)
            })
            .await;
        match result {
            Ok(true) => Some(Aftermath {
                run_id: id,
                kind,
                status: runs::RunStatus::Failed,
                notice: "unexpected error: the run task stopped".to_owned(),
                watch_notice: None,
            }),
            Ok(false) => None,
            Err(e) => {
                tracing::error!(run_id = id, "could not end the run: {e}");
                None
            }
        }
    }

    pub async fn protect_ip(
        &self,
        ip: IpAddr,
        note: &str,
        with_asn: Option<ProtectMode>,
        user: &str,
    ) -> Result<Protected, EngineError> {
        selfprotect::protect_ip(&self.parts(), ip, note, with_asn, user).await
    }

    pub async fn protect_overview(&self, client_ip: Option<IpAddr>) -> Result<ProtectView, EngineError> {
        selfprotect::protect_overview(&self.parts(), client_ip).await
    }

    /// Check IP: the applied state, and why the current policies treat the address as they do. Local data only, no
    /// network.
    pub async fn explain(&self, ip: IpAddr) -> Result<CheckIp, EngineError> {
        let ip = unmap(ip);
        let global = is_global_addr(ip);
        let inputs = gather(&self.parts(), Mode::LocalOnly).await?;
        let eval = evaluate(&inputs, &mut |_| {})?;
        let explanation = explain(&inputs, &eval, ip);
        let (applied, exempt_index) = self
            .inner
            .db
            .read(|c| Ok((runs::applied(c)?, runs::exempt_index(c)?)))
            .await?;
        let hits = |list: &[String]| -> Vec<String> {
            let nets = parse_lenient(list.iter().map(String::as_str));
            containing(&nets, ip).into_iter().map(ToString::to_string).collect()
        };
        let ranges = AppliedHits {
            ban: hits(&applied.ban),
            captcha: hits(&applied.captcha),
        };
        let status = if !ranges.ban.is_empty() {
            Some(Block::Ban)
        } else if !ranges.captcha.is_empty() {
            Some(Block::Captcha)
        } else {
            None
        };
        let mut exempt: Vec<String> = exempt_index
            .iter()
            .filter(|(cidr, _)| !hits(std::slice::from_ref(cidr)).is_empty())
            .map(|(_, label)| label.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if exempt.is_empty() {
            let manual = inputs.policies.iter().any(|p| {
                p.effect == Effect::Allow
                    && matches!(p.source, Source::Cidr | Source::Ip)
                    && p.expires_at.is_none_or(|t| t > inputs.now)
                    && p.value
                        .parse::<IpNet>()
                        .or_else(|_| p.value.parse::<IpAddr>().map(IpNet::from))
                        .is_ok_and(|n| !containing(&[n], ip).is_empty())
            });
            if manual {
                exempt.push("Manual".to_owned());
            }
        }
        let mut out = CheckIp {
            ip,
            status,
            ranges,
            exempt,
            asns: Vec::new(),
            global,
            prefix: None,
            lookup_error: None,
            vpn_near: Vec::new(),
            explain: explanation,
        };
        if global {
            self.origin(&inputs, &mut out).await?;
            out.vpn_near = self.vpn_near(&inputs, ip).await?;
        }
        Ok(out)
    }

    async fn origin(&self, inputs: &crate::inputs::Inputs, out: &mut CheckIp) -> Result<(), EngineError> {
        match self.inner.lookup.ip_info(out.ip, Mode::LocalOnly).await {
            Ok(info) => {
                out.prefix = Some(info.prefix);
                let asns = info.asns.clone();
                let names = self.inner.db.read(move |c| asn_names::infos(c, &asns)).await?;
                for asn in info.asns {
                    let rule = inputs
                        .policies
                        .iter()
                        .filter(|p| p.source == Source::Asn && !p.locked)
                        .filter(|p| p.value.trim().parse() == Ok(asn))
                        .find_map(|p| match p.effect {
                            Effect::Ban => Some(Block::Ban),
                            Effect::Captcha => Some(Block::Captcha),
                            _ => None,
                        });
                    out.asns.push(AsnInfo {
                        asn,
                        name: names.get(&asn).map(|n| n.name.clone()).unwrap_or_default(),
                        class: names.get(&asn).map(|n| n.class.clone()).unwrap_or_default(),
                        rule,
                    });
                }
                Ok(())
            }
            Err(LookupError::Store(e)) => Err(e.into()),
            Err(e) => {
                out.lookup_error = Some(e.to_string());
                Ok(())
            }
        }
    }

    /// VPN servers listed in the same /24 (IPv6 /64) as the address, from cached lists only: exit addresses often sit
    /// next to the listed servers.
    async fn vpn_near(&self, inputs: &crate::inputs::Inputs, ip: IpAddr) -> Result<Vec<VpnNear>, EngineError> {
        let Ok(net) = IpNet::new(ip, if ip.is_ipv4() { 24 } else { 64 }) else {
            return Ok(Vec::new());
        };
        let selected: BTreeSet<(&str, &str)> = inputs
            .policies
            .iter()
            .filter(|p| p.source == Source::Vpn && p.effect == Effect::Allow)
            .filter_map(|p| p.value.split_once(':'))
            .collect();
        let modes: &BTreeMap<String, VpnMode> = &inputs.vpn_modes;
        let mut out = Vec::new();
        for provider in &PROVIDERS {
            let list = match self.inner.lookup.vpn_list(provider, Mode::LocalOnly).await {
                Ok(l) => l,
                Err(LookupError::Store(e)) => return Err(e.into()),
                Err(_) => continue,
            };
            let near: BTreeSet<&str> = list
                .entries
                .iter()
                .filter(|e| {
                    e.value
                        .trim()
                        .parse::<IpAddr>()
                        .is_ok_and(|a| !containing(&[net], a).is_empty())
                })
                .map(|e| e.cc.as_str())
                .collect();
            for cc in near {
                out.push(VpnNear {
                    provider: provider.id.to_owned(),
                    name: provider.name.to_owned(),
                    country: cc.to_owned(),
                    selected: selected.contains(&(provider.id, cc)),
                    mode: modes.get(provider.id).copied().unwrap_or(VpnMode::Exact),
                });
            }
        }
        out.truncate(10);
        Ok(out)
    }
}
