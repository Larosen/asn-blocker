//! The run pipeline (D-1.3): gather and evaluate, compare with CrowdSec, check, push, verify, record.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::sync::Arc;
use std::time::Duration;

use asnb_crowdsec::{DecisionType, Lapi, LapiError, OwnDecision};
use asnb_net::{IpNet, clean, parse_lenient, unmap, v4_addresses, v6_units};
use asnb_store::policies::{Block, Effect, Source, lists};
use asnb_store::runs::{self, Op, Phase, RunKind, RunStatus};
use asnb_store::settings::{self, CrowdsecMode, keys};
use asnb_store::{StoreError, audit, watch};
use rusqlite::Connection;
use serde_json::{Map, Value, json};

use crate::diff::{diff, lifetimes};
use crate::engine::{Engine, Job, LapiConfig, load_lapi};
use crate::error::EngineError;
use crate::evaluate::{self, evaluate};
use crate::events::{Event, RunState};
use crate::gather::gather;
use crate::inputs::Inputs;
use crate::lookup::Mode;
use crate::notify::{Level, Link, Message, NotifyConfig, send_logged};
use crate::sanity::{Caps, Confirmed, check};

const REASONS: [&str; 2] = ["asn-blocker ban", "asn-blocker captcha"];
const TYPES: [(&str, Block, DecisionType); 2] = [
    ("ban", Block::Ban, DecisionType::Ban),
    ("captcha", Block::Captcha, DecisionType::Captcha),
];
/// The summary key of a stopped run whose coverage ends before the next run: when the oldest decision expires.
pub const LAPSE_KEY: &str = "coverage_lapses_at";
/// Deletions between two progress updates.
const DELETE_BATCH: usize = 200;

pub(crate) fn texts(nets: &[IpNet]) -> Vec<String> {
    nets.iter().map(ToString::to_string).collect()
}

/// Whether the settings have rules that should give ranges: active ASN and CIDR ban/captcha rules and the Spamhaus
/// list (D-11.9).
pub(crate) fn rules_exist(i: &Inputs) -> bool {
    i.policies.iter().any(|p| {
        p.expires_at.is_none_or(|t| t > i.now)
            && matches!(p.effect, Effect::Ban | Effect::Captcha)
            && match p.source {
                Source::Asn => !p.locked,
                Source::Cidr | Source::Ip => true,
                Source::List => p.value == lists::SPAMHAUS,
                Source::Vpn => false,
            }
    })
}

/// A stable text for the set of SSH sessions (their addresses), kept in plan summaries.
pub(crate) fn session_key(sessions: &[crate::inputs::Session]) -> String {
    let mut ips: Vec<String> = sessions.iter().map(|s| s.ip.to_string()).collect();
    ips.sort_unstable();
    ips.dedup();
    // FNV-1a
    let hash = ips.join(",").bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// The settings of the sanity check.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Safety {
    percent: u32,
    caps: Caps,
}

impl Safety {
    pub(crate) fn load(c: &Connection) -> Result<Safety, StoreError> {
        Ok(Safety {
            percent: settings::get(c, &keys::SANITY_PERCENT)?,
            caps: Caps {
                max_ranges: settings::get(c, &keys::MAX_RANGES)?,
                max_v4: settings::get(c, &keys::MAX_V4_ADDRESSES)?,
                max_v6_units: settings::get(c, &keys::MAX_V6_UNITS)?,
            },
        })
    }

    pub(crate) fn check(
        &self,
        desired: &runs::Ranges,
        prev: &runs::Ranges,
        rules_exist: bool,
        confirmed: Option<&Confirmed>,
    ) -> Vec<String> {
        check(desired, prev, self.percent, &self.caps, rules_exist, confirmed)
    }
}

/// What a finished run still has to announce.
pub(crate) struct Aftermath {
    pub(crate) run_id: i64,
    pub(crate) kind: RunKind,
    pub(crate) status: RunStatus,
    pub(crate) notice: String,
    pub(crate) watch_notice: Option<String>,
}

/// How a run ends early.
enum Stop {
    Blocked(Vec<String>),
    Failed(String),
}

impl Stop {
    fn failed(e: impl Display) -> Stop {
        Stop::Failed(e.to_string())
    }
}

impl From<EngineError> for Stop {
    fn from(e: EngineError) -> Stop {
        Stop::failed(e)
    }
}
impl From<StoreError> for Stop {
    fn from(e: StoreError) -> Stop {
        Stop::failed(e)
    }
}
impl From<LapiError> for Stop {
    fn from(e: LapiError) -> Stop {
        Stop::failed(e)
    }
}
impl From<crate::error::EvalError> for Stop {
    fn from(e: crate::error::EvalError) -> Stop {
        Stop::failed(e)
    }
}

/// What the pipeline leaves for the end of the run.
#[derive(Default)]
struct State {
    summary: Map<String, Value>,
    /// The desired ranges, once computed.
    desired: Option<runs::Ranges>,
    /// The notification text for watch IPs that are affected.
    watch_notice: Option<String>,
}

struct RunConfig {
    mode: Option<CrowdsecMode>,
    lapi: LapiConfig,
    interval_hours: u32,
    decision_hours: u32,
    adopt: bool,
    safety: Safety,
    rev: i64,
}

fn load_config(c: &Connection) -> Result<RunConfig, StoreError> {
    Ok(RunConfig {
        mode: settings::get(c, &keys::CROWDSEC_MODE)?,
        lapi: load_lapi(c)?,
        interval_hours: settings::get(c, &keys::INTERVAL_HOURS)?,
        decision_hours: settings::get(c, &keys::DECISION_HOURS)?,
        adopt: settings::get(c, &keys::ADOPT_CSCLI_DECISIONS)?,
        safety: Safety::load(c)?,
        rev: settings::get(c, &keys::CONFIG_REV)?,
    })
}

/// The ranges as the store keeps them.
fn store_ranges(r: &evaluate::Ranges) -> runs::Ranges {
    runs::Ranges {
        ban: texts(&r.ban),
        captcha: texts(&r.captcha),
    }
}

fn space(r: &runs::Ranges) -> (u64, u64) {
    let nets = parse_lenient(r.ban.iter().chain(&r.captcha).map(String::as_str));
    (v4_addresses(&nets), u64::try_from(v6_units(&nets)).unwrap_or(u64::MAX))
}

fn list_of(r: &runs::Ranges, b: Block) -> &[String] {
    match b {
        Block::Ban => &r.ban,
        Block::Captcha => &r.captcha,
    }
}

/// One step of the push.
enum Step {
    Add { t: usize, secs: u64, values: Vec<String> },
    Delete(Vec<i64>),
}

struct Ctx {
    engine: Engine,
    run_id: i64,
    kind: RunKind,
    user: String,
}

impl Ctx {
    async fn log(&self, msg: &str) -> Result<(), StoreError> {
        let msg = clean(msg, 600);
        tracing::info!(run_id = self.run_id, "{msg}");
        let env = &self.engine.inner.env;
        let line = format!("{} {msg}", env.local_hms(env.now()));
        let (id, stored) = (self.run_id, line.clone());
        self.engine
            .inner
            .db
            .write(move |tx| runs::append_log(tx, id, &stored).map(drop))
            .await?;
        self.engine.inner.events.emit(Event::RunLog { run_id: id, line });
        Ok(())
    }

    async fn phase(&self, phase: Phase, progress: Option<f64>) -> Result<(), StoreError> {
        let id = self.run_id;
        self.engine
            .inner
            .db
            .write(move |tx| runs::set_phase(tx, id, phase, progress))
            .await?;
        self.engine.inner.events.run_state(Some(RunState {
            id,
            kind: self.kind,
            phase,
            progress,
        }));
        Ok(())
    }
}

impl Engine {
    /// Runs the job and records it. What is left to announce is returned, so that the caller can release the run lock
    /// first.
    pub(crate) async fn run_job(&self, job: Job) -> Aftermath {
        let cx = Ctx {
            engine: self.clone(),
            run_id: job.run_id,
            kind: job.kind,
            user: job.user.clone(),
        };
        let mut st = State::default();
        let outcome = cx.pipeline(&job, &mut st).await;
        let mut notice = String::new();
        let status = match outcome {
            Ok(()) => {
                log_or_warn(cx.log("Done").await);
                RunStatus::Ok
            }
            Err(Stop::Blocked(reasons)) => {
                for r in &reasons {
                    log_or_warn(cx.log(&format!("STOPPED: {r}")).await);
                }
                log_or_warn(cx.log("CrowdSec unchanged – confirm in the UI to apply anyway.").await);
                st.summary.insert("stopped".to_owned(), json!(reasons));
                notice = reasons.join("; ");
                if let Some(t) = st.summary.get(LAPSE_KEY).and_then(Value::as_f64) {
                    let hours = ((t - self.inner.env.now()).max(0.0) / 3600.0).ceil();
                    notice.push_str(&format!(
                        ". Coverage will lapse: the oldest active decision expires in {hours} h, before the next run"
                    ));
                }
                RunStatus::Blocked
            }
            Err(Stop::Failed(m)) => {
                log_or_warn(cx.log(&format!("ERROR: {m}")).await);
                notice = m;
                RunStatus::Failed
            }
        };
        let watch_notice = st.watch_notice.take();
        let (id, now) = (cx.run_id, self.inner.env.now());
        let summary = Value::Object(st.summary);
        let plan = st
            .desired
            .filter(|_| status == RunStatus::Ok && cx.kind == RunKind::Plan);
        let done = self
            .inner
            .db
            .write(move |tx| {
                runs::finish(tx, id, status, &summary, now)?;
                if let Some(p) = &plan {
                    runs::save_plan(tx, id, p)?;
                }
                Ok(())
            })
            .await;
        if let Err(e) = done {
            tracing::error!(run_id = id, "could not finish the run: {e}");
        }
        Aftermath {
            run_id: id,
            kind: cx.kind,
            status,
            notice,
            watch_notice: watch_notice.filter(|_| status == RunStatus::Ok && cx.kind == RunKind::Apply),
        }
    }

    /// The notifications of a finished run.
    pub(crate) async fn announce(&self, a: Aftermath) {
        self.notify_end(&a, &a.notice).await;
        if let Some(text) = &a.watch_notice {
            self.send(
                &a,
                "asn-blocker: watch IP affected",
                format!("Affected by the current rules: {text}"),
                Level::Warning,
            )
            .await;
        }
    }

    /// Notifications of an apply run, deduplicated: a failure that repeats stays quiet for 24 h, and a run that does
    /// not fail the same way clears the state (D-11.13).
    async fn notify_end(&self, cx: &Aftermath, text: &str) {
        let status = cx.status;
        if cx.kind != RunKind::Apply {
            return;
        }
        let now = self.inner.env.now();
        let d = &self.inner.dedup;
        match status {
            RunStatus::Ok => {
                d.should_send("run.failed", false, now);
                d.should_send("run.stopped", false, now);
            }
            RunStatus::Blocked => {
                d.should_send("run.failed", false, now);
                if d.should_send("run.stopped", true, now) {
                    let m = format!("{text}. CrowdSec is unchanged – review and confirm the run.");
                    self.send(cx, "asn-blocker: run stopped", m, Level::Warning).await;
                }
            }
            _ => {
                d.should_send("run.stopped", false, now);
                if d.should_send("run.failed", true, now) {
                    let m = format!("{text}. The active decisions stay until they expire.");
                    self.send(cx, "asn-blocker: run failed", m, Level::Error).await;
                }
            }
        }
    }

    async fn send(&self, cx: &Aftermath, title: &str, message: String, level: Level) {
        let cfg = match self.inner.db.read(NotifyConfig::load).await {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!("Notification settings: {e}");
                return;
            }
        };
        let m = Message {
            title: title.to_owned(),
            message,
            level,
            link: Link::Run(cx.run_id),
        };
        send_logged(self.inner.notifier.as_ref(), &cfg, &m).await;
    }
}

fn log_or_warn(r: Result<(), StoreError>) {
    if let Err(e) = r {
        tracing::warn!("run log: {e}");
    }
}

/// The own decisions of both reasons, or why not.
async fn list_both(lapi: &dyn Lapi) -> Result<[Vec<OwnDecision>; 2], LapiError> {
    Ok([lapi.list_own(REASONS[0]).await?, lapi.list_own(REASONS[1]).await?])
}

impl Ctx {
    #[allow(clippy::too_many_lines)]
    async fn pipeline(&self, job: &Job, st: &mut State) -> Result<(), Stop> {
        let inner = &self.engine.inner;
        let apply = self.kind == RunKind::Apply;
        let cfg = inner.db.read(load_config).await?;

        // desired state
        let mode = if apply && job.plan.is_none() {
            Mode::Fresh
        } else {
            Mode::Cached
        };
        let inputs = gather(&self.engine.parts(), mode).await?;
        let ssh = inner.env.sessions_status();
        if ssh != "ok" {
            self.log(&format!("SSH sessions: {ssh}")).await?;
        }
        let mut lines = Vec::new();
        let evaluated = evaluate(&inputs, &mut |l| lines.push(l));
        for l in &lines {
            self.log(l).await?;
        }
        let eval = evaluated?;
        let desired = match &job.plan {
            Some((id, _, ranges)) => {
                self.log(&format!("Applying the stored plan of run #{id}")).await?;
                // the stored ranges get the same guard as freshly evaluated ones
                let nets = |l: &[String]| parse_lenient(l.iter().map(String::as_str));
                let stored = evaluate::Ranges {
                    ban: nets(&ranges.ban),
                    captcha: nets(&ranges.captcha),
                };
                evaluate::check_protected(&stored, &eval.protected)?;
                ranges.clone()
            }
            None => store_ranges(&eval.ranges),
        };
        self.phase(Phase::Plan, None).await?;
        let (v4, v6) = space(&desired);
        // the revision the ranges are for: a stored plan's own, not the one loaded now
        let rev = job.plan.as_ref().map_or(cfg.rev, |p| p.1);
        st.summary.insert("rev".to_owned(), json!(rev));
        st.summary
            .insert("sessions".to_owned(), json!(session_key(&inputs.sessions)));
        st.summary.insert("include_ipv6".to_owned(), json!(inputs.include_ipv6));
        st.summary.insert("vpn_modes".to_owned(), json!(inputs.vpn_modes));
        st.summary.insert("ban".to_owned(), json!(desired.ban.len()));
        st.summary.insert("captcha".to_owned(), json!(desired.captcha.len()));
        st.summary.insert("v4".to_owned(), json!(v4));
        st.summary.insert("v6".to_owned(), json!(v6));
        st.desired = Some(desired.clone());

        // CrowdSec, or the local applied state
        let lapi: Option<Arc<dyn Lapi>> = if cfg.mode.is_some() {
            match (inner.lapi)(&cfg.lapi) {
                Ok(l) => Some(l),
                Err(e) if apply => return Err(e.into()),
                Err(_) => None,
            }
        } else {
            None
        };
        let applied = inner.db.read(runs::applied).await?;
        let mut current: [Vec<OwnDecision>; 2] = [Vec::new(), Vec::new()];
        let mut listed = false;
        if let Some(l) = &lapi {
            match list_both(l.as_ref()).await {
                Ok(c) => {
                    current = c;
                    listed = true;
                }
                Err(e) if apply => return Err(e.into()),
                Err(e) => {
                    self.log("LAPI not reachable – planned against the last applied state")
                        .await?;
                    self.log(&format!("  {e}")).await?;
                }
            }
        } else if apply {
            return Err(Stop::failed("CrowdSec connection is not set up yet"));
        } else {
            self.log("CrowdSec is not set up – planned against the last applied state")
                .await?;
        }
        if !listed {
            for (t, (_, block, kind)) in TYPES.iter().enumerate() {
                current[t] = list_of(&applied, *block)
                    .iter()
                    .map(|v| OwnDecision {
                        id: 0,
                        value: v.clone(),
                        kind: Some(*kind),
                        until: f64::INFINITY,
                    })
                    .collect();
            }
        }

        // plan
        let refresh_before = inner.env.now() + f64::from(cfg.interval_hours) * 3600.0 * 2.0;
        let mut diffs = Vec::new();
        let mut delete: [Vec<i64>; 2] = [Vec::new(), Vec::new()];
        let mut changes = Vec::new();
        for (t, (name, block, _)) in TYPES.iter().enumerate() {
            let (known, unknown): (Vec<_>, Vec<_>) = current[t].iter().cloned().partition(|d| d.kind.is_some());
            let d = diff(list_of(&desired, *block), &known, refresh_before);
            delete[t] = d.delete.clone();
            delete[t].extend(unknown.iter().map(|u| u.id));
            for (set, op) in [(&d.new, Op::Add), (&d.removed, Op::Remove)] {
                changes.extend(set.iter().map(|v| (op, *block, v.clone())));
            }
            for (k, n) in [
                ("added", d.new.len()),
                ("removed", d.removed.len()),
                ("refreshed", d.refreshed),
            ] {
                st.summary.insert(format!("{name}_{k}"), json!(n));
            }
            self.log(&format!(
                "Plan {name}: +{} new, -{} removed, {} refreshed",
                d.new.len(),
                d.removed.len(),
                d.refreshed
            ))
            .await?;
            diffs.push(d);
        }
        let id = self.run_id;
        inner.db.write(move |tx| runs::add_changes(tx, id, &changes)).await?;

        // watched addresses
        let ranges = evaluate::Ranges {
            ban: parse_lenient(desired.ban.iter().map(String::as_str)),
            captcha: parse_lenient(desired.captcha.iter().map(String::as_str)),
        };
        let watched = inner.db.read(watch::list).await?;
        let mut watch_status: BTreeMap<String, Option<Block>> = BTreeMap::new();
        let mut hits = Vec::new();
        for w in watched {
            let Ok(ip) = w.ip.parse() else { continue };
            let status = evaluate::status_of(unmap(ip), &ranges);
            if let Some(b) = status {
                self.log(&format!("WARNING watch IP {} would be affected: {}", w.ip, b.as_str()))
                    .await?;
                hits.push((w.ip.clone(), b));
            }
            watch_status.insert(w.ip, status);
        }
        st.summary.insert(
            "watch_hits".to_owned(),
            json!(hits.iter().map(|(ip, _)| ip).collect::<Vec<_>>()),
        );
        if !hits.is_empty() {
            st.watch_notice = Some(
                hits.iter()
                    .map(|(ip, b)| format!("{ip} ({})", b.as_str()))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }

        // sanity check
        let confirmed = job.confirmed.as_ref().map(|(id, s)| Confirmed {
            run_id: *id,
            ban: s.get("ban").and_then(Value::as_u64).unwrap_or(0),
            captcha: s.get("captcha").and_then(Value::as_u64).unwrap_or(0),
            v4: s.get("v4").and_then(Value::as_u64),
            v6: s.get("v6").and_then(Value::as_u64),
        });
        let reasons = cfg.safety.check(
            &desired,
            &applied,
            rules_exist(&inputs),
            confirmed.as_ref().filter(|_| apply),
        );
        if !apply {
            if !reasons.is_empty() {
                for r in &reasons {
                    self.log(&format!("WOULD STOP an apply: {r}")).await?;
                }
                st.summary.insert("would_stop".to_owned(), json!(reasons));
            }
            return Ok(());
        }
        if !reasons.is_empty() {
            // a stopped run renews nothing: say when the oldest decision runs out if that is before the next run
            let next = inner.env.now() + f64::from(cfg.interval_hours) * 3600.0;
            let oldest = listed
                .then(|| {
                    current
                        .iter()
                        .flatten()
                        .map(|d| d.until)
                        .filter(|u| u.is_finite())
                        .reduce(f64::min)
                })
                .flatten();
            if let Some(t) = oldest.filter(|t| *t < next) {
                st.summary.insert(LAPSE_KEY.to_owned(), json!(t));
            }
            return Err(Stop::Blocked(reasons));
        }
        if let Some((id, _)) = &job.confirmed {
            self.log(&format!("Confirmed by {} after review of run #{id}", self.user))
                .await?;
        }

        // push: every addition before any deletion
        let Some(lapi) = lapi else {
            return Err(Stop::failed("CrowdSec connection is not set up yet"));
        };
        self.log("Pushing changes to CrowdSec").await?;
        let base = f64::from(cfg.decision_hours) * 3600.0;
        let interval = f64::from(cfg.interval_hours) * 3600.0;
        let mut steps = Vec::new();
        for (t, d) in diffs.iter().enumerate() {
            for (secs, values) in lifetimes(&d.add, base, interval, &inner.env) {
                steps.push(Step::Add { t, secs, values });
            }
        }
        for ids in &delete {
            steps.extend(ids.chunks(DELETE_BATCH).map(|c| Step::Delete(c.to_vec())));
        }
        let total = steps.len();
        for (i, step) in steps.into_iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            self.phase(Phase::Push, Some(i as f64 / total as f64)).await?;
            match step {
                Step::Add { t, secs, values } => {
                    lapi.add(&values, TYPES[t].2, REASONS[t], Duration::from_secs(secs))
                        .await?;
                }
                Step::Delete(ids) => lapi.delete_ids(&ids).await?,
            }
        }
        let mut adopted = None;
        if cfg.adopt {
            let mut ids = Vec::new();
            for reason in REASONS {
                ids.extend(lapi.foreign_ids(reason).await?);
            }
            ids.sort_unstable();
            ids.dedup();
            if !ids.is_empty() {
                lapi.delete_ids(&ids).await?;
            }
            let n = ids.len();
            self.log(&format!(
                "Adopted {n} decision{} from the Docker-socket mode",
                if n == 1 { "" } else { "s" }
            ))
            .await?;
            adopted = Some(n);
        }

        // verify
        self.phase(Phase::Verify, None).await?;
        let active = list_both(lapi.as_ref()).await?;
        let mut missing_first = None;
        for (t, (name, block, _)) in TYPES.iter().enumerate() {
            let have: BTreeSet<&str> = active[t].iter().map(|d| d.value.as_str()).collect();
            let want: BTreeSet<&str> = list_of(&desired, *block).iter().map(String::as_str).collect();
            let (missing, extra) = (want.difference(&have).count(), have.difference(&want).count());
            st.summary.insert(format!("{name}_active"), json!(have.len()));
            let mut line = format!("  {name}: {} active", have.len());
            if missing > 0 {
                line.push_str(&format!(", MISSING {missing}"));
                missing_first.get_or_insert((missing, *name));
            }
            if extra > 0 {
                line.push_str(&format!(", EXTRA {extra}"));
            }
            self.log(&line).await?;
        }
        if let Some((n, name)) = missing_first {
            return Err(Stop::failed(format!("{n} {name} ranges missing after import")));
        }

        // record
        let exempt: Vec<(String, String)> = {
            let mut seen = BTreeSet::new();
            eval.exempt
                .iter()
                .filter(|e| seen.insert((*e).clone()))
                .cloned()
                .collect()
        };
        let (user, now) = (self.user.clone(), inner.env.now());
        inner
            .db
            .write(move |tx| {
                // a policy changed while the run was going: the applied state is not that of the new configuration
                let applied_rev = if settings::get(tx, &keys::CONFIG_REV)? == rev {
                    rev
                } else {
                    settings::get(tx, &keys::APPLIED_REV)?
                };
                runs::commit_apply(tx, &desired, &exempt, &watch_status, applied_rev)?;
                if let Some(n) = adopted {
                    settings::put(tx, &keys::ADOPT_CSCLI_DECISIONS, &false)?;
                    audit::record(tx, now, &user, "crowdsec.adopt", Some(&json!({"deleted": n})))?;
                }
                Ok(())
            })
            .await?;
        inner.events.changed();
        Ok(())
    }
}
