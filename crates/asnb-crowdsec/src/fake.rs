//! An in-memory [`Lapi`] with the semantics of the real one: own decisions are those of alerts with
//! `source.scope == "asn-blocker"`, ids count from 1, and time is set by the test.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_core::future::BoxFuture;

use crate::LapiError;
use crate::client::{Alert, AlertQuery, DecisionType, Lapi, MANUAL_ORIGINS, OWN_SOURCE, OwnDecision};
use crate::duration::parse_rfc3339;

const ORIGIN: &str = "cscli-import";

/// A decision as the fake stores it: what the LAPI knows about the decision and the scope of its alert.
#[derive(Clone, Debug, PartialEq)]
pub struct FakeDecision {
    pub id: i64,
    pub value: String,
    pub kind: Option<DecisionType>,
    pub scenario: String,
    pub origin: String,
    /// `source.scope` of the alert the decision came with; `"asn-blocker"` marks it as ours.
    pub scope: String,
    /// Seconds since the epoch.
    pub until: f64,
}

#[derive(Default)]
struct State {
    alerts: Vec<Alert>,
    decisions: Vec<FakeDecision>,
    last_id: i64,
    now: f64,
    fail: Option<LapiError>,
    calls: Vec<&'static str>,
    queries: Vec<AlertQuery>,
}

#[derive(Default)]
pub struct FakeLapi {
    state: Mutex<State>,
}

impl FakeLapi {
    pub fn new() -> Self {
        FakeLapi::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the call; fails it if `fail_next` was set.
    fn enter(&self, name: &'static str) -> Result<MutexGuard<'_, State>, LapiError> {
        let mut s = self.lock();
        s.calls.push(name);
        match s.fail.take() {
            Some(e) => Err(e),
            None => Ok(s),
        }
    }

    /// Adds an alert that `alerts` will return (they come newest first, so the last one pushed is the newest).
    pub fn push_alert(&self, alert: Alert) {
        self.lock().alerts.push(alert);
    }

    /// Adds a decision made by someone else (or by an earlier version), with the id it carries.
    pub fn push_decision(&self, decision: FakeDecision) {
        let mut s = self.lock();
        s.last_id = s.last_id.max(decision.id);
        s.decisions.push(decision);
    }

    /// Makes the next call fail with `error`.
    pub fn fail_next(&self, error: LapiError) {
        self.lock().fail = Some(error);
    }

    /// All decisions, expired ones included.
    pub fn decisions(&self) -> Vec<FakeDecision> {
        self.lock().decisions.clone()
    }

    /// The time (seconds since the epoch) that `until` arithmetic and expiry use.
    pub fn set_now(&self, now: f64) {
        self.lock().now = now;
    }

    /// The queries `alerts` received so far, in order.
    pub fn alert_queries(&self) -> Vec<AlertQuery> {
        self.lock().queries.clone()
    }

    /// The names of the methods called so far, in order.
    pub fn calls(&self) -> Vec<&'static str> {
        self.lock().calls.clone()
    }
}

fn ready<'a, T: Send + 'a>(v: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(v))
}

impl Lapi for FakeLapi {
    fn test(&self) -> BoxFuture<'_, Result<(), LapiError>> {
        ready(self.enter("test").map(drop))
    }

    fn add<'a>(
        &'a self,
        values: &'a [String],
        kind: DecisionType,
        reason: &'a str,
        duration: Duration,
    ) -> BoxFuture<'a, Result<(), LapiError>> {
        ready(self.enter("add").map(|mut s| {
            for value in values {
                s.last_id += 1;
                let decision = FakeDecision {
                    id: s.last_id,
                    value: value.clone(),
                    kind: Some(kind),
                    scenario: reason.to_owned(),
                    origin: ORIGIN.to_owned(),
                    scope: OWN_SOURCE.to_owned(),
                    until: s.now + duration.as_secs_f64(),
                };
                s.decisions.push(decision);
            }
        }))
    }

    fn list_own<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<OwnDecision>, LapiError>> {
        ready(self.enter("list_own").map(|s| {
            s.decisions
                .iter()
                .filter(|d| d.scope == OWN_SOURCE && d.scenario == reason && d.until > s.now)
                .map(|d| OwnDecision {
                    id: d.id,
                    value: d.value.clone(),
                    kind: d.kind,
                    until: d.until,
                })
                .collect()
        }))
    }

    fn delete_ids<'a>(&'a self, ids: &'a [i64]) -> BoxFuture<'a, Result<(), LapiError>> {
        ready(
            self.enter("delete_ids")
                .map(|mut s| s.decisions.retain(|d| !ids.contains(&d.id))),
        )
    }

    /// Like CrowdSec: ordered by `created_at`, newest first (alerts without a time keep the order they were pushed
    /// in, the last one first), while `since` and `until` filter on the alert's start (`start_at`, else `created_at`)
    /// by its age at the fake's time: at most `since` and at least `until`. An alert without a time always passes.
    /// Cut to `limit` (0 = all).
    fn alerts(&self, q: AlertQuery) -> BoxFuture<'_, Result<Vec<Alert>, LapiError>> {
        ready(self.enter("alerts").map(|mut s| {
            s.queries.push(q);
            let now = s.now;
            let time = |t: &Option<String>| t.as_deref().filter(|t| !t.is_empty()).and_then(parse_rfc3339);
            let mut kept: Vec<&Alert> = s
                .alerts
                .iter()
                .rev()
                .filter(|a| {
                    let Some(age) = time(&a.start_at).or_else(|| time(&a.created_at)).map(|t| now - t) else {
                        return true;
                    };
                    age <= q.since.as_secs_f64() && q.until.is_none_or(|u| age >= u.as_secs_f64())
                })
                .collect();
            kept.sort_by(|x, y| {
                let created = |a: &Alert| time(&a.created_at).unwrap_or(f64::MAX);
                created(y).total_cmp(&created(x))
            });
            let n = if q.limit == 0 { kept.len() } else { q.limit as usize };
            kept.into_iter().take(n).cloned().collect()
        }))
    }

    fn foreign_ids<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<i64>, LapiError>> {
        ready(self.enter("foreign_ids").map(|s| {
            s.decisions
                .iter()
                .filter(|d| d.scope != OWN_SOURCE && d.scenario == reason && d.until > s.now)
                .filter(|d| MANUAL_ORIGINS.contains(&d.origin.as_str()))
                .map(|d| d.id)
                .collect()
        }))
    }

    fn delete_by_scenario<'a>(
        &'a self,
        scenario: &'a str,
        origins: &'a [&'a str],
    ) -> BoxFuture<'a, Result<u64, LapiError>> {
        ready(self.enter("delete_by_scenario").map(|mut s| {
            let before = s.decisions.len();
            s.decisions
                .retain(|d| !(d.scenario == scenario && origins.contains(&d.origin.as_str())));
            (before - s.decisions.len()) as u64
        }))
    }
}
