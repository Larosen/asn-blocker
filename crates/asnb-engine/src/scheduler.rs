//! The scheduler: a timer task that ticks every 30 s and decides what is due (D-1.11). Runs and each background load
//! (routing table, ASN names, attackers) are separate tasks, so a slow load never delays a due run (D-11.13).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asnb_store::policies::rules;
use asnb_store::routes::Routes;
use asnb_store::settings::{self, keys};
use asnb_store::{StoreError, audit, prune, runs};
use futures_core::future::BoxFuture;
use serde_json::json;
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::engine::{Engine, StartError};
use crate::events::{Event, Load};
use crate::routing::{Plausible, RefreshError};

const TICK: Duration = Duration::from_secs(30);
const DAY: f64 = 86_400.0;
const PRUNE_EVERY: f64 = DAY;
const ATTACKERS_EVERY: f64 = 3600.0;
const ATTACKERS_RETRY: f64 = 900.0;
const ATTACKERS_DEADLINE: Duration = Duration::from_secs(120);
const ROUTING_EVERY: f64 = DAY;
const ROUTING_RETRY: f64 = 3600.0;
const NAMES_EVERY: f64 = 7.0 * DAY;
/// The next apply after a failed one.
const FAILED_RETRY: f64 = 3600.0;

/// One attackers collection. `Ok(true)`: automatic rules were added, so a run is due right away.
pub type AttackersPoll = Arc<dyn Fn() -> BoxFuture<'static, Result<bool, String>> + Send + Sync>;

/// What the scheduler calls that lives elsewhere.
#[derive(Clone, Default)]
pub struct Hooks {
    /// `None`: no attackers collection.
    pub attackers: Option<AttackersPoll>,
}

/// The state shared by the scheduler and the loads: one lock per load.
pub(crate) struct Background {
    pub routes: Arc<Routes>,
    pub routing: Arc<tokio::sync::Mutex<()>>,
    pub names: Arc<tokio::sync::Mutex<()>>,
    pub attackers: Arc<tokio::sync::Mutex<()>>,
    /// A run is due right away (an expired rule, an automatic rule).
    release: AtomicBool,
    pub plausible: Mutex<Plausible>,
}

impl Background {
    pub(crate) fn new(routes: Arc<Routes>) -> Background {
        Background {
            routes,
            routing: Arc::default(),
            names: Arc::default(),
            attackers: Arc::default(),
            release: AtomicBool::new(false),
            plausible: Mutex::new(asnb_sources::bgptools::plausible),
        }
    }
}

enum Cmd {
    Tick(oneshot::Sender<()>),
    Stop,
}

/// Controls a running scheduler. Dropping it stops the scheduler too.
pub struct SchedulerHandle {
    tx: mpsc::Sender<Cmd>,
    task: JoinHandle<()>,
}

impl SchedulerHandle {
    /// Runs one tick now and waits until it has decided and dispatched (the loads it started keep running).
    pub async fn tick_now(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Cmd::Tick(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Stops the timer and waits for it. Runs and loads in progress finish by themselves.
    pub async fn stop(self) {
        let _ = self.tx.send(Cmd::Stop).await;
        let _ = self.task.await;
    }
}

/// What the timer remembers between ticks.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
struct Cadence {
    last_prune: Option<f64>,
    last_attackers: Option<f64>,
}

/// Runs `f` in its own task, so that a panic is logged and the timer goes on. The cadence is kept as it was before
/// the tick when the tick panics. `None`: the tick panicked.
async fn guarded<R, Fut>(cadence: &mut Cadence, f: impl FnOnce(Cadence) -> Fut) -> Option<R>
where
    R: Send + 'static,
    Fut: std::future::Future<Output = (R, Cadence)> + Send + 'static,
{
    match tokio::spawn(f(*cadence)).await {
        Ok((result, c)) => {
            *cadence = c;
            Some(result)
        }
        Err(e) => {
            tracing::error!("Scheduler tick failed: {e}");
            None
        }
    }
}

impl Engine {
    /// Starts the timer task. Attackers are collected with [`Engine::collect_attackers`].
    pub fn spawn_scheduler(&self) -> SchedulerHandle {
        let engine = self.clone();
        let poll: AttackersPoll = Arc::new(move || {
            let engine = engine.clone();
            Box::pin(async move {
                engine
                    .collect_attackers(crate::engine::SCHEDULER_USER)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(!engine.take_auto_added().is_empty())
            })
        });
        self.spawn_scheduler_with(Hooks { attackers: Some(poll) })
    }

    pub fn spawn_scheduler_with(&self, hooks: Hooks) -> SchedulerHandle {
        let (tx, mut rx) = mpsc::channel(8);
        let engine = self.clone();
        let task = tokio::spawn(async move {
            let mut cadence = Cadence::default();
            loop {
                let reply = match tokio::time::timeout(TICK, rx.recv()).await {
                    Ok(Some(Cmd::Stop) | None) => break,
                    Ok(Some(Cmd::Tick(reply))) => Some(reply),
                    Err(_) => None,
                };
                let (e, h) = (engine.clone(), hooks.clone());
                let result = guarded(&mut cadence, move |mut c| async move {
                    let result = e.tick(&h, &mut c).await;
                    (result, c)
                })
                .await;
                if let Some(Err(e)) = result {
                    tracing::error!("Scheduler error: {e}");
                }
                if let Some(r) = reply {
                    let _ = r.send(());
                }
            }
        });
        SchedulerHandle { tx, task }
    }

    /// Time of the next automatic run, `None` while there was no manual apply yet or CrowdSec is not set up.
    pub async fn next_run(&self) -> Result<Option<f64>, StoreError> {
        self.inner
            .db
            .read(|c| {
                let last = runs::last_apply(c, true)?;
                let (Some(last), Some(_)) = (last, settings::get(c, &keys::CROWDSEC_MODE)?) else {
                    return Ok(None);
                };
                let wait = match last.status {
                    runs::RunStatus::Ok | runs::RunStatus::Blocked => {
                        f64::from(settings::get(c, &keys::INTERVAL_HOURS)?) * 3600.0
                    }
                    _ => FAILED_RETRY,
                };
                Ok(Some(last.started_at + wait))
            })
            .await
    }

    /// Waits until no background load is in progress.
    pub async fn wait_loads(&self) {
        let bg = &self.inner.bg;
        drop(bg.routing.lock().await);
        drop(bg.names.lock().await);
        drop(bg.attackers.lock().await);
    }

    async fn tick(&self, hooks: &Hooks, st: &mut Cadence) -> Result<(), StoreError> {
        let bg = &self.inner.bg;
        let now = self.inner.env.now();
        // a rule that expires before the first manual apply must not make a run due after it
        if self.expire_rules(now).await? {
            self.release_run().await?;
        }
        let (mode, attackers_at, routes_at, routes_tried, names_at) = self
            .inner
            .db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::CROWDSEC_MODE)?,
                    settings::get(c, &keys::ATTACKERS_UPDATED)?,
                    settings::get(c, &keys::ROUTES_UPDATED)?,
                    settings::get(c, &keys::ROUTES_TRIED)?,
                    settings::get(c, &keys::ASN_NAMES_UPDATED)?,
                ))
            })
            .await?;

        // the load first: a stale table then makes the run wait for it
        if now - routes_at.unwrap_or(0.0) > ROUTING_EVERY && now - routes_tried.unwrap_or(0.0) > ROUTING_RETRY {
            match self.start_routing_refresh(None).await {
                Ok(()) | Err(RefreshError::Running | RefreshError::TooSoon | RefreshError::Failed(_)) => {}
                Err(RefreshError::Store(e)) => return Err(e),
            }
        }
        self.start_due_run(now).await?;

        if st.last_prune.is_none_or(|t| now - t > PRUNE_EVERY) {
            self.inner.db.write(move |tx| prune::prune(tx, now)).await?;
            st.last_prune = Some(now);
        }

        let attackers_due = mode.is_some()
            && now - attackers_at.unwrap_or(0.0) > ATTACKERS_EVERY
            && st.last_attackers.is_none_or(|t| now - t > ATTACKERS_RETRY);
        if let (true, Some(poll)) = (attackers_due, &hooks.attackers)
            && let Ok(guard) = bg.attackers.clone().try_lock_owned()
        {
            st.last_attackers = Some(now);
            self.spawn_attackers(guard, poll.clone());
        }

        if now - names_at > NAMES_EVERY
            && let Ok(guard) = bg.names.clone().try_lock_owned()
        {
            let engine = self.clone();
            tokio::spawn(async move {
                // logged and stored by the load
                let _ = engine.load_names(guard).await;
            });
        }
        Ok(())
    }

    /// Makes a run due right away, if scheduled runs exist at all (a manual apply has happened).
    async fn release_run(&self) -> Result<(), StoreError> {
        if self.next_run().await?.is_some() {
            self.inner.bg.release.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Removes the policies whose time is up, audits the ASN rules among them. Returns whether any ASN rule went.
    async fn expire_rules(&self, now: f64) -> Result<bool, StoreError> {
        let gone = self
            .inner
            .db
            .write(move |tx| {
                let gone = rules::expire(tx, now)?;
                if gone.is_empty() {
                    return Ok(None);
                }
                let detail = json!(
                    gone.iter()
                        .map(|(asn, _, block)| json!({"asn": asn, "action": block.as_str()}))
                        .collect::<Vec<_>>()
                );
                audit::record(tx, now, crate::engine::SCHEDULER_USER, "asn.expired", Some(&detail))?;
                Ok(Some((gone, settings::get(tx, &keys::CONFIG_REV)?)))
            })
            .await?;
        let Some((gone, rev)) = gone else { return Ok(false) };
        let names: Vec<String> = gone.iter().map(|(asn, _, _)| format!("AS{asn}")).collect();
        tracing::info!("Rules expired: {}", names.join(", "));
        self.inner.events.emit(Event::ConfigChanged { rev });
        Ok(true)
    }

    /// Starts the scheduled apply when it is due. A table that is not usable and is being loaded is waited for
    /// (the next tick) instead of starting a run that would fall back to the network.
    async fn start_due_run(&self, now: f64) -> Result<(), StoreError> {
        let bg = &self.inner.bg;
        let Some(due) = self.next_run().await? else {
            return Ok(());
        };
        if !(bg.release.load(Ordering::Acquire) || due <= now) || self.is_running() {
            return Ok(());
        }
        if bg.routing.try_lock().is_err() {
            let fresh = match self.inner.lookup.routing_status().await {
                Ok(s) => s.fresh,
                Err(crate::error::LookupError::Store(e)) => return Err(e),
                Err(_) => false,
            };
            if !fresh {
                return Ok(());
            }
        }
        match self
            .start_run(runs::RunKind::Apply, crate::engine::SCHEDULER_USER, None, None)
            .await
        {
            Ok(_) => bg.release.store(false, Ordering::Release),
            Err(StartError::Store(e)) => return Err(e),
            Err(e) => tracing::debug!("scheduled run not started: {e}"),
        }
        Ok(())
    }

    fn spawn_attackers(&self, guard: OwnedMutexGuard<()>, poll: AttackersPoll) {
        let engine = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let result = match tokio::time::timeout(ATTACKERS_DEADLINE, poll()).await {
                Ok(r) => r,
                Err(_) => Err("collection timed out".to_owned()),
            };
            match &result {
                Ok(true) => {
                    if let Err(e) = engine.release_run().await {
                        tracing::error!("Scheduler error: {e}");
                    }
                }
                Ok(false) => {}
                Err(e) => tracing::warn!("Attackers: {e}"),
            }
            engine.inner.events.emit(Event::LoadFinished {
                what: Load::Attackers,
                ok: result.is_ok(),
            });
        });
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{Cadence, guarded};

    #[tokio::test]
    async fn a_panicking_tick_keeps_the_cadence() {
        let mut cadence = Cadence {
            last_prune: Some(10.0),
            last_attackers: Some(20.0),
        };
        let kept = cadence;
        let result = guarded(&mut cadence, |_| async { panic!("tick") as ((), Cadence) }).await;
        assert!(result.is_none());
        assert_eq!(cadence, kept);
        let result = guarded(&mut cadence, |c| async move {
            (
                1,
                Cadence {
                    last_prune: Some(99.0),
                    ..c
                },
            )
        })
        .await;
        assert_eq!(result, Some(1));
        assert_eq!(cadence.last_prune, Some(99.0));
    }
}
