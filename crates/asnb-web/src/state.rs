//! Shared application state.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use asnb_engine::engine::Engine;
use asnb_store::Db;

use crate::auth::{HashSlots, Throttle};
use crate::net::{DnsCache, RealResolver, Resolver};

#[derive(Debug, Clone, Copy)]
pub struct WebConfig {
    pub demo: bool,
    pub version: &'static str,
}

/// Cheap to clone: everything is behind one `Arc`.
#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Engine,
    db: Db,
    cfg: WebConfig,
    net: NetState,
    auth: AuthRuntime,
    oidc: crate::oidc::Runtime,
    shutdown: tokio_util::sync::CancellationToken,
    map: tokio::sync::Mutex<Option<std::sync::Arc<crate::pages::map::MapData>>>,
    notify_gate: NotifyGate,
}

/// Remembers which notification settings were tested lately, and how often tests were sent.
#[derive(Default)]
pub struct NotifyGate {
    tested: Mutex<HashMap<String, f64>>,
    sent: Mutex<Vec<f64>>,
}

/// Tests per minute, and how long a successful test lets its settings be saved.
const TESTS_PER_MINUTE: usize = 10;
const TEST_VALID: f64 = 1800.0;

impl NotifyGate {
    /// Counts a test at `now`; false when 10 were sent within the last minute.
    pub fn allow_test(&self, now: f64) -> bool {
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        sent.retain(|t| now - t < 60.0);
        if sent.len() >= TESTS_PER_MINUTE {
            return false;
        }
        sent.push(now);
        true
    }

    /// Notes that the settings with this fingerprint were tested successfully at `now`.
    pub fn remember(&self, fingerprint: String, now: f64) {
        let mut tested = self.tested.lock().unwrap_or_else(PoisonError::into_inner);
        tested.retain(|_, t| now - *t < TEST_VALID);
        tested.insert(fingerprint, now);
    }

    /// True when the settings with this fingerprint were tested successfully within 30 minutes.
    pub fn fresh(&self, fingerprint: &str, now: f64) -> bool {
        self.tested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(fingerprint)
            .is_some_and(|t| now - t < TEST_VALID)
    }
}

/// Runtime state of sign-in: the throttle and the hashing slots.
#[derive(Default)]
pub struct AuthRuntime {
    pub throttle: Throttle,
    pub slots: HashSlots,
    oidc_setup_at: Mutex<Option<f64>>,
    oidc_switch_at: Mutex<Option<f64>>,
}

/// How long a started OIDC setup may take to finish.
const OIDC_SETUP_WINDOW: f64 = 1800.0;

impl AuthRuntime {
    /// Notes that an OIDC setup was started at `now`.
    pub fn start_oidc_setup(&self, now: f64) {
        *self.oidc_setup_at.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
    }

    /// True while an OIDC setup started within the last 30 minutes is unfinished.
    pub fn oidc_setup_open(&self, now: f64) -> bool {
        self.oidc_setup_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|at| now - at < OIDC_SETUP_WINDOW)
    }

    /// Notes that a switch to OIDC was started at `now` (it takes effect after a sign-in).
    pub fn start_oidc_switch(&self, now: f64) {
        *self.oidc_switch_at.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
    }

    /// True while a switch to OIDC started within the last 30 minutes is unfinished.
    pub fn oidc_switch_open(&self, now: f64) -> bool {
        self.oidc_switch_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|at| now - at < OIDC_SETUP_WINDOW)
    }

    pub fn clear_oidc_switch(&self) {
        *self.oidc_switch_at.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub fn clear_oidc_setup(&self) {
        *self.oidc_setup_at.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Runtime state of the proxy and DNS handling.
pub struct NetState {
    pub dns: DnsCache,
    tried: Mutex<HashMap<IpAddr, f64>>,
}

impl NetState {
    /// True when `ip` may be learned now (not tried within `interval`); records the try. The map is cleared once it
    /// holds more than `max` addresses.
    pub fn should_learn(&self, ip: IpAddr, now: f64, interval: f64, max: usize) -> bool {
        let mut t = self.tried.lock().unwrap_or_else(PoisonError::into_inner);
        if t.get(&ip).is_some_and(|at| now - at < interval) {
            return false;
        }
        if t.len() > max {
            t.clear();
        }
        t.insert(ip, now);
        true
    }
}

impl AppState {
    pub fn new(engine: Engine, db: Db, cfg: WebConfig) -> AppState {
        AppState::with_resolver(engine, db, cfg, Arc::new(RealResolver))
    }

    pub fn with_resolver(engine: Engine, db: Db, cfg: WebConfig, resolver: Arc<dyn Resolver>) -> AppState {
        let net = NetState {
            dns: DnsCache::new(resolver, engine.env().clone()),
            tried: Mutex::new(HashMap::new()),
        };
        AppState {
            inner: Arc::new(Inner {
                engine,
                db,
                cfg,
                net,
                auth: AuthRuntime::default(),
                oidc: crate::oidc::Runtime::default(),
                shutdown: tokio_util::sync::CancellationToken::new(),
                map: tokio::sync::Mutex::new(None),
                notify_gate: NotifyGate::default(),
            }),
        }
    }

    pub fn net(&self) -> &NetState {
        &self.inner.net
    }

    pub fn auth(&self) -> &AuthRuntime {
        &self.inner.auth
    }

    pub fn oidc(&self) -> &crate::oidc::Runtime {
        &self.inner.oidc
    }

    /// Cancelled on shutdown: open event streams end at once.
    pub fn shutdown(&self) -> &tokio_util::sync::CancellationToken {
        &self.inner.shutdown
    }

    /// The cached coverage grid of the applied state.
    pub(crate) fn map_cache(&self) -> &tokio::sync::Mutex<Option<Arc<crate::pages::map::MapData>>> {
        &self.inner.map
    }

    pub(crate) fn notify_gate(&self) -> &NotifyGate {
        &self.inner.notify_gate
    }

    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    pub fn cfg(&self) -> &WebConfig {
        &self.inner.cfg
    }
}
