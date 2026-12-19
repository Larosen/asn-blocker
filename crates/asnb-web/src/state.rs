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

/// Runtime state of sign-in: the throttles and the hashing slots.
pub struct AuthRuntime {
    pub throttle: Throttle,
    /// Per client address, for `/auth/oidc/*`: a sign-in is two requests, so the limits are wider.
    pub oidc_throttle: Throttle,
    pub slots: HashSlots,
    /// A started OIDC setup, bound to the browser that posted the setup form.
    pub(crate) oidc_setup: OidcWindow,
    /// A started switch to OIDC, bound to the administrator's session.
    pub(crate) oidc_switch: OidcWindow,
    oidc_failed: Mutex<HashMap<String, f64>>,
}

impl Default for AuthRuntime {
    fn default() -> AuthRuntime {
        AuthRuntime {
            throttle: Throttle::new(),
            oidc_throttle: Throttle::with_limits(60, 240),
            slots: HashSlots::default(),
            oidc_setup: OidcWindow::default(),
            oidc_switch: OidcWindow::default(),
            oidc_failed: Mutex::new(HashMap::new()),
        }
    }
}

/// How long a started OIDC setup or switch may take to finish, and how often a failed OIDC sign-in is audited per
/// address.
const OIDC_SETUP_WINDOW: f64 = 1800.0;
const OIDC_FAIL_WINDOW: f64 = 900.0;
const OIDC_FAIL_KEYS: usize = 10_000;

struct Window {
    at: f64,
    owner: String,
    nonce: String,
}

/// An unfinished OIDC setup or switch: who started it, and the nonce of the sign-in that may finish it.
#[derive(Default)]
pub(crate) struct OidcWindow(Mutex<Option<Window>>);

impl OidcWindow {
    fn with<T>(&self, f: impl FnOnce(&mut Option<Window>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Opens the window at `now` for `owner`; an earlier nonce is forgotten.
    pub(crate) fn start(&self, now: f64, owner: String) {
        self.with(|w| {
            *w = Some(Window {
                at: now,
                owner,
                nonce: String::new(),
            });
        });
    }

    /// True while a window opened within the last 30 minutes is unfinished.
    pub(crate) fn open(&self, now: f64) -> bool {
        self.with(|w| w.as_ref().is_some_and(|w| now - w.at < OIDC_SETUP_WINDOW))
    }

    /// For the sign-in start: when the window is open and `owner` started it, remembers `nonce` as the one sign-in
    /// that may finish it.
    pub(crate) fn claim(&self, now: f64, owner: &str, nonce: &str) -> bool {
        self.with(|w| match w {
            Some(w)
                if now - w.at < OIDC_SETUP_WINDOW && crate::auth::constant_eq(w.owner.as_bytes(), owner.as_bytes()) =>
            {
                w.nonce = nonce.to_owned();
                true
            }
            _ => false,
        })
    }

    /// For the callback: true when the window is open and `nonce` is the one [`OidcWindow::claim`] stored.
    pub(crate) fn confirmed(&self, now: f64, nonce: &str) -> bool {
        self.with(|w| {
            w.as_ref().is_some_and(|w| {
                now - w.at < OIDC_SETUP_WINDOW
                    && !w.nonce.is_empty()
                    && crate::auth::constant_eq(w.nonce.as_bytes(), nonce.as_bytes())
            })
        })
    }

    pub(crate) fn clear(&self) {
        self.with(|w| *w = None);
    }
}

impl AuthRuntime {
    /// True the first time a failed OIDC sign-in of `ip` is seen within 15 minutes: only that one is audited.
    pub fn oidc_failure_unaudited(&self, ip: &str, now: f64) -> bool {
        let mut m = self.oidc_failed.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() > OIDC_FAIL_KEYS {
            m.retain(|_, at| now - *at < OIDC_FAIL_WINDOW);
            if m.len() > OIDC_FAIL_KEYS {
                m.clear();
            }
        }
        match m.get(ip) {
            Some(at) if now - at < OIDC_FAIL_WINDOW => false,
            _ => {
                m.insert(ip.to_owned(), now);
                true
            }
        }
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
