//! Shared application state.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use asnb_engine::engine::Engine;
use asnb_store::Db;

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
    oidc: crate::oidc::Runtime,
    shutdown: tokio_util::sync::CancellationToken,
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
                oidc: crate::oidc::Runtime::default(),
                shutdown: tokio_util::sync::CancellationToken::new(),
            }),
        }
    }

    pub fn net(&self) -> &NetState {
        &self.inner.net
    }

    pub fn oidc(&self) -> &crate::oidc::Runtime {
        &self.inner.oidc
    }

    /// Cancelled on shutdown: open event streams end at once.
    pub fn shutdown(&self) -> &tokio_util::sync::CancellationToken {
        &self.inner.shutdown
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
