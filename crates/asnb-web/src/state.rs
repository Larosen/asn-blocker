//! Shared application state.

use std::sync::Arc;

use asnb_engine::engine::Engine;
use asnb_store::Db;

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
}

impl AppState {
    pub fn new(engine: Engine, db: Db, cfg: WebConfig) -> AppState {
        AppState {
            inner: Arc::new(Inner { engine, db, cfg }),
        }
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
