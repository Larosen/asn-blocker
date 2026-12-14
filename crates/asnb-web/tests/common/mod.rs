//! Fixtures shared by the web tests. Each test crate uses a subset.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use asnb_crowdsec::FakeLapi;
use asnb_engine::engine::{Engine, EngineParts, LapiConfig};
use asnb_engine::env::Env;
use asnb_engine::events::Events;
use asnb_engine::notify::fake::FakeNotifier;
use asnb_sources::{FakeData, FakeSources};
use asnb_store::Db;
use asnb_store::routes::Routes;
use asnb_web::{AppState, WebConfig};

pub const T0: f64 = 1_800_000_000.0;

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub db: Db,
    pub env: Env,
    pub state: AppState,
}

/// A temp database, an engine over the fakes with a manual clock at [`T0`], and the web state around them.
pub fn fixture() -> Fixture {
    fixture_with(Arc::new(asnb_web::net::RealResolver))
}

/// [`fixture`] with the given DNS resolver.
pub fn fixture_with(resolver: Arc<dyn asnb_web::net::Resolver>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let env = Env::manual(T0);
    let lapi = Arc::new(FakeLapi::new());
    let engine = Engine::new(EngineParts {
        db: db.clone(),
        routes: Arc::new(Routes::open(dir.path())),
        sources: Arc::new(FakeSources::new(FakeData::default())),
        lapi: Arc::new(move |_cfg: &LapiConfig| Ok(lapi.clone())),
        notifier: Arc::new(FakeNotifier::new()),
        env: env.clone(),
        events: Events::new(),
        user_agent: "asn-blocker/test".to_owned(),
    });
    let state = AppState::with_resolver(
        engine,
        db.clone(),
        WebConfig {
            demo: false,
            version: "test",
        },
        resolver,
    );
    Fixture { dir, db, env, state }
}
