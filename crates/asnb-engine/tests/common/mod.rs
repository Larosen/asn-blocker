//! Fixtures shared by the engine's tests. Each test crate uses a subset.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use asnb_engine::env::Env;
use asnb_engine::lookup::Lookup;
use asnb_sources::{FakeData, FakeSources};
use asnb_store::Db;
use asnb_store::routes::{Routes, RoutesBuilder};
use asnb_store::settings::{self, keys};

pub const T0: f64 = 1_800_000_000.0;

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub db: Db,
    pub sources: Arc<FakeSources>,
    pub env: Env,
    pub lookup: Lookup,
}

impl Fixture {
    /// The fake sources' calls of `method` so far.
    pub fn calls(&self, method: &str) -> usize {
        self.sources.calls().iter().filter(|c| *c == method).count()
    }

    /// Records the routing table as updated `age` seconds ago, with 3 prefixes.
    pub async fn table_updated(&self, age: f64) {
        let t = self.env.now() - age;
        self.db
            .write(move |tx| {
                settings::put(tx, &keys::ROUTES_UPDATED, &Some(t))?;
                settings::put(tx, &keys::ROUTES_COUNT, &3)?;
                Ok(())
            })
            .await
            .unwrap();
    }
}

/// An empty data directory with a manual clock at [`T0`], a routing table of three prefixes (AS64500: 1.0.0.0/24 and
/// 1.0.1.0/24, AS64501: 2.0.0.0/16) that is not marked as updated yet, and fake sources answering `data`.
pub fn fixture(data: FakeData) -> Fixture {
    fixture_with(FakeSources::new(data))
}

/// [`fixture`] with prepared fake sources (for example with failing methods).
pub fn fixture_with(sources: FakeSources) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut b = RoutesBuilder::begin(dir.path()).unwrap();
    for (p, asn) in [("1.0.0.0/24", 64500), ("1.0.1.0/24", 64500), ("2.0.0.0/16", 64501)] {
        b.insert(&p.parse().unwrap(), asn).unwrap();
    }
    b.finish(|_, _| Ok(())).unwrap();
    let db = Db::open(dir.path()).unwrap();
    let sources = Arc::new(sources);
    let env = Env::manual(T0);
    let lookup = Lookup::new(
        db.clone(),
        Arc::new(Routes::open(dir.path())),
        sources.clone(),
        env.clone(),
    );
    Fixture {
        dir,
        db,
        sources,
        env,
        lookup,
    }
}
