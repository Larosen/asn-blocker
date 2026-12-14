//! The real parts of the engine: data sources, CrowdSec client, notifier and clock.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use asnb_crowdsec::{Lapi, LapiClient};
use asnb_engine::engine::{Engine, EngineParts, LapiFactory};
use asnb_engine::env::Env;
use asnb_engine::events::Events;
use asnb_engine::notify::Notifier;
use asnb_engine::notify::http::HttpNotifier;
use asnb_sources::{DEFAULT_USER_AGENT, HttpClient, HttpSources, Sources};
use asnb_store::Db;
use asnb_store::routes::Routes;

/// The engine and the sources it was built with (`check-sources` asks them directly).
pub struct Wired {
    pub engine: Engine,
    pub sources: Arc<dyn Sources>,
}

/// The data directory: `DATA_DIR`, default `/data`.
pub fn data_dir() -> PathBuf {
    std::env::var_os("DATA_DIR").map_or_else(|| PathBuf::from("/data"), PathBuf::from)
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

#[cfg(feature = "test-support")]
fn fake_sources() -> Option<Arc<dyn Sources>> {
    use asnb_sources::ripe::IpInfo;
    use asnb_sources::{FakeData, FakeSources};

    if std::env::var("ASNB_FAKE_SOURCES").as_deref() != Ok("1") {
        return None;
    }
    let mut data = FakeData::default();
    data.ip_info.insert(
        "8.8.8.8".parse().ok()?,
        IpInfo {
            asns: vec![15169],
            prefix: "8.8.8.0/24".to_owned(),
        },
    );
    Some(Arc::new(FakeSources::new(data)))
}

#[cfg(not(feature = "test-support"))]
fn fake_sources() -> Option<Arc<dyn Sources>> {
    None
}

pub fn wire(db: Db, data_dir: &Path) -> Result<Wired, String> {
    let sources: Arc<dyn Sources> = match fake_sources() {
        Some(s) => s,
        None => Arc::new(HttpSources::new(
            HttpClient::new(DEFAULT_USER_AGENT).map_err(|e| e.to_string())?,
        )),
    };
    let lapi: LapiFactory = Arc::new(|c| {
        let client = LapiClient::new(&c.url, &c.machine_id, &c.password)?;
        Ok(Arc::new(client) as Arc<dyn Lapi>)
    });
    let notifier: Arc<dyn Notifier> = Arc::new(HttpNotifier::new(DEFAULT_USER_AGENT).map_err(|e| e.to_string())?);
    let engine = Engine::new(EngineParts {
        db,
        routes: Arc::new(Routes::open(data_dir)),
        sources: sources.clone(),
        lapi,
        notifier,
        env: Env::system(
            env_path("HOST_UTMP", "/host/utmp"),
            env_path("HOST_SESSIONS", "/host/sessions"),
        ),
        events: Events::new(),
        user_agent: DEFAULT_USER_AGENT.to_owned(),
    });
    Ok(Wired { engine, sources })
}
