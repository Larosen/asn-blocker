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
    fixture_data(resolver, FakeData::default())
}

/// [`fixture_with`] over the given source answers.
pub fn fixture_data(resolver: Arc<dyn asnb_web::net::Resolver>, data: FakeData) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let env = Env::manual(T0);
    let lapi = Arc::new(FakeLapi::new());
    let engine = Engine::new(EngineParts {
        db: db.clone(),
        routes: Arc::new(Routes::open(dir.path())),
        sources: Arc::new(FakeSources::new(data)),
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

/// A signed-in client: proxy mode with `alice` behind the trusted peer 10.0.0.1.
pub struct Web {
    pub f: Fixture,
    app: axum::Router,
}

pub struct Reply {
    pub status: axum::http::StatusCode,
    pub headers: axum::http::HeaderMap,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

async fn csrf_route(
    axum::extract::State(s): axum::extract::State<AppState>,
    id: asnb_web::auth::Identity,
) -> Result<String, asnb_web::WebError> {
    asnb_web::auth::csrf_token(&s, &id).await
}

impl Web {
    pub async fn new() -> Web {
        Web::with_data(FakeData::default()).await
    }

    /// [`Web::new`] over the given source answers.
    pub async fn with_data(data: FakeData) -> Web {
        use asnb_store::settings::{self, AuthMode, keys};
        let f = fixture_data(Arc::new(asnb_web::net::RealResolver), data);
        let app = asnb_web::router_with(
            f.state.clone(),
            axum::Router::new().route("/csrf", axum::routing::get(csrf_route)),
        );
        let w = Web { f, app };
        w.f.db
            .write(|tx| {
                settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Proxy))?;
                settings::put(tx, &keys::TRUSTED_PROXIES, &vec!["10.0.0.0/8".to_owned()])?;
                settings::put(tx, &keys::SERVER_SECRET, &Some("server-secret".to_owned()))?;
                Ok(())
            })
            .await
            .unwrap();
        w
    }

    pub async fn send(&self, method: &str, uri: &str, headers: &[(&str, &str)], body: String) -> Reply {
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("remote-user", "alice");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(axum::body::Body::from(body)).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "10.0.0.1:4000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let (p, b) = self.app.clone().oneshot(req).await.unwrap().into_parts();
        Reply {
            status: p.status,
            headers: p.headers,
            bytes: axum::body::to_bytes(b, usize::MAX).await.unwrap().to_vec(),
        }
    }

    pub async fn get(&self, uri: &str) -> Reply {
        self.send("GET", uri, &[], String::new()).await
    }

    /// An htmx POST of a urlencoded form, with the CSRF token.
    pub async fn post(&self, uri: &str, form: &str) -> Reply {
        let token = self.get("/csrf").await.text();
        self.send(
            "POST",
            uri,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("hx-request", "true"),
                ("x-csrf-token", &token),
            ],
            form.to_owned(),
        )
        .await
    }

    pub async fn audit_count(&self, action: &'static str) -> usize {
        self.f
            .db
            .read(move |c| {
                Ok(asnb_store::audit::list(c, 1000, None)?
                    .iter()
                    .filter(|r| r.action == action)
                    .count())
            })
            .await
            .unwrap()
    }
}
