//! `serve`: start-up, the HTTP server and the graceful shutdown.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use asnb_net::clean;
use asnb_store::settings::{self, keys};
use asnb_store::{Db, audit};
use asnb_web::{AppState, WebConfig};
use axum::extract::{ConnectInfo, Request};
use axum::middleware::{Next, from_fn};
use axum::response::Response;
use tokio::signal::unix::{SignalKind, signal};

use crate::wiring;

/// How long in-flight requests and the current run's push get to reach a safe point after the stop signal.
const GRACE: Duration = Duration::from_secs(5);

/// `0.0.0.0:8080`; the tests may pick another address.
pub fn listen_addr() -> SocketAddr {
    #[cfg(feature = "test-support")]
    if let Some(addr) = std::env::var("ASNB_LISTEN").ok().and_then(|v| v.parse().ok()) {
        return addr;
    }
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

pub async fn run() -> ExitCode {
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{}", clean(&e, 500));
            ExitCode::from(1)
        }
    }
}

/// One line per request, except the health check (H-8.14). The query is left out: it can carry OIDC codes.
async fn access_log(req: Request, next: Next) -> Response {
    let (method, version) = (req.method().clone(), req.version());
    let path = req.uri().path().to_owned();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(|| "-".to_owned(), |c| c.0.to_string());
    let res = next.run(req).await;
    if path != "/healthz" {
        tracing::info!(
            target: "access",
            "{peer} - \"{method} {} {version:?}\" {}",
            clean(&path, 200),
            res.status().as_u16()
        );
    }
    res
}

/// Logs the migration notes and stores them, with the schema change, as one audit row.
async fn record_migration(db: &Db) -> Result<(), String> {
    let report = db.migration_report().clone();
    for note in &report.notes {
        tracing::warn!("Migration: {}", clean(note, 300));
    }
    if report.from != report.to {
        tracing::info!("Database migrated from schema {} to {}", report.from, report.to);
    }
    if report.from == report.to && report.notes.is_empty() {
        return Ok(());
    }
    let detail = serde_json::json!({
        "from": report.from,
        "to": report.to,
        "backups": report.backups.iter().map(|b| b.display().to_string()).collect::<Vec<_>>(),
        "notes": report.notes.iter().map(|n| clean(n, 300)).collect::<Vec<_>>(),
    });
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    db.write(move |tx| audit::record(tx, at, "system", "migrate", Some(&detail)))
        .await
        .map(drop)
        .map_err(|e| e.to_string())
}

/// The stop signals, installed before anything else so a stop during start-up is not lost.
struct Stop {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

impl Stop {
    fn install() -> Result<Self, String> {
        Ok(Self {
            term: signal(SignalKind::terminate()).map_err(|e| e.to_string())?,
            int: signal(SignalKind::interrupt()).map_err(|e| e.to_string())?,
        })
    }

    /// Whether a stop signal has arrived since the handlers were installed (does not wait).
    async fn requested(&mut self) -> bool {
        tokio::select! {
            biased;
            _ = self.term.recv() => true,
            _ = self.int.recv() => true,
            () = std::future::ready(()) => false,
        }
    }
}

/// Closes the database off the async threads.
async fn close_db(db: Db) {
    match tokio::task::spawn_blocking(move || db.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!("Closing the database: {e}"),
        Err(e) => tracing::error!("Closing the database: {e}"),
    }
}

async fn serve() -> Result<(), String> {
    let mut stop_signals = Stop::install()?;
    let dir = wiring::data_dir();
    let db = {
        let dir = dir.clone();
        tokio::task::spawn_blocking(move || Db::open(&dir))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
    };
    // The migration has run to its end (it is never interrupted midway); a stop that came meanwhile ends it here.
    if stop_signals.requested().await {
        tracing::info!("Stop signal during start-up: shutting down");
        close_db(db).await;
        return Ok(());
    }
    record_migration(&db).await?;
    let wired = wiring::wire(db.clone(), &dir)?;
    let engine = wired.engine;
    let state = AppState::new(
        engine.clone(),
        db.clone(),
        WebConfig {
            demo: false,
            version: env!("CARGO_PKG_VERSION"),
        },
    );

    // a new token at every start while nobody has set up sign-in
    match db.read(|c| settings::get_strict(c, &keys::AUTH_MODE)).await {
        Ok(None) => {
            let token = asnb_web::auth::new_setup_token(&state)
                .await
                .map_err(|e| format!("{e:?}"))?;
            tracing::warn!("Initial setup: setup token = {token}");
        }
        Ok(Some(_)) => {}
        Err(e) => tracing::error!("The sign-in mode in the database is damaged: {e}"),
    }

    if stop_signals.requested().await {
        tracing::info!("Stop signal during start-up: shutting down");
        close_db(db).await;
        return Ok(());
    }
    let restarted = engine.startup().await.map_err(|e| e.to_string())?;
    if !restarted.is_empty() {
        tracing::warn!("{} run(s) were interrupted by the last stop", restarted.len());
    }
    let Stop { mut term, mut int } = stop_signals;
    let addr = listen_addr();
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let scheduler = engine.spawn_scheduler();
    tracing::info!("Listening on {addr}");

    let token = state.shutdown().clone();
    let app = asnb_web::router(state).layer(from_fn(access_log));
    let stop = token.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move { stop.cancelled().await })
            .await
    });

    let mut early = None;
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM: shutting down"),
        _ = int.recv() => tracing::info!("SIGINT: shutting down"),
        r = &mut server => early = Some(r),
    }
    // ends the event streams, then the server
    token.cancel();
    scheduler.stop().await;
    let drained = tokio::time::timeout(GRACE, async {
        let (served, ()) = tokio::join!(
            async {
                if early.is_none() {
                    Some((&mut server).await)
                } else {
                    None
                }
            },
            engine.wait_idle()
        );
        served
    })
    .await;
    if drained.is_err() {
        tracing::warn!("Shutdown: still busy after {} s, stopping anyway", GRACE.as_secs());
        server.abort();
    }
    let outcome = match (early, drained) {
        (Some(r), _) | (None, Ok(Some(r))) => Some(r),
        _ => None,
    };
    close_db(db).await;
    match outcome {
        Some(Ok(Ok(()))) | None => Ok(()),
        Some(Ok(Err(e))) => Err(format!("server: {e}")),
        Some(Err(e)) => Err(format!("server task: {e}")),
    }
}
