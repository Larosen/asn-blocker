//! HTTP server, sign-in and the web interface.

pub mod auth;
mod error;
mod guard;
pub mod net;
pub mod oidc;
mod pages;
mod routes;
pub mod shell;
mod state;
mod static_files;
mod util;

use std::future::Future;
use std::net::SocketAddr;

use axum::Router;
use axum::routing::get;
use tower_http::catch_panic::CatchPanicLayer;

pub use error::WebError;
pub use routes::setup::{finish_oidc_setup, oidc_setup_pending};
pub use state::{AppState, WebConfig};

/// The whole application: pages, static files and the guard around them.
pub fn router(state: AppState) -> Router {
    router_with(state, Router::new())
}

/// [`router`] with extra routes inside the guard (for tests that need a failing route).
pub fn router_with(state: AppState, extra: Router<AppState>) -> Router {
    let demo = if state.cfg().demo {
        routes::demo::routes()
    } else {
        Router::new()
    };
    Router::new()
        .route("/healthz", get(healthz))
        .merge(demo)
        .merge(pages::routes())
        .merge(shell::routes())
        .merge(routes::routes())
        .merge(oidc::routes())
        .merge(static_files::routes())
        .merge(extra)
        .layer(axum::extract::DefaultBodyLimit::max(guard::MAX_BODY))
        .layer(CatchPanicLayer::custom(error::panic_response))
        .layer(axum::middleware::from_fn_with_state(state.clone(), guard::guard))
        .with_state(state)
}

async fn healthz() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        "{\"ok\":true}",
    )
        .into_response()
}

/// Serves until `shutdown` completes.
pub async fn serve(
    state: AppState,
    addr: SocketAddr,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
