//! Route handlers. Each module registers its own routes.

use asnb_store::audit;
use axum::Router;
use axum::http::request::Parts;

use crate::auth::peer_addr;
use crate::{AppState, WebError, net};

pub mod access;
pub mod demo;
pub mod events;
pub mod login;
pub mod ranges;
pub mod setup;
pub mod transfer;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .merge(login::routes())
        .merge(setup::routes())
        .merge(access::routes())
        .merge(events::routes())
        .merge(ranges::routes())
        .merge(transfer::routes())
}

/// The client address of a request, as text: the peer, or behind a trusted proxy the forwarded hop.
pub(crate) async fn request_ip(state: &AppState, parts: &Parts) -> String {
    let trust = net::load_trust(state).await.unwrap_or_default();
    let peer = net::peer_with(&trust, peer_addr(parts));
    net::client_ip(&peer, &parts.headers, |h| trust.contains(h))
}

/// One audit row in its own transaction (for events that change nothing else).
pub(crate) async fn audit_row(
    state: &AppState,
    user: &str,
    action: &'static str,
    detail: serde_json::Value,
) -> Result<(), WebError> {
    let now = state.engine().env().now();
    let user = user.to_owned();
    state
        .db()
        .write(move |tx| audit::record(tx, now, &user, action, Some(&detail)).map(|_| ()))
        .await?;
    Ok(())
}
