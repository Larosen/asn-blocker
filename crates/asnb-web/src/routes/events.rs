//! `GET /events`: server-sent events with the state of the configuration and the current run.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use asnb_store::settings::{self, keys};
use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use futures_core::Stream;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::auth::Identity;
use crate::{AppState, WebError};

const RETRY: Duration = Duration::from_millis(3000);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
pub(crate) const RECHECK: Duration = Duration::from_secs(30);
const MAX_AGE: Duration = Duration::from_secs(3600);

pub fn routes() -> Router<AppState> {
    Router::new().route("/events", get(events))
}

struct Rx(mpsc::Receiver<Result<Event, Infallible>>);

impl Stream for Rx {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

async fn events(State(state): State<AppState>, ident: Identity, parts: Parts) -> impl IntoResponse {
    let conn = parts.extensions.get::<ConnectInfo<SocketAddr>>().cloned();
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(stream(state, ident, parts.headers, conn, tx));
    let sse = Sse::new(Rx(rx)).keep_alive(KeepAlive::new().interval(KEEP_ALIVE).text("keep-alive"));
    (
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            ),
        ],
        sse,
    )
}

/// The revision of the configuration and the one that is applied.
async fn revisions(state: &AppState) -> Result<(i64, i64), WebError> {
    let revs = state
        .db()
        .read(|c| {
            Ok((
                settings::get_strict(c, &keys::CONFIG_REV)?,
                settings::get_strict(c, &keys::APPLIED_REV)?,
            ))
        })
        .await?;
    Ok(revs)
}

/// The apply bar as it is now, for the first paint of a page.
pub(crate) async fn current_bar(state: &AppState) -> Result<String, WebError> {
    let (rev, applied) = revisions(state).await?;
    let run = state.engine().events().current_run();
    crate::pages::runs::apply_bar(state, rev != applied, run.as_ref()).await
}

/// The state event and the apply bar with the nav marks, from the database and the engine.
async fn snapshot(state: &AppState) -> Result<(Value, String), WebError> {
    let (rev, applied) = revisions(state).await?;
    let run = state.engine().events().current_run();
    let data = json!({
        "rev": rev,
        "applied_rev": applied,
        "running": run.is_some(),
        "run": run.as_ref().map(|r| json!({
            "id": r.id,
            "kind": r.kind.as_str(),
            "phase": r.phase.as_str(),
            "progress": r.progress,
        })),
        "version": state.cfg().version,
    });
    let bar = crate::pages::runs::apply_bar(state, rev != applied, run.as_ref()).await?;
    let marks = crate::shell::Marks::load(state).await?;
    Ok((data, marks.oob() + &bar))
}

/// Sends the state and the apply bar; false when the client is gone or the state cannot be read.
async fn push(state: &AppState, tx: &mpsc::Sender<Result<Event, Infallible>>) -> bool {
    let Ok((data, bar)) = snapshot(state).await else {
        return false;
    };
    let state_event = Event::default().event("state").data(data.to_string());
    let bar_event = Event::default().event("apply-bar").data(bar);
    tx.send(Ok(state_event)).await.is_ok() && tx.send(Ok(bar_event)).await.is_ok()
}

/// Resolves the identity again from the request's headers and peer.
pub(crate) async fn recheck(
    state: &AppState,
    headers: &HeaderMap,
    conn: &Option<ConnectInfo<SocketAddr>>,
) -> Option<Identity> {
    let mut req = axum::http::Request::new(());
    *req.headers_mut() = headers.clone();
    if let Some(c) = conn {
        req.extensions_mut().insert(*c);
    }
    let (mut parts, ()) = req.into_parts();
    Identity::from_request_parts(&mut parts, state).await.ok()
}

async fn stream(
    state: AppState,
    ident: Identity,
    headers: HeaderMap,
    conn: Option<ConnectInfo<SocketAddr>>,
    tx: mpsc::Sender<Result<Event, Infallible>>,
) {
    let start = Instant::now();
    let (end, mut next_check) = (start + MAX_AGE, start + RECHECK);
    let mut rev = state.engine().events().subscribe();
    rev.mark_unchanged();
    if tx.send(Ok(Event::default().retry(RETRY))).await.is_err() || !push(&state, &tx).await {
        return;
    }
    loop {
        tokio::select! {
            () = state.shutdown().cancelled() => break,
            () = tx.closed() => break,
            () = tokio::time::sleep_until(end) => break,
            () = tokio::time::sleep_until(next_check) => {
                next_check += RECHECK;
                if recheck(&state, &headers, &conn).await.as_ref() != Some(&ident) {
                    break;
                }
            }
            changed = rev.changed() => {
                if changed.is_err() || !push(&state, &tx).await {
                    break;
                }
            }
        }
    }
}
