//! `GET /__demo/state`: what the demo UI tests assert on. Registered only with `WebConfig.demo`.

use asnb_store::policies::{exemptions, protection, rules, vpn};
use asnb_store::settings::{self, keys};
use asnb_store::{asn_names, audit, runs, watch};
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::auth::Identity;
use crate::{AppState, WebError};

pub fn routes() -> Router<AppState> {
    Router::new().route("/__demo/state", get(state))
}

async fn state(State(state): State<AppState>, _ident: Identity) -> Result<Json<Value>, WebError> {
    let now = state.engine().env().now();
    let running = state.engine().is_running();
    let doc = state
        .db()
        .read(move |c| {
            let last = runs::list(c, 1)?.into_iter().next().map(|r| {
                json!({
                    "id": r.id,
                    "kind": r.kind.as_str(),
                    "status": format!("{:?}", r.status).to_lowercase(),
                    "triggered_by": r.triggered_by,
                    "summary": r.summary,
                })
            });
            let actions: Vec<String> = audit::list(c, 20, None)?.into_iter().map(|a| a.action).collect();
            Ok(json!({
                "rev": settings::get(c, &keys::CONFIG_REV)?,
                "applied_rev": settings::get(c, &keys::APPLIED_REV)?,
                "running": running,
                "last_run": last,
                "counts": {
                    "rules": rules::count(c, now)?,
                    "exemptions": exemptions::count(c)?,
                    "vpn": vpn::count(c)?,
                    "protected": protection::list(c)?.len(),
                    "watched": watch::count(c)?,
                    "asn_names": asn_names::count(c)?,
                    "runs": runs::list(c, usize::MAX)?.len(),
                    "audit": audit::list(c, u32::MAX, None)?.len(),
                },
                "audit": actions,
            }))
        })
        .await?;
    Ok(Json(doc))
}
