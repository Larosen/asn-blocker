#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asnb_engine::events::RunState;
use asnb_store::runs::{self, Phase, RunKind, RunStatus};
use asnb_store::settings::{self, CrowdsecMode, keys};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

/// Opens `/events` and returns the text of the `apply-bar` event that follows the first state event.
async fn bar(w: &common::Web) -> String {
    let app = asnb_web::router(w.f.state.clone());
    let mut req = Request::builder()
        .uri("/events")
        .header("remote-user", "alice")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "10.0.0.1:4000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut text = String::new();
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < end {
        let Ok(Some(Ok(f))) = tokio::time::timeout(Duration::from_secs(5), body.frame()).await else {
            break;
        };
        if let Some(d) = f.data_ref() {
            text.push_str(&String::from_utf8_lossy(d));
        }
        if text.contains("event: apply-bar") && text.trim_end().ends_with("</div>") {
            break;
        }
    }
    text
}

async fn pend(w: &common::Web) {
    w.f.db.write(|tx| settings::bump_rev(tx).map(|_| ())).await.unwrap();
}

#[tokio::test]
async fn apply_bar_actions() {
    let w = common::Web::new().await;

    // Nothing pending: no buttons.
    let text = bar(&w).await;
    assert!(text.contains("data-pending=\"false\"") && text.contains("Everything is applied."));
    assert!(!text.contains("Preview"));

    // Pending, no CrowdSec: Preview works, Apply is disabled and says why. The chips are computed or on their way.
    pend(&w).await;
    let text = bar(&w).await;
    assert!(text.contains("data-pending=\"true\"") && text.contains("Rules changed. Not active in CrowdSec yet."));
    assert!(text.contains("hx-post=\"/runs\"") && text.contains("Preview"));
    assert!(
        text.contains("hx-get=\"/runs/dialog/apply\"") && text.contains("disabled title=\"CrowdSec is not connected\"")
    );
    assert!(
        text.contains("Computing preview")
            || text.contains("No range changes")
            || text.contains("Block +")
            || text.contains("Preview unavailable"),
        "{text}"
    );
    // The placeholder loads the chips; the fragment answers with the numbers or the reason.
    let chips = w.get("/runs/preview").await;
    assert_eq!(chips.status, StatusCode::OK);
    let chips = chips.text();
    assert!(
        chips.contains("id=\"chips\"")
            && (chips.contains("No range changes")
                || chips.contains("Block +")
                || chips.contains("Preview unavailable"))
    );

    // With CrowdSec connected Apply is enabled.
    w.f.db
        .write(|tx| settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi)).map(|_| ()))
        .await
        .unwrap();
    let text = bar(&w).await;
    assert!(text.contains("hx-get=\"/runs/dialog/apply\"") && !text.contains("disabled title=\"CrowdSec"));

    // The last apply was stopped: Apply anyway replaces Apply and opens the stopped-run dialog.
    let id =
        w.f.db
            .write(|tx| {
                let id = runs::create(tx, RunKind::Apply, "alice", common::T0 - 60.0)?;
                runs::finish(
                    tx,
                    id,
                    RunStatus::Blocked,
                    &json!({"stopped": ["too many"]}),
                    common::T0 - 50.0,
                )?;
                Ok(id)
            })
            .await
            .unwrap();
    let text = bar(&w).await;
    assert!(text.contains(&format!("hx-get=\"/runs/{id}/stopped\"")) && text.contains("Apply anyway"));
    assert!(!text.contains("hx-get=\"/runs/dialog/apply\""));

    // Running: the phase text, the four segments and a link to the run; no buttons.
    w.f.state.engine().events().run_state(Some(RunState {
        id: 7,
        kind: RunKind::Apply,
        phase: Phase::Push,
        progress: Some(0.4),
    }));
    let text = bar(&w).await;
    assert!(
        text.contains("data-running=\"true\"") && text.contains("Writing to CrowdSec · 40 %"),
        "{text}"
    );
    assert!(text.contains("href=\"/runs/7\""));
    assert_eq!(text.matches("<i class=").count(), 4);
    assert!(!text.contains("hx-post=\"/runs\""));
}
