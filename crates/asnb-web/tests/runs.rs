#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_store::policies::Block;
use asnb_store::runs::{self, Op, Phase, RunKind, RunStatus};
use axum::http::StatusCode;
use serde_json::json;

/// A finished run with a log, changes and a summary.
async fn finished(
    w: &common::Web,
    kind: RunKind,
    status: RunStatus,
    summary: serde_json::Value,
    log: &[&str],
    changes: &[(Op, Block, &str)],
) -> i64 {
    let log: Vec<String> = log.iter().map(|s| (*s).to_owned()).collect();
    let changes: Vec<(Op, Block, String)> = changes.iter().map(|(o, b, v)| (*o, *b, (*v).to_owned())).collect();
    w.f.db
        .write(move |tx| {
            let id = runs::create(tx, kind, "alice", common::T0 - 600.0)?;
            for l in &log {
                runs::append_log(tx, id, l)?;
            }
            runs::add_changes(tx, id, &changes)?;
            runs::finish(tx, id, status, &summary, common::T0 - 590.0)?;
            Ok(id)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn runs_pages() {
    let w = common::Web::new().await;
    let r = w.get("/runs").await;
    assert_eq!(r.status, StatusCode::OK);
    let html = r.text();
    assert!(html.contains("No runs yet."));
    // Without a CrowdSec connection Apply is disabled; Preview is not.
    assert!(html.contains("disabled title=\"CrowdSec is not connected\""));
    assert!(!html.contains("disabled title=\"A run is in progress\""));

    let plan = finished(
        &w,
        RunKind::Plan,
        RunStatus::Ok,
        json!({"ban": 5, "captcha": 2, "ban_added": 3, "ban_removed": 1, "captcha_added": 0, "captcha_removed": 0,
               "watch_hits": ["198.51.100.7"]}),
        &["12:00:00 Plan ban: +3 new", "12:00:01 <script>alert(1)</script>"],
        &[
            (Op::Add, Block::Ban, "1.0.0.0/24"),
            (Op::Add, Block::Ban, "2.0.0.0/24"),
            (Op::Remove, Block::Captcha, "9.9.9.0/24"),
        ],
    )
    .await;
    let blocked = finished(
        &w,
        RunKind::Apply,
        RunStatus::Blocked,
        json!({"ban": 900, "captcha": 10, "ban_added": 800, "ban_removed": 5, "captcha_added": 0,
               "captcha_removed": 0, "stopped": ["Block ranges would grow by 800"]}),
        &["12:00:00 STOPPED: Block ranges would grow by 800"],
        &[],
    )
    .await;
    let live =
        w.f.db
            .write(|tx| {
                let id = runs::create(tx, RunKind::Plan, "scheduler", common::T0 - 5.0)?;
                runs::set_phase(tx, id, Phase::Plan, None)?;
                runs::append_log(tx, id, "12:05:00 Collecting")?;
                Ok(id)
            })
            .await
            .unwrap();

    // The list: whole-row links, totals and changes, the running row.
    let list = w.get("/runs").await.text();
    for id in [plan, blocked, live] {
        assert!(list.contains(&format!("href=\"/runs/{id}\"")), "{id}");
    }
    assert!(list.contains("succeeded") && list.contains("stopped") && list.contains("running"));
    assert!(list.contains("<span class=\"plus\">+3</span>") && list.contains("<span class=\"minus\">-1</span>"));
    assert!(list.contains("disabled title=\"A run is in progress\""));
    assert!(list.contains("sse-connect=\"/runs/events?page=1\""));

    // Paging: 20 runs per page.
    for _ in 0..22 {
        finished(&w, RunKind::Plan, RunStatus::Ok, json!({}), &[], &[]).await;
    }
    let first = w.get("/runs").await.text();
    assert!(first.contains("Page 1 of 2") && first.contains("href=\"/runs?page=2\""));
    let second = w.get("/runs?page=2").await.text();
    assert!(second.contains("Page 2 of 2") && second.contains(&format!("href=\"/runs/{plan}\"")));
    assert!(w.get("/runs?page=99").await.text().contains("Page 2 of 2"));

    // A finished preview: changes, log escaped, watched IPs, apply this state; no live stream.
    let page = w.get(&format!("/runs/{plan}")).await.text();
    assert!(page.contains(&format!("Run #{plan} · Preview · succeeded")));
    assert!(page.contains("1.0.0.0/24") && page.contains("9.9.9.0/24"));
    assert!(page.contains("198.51.100.7") && page.contains("Watched IPs affected"));
    assert!(page.contains("Apply this state"));
    assert!(!page.contains("<script>alert(1)"), "log lines are escaped");
    assert!(page.contains("&lt;script&gt;") || page.contains("&#60;script&#62;"));
    assert!(!page.contains("sse-connect=\"/runs/"));
    assert!(!page.contains("Apply anyway"));

    // Search and download.
    let hits = w.get(&format!("/runs/{plan}/changes?q=2.0.0")).await.text();
    assert!(hits.contains("2.0.0.0/24") && !hits.contains("1.0.0.0/24"));
    assert!(
        w.get(&format!("/runs/{plan}/changes?q=captcha"))
            .await
            .text()
            .contains("9.9.9.0/24")
    );
    assert!(
        w.get(&format!("/runs/{plan}/changes?q=zzz"))
            .await
            .text()
            .contains("No change matches.")
    );
    let dl = w.get(&format!("/runs/{plan}/changes.txt")).await;
    assert_eq!(dl.status, StatusCode::OK);
    assert!(
        dl.headers["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(
        dl.text(),
        "+ block 1.0.0.0/24\n+ block 2.0.0.0/24\n- captcha 9.9.9.0/24\n"
    );

    // A stopped run that is the latest apply can be confirmed from its page and from the dialog.
    let page = w.get(&format!("/runs/{blocked}")).await.text();
    assert!(page.contains("Apply anyway") && page.contains("Block ranges would grow by 800"));
    let dlg = w.get(&format!("/runs/{blocked}/stopped")).await.text();
    assert!(dlg.contains(&format!("Run #{blocked} stopped")) && dlg.contains("Block ranges would grow by 800"));
    assert!(dlg.contains("Block 900 · Captcha 10 · +800 -5"));
    assert!(dlg.contains("Review changes") && dlg.contains("autofocus"));
    assert!(
        dlg.contains(&format!("&#34;confirm&#34;:&#34;{blocked}&#34;"))
            || dlg.contains(&format!("\"confirm\":\"{blocked}\""))
    );
    // After a newer apply the old one cannot be confirmed any more.
    finished(&w, RunKind::Apply, RunStatus::Ok, json!({}), &[], &[]).await;
    assert!(!w.get(&format!("/runs/{blocked}")).await.text().contains("Apply anyway"));
    assert!(
        w.get(&format!("/runs/{blocked}/stopped"))
            .await
            .text()
            .contains("can no longer be confirmed")
    );

    // A running run connects to its stream; a finished one streams once and closes.
    let page = w.get(&format!("/runs/{live}")).await.text();
    assert!(page.contains(&format!("sse-connect=\"/runs/{live}/events\"")) && page.contains("sse-close=\"done\""));
    assert!(page.contains("Comparing with CrowdSec"));
    assert!(
        !page.contains("Changes</h2>"),
        "changes appear when the run has finished"
    );
    let stream = w.get(&format!("/runs/{plan}/events")).await;
    assert_eq!(stream.status, StatusCode::OK);
    let text = stream.text();
    assert!(text.contains("event: run") && text.contains("event: done"));

    // Unknown runs.
    assert_eq!(w.get("/runs/9999").await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.get("/runs/abc").await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.get("/runs/9999/changes.txt").await.status, StatusCode::NOT_FOUND);

    // Starting runs.
    let dlg = w.get("/runs/dialog/apply").await.text();
    assert!(dlg.contains("Existing decisions stay active") && dlg.contains("autofocus"));
    assert!(
        w.get(&format!("/runs/dialog/apply?from_plan={plan}"))
            .await
            .text()
            .contains(&format!("preview #{plan}"))
    );
    let r = w.post("/runs", "kind=apply").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.headers["hx-trigger"].to_str().unwrap().contains("not set up"));
    assert_eq!(
        w.post("/runs", "kind=nope").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let no_token = w
        .send(
            "POST",
            "/runs",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("hx-request", "true"),
            ],
            "kind=plan".to_owned(),
        )
        .await;
    assert_eq!(no_token.status, StatusCode::FORBIDDEN);
    let r = w.post("/runs", "kind=plan").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let loc = r.headers["hx-location"].to_str().unwrap().to_owned();
    assert!(loc.contains("\"path\":\"/runs/"), "{loc}");
    w.f.state.engine().wait_idle().await;
    let newest = w.f.db.read(|c| Ok(runs::list(c, 1)?.remove(0))).await.unwrap();
    assert_eq!(newest.kind, RunKind::Plan);
    assert!(loc.contains(&format!("/runs/{}", newest.id)));
    assert_eq!(w.get(&format!("/runs/{}", newest.id)).await.status, StatusCode::OK);
}
