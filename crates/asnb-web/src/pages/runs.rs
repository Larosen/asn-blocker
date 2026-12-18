//! Runs: the list, a run with its live log and changes, starting a preview or an apply, and the apply bar.

use std::convert::Infallible;
use std::time::Duration;

use askama::Template;
use asnb_engine::engine::StartError;
use asnb_engine::events::RunState;
use asnb_engine::preview::Preview;
use asnb_net::clean;
use asnb_store::policies::Block;
use asnb_store::runs::{self, Op, Phase, Run, RunDetail, RunKind, RunStatus};
use asnb_store::settings::{self, keys};
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::hxutil::{Dialog, DialogPost, HX_LOCATION, refuse, render, wants_fragment};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::routes::events::{RECHECK, recheck};
use crate::shell::{NavItem, render_page};
use crate::util::{span_text, utc_text};
use crate::{AppState, WebError};

/// Runs per page of the list.
const PAGE_SIZE: usize = 20;
/// Changes shown per run.
const SHOWN: usize = 200;
/// A live run page is pushed at most this often.
const THROTTLE: Duration = Duration::from_millis(700);
/// A stream ends after this long; the browser reconnects and is checked again.
const MAX_AGE: Duration = Duration::from_secs(600);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// How long the apply bar waits for a preview before it shows "Computing preview".
const PREVIEW_WAIT: Duration = Duration::from_millis(50);

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/runs", get(list).post(start))
        .route("/runs/events", get(list_events))
        .route("/runs/preview", get(chips))
        .route("/runs/dialog/apply", get(apply_dialog))
        .route("/runs/{id}", get(detail))
        .route("/runs/{id}/events", get(detail_events))
        .route("/runs/{id}/changes", get(changes))
        .route("/runs/{id}/changes.txt", get(changes_download))
        .route("/runs/{id}/stopped", get(stopped_dialog))
}

// --- Views ---------------------------------------------------------------------------------------------------------

fn kind_label(k: RunKind) -> &'static str {
    match k {
        RunKind::Plan => "Preview",
        RunKind::Apply => "Apply",
    }
}

fn status_label(s: RunStatus) -> &'static str {
    match s {
        RunStatus::Running => "running",
        RunStatus::Ok => "succeeded",
        RunStatus::Failed => "failed",
        RunStatus::Blocked => "stopped",
    }
}

fn status_class(s: RunStatus) -> &'static str {
    match s {
        RunStatus::Running => "run",
        RunStatus::Ok => "ok",
        RunStatus::Failed => "block",
        RunStatus::Blocked => "captcha",
    }
}

fn number(v: &Option<Value>, key: &str) -> Option<u64> {
    v.as_ref().and_then(|s| s.get(key)).and_then(Value::as_u64)
}

fn texts(v: &Option<Value>, key: &str) -> Vec<String> {
    v.as_ref()
        .and_then(|s| s.get(key))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(|s| clean(s, 300)).collect())
        .unwrap_or_default()
}

/// Added and removed ranges of a run, if its summary has them.
fn delta(v: &Option<Value>) -> Option<(u64, u64)> {
    let sum = |a: &str, b: &str| Some(number(v, a)? + number(v, b)?);
    Some((
        sum("ban_added", "captcha_added")?,
        sum("ban_removed", "captcha_removed")?,
    ))
}

struct RunRow {
    id: i64,
    kind: &'static str,
    status: &'static str,
    status_class: &'static str,
    started: String,
    started_abs: String,
    by: String,
    ban: String,
    captcha: String,
    added: Option<u64>,
    removed: Option<u64>,
}

fn row_of(r: &Run, now: f64) -> RunRow {
    let total = |k: &str| number(&r.summary, k).map_or_else(|| "-".to_owned(), |n| n.to_string());
    let d = delta(&r.summary);
    RunRow {
        id: r.id,
        kind: kind_label(r.kind),
        status: status_label(r.status),
        status_class: status_class(r.status),
        started: format!("{} ago", span_text(now - r.started_at)),
        started_abs: utc_text(r.started_at),
        by: clean(&r.triggered_by, 64),
        ban: total("ban"),
        captcha: total("captcha"),
        added: d.map(|d| d.0),
        removed: d.map(|d| d.1),
    }
}

#[derive(Template)]
#[template(path = "runs_list.html")]
struct RunList {
    rows: Vec<RunRow>,
    page: usize,
    pages: usize,
    running: bool,
    crowdsec: bool,
    live_url: String,
}

#[derive(Template)]
#[template(path = "runs.html")]
struct RunsPage {
    list: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PageQ {
    page: usize,
}

async fn list_html(state: &AppState, page: usize) -> Result<String, WebError> {
    let now = state.engine().env().now();
    let (all, crowdsec) = state
        .db()
        .read(|c| {
            Ok((
                runs::list(c, runs::KEEP)?,
                settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
            ))
        })
        .await?;
    let pages = all.len().div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let rows = all
        .iter()
        .skip((page - 1) * PAGE_SIZE)
        .take(PAGE_SIZE)
        .map(|r| row_of(r, now))
        .collect();
    render(&RunList {
        rows,
        page,
        pages,
        running: state.engine().events().current_run().is_some() || all.iter().any(|r| r.status == RunStatus::Running),
        crowdsec,
        live_url: format!("/runs/events?page={page}"),
    })
}

async fn list(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Query(q): Query<PageQ>,
) -> Result<Response, WebError> {
    let list = list_html(&state, q.page).await?;
    if wants_fragment(&headers) {
        return Ok(Html(list).into_response());
    }
    let body = render(&RunsPage { list })?;
    render_page(&state, &ident, "Runs", NavItem::Runs, body).await
}

/// Pushes the list whenever something changed, at most every [`THROTTLE`].
async fn list_events(State(state): State<AppState>, ident: Identity, parts: Parts, Query(q): Query<PageQ>) -> Response {
    let (tx, rx) = mpsc::channel(4);
    let conn = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .cloned();
    tokio::spawn(async move {
        let mut rev = state.engine().events().subscribe();
        let end = Instant::now() + MAX_AGE;
        let mut next_check = Instant::now() + RECHECK;
        loop {
            tokio::select! {
                () = state.shutdown().cancelled() => break,
                () = tokio::time::sleep_until(next_check) => {
                    next_check += RECHECK;
                    if recheck(&state, &parts.headers, &conn).await.as_ref() != Some(&ident) {
                        break;
                    }
                }
                () = tx.closed() => break,
                () = tokio::time::sleep_until(end) => break,
                changed = rev.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let Ok(html) = list_html(&state, q.page).await else { break };
                    if tx.send(Ok(Event::default().event("list").data(html))).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(THROTTLE).await;
                }
            }
        }
    });
    sse_response(rx)
}

type Frames = mpsc::Receiver<Result<Event, Infallible>>;

fn sse_response(rx: Frames) -> Response {
    struct Rx(Frames);
    impl futures_core::Stream for Rx {
        type Item = Result<Event, Infallible>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
    let sse = Sse::new(Rx(rx)).keep_alive(KeepAlive::new().interval(KEEP_ALIVE).text("keep-alive"));
    let mut r = sse.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    r
}

// --- One run -------------------------------------------------------------------------------------------------------

struct ChangeRow {
    add: bool,
    ban: bool,
    value: String,
}

#[derive(Template)]
#[template(path = "run_changes_list.html")]
struct ChangeList {
    rows: Vec<ChangeRow>,
    note: String,
}

#[derive(Template)]
#[template(path = "run_changes.html")]
struct ChangeSection {
    id: i64,
    list: String,
}

#[derive(Template)]
#[template(path = "run_detail.html")]
struct Detail {
    id: i64,
    title: String,
    live: bool,
    phase: String,
    segs: Vec<&'static str>,
    by: String,
    started: String,
    took: String,
    stopped: Vec<String>,
    would_stop: Vec<String>,
    watch_hits: Vec<String>,
    apply_anyway: bool,
    apply_state: bool,
    log: String,
    changes: String,
}

#[derive(Template)]
#[template(path = "run.html")]
struct RunPage {
    detail: String,
}

fn phase_text(p: Option<Phase>, progress: Option<f64>) -> String {
    match p {
        None => "Starting".to_owned(),
        Some(Phase::Sources) => "Collecting data".to_owned(),
        Some(Phase::Plan) => "Comparing with CrowdSec".to_owned(),
        Some(Phase::Push) => match progress {
            Some(p) => format!("Writing to CrowdSec · {} %", (p * 100.0).round().clamp(0.0, 100.0)),
            None => "Writing to CrowdSec".to_owned(),
        },
        Some(Phase::Verify) => "Checking".to_owned(),
    }
}

/// One class per phase: `done`, `cur` or empty.
fn segments(p: Option<Phase>) -> Vec<&'static str> {
    const ORDER: [Phase; 4] = [Phase::Sources, Phase::Plan, Phase::Push, Phase::Verify];
    let at = p.and_then(|p| ORDER.iter().position(|o| *o == p));
    (0..ORDER.len())
        .map(|i| match at {
            Some(a) if i < a => "done",
            Some(a) if i == a => "cur",
            _ => "",
        })
        .collect()
}

fn change_rows(d: &RunDetail, q: &str) -> (Vec<ChangeRow>, usize) {
    let q = q.trim().to_lowercase();
    let hits: Vec<ChangeRow> = d
        .changes
        .iter()
        .filter(|(_, b, v)| {
            q.is_empty()
                || v.to_lowercase().contains(&q)
                || (q == "block" && *b == Block::Ban)
                || (q == "captcha" && *b == Block::Captcha)
        })
        .map(|(op, b, v)| ChangeRow {
            add: *op == Op::Add,
            ban: *b == Block::Ban,
            value: clean(v, 64),
        })
        .collect();
    let n = hits.len();
    (hits.into_iter().take(SHOWN).collect(), n)
}

fn changes_list(d: &RunDetail, q: &str) -> Result<String, WebError> {
    let (rows, matched) = change_rows(d, q);
    let stored = d.changes.len();
    // The store keeps 500 per run; a run with that many may have had more.
    let capped = stored >= 500;
    let note = if stored == 0 {
        "No range changes.".to_owned()
    } else if matched == 0 {
        "No change matches.".to_owned()
    } else if matched > SHOWN {
        format!(
            "First {SHOWN} of {matched}{} changes.",
            if capped && q.trim().is_empty() { " or more" } else { "" }
        )
    } else if capped && q.trim().is_empty() {
        format!("{matched} changes shown. Only the first 500 are stored.")
    } else {
        String::new()
    };
    render(&ChangeList { rows, note })
}

async fn load(state: &AppState, id: i64) -> Result<(RunDetail, Option<i64>), WebError> {
    let found = state
        .db()
        .read(move |c| Ok((runs::get(c, id)?, runs::last_apply(c, false)?.map(|r| (r.id, r.status)))))
        .await?;
    let (Some(d), last) = found else {
        return Err(WebError::status(StatusCode::NOT_FOUND, "No such run"));
    };
    let blocked_latest = last
        .filter(|(lid, s)| *lid == id && *s == RunStatus::Blocked)
        .map(|(lid, _)| lid);
    Ok((d, blocked_latest))
}

async fn detail_html(state: &AppState, id: i64) -> Result<(String, bool), WebError> {
    let (d, blocked_latest) = load(state, id).await?;
    let now = state.engine().env().now();
    let r = &d.run;
    let live = r.status == RunStatus::Running;
    let took = r
        .finished_at
        .map_or_else(String::new, |f| format!(" · took {}", span_text(f - r.started_at)));
    let changes = if live {
        String::new()
    } else {
        render(&ChangeSection {
            id,
            list: changes_list(&d, "")?,
        })?
    };
    let html = render(&Detail {
        id,
        title: format!("Run #{id} · {} · {}", kind_label(r.kind), status_label(r.status)),
        live,
        phase: if live {
            phase_text(r.phase, r.progress)
        } else {
            String::new()
        },
        segs: segments(if live { r.phase } else { None }),
        by: clean(&r.triggered_by, 64),
        started: format!("{} ago", span_text(now - r.started_at)),
        took,
        stopped: texts(&r.summary, "stopped"),
        would_stop: texts(&r.summary, "would_stop"),
        watch_hits: texts(&r.summary, "watch_hits"),
        apply_anyway: blocked_latest.is_some() && r.kind == RunKind::Apply,
        apply_state: r.kind == RunKind::Plan && r.status == RunStatus::Ok,
        log: d.log.iter().map(|l| clean(l, 700)).collect::<Vec<_>>().join("\n"),
        changes,
    })?;
    Ok((html, live))
}

fn run_id(raw: &str) -> Result<i64, WebError> {
    raw.parse()
        .map_err(|_| WebError::status(StatusCode::NOT_FOUND, "No such run"))
}

async fn detail(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<Response, WebError> {
    let id = run_id(&raw)?;
    let (html, _) = detail_html(&state, id).await?;
    if wants_fragment(&headers) {
        return Ok(Html(html).into_response());
    }
    let body = render(&RunPage { detail: html })?;
    render_page(&state, &ident, &format!("Run #{id}"), NavItem::Runs, body).await
}

/// The run page while the run is running: pushed at most every [`THROTTLE`], and once more when it has ended.
async fn detail_events(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Path(raw): Path<String>,
) -> Result<Response, WebError> {
    let id = run_id(&raw)?;
    detail_html(&state, id).await?;
    let (tx, rx) = mpsc::channel(4);
    let conn = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .cloned();
    tokio::spawn(async move {
        let mut rev = state.engine().events().subscribe();
        let end = Instant::now() + MAX_AGE;
        let mut next_check = Instant::now() + RECHECK;
        loop {
            let Ok((html, live)) = detail_html(&state, id).await else {
                break;
            };
            if tx.send(Ok(Event::default().event("run").data(html))).await.is_err() {
                break;
            }
            if !live {
                let _ = tx.send(Ok(Event::default().event("done").data("done"))).await;
                break;
            }
            tokio::select! {
                () = state.shutdown().cancelled() => break,
                () = tx.closed() => break,
                () = tokio::time::sleep_until(end) => break,
                () = tokio::time::sleep_until(next_check) => {
                    next_check += RECHECK;
                    if recheck(&state, &parts.headers, &conn).await.as_ref() != Some(&ident) {
                        break;
                    }
                }
                changed = rev.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    tokio::time::sleep(THROTTLE).await;
                }
            }
        }
    });
    Ok(sse_response(rx))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ChangesQ {
    q: String,
}

async fn changes(
    State(state): State<AppState>,
    _ident: Identity,
    Path(raw): Path<String>,
    Query(q): Query<ChangesQ>,
) -> Result<Response, WebError> {
    let (d, _) = load(&state, run_id(&raw)?).await?;
    Ok(Html(changes_list(&d, &q.q)?).into_response())
}

async fn changes_download(
    State(state): State<AppState>,
    _ident: Identity,
    Path(raw): Path<String>,
) -> Result<Response, WebError> {
    let id = run_id(&raw)?;
    let (d, _) = load(&state, id).await?;
    let mut text = String::new();
    for (op, b, v) in &d.changes {
        text.push_str(match op {
            Op::Add => "+ ",
            Op::Remove => "- ",
        });
        text.push_str(match b {
            Block::Ban => "block ",
            Block::Captcha => "captcha ",
        });
        text.push_str(&clean(v, 64));
        text.push('\n');
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"run-{id}-changes.txt\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        text,
    )
        .into_response())
}

// --- Starting runs and dialogs ------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default)]
struct StartForm {
    kind: String,
    confirm: Option<i64>,
    from_plan: Option<i64>,
}

fn start_error(e: StartError) -> Result<Response, WebError> {
    match e {
        StartError::Store(s) => Err(WebError::Store(s)),
        other => Ok(refuse(StatusCode::CONFLICT, &other.to_string())),
    }
}

async fn start(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<StartForm>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let kind = match f.kind.as_str() {
        "plan" => RunKind::Plan,
        "apply" => RunKind::Apply,
        _ => {
            return Err(WebError::status(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The kind must be plan or apply",
            ));
        }
    };
    match state
        .engine()
        .start_run(kind, &ident.user, f.confirm, f.from_plan)
        .await
    {
        Ok(id) => {
            let mut r = StatusCode::NO_CONTENT.into_response();
            let to =
                json!({"path": format!("/runs/{id}"), "target": "body", "headers": {"HX-Boosted": "true"}}).to_string();
            r.headers_mut().insert(
                HX_LOCATION,
                HeaderValue::from_str(&to).map_err(|e| WebError::Internal(format!("header: {e}")))?,
            );
            Ok(r)
        }
        Err(e) => start_error(e),
    }
}

fn counts_text(p: &Preview) -> String {
    format!(
        "Block +{} -{}, Captcha +{} -{}.",
        p.ban.add, p.ban.remove, p.captcha.add, p.captcha.remove
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PlanQ {
    from_plan: Option<i64>,
}

async fn apply_dialog(
    State(state): State<AppState>,
    _ident: Identity,
    Query(q): Query<PlanQ>,
) -> Result<Response, WebError> {
    let mut lines = vec![
        "Ranges are recomputed and synced with CrowdSec. Existing decisions stay active until it finishes.".to_owned(),
    ];
    if q.from_plan.is_none()
        && let Ok(p) = state.engine().preview().await
    {
        lines.push(format!("Expected change: {}", counts_text(&p)));
    }
    let mut vals = json!({"kind": "apply"});
    if let Some(id) = q.from_plan {
        vals["from_plan"] = json!(id.to_string());
        lines.push(format!("This applies the ranges of preview #{id} as they are."));
    }
    let d = Dialog {
        title: "Apply rules".to_owned(),
        lines,
        list: Vec::new(),
        link: None,
        post: Some(DialogPost {
            url: "/runs".to_owned(),
            vals: vals.to_string(),
            label: "Apply".to_owned(),
            danger: false,
            target: "body".to_owned(),
            swap: "none",
            include: String::new(),
        }),
    };
    Ok(Html(render(&d)?).into_response())
}

async fn stopped_dialog(
    State(state): State<AppState>,
    _ident: Identity,
    Path(raw): Path<String>,
) -> Result<Response, WebError> {
    let id = run_id(&raw)?;
    let (d, blocked_latest) = load(&state, id).await?;
    let r = &d.run;
    let mut lines = vec!["CrowdSec is unchanged. The run would change much more than usual:".to_owned()];
    let totals = format!(
        "Block {} · Captcha {}{}",
        number(&r.summary, "ban").unwrap_or(0),
        number(&r.summary, "captcha").unwrap_or(0),
        delta(&r.summary).map_or_else(String::new, |(a, rm)| format!(" · +{a} -{rm}")),
    );
    let post = blocked_latest.map(|_| DialogPost {
        url: "/runs".to_owned(),
        vals: json!({"kind": "apply", "confirm": id.to_string()}).to_string(),
        label: "Apply anyway".to_owned(),
        danger: true,
        target: "body".to_owned(),
        swap: "none",
        include: String::new(),
    });
    let reasons = texts(&r.summary, "stopped");
    lines.push(totals);
    if post.is_none() {
        lines.push("A newer run exists, so this one can no longer be confirmed.".to_owned());
    } else {
        lines.push("Review the changes first if you are not sure.".to_owned());
    }
    let dlg = Dialog {
        title: format!("Run #{id} stopped by the safety check"),
        lines,
        list: reasons,
        link: Some((format!("/runs/{id}"), "Review changes".to_owned())),
        post,
    };
    Ok(Html(render(&dlg)?).into_response())
}

// --- The apply bar ------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "apply_chips.html")]
struct Chips {
    /// `ready`, `error` or `wait`.
    state: &'static str,
    ban_add: usize,
    ban_remove: usize,
    captcha_add: usize,
    captcha_remove: usize,
    would_stop: String,
    error: String,
}

fn chips_of(p: Result<Preview, String>) -> Result<String, WebError> {
    let mut c = Chips {
        state: "wait",
        ban_add: 0,
        ban_remove: 0,
        captcha_add: 0,
        captcha_remove: 0,
        would_stop: String::new(),
        error: String::new(),
    };
    match p {
        Ok(p) => {
            c.state = "ready";
            (c.ban_add, c.ban_remove) = (p.ban.add, p.ban.remove);
            (c.captcha_add, c.captcha_remove) = (p.captcha.add, p.captcha.remove);
            c.would_stop = clean(&p.would_stop.join("; "), 300);
        }
        Err(e) => {
            c.state = "error";
            c.error = clean(&e, 200);
        }
    }
    render(&c)
}

/// The chips fragment: waits for the preview.
async fn chips(State(state): State<AppState>, _ident: Identity) -> Result<Response, WebError> {
    let p = state.engine().preview().await.map_err(|e| e.to_string());
    Ok(Html(chips_of(p)?).into_response())
}

#[derive(Template)]
#[template(path = "apply_bar.html")]
struct ApplyBar {
    pending: bool,
    running: bool,
    crowdsec: bool,
    run_id: i64,
    phase: String,
    segs: Vec<&'static str>,
    stopped: Option<i64>,
    chips: String,
}

/// The apply bar for the live stream and the layout. A preview that is not ready within a moment shows as a
/// placeholder that loads it.
pub(crate) async fn apply_bar(state: &AppState, pending: bool, run: Option<&RunState>) -> Result<String, WebError> {
    let (crowdsec, last) = state
        .db()
        .read(|c| {
            Ok((
                settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
                runs::last_apply(c, false)?,
            ))
        })
        .await?;
    let stopped = last.filter(|r| r.status == RunStatus::Blocked).map(|r| r.id);
    let chips = if pending && run.is_none() {
        // The preview runs in its own task: giving up the wait must not cancel it.
        let engine = state.engine().clone();
        let job = tokio::spawn(async move { engine.preview().await.map_err(|e| e.to_string()) });
        match tokio::time::timeout(PREVIEW_WAIT, job).await {
            Ok(Ok(p)) => chips_of(p)?,
            Ok(Err(_)) => chips_of(Err("the preview stopped".to_owned()))?,
            Err(_) => render(&Chips {
                state: "wait",
                ban_add: 0,
                ban_remove: 0,
                captcha_add: 0,
                captcha_remove: 0,
                would_stop: String::new(),
                error: String::new(),
            })?,
        }
    } else {
        String::new()
    };
    render(&ApplyBar {
        pending,
        running: run.is_some(),
        crowdsec,
        run_id: run.map_or(0, |r| r.id),
        phase: run.map_or_else(String::new, |r| phase_text(Some(r.phase), r.progress)),
        segs: segments(run.map(|r| r.phase)),
        stopped,
        chips,
    })
}
