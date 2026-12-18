//! Watched IPs: addresses that are checked after every run.

use std::net::IpAddr;

use askama::Template;
use asnb_net::{clean, unmap};
use asnb_store::audit;
use asnb_store::watch::{self, WatchStatus};
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;
use serde_json::json;

use super::ui::{bad, done, refuse, render, undo};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::shell::{NavItem, render_page};
use crate::{AppState, WebError};

const TARGET: &str = "#watched";
const NOTE_MAX: usize = 300;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/watched", get(page).post(add))
        .route("/watched/delete", post(remove))
}

struct Row {
    ip: String,
    note: String,
    class: &'static str,
    label: &'static str,
}

#[derive(Template)]
#[template(path = "watched_rows.html")]
struct Rows {
    rows: Vec<Row>,
}

#[derive(Template)]
#[template(path = "watched.html")]
struct Watched {
    rows: String,
}

async fn fragment(state: &AppState) -> Result<String, WebError> {
    let list = state.db().read(watch::list).await?;
    let rows = list
        .iter()
        .map(|w| {
            let (class, label) = match w.last_status {
                None => ("", "not checked yet"),
                Some(WatchStatus::Ban) => ("block", "Block"),
                Some(WatchStatus::Captcha) => ("captcha", "Captcha"),
                Some(WatchStatus::Clear) => ("ok", "clear"),
            };
            Row {
                ip: clean(&w.ip, 64),
                note: clean(&w.note, NOTE_MAX),
                class,
                label,
            }
        })
        .collect();
    render(&Rows { rows })
}

async fn page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let body = render(&Watched {
        rows: fragment(&state).await?,
    })?;
    render_page(&state, &ident, "Watched IPs", NavItem::Watched, body).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    ip: String,
    note: Option<String>,
}

fn parse_ip(s: &str) -> Result<IpAddr, WebError> {
    s.trim()
        .parse::<IpAddr>()
        .map(unmap)
        .map_err(|_| bad(format!("Not a valid IP address: {}", clean(s, 64))))
}

/// Adds an address, or changes the note of a watched one.
async fn add(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let ip = parse_ip(&f.ip)?;
    let note = clean(f.note.as_deref().unwrap_or(""), NOTE_MAX);
    let (now, user, text) = (state.engine().env().now(), ident.user.clone(), ip.to_string());
    let old = state
        .db()
        .write(move |tx| {
            let old = watch::list(tx)?
                .into_iter()
                .find(|w| w.ip.parse::<IpAddr>().is_ok_and(|p| unmap(p) == ip))
                .map(|w| w.note);
            watch::add(tx, &[(ip, note)])?;
            audit::record(tx, now, &user, "watch.add", Some(&json!({"ip": text})))?;
            Ok(old)
        })
        .await?;
    let toast = match (old, f.note.is_some()) {
        (Some(old), true) => json!({
            "text": "Note saved",
            "undo": undo("/watched", TARGET, json!({"ip": ip.to_string(), "note": old})),
        }),
        (Some(_), false) => json!({"text": format!("{ip} is already watched")}),
        (None, _) => json!({
            "text": format!("{ip} is watched"),
            "undo": undo("/watched/delete", TARGET, json!({"ip": ip.to_string()})),
        }),
    };
    Ok(done(fragment(&state).await?, &toast))
}

async fn remove(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let ip = parse_ip(&f.ip)?;
    let (now, user, text) = (state.engine().env().now(), ident.user.clone(), ip.to_string());
    let old = state
        .db()
        .write(move |tx| {
            let old = watch::list(tx)?
                .into_iter()
                .find(|w| w.ip.parse::<IpAddr>().is_ok_and(|p| unmap(p) == ip))
                .map(|w| w.note);
            if watch::delete(tx, ip)? == 0 {
                return Ok(None);
            }
            audit::record(tx, now, &user, "watch.delete", Some(&json!({"ip": text})))?;
            Ok(old)
        })
        .await?;
    let Some(note) = old else {
        return Ok(refuse(
            StatusCode::CONFLICT,
            "That address is no longer watched. Reload the page.",
        ));
    };
    let toast = json!({
        "text": format!("{ip} is no longer watched"),
        "undo": undo("/watched", TARGET, json!({"ip": ip.to_string(), "note": note})),
    });
    Ok(done(fragment(&state).await?, &toast))
}
