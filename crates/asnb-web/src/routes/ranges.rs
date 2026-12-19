//! The applied ranges as plain text, one network per line.

use asnb_store::runs;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;

use crate::auth::Identity;
use crate::{AppState, WebError};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ranges/{file}", get(ranges))
        .route("/api/ranges/{file}", get(moved))
}

async fn ranges(
    State(state): State<AppState>,
    _ident: Identity,
    Path(file): Path<String>,
) -> Result<Response, WebError> {
    let kind = file.strip_suffix(".txt").unwrap_or("");
    if kind != "ban" && kind != "captcha" {
        return Err(WebError::status(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The range type must be ban or captcha",
        ));
    }
    let applied = state.db().read(runs::applied).await?;
    let mut list = if kind == "ban" { applied.ban } else { applied.captcha };
    list.sort();
    let body: String = list.iter().map(|c| format!("{c}\n")).collect();
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response())
}

async fn moved(Path(file): Path<String>) -> Response {
    if file.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
        Redirect::permanent(&format!("/ranges/{file}")).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}
