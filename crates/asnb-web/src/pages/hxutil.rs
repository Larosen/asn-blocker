//! Small helpers for handlers that answer htmx requests with fragments.

use askama::Template;
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde_json::{Value, json};

use crate::WebError;
use crate::util::toast_header;

pub(super) const HX_TRIGGER: HeaderName = HeaderName::from_static("hx-trigger");
pub(super) const HX_RETARGET: HeaderName = HeaderName::from_static("hx-retarget");
pub(super) const HX_RESWAP: HeaderName = HeaderName::from_static("hx-reswap");
pub(super) const HX_LOCATION: HeaderName = HeaderName::from_static("hx-location");

pub(super) fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

/// True for a request that wants a fragment: htmx, but not a boosted navigation.
pub(super) fn wants_fragment(headers: &HeaderMap) -> bool {
    let on = |name: &str| headers.get(name).is_some_and(|v| v == "true");
    on("hx-request") && !on("hx-boosted")
}

/// A refusal the page shows as an error toast.
pub(super) fn refuse(status: StatusCode, text: &str) -> Response {
    (
        status,
        [(HX_TRIGGER, toast_header(&json!({"text": text, "kind": "error"})))],
        text.to_owned(),
    )
        .into_response()
}

/// `html` with a toast in `HX-Trigger`.
pub(super) fn with_toast(html: String, toast: &Value) -> Response {
    let mut r = Html(html).into_response();
    r.headers_mut().insert(HX_TRIGGER, toast_header(toast));
    r
}

/// The text of `n` things: `1 network`, `2 networks`.
pub(super) fn count_of(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The button of a dialog that sends a request.
pub(super) struct DialogPost {
    pub url: String,
    /// JSON object text for `hx-vals`.
    pub vals: String,
    pub label: String,
    pub danger: bool,
    pub target: String,
    pub swap: &'static str,
    /// CSS selector for `hx-include`, or empty.
    pub include: String,
}

/// A confirmation: plain text, an optional list, Cancel (focused) and the one action.
#[derive(Template)]
#[template(path = "dialog.html")]
pub(super) struct Dialog {
    pub title: String,
    pub lines: Vec<String>,
    pub list: Vec<String>,
    pub link: Option<(String, String)>,
    pub post: Option<DialogPost>,
}

/// The dialog as a response for the `#dialog` slot, whatever the request's own target is.
pub(super) fn dialog_response(d: &Dialog) -> Result<Response, WebError> {
    let mut r = Html(render(d)?).into_response();
    r.headers_mut()
        .insert(HX_RETARGET, axum::http::HeaderValue::from_static("#dialog"));
    r.headers_mut()
        .insert(HX_RESWAP, axum::http::HeaderValue::from_static("innerHTML"));
    Ok(r)
}

/// Appended to a fragment: empties the dialog slot (out-of-band swap).
pub(super) const CLOSE_DIALOG: &str = "<div id=\"dialog\" hx-swap-oob=\"true\"></div>";
