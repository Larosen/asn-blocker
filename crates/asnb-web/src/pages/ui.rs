//! Helpers of the write handlers of Allow & protect, VPN providers and Watched IPs.

use askama::Template;
use axum::http::{HeaderName, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde_json::{Value, json};

use crate::WebError;
use crate::util::toast_header;

pub(super) const HX_TRIGGER: HeaderName = HeaderName::from_static("hx-trigger");

pub(super) fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

pub(super) fn bad(text: impl Into<String>) -> WebError {
    WebError::status(StatusCode::UNPROCESSABLE_ENTITY, text)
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

/// The fragment, with the toast in `HX-Trigger`.
pub(super) fn done(html: String, toast: &Value) -> Response {
    let mut r = Html(html).into_response();
    r.headers_mut().insert(HX_TRIGGER, toast_header(toast));
    r
}

/// An Undo that posts `values` to `url` and swaps the result into `target`.
pub(super) fn undo(url: &str, target: &str, values: Value) -> Value {
    json!({"url": url, "target": target, "values": values})
}

/// `1 country`, `2 countries`.
pub(super) fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
