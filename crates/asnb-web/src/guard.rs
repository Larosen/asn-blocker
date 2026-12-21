//! The one middleware around every route: request limits (H-2) and the headers of every response.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::AppState;
use crate::error::{ErrorMessage, WebError, render_page};

pub(crate) const MAX_BODY: usize = 4_194_304;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
                   font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

const FIXED: [(&str, &str); 6] = [
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    ),
];

pub(crate) async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let htmx = req.headers().get("hx-request").is_some_and(|v| v == "true");
    let write = !req.method().is_safe();
    let response = match check_limits(req.headers()) {
        Err(e) => axum::response::IntoResponse::into_response(e),
        Ok(()) => next.run(req).await,
    };
    // Every open page shows the apply bar and the nav marks: tell them about a write that went through.
    if write && !response.status().is_client_error() && !response.status().is_server_error() {
        state.engine().events().changed();
    }
    finish(response, htmx)
}

fn check_limits(h: &HeaderMap) -> Result<(), WebError> {
    if h.contains_key(header::TRANSFER_ENCODING) {
        return Err(WebError::status(
            StatusCode::LENGTH_REQUIRED,
            "Transfer-Encoding is not accepted; send a Content-Length",
        ));
    }
    let mut lengths = h.get_all(header::CONTENT_LENGTH).iter();
    if let Some(v) = lengths.next() {
        let n = v
            .to_str()
            .ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok());
        let Some(n) = n else {
            return Err(WebError::status(StatusCode::BAD_REQUEST, "Invalid Content-Length"));
        };
        if n > MAX_BODY as u64 {
            return Err(WebError::status(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large",
            ));
        }
    }
    Ok(())
}

/// Renders error responses as pages (not for htmx) and adds the headers.
fn finish(mut response: Response, htmx: bool) -> Response {
    if let Some(ErrorMessage(message)) = response.extensions_mut().remove::<ErrorMessage>() {
        if !htmx {
            response = render_page(response.status(), &message);
        }
    } else if response.status().is_client_error() || response.status().is_server_error() {
        // Framework answers (404, 405, 413 from the body limit) have no message of their own.
        let code = response.status();
        if !htmx && !is_html(&response) {
            response = render_page(code, code.canonical_reason().unwrap_or("Error"));
        }
    }
    let h = response.headers_mut();
    h.remove(header::SERVER);
    for (name, value) in FIXED {
        h.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn is_html(r: &Response) -> bool {
    r.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"))
}
