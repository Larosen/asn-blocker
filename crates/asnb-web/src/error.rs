//! Errors that end a request. The guard renders them: the error page for page requests, a short text for htmx.

use std::any::Any;

use askama::Template;
use asnb_store::StoreError;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// The message of an error response, kept in the response extensions for the guard to render.
#[derive(Debug, Clone)]
pub(crate) struct ErrorMessage(pub String);

#[derive(Debug)]
pub enum WebError {
    /// A status with a message that is safe to show.
    Status(StatusCode, String),
    Store(StoreError),
    Internal(String),
}

impl WebError {
    pub fn status(code: StatusCode, message: impl Into<String>) -> WebError {
        WebError::Status(code, message.into())
    }
}

impl From<StoreError> for WebError {
    fn from(e: StoreError) -> WebError {
        WebError::Store(e)
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        let (code, message) = match self {
            WebError::Status(code, m) => (code, m),
            WebError::Store(e) => {
                tracing::error!(error = %e, "database error");
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal error".to_owned())
            }
            WebError::Internal(m) => {
                tracing::error!(error = %m, "internal error");
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal error".to_owned())
            }
        };
        text_response(code, message)
    }
}

pub(crate) fn text_response(code: StatusCode, message: String) -> Response {
    let mut r = (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        message.clone(),
    )
        .into_response();
    r.extensions_mut().insert(ErrorMessage(message));
    r
}

/// The answer to a handler that panicked.
pub(crate) fn panic_response(_: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!("a handler panicked");
    text_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal error".to_owned())
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    status: u16,
    reason: &'a str,
    message: &'a str,
}

/// The error page for `code` and `message`.
pub(crate) fn render_page(code: StatusCode, message: &str) -> Response {
    let page = ErrorPage {
        status: code.as_u16(),
        reason: code.canonical_reason().unwrap_or("Error"),
        message,
    };
    match page.render() {
        Ok(html) => (code, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response(),
        Err(_) => (code, message.to_owned()).into_response(),
    }
}
