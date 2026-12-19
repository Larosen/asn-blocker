//! The one error type of this crate. The texts are those of the Python client (inventory D-4.1).

/// Everything that can go wrong while talking to the LAPI. Nothing the server sent is reflected except the cleaned
/// `message` of an error status; the login never shows a body.
#[derive(Clone, Debug, thiserror::Error)]
pub enum LapiError {
    /// The transport failed. `base` (the API base URL without userinfo, query or fragment) is given for the login and
    /// left out for later requests, as in D-4.1; `kind` is one fixed word taken from the transport error (`timeout`,
    /// `connect`, `request`, `body`, `decode`, `redirect` or `other`). Never a password, token or response body.
    #[error("LAPI not reachable{}: {kind}", base_part(.base))]
    Unreachable { base: Option<String>, kind: &'static str },
    #[error("LAPI login failed (HTTP {0}) – check machine ID and password")]
    LoginFailed(u16),
    #[error("LAPI login answered without a token – is this really a CrowdSec LAPI?")]
    NoToken,
    /// `message` is cleaned and cut to 200 characters; empty when the answer had none.
    #[error("LAPI {method} {path} -> HTTP {code}{}", suffix(.message))]
    Status {
        method: String,
        path: String,
        code: u16,
        message: String,
    },
    #[error("LAPI {method} {path}: invalid JSON response")]
    InvalidJson { method: String, path: String },
    /// A response body larger than `limit` bytes.
    #[error("LAPI response larger than {limit} bytes")]
    BodyTooLarge { limit: usize },
    /// The client cannot be set up: an unusable base URL or a failed HTTP client build. Never contains the password
    /// or the userinfo of the URL.
    #[error("{0}")]
    Config(String),
    /// Data from the LAPI that cannot be used, such as a decision without `id`, `value` or `type` (D-11.16).
    #[error("{0}")]
    Malformed(String),
}

fn suffix(message: &str) -> String {
    if message.is_empty() {
        String::new()
    } else {
        format!(": {message}")
    }
}

fn base_part(base: &Option<String>) -> String {
    base.as_ref().map_or_else(String::new, |b| format!(" ({b})"))
}
