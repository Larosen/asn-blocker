//! The one error type of this crate. The texts are those of the Python client (inventory D-4.1).

/// Everything that can go wrong while talking to the LAPI. Nothing the server sent is reflected except the cleaned
/// `message` of an error status; the login never shows a body.
#[derive(Clone, Debug, thiserror::Error)]
pub enum LapiError {
    #[error("LAPI not reachable")]
    Unreachable,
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
    /// Data that cannot be used: a decision without `id`, `value` or `type` (D-11.16), or an unusable URL.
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
