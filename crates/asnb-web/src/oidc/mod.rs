//! OpenID Connect sign-in: discovery, the authorization-code flow with PKCE and strict ID token checks.

pub mod flow;
mod http;
pub mod provider;

#[cfg(feature = "test-support")]
pub mod fake;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

pub use flow::{end_session_url, routes};
pub use provider::{Provider, discover};

/// Why a sign-in failed. The `Display` text is shown on the error page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    Unreachable,
    BadResponse,
    WrongSecret,
    Denied {
        username: String,
    },
    InvalidToken(&'static str),
    NotConfigured,
    StateMismatch,
    /// The provider sent an error back to the callback (text already cut).
    Provider(String),
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OidcError::Unreachable => f.write_str("The identity provider could not be reached in time."),
            OidcError::BadResponse => f.write_str("The identity provider sent an answer that cannot be used."),
            OidcError::WrongSecret => {
                f.write_str("The identity provider refused the client credentials. Check the client secret.")
            }
            OidcError::Denied { username } => write!(f, "{username} is not allowed to sign in here."),
            OidcError::InvalidToken(why) => write!(f, "The ID token was rejected: {why}."),
            OidcError::NotConfigured => f.write_str("OpenID Connect sign-in is not set up."),
            OidcError::StateMismatch => {
                f.write_str("The sign-in attempt expired or did not match. Please start again.")
            }
            OidcError::Provider(text) => write!(f, "The identity provider reported an error: {text}"),
        }
    }
}

impl OidcError {
    /// A short word for the audit row.
    pub fn reason(&self) -> &'static str {
        match self {
            OidcError::Unreachable => "unreachable",
            OidcError::BadResponse => "bad response",
            OidcError::WrongSecret => "wrong client secret",
            OidcError::Denied { .. } => "denied",
            OidcError::InvalidToken(_) => "invalid token",
            OidcError::NotConfigured => "not configured",
            OidcError::StateMismatch => "state mismatch",
            OidcError::Provider(_) => "provider error",
        }
    }
}

const MAX_HINTS: usize = 1000;

/// Runtime state of OIDC sign-in: the cached provider, spent states and the ID tokens kept for logout.
#[derive(Default)]
pub struct Runtime {
    provider: tokio::sync::Mutex<Option<(String, tokio::time::Instant, Arc<Provider>)>>,
    spent: Mutex<HashMap<String, f64>>,
    hints: Mutex<HashMap<String, String>>,
}

impl Runtime {
    /// Marks `state` as used until `until`; false if it was used before.
    pub(crate) fn spend(&self, state: &str, now: f64, until: f64) -> bool {
        let mut m = self.spent.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, exp| *exp > now);
        m.insert(state.to_owned(), until).is_none()
    }

    pub(crate) fn keep_hint(&self, session_hash: &str, id_token: String) {
        let mut m = self.hints.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_HINTS {
            m.clear();
        }
        m.insert(session_hash.to_owned(), id_token);
    }

    pub(crate) fn take_hint(&self, session_hash: &str) -> Option<String> {
        self.hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_hash)
    }

    pub(crate) async fn cached(&self, issuer: &str) -> Option<Arc<Provider>> {
        let g = self.provider.lock().await;
        match &*g {
            Some((i, at, p)) if i == issuer && at.elapsed() < std::time::Duration::from_secs(3600) => Some(p.clone()),
            _ => None,
        }
    }

    pub(crate) async fn store(&self, issuer: &str, p: Arc<Provider>) {
        *self.provider.lock().await = Some((issuer.to_owned(), tokio::time::Instant::now(), p));
    }
}
