//! Notifications via ntfy, Gotify or a JSON webhook (D-8). Whoever sends goes through [`Notifier`]; a notification
//! never breaks a run, so [`send_logged`] swallows the error after logging it.

pub mod fake;
pub mod http;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use asnb_store::StoreError;
use asnb_store::settings::{self, NotifyFormat, keys};
use futures_core::future::BoxFuture;
use rusqlite::Connection;

/// A failed notification. The text names the server kind and what went wrong, never the URL or the token.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotifyError(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
    Info,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Info => "info",
        }
    }

    /// (ntfy priority, ntfy tag, Gotify priority)
    pub(crate) fn marks(self) -> (&'static str, &'static str, u8) {
        match self {
            Level::Error => ("high", "rotating_light", 8),
            Level::Warning => ("high", "warning", 6),
            Level::Info => ("default", "white_check_mark", 4),
        }
    }
}

/// What a notification links to (when a public URL is set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Run(i64),
    Page(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub title: String,
    pub message: String,
    pub level: Level,
    pub link: Link,
}

/// The saved notification settings. `Debug` hides the URL and the token.
#[derive(Clone, PartialEq, Eq)]
pub struct NotifyConfig {
    pub url: String,
    pub format: NotifyFormat,
    pub token: String,
    pub public_url: Option<String>,
}

impl fmt::Debug for NotifyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyConfig")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl NotifyConfig {
    /// The saved settings; `None` while no URL is set (notifications are off).
    pub fn load(c: &Connection) -> Result<Option<NotifyConfig>, StoreError> {
        let url = settings::get(c, &keys::NOTIFY_URL)?;
        if url.is_empty() {
            return Ok(None);
        }
        Ok(Some(NotifyConfig {
            url,
            format: settings::get(c, &keys::NOTIFY_FORMAT)?,
            token: settings::get(c, &keys::NOTIFY_TOKEN)?,
            public_url: settings::get(c, &keys::PUBLIC_URL)?.filter(|u| !u.is_empty()),
        }))
    }

    /// The address the notification links to, if a public URL is set.
    pub fn link(&self, link: Link) -> Option<String> {
        let base = self.public_url.as_deref()?;
        Some(match link {
            Link::Run(id) => format!("{base}/#/runs/{id}"),
            Link::Page(page) => format!("{base}/#/{page}"),
        })
    }
}

pub trait Notifier: Send + Sync {
    fn send(&self, cfg: &NotifyConfig, m: &Message) -> BoxFuture<'_, Result<(), NotifyError>>;
}

/// Sends `m`; a failure is logged as a warning and not returned.
pub async fn send_logged(n: &dyn Notifier, cfg: &NotifyConfig, m: &Message) {
    if let Err(e) = n.send(cfg, m).await {
        tracing::warn!("Notification failed: {e}");
    }
}

/// How long a repeated failure stays quiet.
const QUIET: f64 = 86_400.0;

/// Keeps a failure that persists from notifying on every check: the first failure of a key notifies, then it stays
/// quiet for 24 h; the first success after a failure notifies once (recovery).
#[derive(Clone, Default)]
pub struct Deduper {
    last: Arc<Mutex<HashMap<String, f64>>>,
}

impl Deduper {
    pub fn new() -> Deduper {
        Deduper::default()
    }

    /// Whether to notify about `key` now. `failing`: the check failed this time.
    pub fn should_send(&self, key: &str, failing: bool, now: f64) -> bool {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if !failing {
            return last.remove(key).is_some();
        }
        match last.get(key) {
            Some(t) if now - t <= QUIET => false,
            _ => {
                last.insert(key.to_owned(), now);
                true
            }
        }
    }
}
