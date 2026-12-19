//! Settings-page operations that need the engine's CrowdSec client or notifier: the connection test, the cleanup
//! of decisions that other tools wrote, and the test notification.

use asnb_crowdsec::MANUAL_ORIGINS;
use asnb_store::StoreError;
use asnb_store::settings::{self, keys};

use crate::engine::{Engine, LapiConfig, load_lapi};
use crate::notify::{Level, Link, Message, NotifyConfig};

/// The decision reasons that runs own. They are never removed by the cleanup.
pub const OWN_REASONS: [&str; 2] = ["asn-blocker ban", "asn-blocker captcha"];

#[derive(Debug, thiserror::Error)]
pub enum CleanupError {
    #[error("CrowdSec connection is not set up yet")]
    NotSetUp,
    #[error("Decisions owned by asn-blocker are managed through runs")]
    Own,
    /// The CrowdSec client failed. The text is safe to show.
    #[error("{0}")]
    Failed(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl Engine {
    /// Logs in with `cfg` and reads one alert. The error text is safe to show.
    pub async fn test_lapi(&self, cfg: &LapiConfig) -> Result<(), String> {
        let client = (self.inner.lapi)(cfg).map_err(|e| e.to_string())?;
        client.test().await.map_err(|e| e.to_string())
    }

    /// Deletes the decisions with scenario `reason` that people added with `cscli`; returns how many.
    pub async fn delete_foreign_decisions(&self, reason: &str) -> Result<u64, CleanupError> {
        let wanted = reason.trim().to_lowercase();
        if OWN_REASONS.iter().any(|r| *r == wanted) {
            return Err(CleanupError::Own);
        }
        let (mode, cfg) = self
            .inner
            .db
            .read(|c| Ok((settings::get(c, &keys::CROWDSEC_MODE)?, load_lapi(c)?)))
            .await?;
        if mode.is_none() {
            return Err(CleanupError::NotSetUp);
        }
        let client = (self.inner.lapi)(&cfg).map_err(|e| CleanupError::Failed(e.to_string()))?;
        client
            .delete_by_scenario(reason, &MANUAL_ORIGINS)
            .await
            .map_err(|e| CleanupError::Failed(e.to_string()))
    }

    /// Sends one test notification with `cfg`. The error text names the server kind, never the URL or the token.
    pub async fn send_test_notification(&self, cfg: &NotifyConfig) -> Result<(), String> {
        let m = Message {
            title: "asn-blocker test".to_owned(),
            message: "This is a test notification from asn-blocker.".to_owned(),
            level: Level::Info,
            link: Link::Page("settings"),
        };
        self.inner.notifier.send(cfg, &m).await.map_err(|e| e.to_string())
    }

    /// True while the routing table is being loaded.
    pub fn routing_busy(&self) -> bool {
        self.inner.bg.routing.try_lock().is_err()
    }
}
