//! The local list of AS names (bgp.tools `asns.csv`), reloaded weekly.

use asnb_net::clean;
use asnb_sources::SourceError;
use asnb_store::asn_names::{self, AsnName};
use asnb_store::settings::{self, keys};
use asnb_store::{StoreError, audit};
use tokio::sync::OwnedMutexGuard;

use crate::engine::{Engine, SCHEDULER_USER};
use crate::events::{Event, Load};

/// After a failure the list is due again in a day: it counts as updated 6 days ago.
const RETRY_BACK: f64 = 6.0 * 86_400.0;

/// Why the names were not loaded.
#[derive(Debug, thiserror::Error)]
pub enum NamesError {
    #[error("The ASN names are being loaded right now")]
    Running,
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl Engine {
    /// Downloads `asns.csv` and replaces the list. Returns the number of entries.
    pub async fn refresh_asn_names(&self, user: &str) -> Result<usize, NamesError> {
        let guard = self
            .inner
            .bg
            .names
            .clone()
            .try_lock_owned()
            .map_err(|_| NamesError::Running)?;
        if user != SCHEDULER_USER {
            let (now, user) = (self.inner.env.now(), user.to_owned());
            self.inner
                .db
                .write(move |tx| audit::record(tx, now, &user, "names.refresh", None))
                .await?;
        }
        self.load_names(guard).await
    }

    pub(crate) async fn load_names(&self, _guard: OwnedMutexGuard<()>) -> Result<usize, NamesError> {
        let result = self.fetch_names().await;
        match &result {
            Ok(n) => tracing::info!("ASN name list updated: {n} entries"),
            Err(e) => {
                tracing::warn!("ASN name list: {}", clean(&e.to_string(), 300));
                let back = self.inner.env.now() - RETRY_BACK;
                let kept = self
                    .inner
                    .db
                    .write(move |tx| settings::put(tx, &keys::ASN_NAMES_UPDATED, &back))
                    .await;
                if let Err(e) = kept {
                    tracing::error!("ASN name retry: {e}");
                }
            }
        }
        self.inner.events.emit(Event::LoadFinished {
            what: Load::AsnNames,
            ok: result.is_ok(),
        });
        result
    }

    async fn fetch_names(&self) -> Result<usize, NamesError> {
        let rows: Vec<AsnName> = self
            .inner
            .sources
            .asn_names()
            .await?
            .into_iter()
            .map(|r| AsnName {
                asn: r.asn,
                name: r.name,
                class: r.class,
                cc: r.cc,
            })
            .collect();
        let (n, now) = (rows.len(), self.inner.env.now());
        self.inner
            .db
            .write(move |tx| {
                asn_names::replace_all(tx, &rows)?;
                settings::put(tx, &keys::ASN_NAMES_UPDATED, &now)
            })
            .await?;
        Ok(n)
    }
}
