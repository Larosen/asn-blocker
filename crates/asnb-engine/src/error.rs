//! Errors of the engine's data lookups.

use asnb_sources::SourceError;
use asnb_store::StoreError;

/// Why a lookup gave no value. The text of a source failure is the [`SourceError`]'s own.
#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Local-only lookup: neither a fresh table nor the cache has the value.
    #[error("{0} not loaded")]
    NotLoaded(String),
}
