//! The one error type of this crate.

use asnb_net::clean;

/// Everything that can go wrong while fetching data from outside.
#[derive(Clone, Debug, thiserror::Error)]
pub enum SourceError {
    /// A fetch failed for good (after its retries). URL and reason come from outside, so both are cleaned.
    #[error("{}: {}", clean(url, 120), clean(reason, 120))]
    Fetch { url: String, reason: String },
    #[error("{0}")]
    Invalid(String),
}
