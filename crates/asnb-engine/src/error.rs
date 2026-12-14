//! Errors of the engine: data lookups and evaluation.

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

/// Why the desired state could not be computed. The text is what the run log shows (D-2.4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvalError {
    /// The VPN exemptions cover implausibly much address space.
    #[error("{0}")]
    VpnSpace(String),
    /// An exempt or protected ASN without prefixes: better no run than a run without the exemption.
    #[error("{0}")]
    NoPrefixes(String),
    /// A protected address ended up in a block.
    #[error("{0}")]
    SelfProtectionViolated(String),
}

/// Why [`crate::gather::gather`] gave no inputs.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Lookup(#[from] LookupError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Source(#[from] SourceError),
    /// The desired state could not be computed.
    #[error(transparent)]
    Eval(#[from] EvalError),
    /// CrowdSec could not be asked.
    #[error(transparent)]
    Lapi(#[from] asnb_crowdsec::LapiError),
    /// No CrowdSec connection is saved.
    #[error("CrowdSec connection is not set up yet")]
    NotSetUp,
    /// A value the caller should have checked.
    #[error("{0}")]
    Invalid(String),
    /// An ASN protection was asked for an address that is not public.
    #[error("{0} is not a public address")]
    NotGlobal(std::net::IpAddr),
}
