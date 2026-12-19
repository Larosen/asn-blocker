//! CrowdSec Local API (LAPI) client, and an in-memory fake with the same semantics for tests.

mod client;
mod duration;
mod error;
mod fake;

pub use client::{
    Alert, AlertQuery, AlertSource, Clock, DecisionType, Lapi, LapiClient, MANUAL_ORIGINS, OWN_SOURCE, OwnDecision,
};
pub use duration::{format_utc, go_duration, parse_rfc3339};
pub use error::LapiError;
pub use fake::{FakeDecision, FakeLapi};
