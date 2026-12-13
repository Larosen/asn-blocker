//! External data sources: routing data, ASN names, VPN and Spamhaus lists.

pub mod bgptools;
mod error;
pub mod http;
pub mod ripe;
pub mod spamhaus;
pub mod vpn;

pub use error::SourceError;
pub use http::{DEFAULT_USER_AGENT, Fetch, HttpClient, redirect_target};
