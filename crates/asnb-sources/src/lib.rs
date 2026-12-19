//! External data sources: routing data, ASN names, VPN and Spamhaus lists.

pub mod bgptools;
mod error;
mod fake;
pub mod http;
mod real;
pub mod ripe;
mod sources;
pub mod spamhaus;
pub mod vpn;

pub use error::SourceError;
pub use fake::{FakeData, FakeSources};
pub use http::{DEFAULT_USER_AGENT, Fetch, HttpClient, redirect_target};
pub use real::{HttpSources, Urls};
pub use sources::{Sources, VpnList};
