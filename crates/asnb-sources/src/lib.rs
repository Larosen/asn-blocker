//! External data sources: routing data, ASN names, VPN and Spamhaus lists.

mod error;
pub mod http;

pub use error::SourceError;
pub use http::{DEFAULT_USER_AGENT, Fetch, HttpClient, redirect_target};
