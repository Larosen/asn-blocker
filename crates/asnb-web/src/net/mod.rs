//! Who is a trusted proxy, the client IP behind it, and bounded DNS lookups.

mod learn;
mod proxies;
mod resolve;

pub use learn::{learn_proxy_name, maybe_learn};
pub use proxies::{
    Peer, Trust, client_ip, forwarded_host, is_https, load_trust, normalize_proxy, peer, peer_with, trust_from,
};
#[cfg(any(test, feature = "test-support"))]
pub use resolve::FakeResolver;
pub use resolve::{DnsCache, Pool, RealResolver, Resolver};
