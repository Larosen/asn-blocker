//! Trusted proxy entries, the peer and the client IP (H-3.3).

use std::collections::HashSet;
use std::net::IpAddr;

use asnb_net::{IpNet, unmap};
use asnb_store::settings::{self, keys};
use axum::http::HeaderMap;

use crate::{AppState, WebError};

/// Shortest trusted network.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

/// A canonical entry for `entry`: a network (`10.0.0.0/8`, a bare address becomes `/32` or `/128`) or a lower-case
/// host name.
pub fn normalize_proxy(entry: &str) -> Result<String, String> {
    let entry = entry.trim();
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Ok(IpNet::from(ip).to_string());
    }
    if let Ok(net) = entry.parse::<IpNet>() {
        // Every trusted address may send any username: a network this large would trust a large part of the internet.
        let min = match net {
            IpNet::V4(_) => MIN_PREFIX_V4,
            IpNet::V6(_) => MIN_PREFIX_V6,
        };
        if net.prefix_len() < min {
            return Err(format!(
                "{entry} is too large for a trusted proxy (the shortest prefix is /{min})"
            ));
        }
        return Ok(net.trunc().to_string());
    }
    if is_name(entry) {
        return Ok(entry.to_ascii_lowercase());
    }
    Err(format!("{entry} is neither an IP/CIDR nor a host name"))
}

/// 1 to 5 labels; the first character is alphanumeric; `_` and `-` are allowed; not only digits and dots.
fn is_name(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() > 5 || s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    let tail = |l: &str| l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    labels.iter().enumerate().all(|(n, l)| {
        (1..=63).contains(&l.len()) && tail(l) && (n > 0 || l.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric))
    })
}

/// The trusted proxies as they are right now: networks, and the addresses the name entries resolve to.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    nets: Vec<IpNet>,
    addrs: HashSet<IpAddr>,
}

impl Trust {
    pub fn new(nets: Vec<IpNet>, addrs: impl IntoIterator<Item = IpAddr>) -> Trust {
        Trust {
            nets,
            addrs: addrs.into_iter().map(unmap).collect(),
        }
    }

    /// Whether `ip` is trusted. Text that is not an address never is. An IPv4-mapped address counts as IPv4.
    pub fn contains(&self, ip: &str) -> bool {
        ip.parse::<IpAddr>().is_ok_and(|ip| self.contains_ip(ip))
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        self.addrs.contains(&ip) || self.nets.iter().any(|n| n.contains(&ip))
    }
}

/// Reads `trusted_proxies` and resolves its name entries (cached for 30 s).
pub async fn load_trust(state: &AppState) -> Result<Trust, WebError> {
    let entries = state
        .db()
        .read(|c| settings::get_strict(c, &keys::TRUSTED_PROXIES))
        .await?;
    Ok(trust_from(state, entries).await)
}

/// The trust of an explicit entry list (setup checks the list it is about to store).
pub async fn trust_from(state: &AppState, entries: Vec<String>) -> Trust {
    let mut nets = Vec::new();
    let mut addrs = Vec::new();
    for entry in entries {
        match normalize_proxy(&entry) {
            Ok(e) => match e.parse::<IpNet>() {
                Ok(net) => nets.push(net),
                Err(_) => addrs.extend(state.net().dns.resolve_name(&e).await),
            },
            Err(e) => tracing::warn!(error = %asnb_net::clean(&e, 200), "ignoring a bad trusted proxy entry"),
        }
    }
    Trust::new(nets, addrs)
}

/// The TCP peer of a request and whether it is a trusted proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub addr: IpAddr,
    pub trusted: bool,
}

pub fn peer_with(trust: &Trust, addr: IpAddr) -> Peer {
    let addr = unmap(addr);
    Peer {
        addr,
        trusted: trust.contains_ip(addr),
    }
}

/// The peer with its trust. A damaged setting means not trusted (and is logged).
pub async fn peer(state: &AppState, addr: IpAddr) -> Peer {
    match load_trust(state).await {
        Ok(t) => peer_with(&t, addr),
        Err(e) => {
            tracing::error!(error = ?e, "cannot read the trusted proxies");
            Peer {
                addr: unmap(addr),
                trusted: false,
            }
        }
    }
}

/// All lines of header `name`, joined with commas, in order.
fn joined(headers: &HeaderMap, name: &str) -> String {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",")
}

/// The client address: the peer itself, or behind a trusted peer the right-most `X-Forwarded-For` hop that is not
/// trusted (all lines are joined). Entries are not parsed; text that is not an address is returned as it is.
pub fn client_ip(peer: &Peer, headers: &HeaderMap, trusted: impl Fn(&str) -> bool) -> String {
    if !peer.trusted {
        return peer.addr.to_string();
    }
    let chain = joined(headers, "x-forwarded-for");
    chain
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .rev()
        .find(|hop| !trusted(hop))
        .map_or_else(|| peer.addr.to_string(), str::to_owned)
}

/// The host the client used: behind a trusted peer the first `X-Forwarded-Host` entry (all lines joined).
pub fn forwarded_host(peer: &Peer, headers: &HeaderMap) -> Option<String> {
    if !peer.trusted {
        return None;
    }
    joined(headers, "x-forwarded-host")
        .split(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Whether any `X-Forwarded-Proto` line says https. Any peer may say so; it only makes the cookie stricter.
pub fn is_https(headers: &HeaderMap) -> bool {
    joined(headers, "x-forwarded-proto")
        .to_ascii_lowercase()
        .contains("https")
}
