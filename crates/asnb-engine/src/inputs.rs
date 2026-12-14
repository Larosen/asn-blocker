//! Everything the evaluator needs, gathered once. Plain data with a stable serde shape (maps by key, networks as
//! text): the golden files of the Python comparison are this value.

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_store::policies::Policy;
use asnb_store::settings::VpnMode;
use serde::{Deserialize, Serialize};

use crate::lookup::RoutingStatus;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inputs {
    /// Epoch seconds; policies with `expires_at <= now` do not count.
    pub now: f64,
    pub include_ipv6: bool,
    pub vpn_modes: BTreeMap<String, VpnMode>,
    /// The policies in listing order (source, value as text).
    pub policies: Vec<Policy>,
    /// Announced prefixes by ASN. An ASN that is missing here was not loaded (explain only, see `problems`).
    pub prefixes: BTreeMap<u32, Vec<String>>,
    /// By provider id; only the selected countries.
    pub vpn: BTreeMap<String, VpnIps>,
    /// The Spamhaus ASN-DROP list; `None` when it is off or not loaded.
    pub spamhaus: Option<Vec<DropEntry>>,
    pub sessions: Vec<Session>,
    pub routing: RoutingStatus,
    /// Names of the rule ASNs, for the log.
    pub asn_names: BTreeMap<u32, String>,
    /// Data that could not be loaded without the network (explain only).
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnIps {
    pub name: String,
    /// Country code to the sorted server addresses.
    pub by_country: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropEntry {
    pub asn: u32,
    pub name: String,
    pub cc: String,
}

/// An active SSH session of an administrator: its address is never blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub ip: IpAddr,
    pub user: String,
    pub line: String,
    pub since: i64,
}
