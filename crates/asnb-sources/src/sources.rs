//! The seam between the application and the outside world: everything it fetches goes through [`Sources`], so tests
//! (and the explain path, which must not touch the network) can use [`crate::FakeSources`].

use std::net::IpAddr;
use std::path::Path;

use futures_core::future::BoxFuture;

use crate::SourceError;
use crate::bgptools::AsnRow;
use crate::ripe::{IpInfo, NameHit};
use crate::spamhaus::DropEntry;
use crate::vpn::{Provider, VpnEntry};

/// The normalised servers of a provider and which list they came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnList {
    pub entries: Vec<VpnEntry>,
    /// Only IPVanish has alternatives: `configs.ipvanish.com` or `gluetun fallback`; `None` for every other provider.
    pub source: Option<&'static str>,
}

pub trait Sources: Send + Sync {
    fn announced_prefixes(&self, asn: u32) -> BoxFuture<'_, Result<Vec<String>, SourceError>>;
    fn network_info(&self, ip: IpAddr) -> BoxFuture<'_, Result<IpInfo, SourceError>>;
    fn whois_holder(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, SourceError>>;
    fn search_names<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<NameHit>, SourceError>>;
    fn as_overview(&self, asn: u32) -> BoxFuture<'_, Result<Option<String>, SourceError>>;
    fn asn_names(&self) -> BoxFuture<'_, Result<Vec<AsnRow>, SourceError>>;
    fn spamhaus_asndrop(&self) -> BoxFuture<'_, Result<Vec<DropEntry>, SourceError>>;
    /// Normalised entries plus which list was used (IPVanish: "configs.ipvanish.com" or "gluetun fallback").
    fn vpn_servers(&self, provider: &'static Provider) -> BoxFuture<'_, Result<VpnList, SourceError>>;
    /// Downloads the bgp.tools routing table to `dest`; returns the bytes written.
    fn download_routing_table<'a>(&'a self, dest: &'a Path) -> BoxFuture<'a, Result<u64, SourceError>>;
    /// getaddrinfo; failures give an empty list (D-3.6).
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<IpAddr>>;
}
