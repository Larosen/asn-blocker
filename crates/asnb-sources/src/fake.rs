//! A deterministic [`Sources`] for tests: answers come from [`FakeData`], one method can be made to fail, and the
//! method names called are logged. No clock, no randomness, no network.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use futures_core::future::BoxFuture;

use crate::bgptools::AsnRow;
use crate::ripe::{IpInfo, NameHit};
use crate::spamhaus::DropEntry;
use crate::vpn::Provider;
use crate::{SourceError, Sources, VpnList};

/// What the fake answers. A missing key gives an empty answer, except for VPN lists (an error).
#[derive(Clone, Debug, Default)]
pub struct FakeData {
    pub prefixes: BTreeMap<u32, Vec<String>>,
    pub ip_info: BTreeMap<IpAddr, IpInfo>,
    pub holders: BTreeMap<IpAddr, String>,
    /// Hits of `search_names`: those whose name contains the query, ignoring case.
    pub names: Vec<NameHit>,
    pub overviews: BTreeMap<u32, String>,
    pub asn_names: Vec<AsnRow>,
    pub spamhaus: Vec<DropEntry>,
    /// By provider id.
    pub vpn: BTreeMap<String, VpnList>,
    /// The lines of the routing table `download_routing_table` writes.
    pub routing_table: Vec<String>,
    /// Host name to addresses for `resolve`.
    pub dns: BTreeMap<String, Vec<IpAddr>>,
}

pub struct FakeSources {
    data: FakeData,
    failures: HashMap<&'static str, SourceError>,
    calls: Mutex<Vec<String>>,
}

impl FakeSources {
    pub fn new(data: FakeData) -> Self {
        FakeSources {
            data,
            failures: HashMap::new(),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Makes every later call of the method fail with `error`.
    pub fn fail(&mut self, method: &'static str, error: SourceError) {
        self.failures.insert(method, error);
    }

    /// The names of the methods called so far, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn call<T>(
        &self,
        method: &'static str,
        answer: impl FnOnce(&FakeData) -> Result<T, SourceError>,
    ) -> Result<T, SourceError> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(method.to_string());
        match self.failures.get(method) {
            Some(e) => Err(e.clone()),
            None => answer(&self.data),
        }
    }
}

fn ready<'a, T: Send + 'a>(v: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(v))
}

impl Sources for FakeSources {
    fn announced_prefixes(&self, asn: u32) -> BoxFuture<'_, Result<Vec<String>, SourceError>> {
        ready(self.call("announced_prefixes", |d| {
            Ok(d.prefixes.get(&asn).cloned().unwrap_or_default())
        }))
    }

    fn network_info(&self, ip: IpAddr) -> BoxFuture<'_, Result<IpInfo, SourceError>> {
        ready(self.call("network_info", |d| {
            Ok(d.ip_info.get(&ip).cloned().unwrap_or(IpInfo {
                asns: Vec::new(),
                prefix: String::new(),
            }))
        }))
    }

    fn whois_holder(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, SourceError>> {
        ready(self.call("whois_holder", |d| Ok(d.holders.get(&ip).cloned().unwrap_or_default())))
    }

    fn search_names<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<NameHit>, SourceError>> {
        ready(self.call("search_names", |d| {
            let q = query.to_lowercase();
            Ok(d.names
                .iter()
                .filter(|h| h.name.to_lowercase().contains(&q))
                .cloned()
                .collect())
        }))
    }

    fn as_overview(&self, asn: u32) -> BoxFuture<'_, Result<Option<String>, SourceError>> {
        ready(self.call("as_overview", |d| Ok(d.overviews.get(&asn).cloned())))
    }

    fn asn_names(&self) -> BoxFuture<'_, Result<Vec<AsnRow>, SourceError>> {
        ready(self.call("asn_names", |d| Ok(d.asn_names.clone())))
    }

    fn spamhaus_asndrop(&self) -> BoxFuture<'_, Result<Vec<DropEntry>, SourceError>> {
        ready(self.call("spamhaus_asndrop", |d| Ok(d.spamhaus.clone())))
    }

    fn vpn_servers(&self, provider: &'static Provider) -> BoxFuture<'_, Result<VpnList, SourceError>> {
        ready(self.call("vpn_servers", |d| {
            d.vpn
                .get(provider.id)
                .cloned()
                .ok_or_else(|| SourceError::Invalid(format!("{}: no fake server list", provider.name)))
        }))
    }

    fn download_routing_table<'a>(&'a self, dest: &'a Path) -> BoxFuture<'a, Result<u64, SourceError>> {
        let written = self.call("download_routing_table", |d| {
            let mut text = d.routing_table.join("\n");
            if !text.is_empty() {
                text.push('\n');
            }
            Ok(text)
        });
        Box::pin(async move {
            let text = written?;
            tokio::fs::write(dest, &text).await.map_err(|e| SourceError::Fetch {
                url: dest.display().to_string(),
                reason: e.to_string(),
            })?;
            Ok(text.len() as u64)
        })
    }

    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<IpAddr>> {
        let found = self.call("resolve", |d| Ok(d.dns.get(host).cloned().unwrap_or_default()));
        ready(found.unwrap_or_default())
    }
}
