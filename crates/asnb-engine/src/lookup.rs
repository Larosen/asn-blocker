//! Data that can come from three places, in this order (D-3.4): the local routing table while it is fresh, the cache
//! table, then the network. [`Mode`] says how far a lookup may go.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use asnb_sources::ripe::IpInfo;
use asnb_sources::spamhaus::DropEntry;
use asnb_sources::vpn::{Provider, VpnEntry};
use asnb_sources::{SourceError, Sources, VpnList};
use asnb_store::routes::Routes;
use asnb_store::settings::{self, keys};
use asnb_store::{Db, StoreError, cache};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::env::Env;
use crate::error::LookupError;

/// A routing table that could not be refreshed for this long is no longer used.
const TABLE_MAX_AGE: f64 = 3.0 * 86_400.0;
const PREFIX_TTL: f64 = 6.0 * 3600.0;
const SPAMHAUS_TTL: f64 = 6.0 * 3600.0;
const IP_TTL: f64 = 86_400.0;
const VPN_TTL: f64 = 3600.0;
/// RIPEstat calls in flight at once.
const PARALLEL: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Local table, else the network (cache bypassed; the result is still cached).
    Fresh,
    /// Local table, else cache, else the network.
    Cached,
    /// Local table, else cache; never the network.
    LocalOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RoutingStatus {
    /// The table exists, has prefixes and is younger than three days.
    pub fresh: bool,
    pub prefixes: i64,
    pub updated: Option<f64>,
}

#[derive(Clone)]
pub struct Lookup {
    db: Db,
    routes: Arc<Routes>,
    sources: Arc<dyn Sources>,
    env: Env,
}

#[derive(Serialize, Deserialize)]
struct CachedInfo {
    asns: Vec<u32>,
    prefix: String,
}

#[derive(Serialize, Deserialize)]
struct CachedDrop {
    asn: u32,
    name: String,
    cc: String,
}

/// Python cached a VPN list as `[[cc, country, value], …]`; ours also keeps which list it came from.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum CachedVpn {
    Rows(Vec<[String; 3]>),
    List {
        entries: Vec<[String; 3]>,
        source: Option<String>,
    },
}

impl Lookup {
    pub fn new(db: Db, routes: Arc<Routes>, sources: Arc<dyn Sources>, env: Env) -> Lookup {
        Lookup {
            db,
            routes,
            sources,
            env,
        }
    }

    pub async fn routing_status(&self) -> Result<RoutingStatus, LookupError> {
        let (updated, prefixes) = self
            .db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::ROUTES_UPDATED)?,
                    settings::get(c, &keys::ROUTES_COUNT)?,
                ))
            })
            .await?;
        let routes = Arc::clone(&self.routes);
        let exists = tokio::task::spawn_blocking(move || routes.exists())
            .await
            .map_err(StoreError::from)?;
        let fresh = exists && prefixes > 0 && updated.is_some_and(|u| self.env.now() - u < TABLE_MAX_AGE);
        Ok(RoutingStatus {
            fresh,
            prefixes,
            updated,
        })
    }

    /// Runs `f` on the routing table's blocking connection; `None` while there is no fresh table.
    async fn local<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Routes) -> Result<Option<T>, StoreError> + Send + 'static,
    ) -> Result<Option<T>, LookupError> {
        if !self.routing_status().await?.fresh {
            return Ok(None);
        }
        let routes = Arc::clone(&self.routes);
        Ok(tokio::task::spawn_blocking(move || f(&routes))
            .await
            .map_err(StoreError::from)??)
    }

    /// The announced prefixes of each ASN (every asked ASN is a key), sorted for the local table.
    pub async fn prefixes_many(&self, asns: &[u32], mode: Mode) -> Result<BTreeMap<u32, Vec<String>>, LookupError> {
        let wanted = asns.to_vec();
        if let Some(found) = self.local(move |r| r.prefixes_many(&wanted)).await? {
            return Ok(found);
        }
        let mut out: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut missing: Vec<u32> = asns.to_vec();
        missing.sort_unstable();
        missing.dedup();
        if mode != Mode::Fresh {
            let (now, keys) = (self.env.now(), missing.clone());
            let cached = self
                .db
                .read(move |c| {
                    let mut hits = BTreeMap::new();
                    for a in keys {
                        if let Some(p) = cache::get::<Vec<String>>(c, &cache::prefixes_key(a), PREFIX_TTL, now)? {
                            hits.insert(a, p);
                        }
                    }
                    Ok(hits)
                })
                .await?;
            missing.retain(|a| !cached.contains_key(a));
            out = cached;
        }
        if let Some(a) = missing.first().filter(|_| mode == Mode::LocalOnly) {
            return Err(LookupError::NotLoaded(format!("prefixes of AS{a}")));
        }
        let (fetched, failure) = self.fetch_prefixes(&missing).await;
        if !fetched.is_empty() {
            let (now, rows) = (self.env.now(), fetched.clone());
            self.db
                .write(move |tx| {
                    for (a, p) in &rows {
                        cache::put(tx, &cache::prefixes_key(*a), p, now)?;
                    }
                    Ok(())
                })
                .await?;
        }
        if let Some(e) = failure {
            return Err(e.into());
        }
        out.extend(fetched);
        Ok(out)
    }

    /// RIPEstat for each of `asns`, four at a time. Returns what was fetched and the first failure (in ASN order).
    async fn fetch_prefixes(&self, asns: &[u32]) -> (BTreeMap<u32, Vec<String>>, Option<SourceError>) {
        let mut done = BTreeMap::new();
        let mut errors: BTreeMap<u32, SourceError> = BTreeMap::new();
        let mut general = None;
        let mut set = JoinSet::new();
        let mut todo = asns.iter().copied();
        loop {
            while set.len() < PARALLEL {
                let Some(asn) = todo.next() else { break };
                let sources = Arc::clone(&self.sources);
                set.spawn(async move { (asn, sources.announced_prefixes(asn).await) });
            }
            match set.join_next().await {
                Some(Ok((asn, Ok(p)))) => {
                    done.insert(asn, p);
                }
                Some(Ok((asn, Err(e)))) => {
                    errors.insert(asn, e);
                }
                Some(Err(_)) => {
                    // the task died (a panic in a source): not attributable to one ASN
                    general = Some(SourceError::Invalid("prefix lookup task failed".to_owned()));
                }
                None => break,
            }
        }
        (done, errors.into_values().next().or(general))
    }

    /// Origin ASNs and prefix of an address.
    pub async fn ip_info(&self, ip: IpAddr, mode: Mode) -> Result<IpInfo, LookupError> {
        let found = self.local(move |r| r.lookup(ip)).await?;
        if let Some(hit) = found {
            return Ok(IpInfo {
                asns: hit.asns,
                prefix: hit.prefix.map(|p| p.to_string()).unwrap_or_default(),
            });
        }
        let key = cache::ipinfo_key(ip);
        let cached: Option<CachedInfo> = self.cached(mode, &key, IP_TTL).await?;
        if let Some(c) = cached {
            return Ok(IpInfo {
                asns: c.asns,
                prefix: c.prefix,
            });
        }
        self.not_loaded(mode, || format!("origin of {ip}"))?;
        let info = self.sources.network_info(ip).await?;
        self.store(
            key,
            CachedInfo {
                asns: info.asns.clone(),
                prefix: info.prefix.clone(),
            },
        )
        .await?;
        Ok(info)
    }

    /// The registered holder of an address block (RIPEstat whois, cached a day).
    pub async fn holder(&self, ip: IpAddr) -> Result<String, LookupError> {
        let key = cache::holder_key(ip);
        if let Some(h) = self.cached::<String>(Mode::Cached, &key, IP_TTL).await? {
            return Ok(h);
        }
        let holder = self.sources.whois_holder(ip).await?;
        self.store(key, holder.clone()).await?;
        Ok(holder)
    }

    pub async fn spamhaus(&self, mode: Mode) -> Result<Vec<DropEntry>, LookupError> {
        let cached: Option<Vec<CachedDrop>> = self.cached(mode, cache::SPAMHAUS_KEY, SPAMHAUS_TTL).await?;
        if let Some(rows) = cached {
            return Ok(rows
                .into_iter()
                .map(|d| DropEntry {
                    asn: d.asn,
                    name: d.name,
                    cc: d.cc,
                })
                .collect());
        }
        self.not_loaded(mode, || "Spamhaus ASN-DROP list".to_owned())?;
        let list = self.sources.spamhaus_asndrop().await?;
        let rows: Vec<CachedDrop> = list
            .iter()
            .map(|d| CachedDrop {
                asn: d.asn,
                name: d.name.clone(),
                cc: d.cc.clone(),
            })
            .collect();
        self.store(cache::SPAMHAUS_KEY.to_owned(), rows).await?;
        Ok(list)
    }

    /// A provider's servers. Every mode but `LocalOnly` reuses a list younger than an hour (D-11.36), so a plan and
    /// an apply close together see the same list; `LocalOnly` takes a cached list of any age, as the neighbour scan
    /// of Check IP did.
    pub async fn vpn_list(&self, provider: &'static Provider, mode: Mode) -> Result<VpnList, LookupError> {
        let key = cache::vpn_key(provider.id);
        let ttl = if mode == Mode::LocalOnly {
            f64::INFINITY
        } else {
            VPN_TTL
        };
        let cached = self.cached::<CachedVpn>(Mode::Cached, &key, ttl).await?;
        if let Some(c) = cached {
            let (rows, source) = match c {
                CachedVpn::Rows(r) => (r, None),
                CachedVpn::List { entries, source } => (entries, source),
            };
            return Ok(VpnList {
                entries: rows
                    .into_iter()
                    .map(|[cc, country, value]| VpnEntry { cc, country, value })
                    .collect(),
                source: match source.as_deref() {
                    Some("configs.ipvanish.com") => Some("configs.ipvanish.com"),
                    Some("gluetun fallback") => Some("gluetun fallback"),
                    _ => None,
                },
            });
        }
        self.not_loaded(mode, || format!("{} server list", provider.name))?;
        let list = self.sources.vpn_servers(provider).await?;
        let rows = CachedVpn::List {
            entries: list
                .entries
                .iter()
                .map(|e| [e.cc.clone(), e.country.clone(), e.value.clone()])
                .collect(),
            source: list.source.map(str::to_owned),
        };
        self.store(key, rows).await?;
        Ok(list)
    }

    /// The cached value under `key` younger than `ttl`; `None` in `Fresh` mode.
    async fn cached<T: serde::de::DeserializeOwned + Send + 'static>(
        &self,
        mode: Mode,
        key: &str,
        ttl: f64,
    ) -> Result<Option<T>, LookupError> {
        if mode == Mode::Fresh {
            return Ok(None);
        }
        let (key, now) = (key.to_owned(), self.env.now());
        Ok(self.db.read(move |c| cache::get(c, &key, ttl, now)).await?)
    }

    fn not_loaded(&self, mode: Mode, what: impl FnOnce() -> String) -> Result<(), LookupError> {
        match mode {
            Mode::LocalOnly => Err(LookupError::NotLoaded(what())),
            _ => Ok(()),
        }
    }

    async fn store<T: Serialize + Send + 'static>(&self, key: String, value: T) -> Result<(), LookupError> {
        let now = self.env.now();
        Ok(self.db.write(move |tx| cache::put(tx, &key, &value, now)).await?)
    }
}
