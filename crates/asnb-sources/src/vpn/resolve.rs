//! Python's `Provider.countries` and `Provider.ips`: the aggregation of a server list and the address list of one
//! country, resolving the provider's hostnames.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use asnb_net::{clean, is_global_addr};

use super::{Provider, VpnEntry, continent};
use crate::{SourceError, Sources};

const MAX_HOSTNAMES: usize = 3000;
const CONCURRENCY: usize = 16;
const ADDRESSES_PER_HOST: usize = 64;
const DEADLINE: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Country {
    pub code: String,
    pub name: String,
    pub servers: u32,
    pub continent: &'static str,
}

/// The countries of a list, sorted by name (stable: equal names keep the order of first appearance). The name is the one
/// of the country's first entry.
pub fn countries(entries: &[VpnEntry]) -> Vec<Country> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Country> = Vec::new();
    for e in entries {
        let code = e.cc.to_ascii_uppercase();
        let i = *index.entry(code.clone()).or_insert_with(|| {
            out.push(Country {
                continent: continent(&code),
                code,
                name: e.country.clone(),
                servers: 0,
            });
            out.len() - 1
        });
        out[i].servers += 1;
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// A value that is an IP address, as Python's `_public_ip`: surrounding whitespace is ignored, only a global address
/// counts. `Err` carries whether the value is an address at all.
fn public_ip(v: &str) -> Result<IpAddr, bool> {
    match v.trim().parse::<IpAddr>() {
        Ok(ip) if is_global_addr(ip) => Ok(ip),
        Ok(_) => Err(true),
        Err(_) => Err(false),
    }
}

fn is_hostname(v: &str) -> bool {
    (1..=253).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// The sorted global addresses of the servers in country `code`: the IP values themselves, and for a provider with a
/// `host_suffix` the addresses its own hostnames resolve to (16 lookups at a time, 64 addresses per host, 120 s in
/// total).
pub async fn ips(
    src: &dyn Sources,
    p: &Provider,
    entries: &[VpnEntry],
    code: &str,
) -> Result<Vec<String>, SourceError> {
    let values: Vec<&str> = entries
        .iter()
        .filter(|e| e.cc.to_ascii_uppercase() == code)
        .map(|e| e.value.as_str())
        .collect();
    let mut found: BTreeSet<IpAddr> = BTreeSet::new();
    let mut hosts: Vec<String> = Vec::new();
    for v in values {
        match public_ip(v) {
            Ok(ip) => {
                found.insert(ip);
            }
            Err(true) => {}
            Err(false) => {
                let lower = v.to_lowercase();
                if p.host_suffix.is_some_and(|s| lower.ends_with(s)) && is_hostname(&lower) {
                    hosts.push(lower);
                }
            }
        }
    }
    if hosts.len() > MAX_HOSTNAMES {
        return Err(SourceError::Invalid(format!(
            "{} {code}: implausible number of hostnames ({})",
            p.name,
            hosts.len()
        )));
    }
    if !hosts.is_empty() {
        let resolved = tokio::time::timeout(DEADLINE, resolve_all(src, &hosts))
            .await
            .map_err(|_| SourceError::Invalid(format!("{} {code}: DNS resolution took longer than 120 s", p.name)))?;
        found.extend(resolved);
        if found.is_empty() {
            return Err(SourceError::Invalid(format!(
                "{} {code}: DNS resolution failed for {} hostnames (e.g. {}) – does the container have DNS?",
                p.name,
                hosts.len(),
                clean(&hosts[0], 80)
            )));
        }
    }
    let mut out: Vec<String> = found.into_iter().map(|ip| ip.to_string()).collect();
    out.sort();
    Ok(out)
}

/// The global addresses of all `hosts`, [`CONCURRENCY`] lookups at a time (workers that pick the next host).
async fn resolve_all(src: &dyn Sources, hosts: &[String]) -> BTreeSet<IpAddr> {
    let next = AtomicUsize::new(0);
    let found = Mutex::new(BTreeSet::new());
    let worker = || async {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(host) = hosts.get(i) else { return };
            let addrs: Vec<IpAddr> = src
                .resolve(host)
                .await
                .into_iter()
                .take(ADDRESSES_PER_HOST)
                .filter(|a| is_global_addr(*a))
                .collect();
            found
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(addrs);
        }
    };
    {
        let mut workers: Vec<Option<Pin<Box<dyn Future<Output = ()> + Send + '_>>>> = (0..CONCURRENCY.min(hosts.len()))
            .map(|_| Some(Box::pin(worker()) as Pin<Box<dyn Future<Output = ()> + Send + '_>>))
            .collect();
        std::future::poll_fn(|cx| {
            let mut pending = false;
            for slot in &mut workers {
                if let Some(w) = slot {
                    if w.as_mut().poll(cx).is_ready() {
                        *slot = None;
                    } else {
                        pending = true;
                    }
                }
            }
            if pending { Poll::Pending } else { Poll::Ready(()) }
        })
        .await;
    }
    found.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner)
}
