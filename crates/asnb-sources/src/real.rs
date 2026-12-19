//! The real [`Sources`]: HTTP to bgp.tools, RIPEstat, Spamhaus and the VPN providers, with the URLs and limits of
//! Python's `app/sources.py` (D-3.2 to D-3.6).

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use futures_core::future::BoxFuture;
use serde_json::Value;

use crate::bgptools::{self, AsnRow};
use crate::http::{Fetch, HttpClient};
use crate::ripe::{self, IpInfo, NameHit};
use crate::spamhaus::{self, DropEntry};
use crate::vpn::{self, Format, Provider};
use crate::{SourceError, Sources, VpnList};

const GLUETUN_BASE: &str = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/";
const IPVANISH_ZIP: &str = "https://configs.ipvanish.com/openvpn/v2.6.0-0/configs.zip";
const MIB: u64 = 1 << 20;
/// Python's `search_asn` asks for 25 hits at most.
const SEARCH_LIMIT: usize = 25;

/// Where each source lives. [`Urls::default`] is production; tests point them at a local server.
#[derive(Clone, Debug)]
pub struct Urls {
    pub routing_table: String,
    pub asn_names: String,
    /// Without trailing slash: `{ripe}/{endpoint}/data.json`.
    pub ripe: String,
    pub spamhaus: String,
    pub ipvanish_zip: String,
    pub gluetun_base: String,
    /// Replaces the URL of every provider (tests only).
    pub provider: Option<String>,
}

impl Default for Urls {
    fn default() -> Self {
        Urls {
            routing_table: bgptools::TABLE_URL.to_string(),
            asn_names: bgptools::NAMES_URL.to_string(),
            ripe: ripe::BASE.to_string(),
            spamhaus: spamhaus::URL.to_string(),
            ipvanish_zip: IPVANISH_ZIP.to_string(),
            gluetun_base: GLUETUN_BASE.to_string(),
            provider: None,
        }
    }
}

pub struct HttpSources {
    client: HttpClient,
    urls: Urls,
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn fetch(timeout: u64) -> Fetch {
    Fetch {
        timeout: secs(timeout),
        ..Fetch::default()
    }
}

impl HttpSources {
    pub fn new(client: HttpClient) -> Self {
        Self::with_urls(client, Urls::default())
    }

    #[doc(hidden)]
    pub fn with_urls(client: HttpClient, urls: Urls) -> Self {
        HttpSources { client, urls }
    }

    /// One RIPEstat call: `data.json` of `endpoint` for `resource`.
    async fn ripe(&self, endpoint: &str, resource: &str, timeout: u64) -> Result<Value, SourceError> {
        let url = format!("{}/{endpoint}/data.json", self.urls.ripe);
        self.client
            .get_json(
                &url,
                &[("resource", resource), ("sourceapp", ripe::APP)],
                fetch(timeout),
            )
            .await
    }

    async fn vpn_rows(&self, p: &Provider) -> Result<VpnList, SourceError> {
        let url = self.urls.provider.as_deref().unwrap_or(p.url);
        let f = Fetch {
            timeout: p.timeout,
            ..Fetch::default()
        };
        if p.format != Format::IpVanish {
            let body = self.client.get_bytes(url, &[], f).await?;
            let entries = vpn::normalise(p, vpn::parse(p, &body)?)?;
            return Ok(VpnList { entries, source: None });
        }
        match self.ipvanish_zip().await {
            Ok(rows) => Ok(VpnList {
                entries: vpn::normalise(p, rows)?,
                source: Some("configs.ipvanish.com"),
            }),
            Err(why) => {
                tracing::warn!(
                    "IPVanish list unavailable ({}), using the gluetun server data",
                    asnb_net::clean(&why, 200)
                );
                let url = self
                    .urls
                    .provider
                    .clone()
                    .unwrap_or_else(|| format!("{}ipvanish.json", self.urls.gluetun_base));
                let body = self.client.get_bytes(&url, &[], Fetch::default()).await?;
                let entries = vpn::normalise(p, vpn::parse_gluetun(p.name, &body)?)?;
                Ok(VpnList {
                    entries,
                    source: Some("gluetun fallback"),
                })
            }
        }
    }

    /// IPVanish's own list: one attempt, 120 s, 16 MiB. The error is the reason to fall back.
    async fn ipvanish_zip(&self) -> Result<Vec<vpn::Row>, String> {
        let f = Fetch {
            timeout: secs(120),
            max_bytes: 16 * MIB,
            attempts: 1,
        };
        let zip = self
            .client
            .get_bytes(&self.urls.ipvanish_zip, &[], f)
            .await
            .map_err(|e| e.to_string())?;
        let rows = vpn::ipvanish_rows(&vpn::ipvanish_names(&zip).map_err(|e| e.to_string())?);
        if rows.is_empty() {
            return Err("no server configs in the archive".to_string());
        }
        Ok(rows)
    }
}

impl Sources for HttpSources {
    fn announced_prefixes(&self, asn: u32) -> BoxFuture<'_, Result<Vec<String>, SourceError>> {
        Box::pin(async move {
            let body = self.ripe("announced-prefixes", &format!("AS{asn}"), 60).await?;
            ripe::announced_prefixes(asn, &body)
        })
    }

    fn network_info(&self, ip: IpAddr) -> BoxFuture<'_, Result<IpInfo, SourceError>> {
        Box::pin(async move {
            Ok(ripe::network_info(
                &self.ripe("network-info", &ip.to_string(), 20).await?,
            ))
        })
    }

    fn whois_holder(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, SourceError>> {
        Box::pin(async move { Ok(ripe::whois_holder(&self.ripe("whois", &ip.to_string(), 20).await?)) })
    }

    fn search_names<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<NameHit>, SourceError>> {
        Box::pin(async move {
            Ok(ripe::search_complete(
                &self.ripe("searchcomplete", query, 20).await?,
                SEARCH_LIMIT,
            ))
        })
    }

    fn as_overview(&self, asn: u32) -> BoxFuture<'_, Result<Option<String>, SourceError>> {
        Box::pin(async move {
            Ok(ripe::as_overview_holder(
                &self.ripe("as-overview", &format!("AS{asn}"), 20).await?,
            ))
        })
    }

    fn asn_names(&self) -> BoxFuture<'_, Result<Vec<AsnRow>, SourceError>> {
        Box::pin(async move {
            let text = self.client.get_text(&self.urls.asn_names, &[], fetch(120)).await?;
            bgptools::names_csv(&text)
        })
    }

    fn spamhaus_asndrop(&self) -> BoxFuture<'_, Result<Vec<DropEntry>, SourceError>> {
        Box::pin(async move {
            let text = self.client.get_text(&self.urls.spamhaus, &[], fetch(60)).await?;
            spamhaus::parse(&text)
        })
    }

    fn vpn_servers(&self, provider: &'static Provider) -> BoxFuture<'_, Result<VpnList, SourceError>> {
        Box::pin(self.vpn_rows(provider))
    }

    fn download_routing_table<'a>(&'a self, dest: &'a Path) -> BoxFuture<'a, Result<u64, SourceError>> {
        Box::pin(async move {
            let f = Fetch {
                timeout: secs(600),
                max_bytes: 256 * MIB,
                attempts: 1,
            };
            self.client.download(&self.urls.routing_table, dest, f).await
        })
    }

    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<IpAddr>> {
        Box::pin(async move {
            match tokio::net::lookup_host((host, 0)).await {
                Ok(addrs) => addrs.map(|a| a.ip()).collect(),
                Err(_) => Vec::new(),
            }
        })
    }
}
