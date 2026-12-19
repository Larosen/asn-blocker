//! The client's own network: the address a request comes from and what the applied state does to it.

use std::net::IpAddr;

use asnb_engine::evaluate::{Ranges, status_of};
use asnb_engine::lookup::Mode;
use asnb_net::{is_global_addr, parse_lenient, unmap};
use asnb_store::policies::Block;
use asnb_store::policies::protection;
use asnb_store::runs;
use axum::http::request::Parts;

use crate::routes::request_ip;
use crate::{AppState, WebError};

/// The public address the request comes from. Private and local addresses are never blocked, so they give `None`.
pub(crate) async fn client_ip(state: &AppState, parts: &Parts) -> Option<IpAddr> {
    let ip = request_ip(state, parts).await.parse::<IpAddr>().ok().map(unmap)?;
    is_global_addr(ip).then_some(ip)
}

/// The origin ASNs of `ip`, sorted. A failed lookup gives none: the guard then does not stop anything.
pub(crate) async fn asns_of(state: &AppState, ip: IpAddr) -> Vec<u32> {
    let mut asns = state
        .engine()
        .lookup()
        .ip_info(ip, Mode::Cached)
        .await
        .map(|i| i.asns)
        .unwrap_or_default();
    asns.sort_unstable();
    asns.dedup();
    asns
}

/// Whether a new rule for `asn` covers the network the request comes from: the address, if so.
pub(crate) async fn covers_own_network(state: &AppState, parts: &Parts, asn: u32) -> Option<IpAddr> {
    let ip = client_ip(state, parts).await?;
    asns_of(state, ip).await.contains(&asn).then_some(ip)
}

/// What the last applied state does to `ip`, unless the address is protected (then nothing can happen to it).
pub(crate) async fn applied_risk(state: &AppState, ip: IpAddr) -> Result<Option<Block>, WebError> {
    let (applied, protected) = state
        .db()
        .read(|c| Ok((runs::applied(c)?, protection::ips(c)?)))
        .await?;
    if protected.iter().any(|(p, _)| unmap(*p) == ip) {
        return Ok(None);
    }
    let nets = |list: &[String]| parse_lenient(list.iter().map(String::as_str));
    let ranges = Ranges {
        ban: nets(&applied.ban),
        captcha: nets(&applied.captcha),
    };
    Ok(status_of(ip, &ranges))
}
