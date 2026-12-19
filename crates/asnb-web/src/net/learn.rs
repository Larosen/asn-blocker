//! Learning a proxy's container name after a valid proxy sign-in (H-3.5, H-8.37).

use std::net::IpAddr;
use std::time::Duration;

use asnb_net::{IpNet, is_global_addr, unmap};
use asnb_store::audit;
use asnb_store::settings::{self, keys};

use super::resolve::Pool;
use crate::AppState;

const LEARN_INTERVAL: f64 = 600.0;
const TRIED_MAX: usize = 256;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Starts learning in the background for a peer that just signed in as a proxy; at most once per 600 s per address.
pub fn maybe_learn(state: &AppState, ip: IpAddr) {
    let ip = unmap(ip);
    let now = state.engine().env().now();
    if !state.net().should_learn(ip, now, LEARN_INTERVAL, TRIED_MAX) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move { learn_proxy_name(&state, ip).await });
}

/// Replaces the exact single-address entry for `ip` with its container name. A public address, a missing entry or a
/// name that does not confirm leave the list as it is.
pub async fn learn_proxy_name(state: &AppState, ip: IpAddr) {
    let ip = unmap(ip);
    if is_global_addr(ip) {
        return;
    }
    let entry = IpNet::from(ip).to_string();
    let has = state
        .db()
        .read(|c| settings::get(c, &keys::TRUSTED_PROXIES))
        .await
        .is_ok_and(|l| l.contains(&entry));
    if !has {
        return;
    }
    let Some(name) = state.net().dns.reverse_name(ip, LOOKUP_TIMEOUT, Pool::Learn).await else {
        return;
    };
    let now = state.engine().env().now();
    let ip_text = ip.to_string();
    let (e, n) = (entry.clone(), name.clone());
    let done = state
        .db()
        .write(move |tx| {
            let list = settings::get_strict(tx, &keys::TRUSTED_PROXIES)?;
            if !list.contains(&e) {
                return Ok(false);
            }
            let mut out: Vec<String> = Vec::new();
            for item in list {
                let item = if item == e { n.clone() } else { item };
                if !out.contains(&item) {
                    out.push(item);
                }
            }
            settings::put(tx, &keys::TRUSTED_PROXIES, &out)?;
            let detail = serde_json::json!({"ip": ip_text, "name": n});
            audit::record(tx, now, "system", "proxy.name_learned", Some(&detail))?;
            Ok(true)
        })
        .await;
    match done {
        Ok(true) => tracing::info!(
            "Trusted proxy {ip} is now identified by its container name {}",
            asnb_net::clean(&name, 200)
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "could not store the learned proxy name"),
    }
}
