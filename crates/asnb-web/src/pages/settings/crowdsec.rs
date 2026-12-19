//! The CrowdSec tab: the connection to the Local API.

use std::net::IpAddr;

use askama::Template;
use asnb_engine::engine::LapiConfig;
use asnb_net::clean;
use asnb_store::audit;
use asnb_store::settings::{self, CrowdsecMode, keys};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;

use super::{Tab, refuse, render, tab_page, unprocessable, with_toast};
use crate::auth::{Identity, Subject, check_unsafe};
use crate::{AppState, WebError};

const DEFAULT_MACHINE: &str = "asn-blocker";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/crowdsec", get(page))
        .route("/settings/crowdsec/save", post(save))
}

#[derive(Template)]
#[template(path = "settings_crowdsec.html")]
struct View {
    connected: bool,
    url: String,
    machine: String,
    password_set: bool,
}

async fn fragment(state: &AppState) -> Result<String, WebError> {
    let view = state
        .db()
        .read(|c| {
            Ok(View {
                connected: settings::get(c, &keys::CROWDSEC_MODE)?.is_some(),
                url: settings::get(c, &keys::LAPI_URL)?,
                machine: settings::get(c, &keys::LAPI_MACHINE_ID)?,
                password_set: !settings::get(c, &keys::LAPI_PASSWORD)?.is_empty(),
            })
        })
        .await?;
    render(&view)
}

async fn page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let html = fragment(&state).await?;
    tab_page(&state, &ident, Tab::Crowdsec, html).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Fields {
    lapi_url: String,
    machine_id: String,
    password: String,
}

/// An address that must not be the target of a request from this server.
pub(super) fn forbidden_addr(ip: IpAddr) -> bool {
    match asnb_net::unmap(ip) {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// The URL as it is stored: scheme, host and port. A path other than `/`, a query, a fragment and user information
/// are refused: the client builds its own paths, and a query or fragment would end up in every request.
pub(super) fn lapi_url(text: &str) -> Result<(String, String), String> {
    let text = text.trim();
    let bad = || {
        "LAPI URL: use http:// or https:// with a host and an optional port, for example http://crowdsec:8080"
            .to_owned()
    };
    if text.is_empty() || text.len() > 200 {
        return Err(bad());
    }
    if text.contains(['?', '#']) {
        return Err("LAPI URL: a query or fragment is not allowed".to_owned());
    }
    let url = url::Url::parse(text).map_err(|_| bad())?;
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() {
        return Err(bad());
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(bad());
    }
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or_else(bad)?.to_owned();
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok((
        format!("{}://{host}{port}", url.scheme()),
        host.trim_matches(['[', ']']).to_owned(),
    ))
}

async fn save(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<Fields>,
) -> Result<Response, WebError> {
    check_unsafe(&state, &parts, Subject::Identity(&ident), None).await?;
    let (url, host) = match lapi_url(&f.lapi_url) {
        Ok(v) => v,
        Err(text) => return Ok(unprocessable(&text)),
    };
    let machine = if f.machine_id.trim().is_empty() {
        DEFAULT_MACHINE.to_owned()
    } else {
        f.machine_id.trim().to_owned()
    };
    if machine.chars().count() > 128 || f.password.chars().count() > 512 {
        return Ok(unprocessable(
            "Machine ID is at most 128 characters and the password at most 512",
        ));
    }
    let stored = state
        .db()
        .read(|c| {
            Ok(LapiConfig {
                url: settings::get(c, &keys::LAPI_URL)?,
                machine_id: settings::get(c, &keys::LAPI_MACHINE_ID)?,
                password: settings::get(c, &keys::LAPI_PASSWORD)?,
            })
        })
        .await?;
    let same = stored.url.trim_end_matches('/') == url && stored.machine_id == machine;
    let password = if !f.password.is_empty() {
        f.password.clone()
    } else if same && !stored.password.is_empty() {
        stored.password.clone()
    } else {
        return Ok(unprocessable(
            "Enter the machine password. It is required when the URL or the machine ID change.",
        ));
    };
    // The address must not point at the server itself or at a link-local or multicast address.
    let addrs = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => state.net().dns.resolve_name(&host).await,
    };
    if addrs.iter().any(|ip| forbidden_addr(*ip)) {
        return Ok(unprocessable(&format!(
            "{} is not allowed as a LAPI address",
            clean(&host, 100)
        )));
    }
    let cfg = LapiConfig {
        url: url.clone(),
        machine_id: machine.clone(),
        password,
    };
    if let Err(text) = state.engine().test_lapi(&cfg).await {
        return Ok(refuse(StatusCode::UNPROCESSABLE_ENTITY, &clean(&text, 300)));
    }
    let (now, user) = (state.engine().env().now(), ident.user.clone());
    let detail = json!({"mode": "lapi", "url": url, "machine": machine});
    state
        .db()
        .write(move |tx| {
            settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi))?;
            settings::put(tx, &keys::LAPI_URL, &cfg.url)?;
            settings::put(tx, &keys::LAPI_MACHINE_ID, &cfg.machine_id)?;
            settings::put(tx, &keys::LAPI_PASSWORD, &cfg.password)?;
            audit::record(tx, now, &user, "crowdsec.put", Some(&detail))?;
            Ok(())
        })
        .await?;
    let html = fragment(&state).await?;
    Ok(with_toast(html, json!({"text": "CrowdSec: connected"})))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        assert_eq!(lapi_url("http://crowdsec:8080").unwrap().0, "http://crowdsec:8080");
        assert_eq!(lapi_url("https://cs.example.org/").unwrap().0, "https://cs.example.org");
        assert_eq!(
            lapi_url("http://[::1]:8080").unwrap(),
            ("http://[::1]:8080".to_owned(), "::1".to_owned())
        );
        for bad in [
            "http://cs:8080?x=1",
            "http://cs:8080/#frag",
            "http://cs:8080?",
            "http://user:pw@cs:8080",
            "http://cs:8080/v1",
            "ftp://cs",
            "crowdsec:8080",
            "",
        ] {
            assert!(lapi_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn forbidden() {
        for ip in [
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "fe80::1",
            "::ffff:169.254.1.1",
            "ff02::1",
        ] {
            assert!(forbidden_addr(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["127.0.0.1", "10.0.0.5", "2001:db8::1"] {
            assert!(!forbidden_addr(ip.parse().unwrap()), "{ip}");
        }
    }
}
