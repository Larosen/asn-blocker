//! Outbound requests to the identity provider: 10 s deadline, no redirects, answers capped at 1 MiB, and the
//! connection pinned to the checked address (link-local, multicast and unspecified targets are refused).

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use reqwest::{Certificate, Client, Url};

use super::OidcError;

pub(crate) const DEADLINE: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 1 << 20;

pub(crate) struct Request {
    pub url: String,
    /// `(client id, secret)` for `client_secret_basic`.
    pub basic: Option<(String, String)>,
    pub bearer: Option<String>,
    /// A form body (POST).
    pub form: Option<Vec<(String, String)>>,
}

pub(crate) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

fn forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local() || a.is_multicast() || a.is_unspecified(),
        IpAddr::V6(a) => {
            let link_local = |a: &Ipv6Addr| a.segments()[0] & 0xffc0 == 0xfe80;
            link_local(&a)
                || a.is_multicast()
                || a.is_unspecified()
                || a.to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_link_local() || v4.is_multicast() || v4.is_unspecified())
        }
    }
}

pub(crate) async fn send(req: Request) -> Result<Response, OidcError> {
    match tokio::time::timeout(DEADLINE, send_inner(req)).await {
        Ok(r) => r,
        Err(_) => Err(OidcError::Unreachable),
    }
}

async fn send_inner(req: Request) -> Result<Response, OidcError> {
    let url = Url::parse(&req.url).map_err(|_| OidcError::BadResponse)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OidcError::BadResponse);
    }
    let host = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_owned())
        .ok_or(OidcError::BadResponse)?;
    let literal = host.parse::<IpAddr>().ok();
    let addrs: Vec<IpAddr> = match literal {
        Some(ip) => vec![ip],
        None => tokio::net::lookup_host((host.as_str(), 0))
            .await
            .map_err(|_| OidcError::Unreachable)?
            .map(|a| a.ip())
            .collect(),
    };
    if addrs.is_empty() {
        return Err(OidcError::Unreachable);
    }
    if addrs.iter().any(|ip| forbidden(*ip)) {
        return Err(OidcError::BadResponse);
    }
    let port = url.port_or_known_default().unwrap_or(0);
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEADLINE)
        .tls_certs_only(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .filter_map(|der| Certificate::from_der(der).ok()),
        );
    if literal.is_none() {
        builder = builder.resolve(&host, SocketAddr::new(addrs[0], port));
    }
    let client = builder.build().map_err(|_| OidcError::Unreachable)?;
    let mut r = match &req.form {
        Some(form) => {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form)
                .finish();
            client
                .post(url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body)
        }
        None => client.get(url),
    };
    r = r.header("accept", "application/json");
    if let Some((id, secret)) = &req.basic {
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        r = r.basic_auth(enc(id), Some(enc(secret)));
    }
    if let Some(t) = &req.bearer {
        r = r.bearer_auth(t);
    }
    let mut resp = r.send().await.map_err(|_| OidcError::Unreachable)?;
    let status = resp.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| OidcError::Unreachable)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(OidcError::BadResponse);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Response { status, body })
}
