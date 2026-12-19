//! Sends over HTTP(S) to the configured server (D-8.2, D-8.4).
//!
//! The host name is resolved once and checked; the connection goes to the first address while the `Host` header, TLS
//! name and certificate check keep the original name, so an answer that changes in between (DNS rebinding) cannot
//! redirect a notification to a forbidden address. A client is built per send for that reason. The URL path and
//! query and the token carry the secrets: errors name only the server kind and, for a refused target, the host.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use asnb_store::settings::NotifyFormat;
use futures_core::future::BoxFuture;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{Certificate, Client, Url};
use serde_json::{Value, json};

use super::{Message, Notifier, NotifyConfig, NotifyError};

const DEADLINE: Duration = Duration::from_secs(15);

pub type Resolver = Arc<dyn for<'a> Fn(&'a str) -> BoxFuture<'a, Vec<IpAddr>> + Send + Sync>;

pub struct HttpNotifier {
    user_agent: String,
    roots: Vec<Certificate>,
    timeout: Duration,
    resolver: Resolver,
}

impl HttpNotifier {
    pub fn new(user_agent: &str) -> Result<HttpNotifier, NotifyError> {
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| NotifyError("notification failed: trust store".to_owned()))?;
        Ok(HttpNotifier {
            user_agent: user_agent.to_owned(),
            roots,
            timeout: DEADLINE,
            resolver: Arc::new(|host| {
                Box::pin(async move {
                    match tokio::net::lookup_host((host, 0)).await {
                        Ok(found) => found.map(|a| a.ip()).collect(),
                        Err(_) => Vec::new(),
                    }
                })
            }),
        })
    }

    /// Looks names up with `resolver` instead of the system. For tests.
    #[doc(hidden)]
    pub fn with_resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Replaces the 15 s deadline. For tests.
    #[doc(hidden)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Trusts one more root (DER). For tests with a local CA.
    #[doc(hidden)]
    pub fn with_root_certificate(mut self, der: &[u8]) -> Self {
        self.roots.extend(Certificate::from_der(der));
        self
    }

    async fn post(&self, cfg: &NotifyConfig, m: &Message) -> Result<(), NotifyError> {
        let kind = kind(cfg.format);
        let url = Url::parse(&cfg.url).map_err(|_| NotifyError("notification failed: invalid URL".to_owned()))?;
        let Some(host) = url.host_str().map(|h| h.trim_matches(['[', ']']).to_owned()) else {
            return Err(NotifyError("notification failed: invalid URL".to_owned()));
        };
        let literal = host.parse::<IpAddr>().ok();
        let addrs = match literal {
            Some(ip) => vec![ip],
            None => tokio::time::timeout(self.timeout, (self.resolver)(&host))
                .await
                .unwrap_or_default(),
        };
        for ip in &addrs {
            if forbidden(*ip) {
                return Err(NotifyError(format!(
                    "{host} resolves to {ip}, which is not allowed as a notification target"
                )));
            }
        }
        let Some(first) = addrs.first() else {
            return Err(NotifyError(format!("{host} cannot be resolved")));
        };
        let port = url.port_or_known_default().unwrap_or(0);
        let mut builder = Client::builder()
            .user_agent(&self.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(self.timeout)
            .tls_certs_only(self.roots.iter().cloned());
        if literal.is_none() {
            builder = builder.resolve(&host, SocketAddr::new(*first, port));
        }
        let client = builder
            .build()
            .map_err(|_| NotifyError("notification failed: client".to_owned()))?;

        let auth = match cfg.token.as_str() {
            "" => None,
            t => match HeaderValue::from_str(&format!("Bearer {t}")) {
                Ok(mut v) => {
                    v.set_sensitive(true);
                    Some(v)
                }
                Err(_) => return Err(NotifyError("notification failed: invalid token".to_owned())),
            },
        };
        let click = cfg.link(m.link);
        let (priority, tag, gotify_priority) = m.level.marks();
        let mut req = client.post(url);
        match cfg.format {
            NotifyFormat::Ntfy => {
                req = req
                    .header("Title", &m.title)
                    .header("Priority", priority)
                    .header("Tags", format!("{tag},shield"))
                    .body(m.message.clone().into_bytes());
                if let Some(c) = &click {
                    req = req.header("Click", c);
                }
                if let Some(a) = auth {
                    req = req.header(AUTHORIZATION, a);
                }
            }
            NotifyFormat::Gotify => {
                let mut body = json!({"title": m.title, "message": m.message, "priority": gotify_priority});
                if let Some(c) = &click {
                    body["extras"] = json!({"client::notification": {"click": {"url": c}}});
                }
                req = json_body(req, &body);
                if !cfg.token.is_empty() {
                    let mut key = HeaderValue::from_str(&cfg.token)
                        .map_err(|_| NotifyError("notification failed: invalid token".to_owned()))?;
                    key.set_sensitive(true);
                    req = req.header("X-Gotify-Key", key);
                }
            }
            NotifyFormat::Webhook => {
                let body = json!({
                    "title": m.title,
                    "message": m.message,
                    "level": m.level.as_str(),
                    "source": "asn-blocker",
                    "url": click.map_or(Value::Null, Value::String),
                });
                req = json_body(req, &body);
                if let Some(a) = auth {
                    req = req.header(AUTHORIZATION, a);
                }
            }
        }
        let response = req.send().await.map_err(|e| {
            if e.is_builder() {
                NotifyError("notification failed: request".to_owned())
            } else {
                NotifyError(format!("{kind} server not reachable: {}", class(&e)))
            }
        })?;
        let status = response.status();
        if status.as_u16() >= 300 {
            let hint = if matches!(status.as_u16(), 401 | 403) {
                " – check the access token and the topic's permissions"
            } else {
                ""
            };
            return Err(NotifyError(format!(
                "{kind} server answered HTTP {}{hint}",
                status.as_u16()
            )));
        }
        Ok(())
    }
}

impl Notifier for HttpNotifier {
    fn send(&self, cfg: &NotifyConfig, m: &Message) -> BoxFuture<'_, Result<(), NotifyError>> {
        let cfg = cfg.clone();
        let m = m.clone();
        Box::pin(async move { self.post(&cfg, &m).await })
    }
}

fn kind(f: NotifyFormat) -> &'static str {
    match f {
        NotifyFormat::Ntfy => "ntfy",
        NotifyFormat::Gotify => "gotify",
        NotifyFormat::Webhook => "webhook",
    }
}

fn json_body(req: reqwest::RequestBuilder, body: &Value) -> reqwest::RequestBuilder {
    req.header(CONTENT_TYPE, "application/json").body(body.to_string())
}

/// The kind of a transport error, without its text (which can contain the URL).
fn class(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else {
        "request"
    }
}

/// Link-local (also IPv4-mapped), multicast and unspecified addresses are no notification targets; internal ones are.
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
