//! The HTTP client for hostile servers: a hard deadline over the whole attempt, a size cap counted after
//! decompression, and redirects only to https on the same host.

use std::path::Path;
use std::time::Duration;

use reqwest::{Certificate, Client, Response, StatusCode};
use serde::de::DeserializeOwned;
use tokio::io::AsyncWriteExt;

pub use reqwest::Url;

use crate::SourceError;

pub const DEFAULT_USER_AGENT: &str = "asn-blocker (+https://github.com/larosen/asn-blocker)";

/// Redirects followed before giving up: at most 4, so at most 5 requests.
const MAX_REDIRECTS: usize = 4;
/// Upper bound for the connect and read-inactivity timeouts.
const IDLE_CAP: Duration = Duration::from_secs(30);

/// Limits of one fetch.
#[derive(Clone, Copy, Debug)]
pub struct Fetch {
    /// Whole attempt, headers and body.
    pub timeout: Duration,
    /// Size cap of the body after decompression.
    pub max_bytes: u64,
    /// Attempts in total (at least one is made).
    pub attempts: u8,
}

impl Default for Fetch {
    fn default() -> Self {
        Fetch {
            timeout: Duration::from_secs(60),
            max_bytes: 16 * 1024 * 1024,
            attempts: 3,
        }
    }
}

/// The error of one attempt; `retry` says whether another attempt may help.
struct Failure {
    reason: String,
    retry: bool,
}

impl Failure {
    fn retry(reason: impl Into<String>) -> Self {
        Failure {
            reason: reason.into(),
            retry: true,
        }
    }
    fn fatal(reason: impl Into<String>) -> Self {
        Failure {
            reason: reason.into(),
            retry: false,
        }
    }
}

/// Where the body goes.
enum Sink {
    Memory(Vec<u8>),
    File(tokio::fs::File),
}

impl Sink {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), Failure> {
        match self {
            Sink::Memory(buf) => {
                buf.extend_from_slice(chunk);
                Ok(())
            }
            Sink::File(f) => f.write_all(chunk).await.map_err(|e| Failure::fatal(e.to_string())),
        }
    }
}

pub struct HttpClient {
    user_agent: String,
    roots: Vec<Certificate>,
    backoff: Vec<Duration>,
}

impl HttpClient {
    pub fn new(user_agent: &str) -> Result<Self, SourceError> {
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SourceError::Invalid(format!("trust store: {e}")))?;
        let client = HttpClient {
            user_agent: user_agent.to_owned(),
            roots,
            backoff: vec![Duration::from_secs(1), Duration::from_secs(4)],
        };
        client.build(Duration::from_secs(1))?; // fail here, not on the first fetch
        Ok(client)
    }

    /// Trusts one more root (DER) besides the Mozilla roots. For tests with a local CA; production code never calls it.
    #[doc(hidden)]
    pub fn with_root_certificate(mut self, der: Vec<u8>) -> Self {
        // an unparsable certificate adds nothing, so the TLS handshake of the test fails loudly
        self.roots.extend(Certificate::from_der(&der));
        self
    }

    /// Delays between attempts (the last one repeats if there are more attempts). For tests.
    pub fn with_backoff(mut self, delays: Vec<Duration>) -> Self {
        self.backoff = delays;
        self
    }

    fn build(&self, timeout: Duration) -> Result<Client, SourceError> {
        let idle = timeout.min(IDLE_CAP);
        Client::builder()
            .user_agent(&self.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(idle)
            .read_timeout(idle)
            .tls_certs_only(self.roots.iter().cloned())
            .build()
            .map_err(|e| SourceError::Invalid(format!("HTTP client: {}", chain(&e))))
    }

    pub async fn get_bytes(&self, url: &str, query: &[(&str, &str)], f: Fetch) -> Result<Vec<u8>, SourceError> {
        self.get_parsed(url, query, f, Ok).await
    }

    /// The body decoded as UTF-8, lossily.
    pub async fn get_text(&self, url: &str, query: &[(&str, &str)], f: Fetch) -> Result<String, SourceError> {
        self.get_parsed(url, query, f, |b| Ok(String::from_utf8_lossy(&b).into_owned()))
            .await
    }

    /// The body parsed as JSON; a body that does not parse is retried like a transport error.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        url: &str,
        query: &[(&str, &str)],
        f: Fetch,
    ) -> Result<T, SourceError> {
        self.get_parsed(url, query, f, |b| {
            serde_json::from_slice(&b).map_err(|_| Failure::retry("invalid JSON"))
        })
        .await
    }

    /// One attempt, streamed to `dest`; the file is removed on any error. Returns the bytes written.
    pub async fn download(&self, url: &str, dest: &Path, f: Fetch) -> Result<u64, SourceError> {
        let fail = |reason: String| SourceError::Fetch {
            url: url.to_owned(),
            reason,
        };
        let file = tokio::fs::File::create(dest).await.map_err(|e| fail(e.to_string()))?;
        let mut sink = Sink::File(file);
        let mut result = self.attempt(url, &[], f, &mut sink).await;
        if let (Ok(_), Sink::File(file)) = (&result, &mut sink)
            && let Err(e) = file.flush().await
        {
            result = Err(Failure::fatal(e.to_string()));
        }
        drop(sink);
        match result {
            Ok(n) => Ok(n),
            Err(e) => Err(fail(discard_partial(dest, e.reason).await)),
        }
    }

    async fn get_parsed<T>(
        &self,
        url: &str,
        query: &[(&str, &str)],
        f: Fetch,
        parse: impl Fn(Vec<u8>) -> Result<T, Failure>,
    ) -> Result<T, SourceError> {
        let attempts = f.attempts.max(1);
        let mut last = String::new();
        for n in 0..attempts {
            if n > 0 {
                let delay = self
                    .backoff
                    .get(usize::from(n) - 1)
                    .or(self.backoff.last())
                    .copied()
                    .unwrap_or_default();
                tokio::time::sleep(delay).await;
            }
            let mut sink = Sink::Memory(Vec::new());
            let failure = match self.attempt(url, query, f, &mut sink).await {
                Ok(_) => match sink {
                    Sink::Memory(body) => match parse(body) {
                        Ok(v) => return Ok(v),
                        Err(e) => e,
                    },
                    Sink::File(_) => Failure::fatal("internal error"),
                },
                Err(e) => e,
            };
            last = failure.reason;
            if !failure.retry {
                break;
            }
        }
        Err(SourceError::Fetch {
            url: url.to_owned(),
            reason: last,
        })
    }

    /// One attempt under the overall deadline; returns the body size.
    async fn attempt(&self, url: &str, query: &[(&str, &str)], f: Fetch, sink: &mut Sink) -> Result<u64, Failure> {
        let client = self.build(f.timeout).map_err(|e| Failure::fatal(e.to_string()))?;
        match tokio::time::timeout(f.timeout, run(&client, url, query, f, sink)).await {
            Ok(r) => r,
            Err(_) => Err(Failure::retry(format!(
                "no complete response within {} s",
                f.timeout.as_secs_f64()
            ))),
        }
    }
}

async fn run(client: &Client, url: &str, query: &[(&str, &str)], f: Fetch, sink: &mut Sink) -> Result<u64, Failure> {
    let mut current = Url::parse(url).map_err(|e| Failure::fatal(e.to_string()))?;
    if !query.is_empty() {
        current.query_pairs_mut().extend_pairs(query);
    }
    for _ in 0..=MAX_REDIRECTS {
        let mut resp = client
            .get(current.clone())
            .send()
            .await
            .map_err(|e| transport(&e, f.timeout))?;
        let status = resp.status();
        if status.is_redirection() {
            if !is_followed_redirect(status) {
                return Err(Failure::fatal(format!("HTTP {}", status.as_u16())));
            }
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| Failure::fatal(format!("HTTP {} without a Location", status.as_u16())))?;
            current = redirect_target(&current, location).map_err(Failure::fatal)?;
            continue;
        }
        if status.as_u16() >= 400 {
            return Err(Failure {
                reason: format!("HTTP {}", status.as_u16()),
                retry: retryable(status),
            });
        }
        return read_body(&mut resp, f, sink).await;
    }
    Err(Failure::fatal("too many redirects"))
}

async fn read_body(resp: &mut Response, f: Fetch, sink: &mut Sink) -> Result<u64, Failure> {
    let max_bytes = f.max_bytes;
    let mut size = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(|e| transport(&e, f.timeout))? {
        size += chunk.len() as u64;
        if size > max_bytes {
            return Err(Failure::fatal(format!(
                "response larger than {} MB",
                max_bytes / (1 << 20)
            )));
        }
        sink.write(&chunk).await?;
    }
    Ok(size)
}

fn deadline(timeout: Duration) -> Failure {
    Failure::retry(format!("no complete response within {} s", timeout.as_secs_f64()))
}

/// A transport error; the read-inactivity timeout counts as the deadline, as it may fire just before it.
fn transport(e: &reqwest::Error, timeout: Duration) -> Failure {
    let text = chain(e);
    if e.is_timeout() {
        deadline(timeout)
    } else {
        Failure::retry(text)
    }
}

fn retryable(status: StatusCode) -> bool {
    status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT || status == StatusCode::TOO_MANY_REQUESTS
}

/// An error and its causes on one line.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

/// The statuses that are followed; any other 3xx (300, 304, 305, ...) is a failure.
fn is_followed_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Where a redirect from `current` to `location` may lead: https, the same host and port, no credentials.
pub fn redirect_target(current: &Url, location: &str) -> Result<Url, String> {
    let next = current.join(location).map_err(|e| e.to_string())?;
    let same_origin = next.scheme() == "https"
        && next.host_str() == current.host_str()
        && next.port_or_known_default() == current.port_or_known_default()
        && next.username().is_empty()
        && next.password().is_none();
    if !same_origin {
        let port = next.port().map_or_else(String::new, |p| format!(":{p}"));
        return Err(format!(
            "refused redirect to {}://{}{port}",
            next.scheme(),
            next.host_str().unwrap_or("")
        ));
    }
    Ok(next)
}

/// Removes the partial file of a failed download, so it cannot be taken for a complete one. A file that is already gone
/// is fine; any other failure is added to the reason.
async fn discard_partial(dest: &Path, reason: String) -> String {
    match tokio::fs::remove_file(dest).await {
        Ok(()) => reason,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => reason,
        Err(e) => format!("{reason} (partial file not removed: {e})"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn redirects_stay_on_the_same_origin() {
        let cur = Url::parse("https://bgp.tools/table.jsonl").unwrap();
        assert_eq!(
            redirect_target(&cur, "/other").unwrap().as_str(),
            "https://bgp.tools/other"
        );
        assert!(redirect_target(&cur, "https://bgp.tools:443/x").is_ok());
        for bad in [
            "http://bgp.tools/x",
            "https://evil.example/x",
            "https://bgp.tools:8443/x",
            "https://user@bgp.tools/x",
            "https://user:pw@bgp.tools/x",
        ] {
            assert!(redirect_target(&cur, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_five_statuses_are_followed() {
        for code in [301, 302, 303, 307, 308] {
            assert!(is_followed_redirect(StatusCode::from_u16(code).unwrap()), "{code}");
        }
        for code in [300, 304, 305, 306] {
            assert!(!is_followed_redirect(StatusCode::from_u16(code).unwrap()), "{code}");
        }
    }

    #[tokio::test]
    async fn a_partial_file_that_cannot_be_removed_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let obstacle = dir.path().join("dest");
        std::fs::create_dir(&obstacle).unwrap(); // remove_file fails on a directory, whoever runs the test
        let r = discard_partial(&obstacle, "HTTP 500".to_owned()).await;
        assert!(r.starts_with("HTTP 500 (partial file not removed: "), "{r}");
        let r = discard_partial(&dir.path().join("gone"), "HTTP 500".to_owned()).await;
        assert_eq!(r, "HTTP 500", "a file that is already gone is not an error");
    }
}
