#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_sources::SourceError;
use asnb_sources::http::{Fetch, HttpClient, redirect_target};
use std::future::Future;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Serves every connection with `handler(n, stream)` (n counts connections from 0); returns the port and a hit counter.
async fn serve<F, Fut>(handler: F) -> (u16, Arc<AtomicUsize>)
where
    F: Fn(usize, TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move { handler(n, stream).await });
        }
    });
    (port, hits)
}

async fn read_request(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut b).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&b[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn respond(mut s: TcpStream, status: &str, headers: &str, body: &[u8]) {
    read_request(&mut s).await;
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body).await;
    let _ = s.shutdown().await;
}

fn client() -> HttpClient {
    HttpClient::new("asnb-test")
        .unwrap()
        .with_backoff(vec![Duration::ZERO; 2])
}

fn fetch(max_bytes: u64) -> Fetch {
    Fetch {
        timeout: Duration::from_secs(10),
        max_bytes,
        attempts: 3,
    }
}

fn reason(e: &SourceError) -> String {
    match e {
        SourceError::Fetch { reason, .. } => reason.clone(),
        other => other.to_string(),
    }
}

#[test]
fn redirect_target_rules() {
    let cur = reqwest::Url::parse("https://example.org/a/b?x=1").unwrap();
    assert_eq!(redirect_target(&cur, "/c").unwrap().as_str(), "https://example.org/c");
    assert_eq!(redirect_target(&cur, "d").unwrap().as_str(), "https://example.org/a/d");
    assert_eq!(
        redirect_target(&cur, "https://example.org/z").unwrap().as_str(),
        "https://example.org/z"
    );
    assert_eq!(
        redirect_target(&cur, "//example.org/q").unwrap().as_str(),
        "https://example.org/q"
    );
    assert_eq!(
        redirect_target(&cur, "https://evil.test/z").unwrap_err(),
        "refused redirect to https://evil.test"
    );
    assert_eq!(
        redirect_target(&cur, "http://example.org/z").unwrap_err(),
        "refused redirect to http://example.org"
    );
    assert_eq!(
        redirect_target(&cur, "//evil.test/q").unwrap_err(),
        "refused redirect to https://evil.test"
    );
}

#[tokio::test]
async fn get_bytes_text_and_json_work() {
    let (port, _) = serve(|_, s| async move { respond(s, "200 OK", "", b"{\"a\":1}").await }).await;
    let url = format!("http://127.0.0.1:{port}/x");
    let c = client();
    assert_eq!(c.get_bytes(&url, &[], fetch(1024)).await.unwrap(), b"{\"a\":1}");
    assert_eq!(c.get_text(&url, &[], fetch(1024)).await.unwrap(), "{\"a\":1}");
    let v: serde_json::Value = c.get_json(&url, &[], fetch(1024)).await.unwrap();
    assert_eq!(v["a"], 1);
}

#[tokio::test]
async fn query_and_user_agent_are_sent() {
    let (port, _) = serve(|_, mut s| async move {
        let req = read_request(&mut s).await;
        let ok = req.starts_with("GET /p?resource=AS1&sourceapp=a+b ")
            && req.to_lowercase().contains("user-agent: asnb-test");
        let body: &[u8] = if ok { b"ok" } else { b"bad" };
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(body).await;
    })
    .await;
    let url = format!("http://127.0.0.1:{port}/p");
    let got = client()
        .get_text(&url, &[("resource", "AS1"), ("sourceapp", "a b")], fetch(1024))
        .await
        .unwrap();
    assert_eq!(got, "ok");
}

#[tokio::test]
async fn dripping_headers_hit_the_deadline() {
    let (port, _) = serve(|_, mut s| async move {
        read_request(&mut s).await;
        for b in b"HTTP/1.1 200 OK\r\nX-Slow: yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy" {
            if s.write_all(&[*b]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    let f = Fetch {
        timeout: Duration::from_secs(1),
        max_bytes: 1024,
        attempts: 1,
    };
    let t = Instant::now();
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], f)
        .await
        .unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(3), "took {:?}", t.elapsed());
    assert!(reason(&e).contains("within 1 s"), "{e}");
}

#[tokio::test]
async fn body_over_the_cap_is_refused() {
    let (port, hits) = serve(|_, s| async move { respond(s, "200 OK", "", &vec![b'a'; 2 << 20]).await }).await;
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1 << 20))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "response larger than 1 MB");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "a too-large response is not retried");
}

#[tokio::test]
async fn body_over_the_cap_without_content_length_is_refused() {
    let (port, _) = serve(|_, mut s| async move {
        read_request(&mut s).await;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").await;
        let chunk = vec![b'a'; 64 * 1024];
        loop {
            if s.write_all(&chunk).await.is_err() {
                return; // endless body; the client must hang up
            }
        }
    })
    .await;
    let t = Instant::now();
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1 << 20))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "response larger than 1 MB");
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn gzip_bomb_is_measured_after_decompression() {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..32 {
        gz.write_all(&zeros).unwrap();
    }
    let gz = gz.finish().unwrap();
    assert!(gz.len() < 100 * 1024, "{}", gz.len());
    let gz = Arc::new(gz);
    let (port, _) = serve(move |_, s| {
        let gz = gz.clone();
        async move { respond(s, "200 OK", "Content-Encoding: gzip\r\n", &gz).await }
    })
    .await;
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(16 << 20))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "response larger than 16 MB");
}

#[tokio::test]
async fn gzip_within_the_cap_is_decoded() {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"hello gzip").unwrap();
    let gz = Arc::new(gz.finish().unwrap());
    let (port, _) = serve(move |_, s| {
        let gz = gz.clone();
        async move { respond(s, "200 OK", "Content-Encoding: gzip\r\n", &gz).await }
    })
    .await;
    let got = client()
        .get_text(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await
        .unwrap();
    assert_eq!(got, "hello gzip");
}

#[tokio::test]
async fn redirect_to_http_or_another_host_is_refused() {
    let (port, hits) =
        serve(|_, s| async move { respond(s, "302 Found", "Location: http://127.0.0.1:1/x\r\n", b"").await }).await;
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "refused redirect to http://127.0.0.1:1");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the redirect is not followed, nor retried"
    );
}

#[tokio::test]
async fn a_redirect_without_location_or_with_another_3xx_status_fails() {
    for (status, headers) in [
        ("302 Found", ""),
        ("304 Not Modified", "Location: /x\r\n"),
        ("300 Multiple Choices", "Location: /x\r\n"),
    ] {
        let (port, hits) = serve(move |_, s| async move { respond(s, status, headers, b"body").await }).await;
        let e = client()
            .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
            .await
            .unwrap_err();
        assert!(reason(&e).starts_with("HTTP 30"), "{status}: {}", reason(&e));
        assert_eq!(hits.load(Ordering::SeqCst), 1, "{status}: not retried");
    }
}

#[tokio::test]
async fn retries_5xx_but_not_404() {
    let (port, hits) = serve(|n, s| async move {
        if n < 2 {
            respond(s, "500 Internal Server Error", "", b"").await
        } else {
            respond(s, "200 OK", "", b"fine").await
        }
    })
    .await;
    let got = client()
        .get_text(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await
        .unwrap();
    assert_eq!(got, "fine");
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    let (port, hits) = serve(|_, s| async move { respond(s, "404 Not Found", "", b"").await }).await;
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "HTTP 404");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (port, hits) = serve(|_, s| async move { respond(s, "429 Too Many Requests", "", b"").await }).await;
    let e = client()
        .get_bytes(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "HTTP 429");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "429 is retried until the attempts are used up"
    );
}

#[tokio::test]
async fn invalid_json_is_retried_then_reported() {
    let (port, hits) = serve(|_, s| async move { respond(s, "200 OK", "", b"<html>").await }).await;
    let r: Result<serde_json::Value, _> = client()
        .get_json(&format!("http://127.0.0.1:{port}/"), &[], fetch(1024))
        .await;
    assert_eq!(reason(&r.unwrap_err()), "invalid JSON");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn transport_errors_are_retried_and_the_error_names_the_url() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l); // nothing listens any more
    let url = format!("http://127.0.0.1:{port}/");
    let e = client().get_bytes(&url, &[], fetch(1024)).await.unwrap_err();
    assert!(e.to_string().starts_with(&format!("{url}: ")), "{e}");
}

#[tokio::test]
async fn error_text_is_cleaned() {
    let (port, _) = serve(|_, s| async move { respond(s, "404 Not Found", "", b"").await }).await;
    let url = format!("http://127.0.0.1:{port}/a%0Ab\u{202e}");
    let e = client().get_bytes(&url, &[], fetch(1024)).await.unwrap_err();
    assert!(!e.to_string().contains('\u{202e}'));
}

#[tokio::test]
async fn download_streams_to_a_file() {
    let (port, _) = serve(|_, s| async move { respond(s, "200 OK", "", &vec![7u8; 5 << 20]).await }).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("big.bin");
    let url = format!("http://127.0.0.1:{port}/");
    let n = client().download(&url, &dest, fetch(16 << 20)).await.unwrap();
    assert_eq!(n, 5 << 20);
    assert_eq!(std::fs::metadata(&dest).unwrap().len(), 5 << 20);

    let e = client().download(&url, &dest, fetch(1 << 20)).await.unwrap_err();
    assert_eq!(reason(&e), "response larger than 1 MB");
    assert!(!dest.exists(), "the partial file is removed");
}

#[tokio::test]
async fn download_makes_one_attempt_and_removes_the_file_on_error() {
    let (port, hits) = serve(|_, s| async move { respond(s, "500 Internal Server Error", "", b"").await }).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("x.bin");
    let e = client()
        .download(&format!("http://127.0.0.1:{port}/"), &dest, fetch(1024))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "HTTP 500");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(!dest.exists());
}

mod tls {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    /// A test CA (DER) and a TLS server on 127.0.0.1 with a certificate for `localhost` signed by it.
    async fn tls_server() -> (u16, Vec<u8>) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.distinguished_name.push(DnType::CommonName, "asnb test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_params = ca_params.clone();

        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let cert = params.signed_by(&key, &rcgen::Issuer::new(ca_params, ca_key)).unwrap();

        let config =
            ServerConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.der().to_vec())],
                    PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(tcp).await else { return };
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure")
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, ca.der().to_vec())
    }

    #[tokio::test]
    async fn https_works_with_an_added_root() {
        let (port, ca) = tls_server().await;
        let c = client().with_root_certificate(ca);
        let got = c
            .get_text(&format!("https://localhost:{port}/"), &[], fetch(1024))
            .await
            .unwrap();
        assert_eq!(got, "secure");
    }

    #[tokio::test]
    async fn https_to_an_unknown_ca_is_refused() {
        let (port, _) = tls_server().await;
        let f = Fetch {
            timeout: Duration::from_secs(10),
            max_bytes: 1024,
            attempts: 1,
        };
        let e = client()
            .get_text(&format!("https://localhost:{port}/"), &[], f)
            .await
            .unwrap_err();
        let r = reason(&e).to_lowercase();
        assert!(r.contains("certificate") && r.contains("unknownissuer"), "{r}");
    }
}
