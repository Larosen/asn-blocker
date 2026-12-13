//! `HttpSources` against a local server: each method asks the right URL with the right query and parses with the right
//! parser. No live network.
#![allow(clippy::unwrap_used)]
use std::sync::{Arc, Mutex};

use asnb_sources::http::HttpClient;
use asnb_sources::vpn::provider;
use asnb_sources::{HttpSources, Sources, Urls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Routes = Vec<(&'static str, u16, Vec<u8>)>;

/// Serves `routes` (path prefix, status, body); returns the base URL and the request lines seen.
async fn serve(routes: Routes) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (routes, log) = (routes.clone(), log.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&buf).lines().next().unwrap().to_string();
                let path = line.split(' ').nth(1).unwrap().to_string();
                log.lock().unwrap().push(line);
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| path.starts_with(p))
                    .map_or((404, b"".to_vec()), |(_, st, body)| (*st, body.clone()));
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    (base, seen)
}

fn sources(base: &str) -> HttpSources {
    let client = HttpClient::new("test")
        .unwrap()
        .with_backoff(vec![std::time::Duration::ZERO]);
    let urls = Urls {
        routing_table: format!("{base}/table.jsonl"),
        asn_names: format!("{base}/asns.csv"),
        ripe: format!("{base}/ripe"),
        spamhaus: format!("{base}/asndrop.json"),
        ipvanish_zip: format!("{base}/configs.zip"),
        provider: Some(format!("{base}/vpn")),
        ..Urls::default()
    };
    HttpSources::with_urls(client, urls)
}

fn ok(path: &'static str, body: &str) -> (&'static str, u16, Vec<u8>) {
    (path, 200, body.as_bytes().to_vec())
}

#[tokio::test]
async fn ripe_methods_use_their_endpoint_resource_and_parser() {
    let (base, seen) = serve(vec![
        ok(
            "/ripe/announced-prefixes/",
            r#"{"data":{"prefixes":[{"prefix":"1.1.1.0/24"}]}}"#,
        ),
        ok(
            "/ripe/network-info/",
            r#"{"data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}"#,
        ),
        ok(
            "/ripe/whois/",
            r#"{"data":{"records":[[{"key":"OrgName","value":"Cloudflare"}]]}}"#,
        ),
        ok(
            "/ripe/searchcomplete/",
            r#"{"data":{"categories":[{"category":"ASNs","suggestions":[{"value":"AS13335","description":"CF"}]}]}}"#,
        ),
        ok("/ripe/as-overview/", r#"{"data":{"holder":"CLOUDFLARENET"}}"#),
    ])
    .await;
    let s = sources(&base);
    let ip = "1.1.1.1".parse().unwrap();
    assert_eq!(s.announced_prefixes(13335).await.unwrap(), ["1.1.1.0/24"]);
    let info = s.network_info(ip).await.unwrap();
    assert_eq!((info.asns, info.prefix), (vec![13335], "1.1.1.0/24".to_string()));
    assert_eq!(s.whois_holder(ip).await.unwrap(), "Cloudflare");
    let hits = s.search_names("cloud flare").await.unwrap();
    assert_eq!((hits[0].asn, hits[0].name.as_str()), (13335, "CF"));
    assert_eq!(s.as_overview(13335).await.unwrap().as_deref(), Some("CLOUDFLARENET"));
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "GET /ripe/announced-prefixes/data.json?resource=AS13335&sourceapp=asn-blocker HTTP/1.1",
            "GET /ripe/network-info/data.json?resource=1.1.1.1&sourceapp=asn-blocker HTTP/1.1",
            "GET /ripe/whois/data.json?resource=1.1.1.1&sourceapp=asn-blocker HTTP/1.1",
            "GET /ripe/searchcomplete/data.json?resource=cloud+flare&sourceapp=asn-blocker HTTP/1.1",
            "GET /ripe/as-overview/data.json?resource=AS13335&sourceapp=asn-blocker HTTP/1.1",
        ]
    );
}

#[tokio::test]
async fn names_spamhaus_and_table() {
    let mut csv = String::from("asn,name,class,cc\n");
    for i in 1..=10_000 {
        csv.push_str(&format!("AS{i},Name {i},Unknown,US\n"));
    }
    let drop_list = "{\"asn\":64500,\"asname\":\"BAD\",\"cc\":\"RU\"}\n{\"type\":\"metadata\"}\n";
    let (base, seen) = serve(vec![
        ok("/asns.csv", &csv),
        ok("/asndrop.json", drop_list),
        ok("/table.jsonl", "line1\nline2\n"),
    ])
    .await;
    let s = sources(&base);
    let rows = s.asn_names().await.unwrap();
    assert_eq!((rows.len(), rows[0].asn, rows[0].name.as_str()), (10_000, 1, "Name 1"));
    let drops = s.spamhaus_asndrop().await.unwrap();
    assert_eq!(
        (drops[0].asn, drops[0].name.as_str(), drops[0].cc.as_str()),
        (64500, "BAD", "RU")
    );
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("table");
    assert_eq!(s.download_routing_table(&dest).await.unwrap(), 12);
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "line1\nline2\n");
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn vpn_servers_by_provider_and_ipvanish_paths() {
    let gluetun = r#"{"servers":[{"country":"Germany","ips":["8.8.8.8"]}]}"#;
    let zip = std::fs::read("tests/fixtures/vpn/ipvanish/input.zip").unwrap();
    // zip served: its own list wins
    let (base, _) = serve(vec![("/configs.zip", 200, zip), ok("/vpn", gluetun)]).await;
    let s = sources(&base);
    let list = s.vpn_servers(provider("ipvanish").unwrap()).await.unwrap();
    assert_eq!(list.source, Some("configs.ipvanish.com"));
    assert!(list.entries.iter().all(|e| e.value.ends_with(".ipvanish.com")));
    // zip refused: one attempt, then the gluetun data
    let (base, seen) = serve(vec![("/configs.zip", 403, vec![]), ok("/vpn", gluetun)]).await;
    let s = sources(&base);
    let list = s.vpn_servers(provider("ipvanish").unwrap()).await.unwrap();
    assert_eq!(list.source, Some("gluetun fallback"));
    assert_eq!(
        (list.entries[0].cc.as_str(), list.entries[0].value.as_str()),
        ("DE", "8.8.8.8")
    );
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("/configs.zip"))
            .count(),
        1
    );
    // any other provider: its own parser, no source
    let list = s.vpn_servers(provider("purevpn").unwrap()).await.unwrap();
    assert_eq!(list.source, None);
    assert_eq!(list.entries.len(), 1);
}

#[tokio::test]
async fn resolve_gives_addresses_or_nothing() {
    let s = sources("http://127.0.0.1:1");
    assert!(s.resolve("127.0.0.1").await.contains(&"127.0.0.1".parse().unwrap()));
    assert!(s.resolve("no such host.invalid").await.is_empty());
}
