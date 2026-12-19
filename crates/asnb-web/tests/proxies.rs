#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::IpAddr;
use std::time::Duration;

use asnb_store::audit;
use asnb_store::settings::{self, keys};
use asnb_web::net::{self, FakeResolver, Pool, Trust};
use axum::http::HeaderMap;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn trust(entries: &[&str]) -> Trust {
    let nets = entries.iter().map(|e| e.parse().unwrap()).collect();
    Trust::new(nets, [])
}

async fn set_proxies(f: &common::Fixture, list: &[&str]) {
    let list: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
    f.db.write(move |tx| settings::put(tx, &keys::TRUSTED_PROXIES, &list).map(|_| ()))
        .await
        .unwrap();
}

fn headers(lines: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in lines {
        h.append(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    h
}

#[test]
fn normalize_and_match() {
    let n = net::normalize_proxy;
    assert_eq!(n(" 172.18.0.7 ").unwrap(), "172.18.0.7/32");
    assert_eq!(n("10.1.2.3/8").unwrap(), "10.0.0.0/8");
    assert_eq!(n("::1").unwrap(), "::1/128");
    assert_eq!(n("Gerbil").unwrap(), "gerbil");
    assert_eq!(n("gerbil.pangolin").unwrap(), "gerbil.pangolin");
    for bad in ["1.2.3", "http://gerbil", "a b", "-x", "", "a.b.c.d.e.f"] {
        assert!(n(bad).is_err(), "{bad:?} must be rejected");
    }
    assert_eq!(n("1.2.3").unwrap_err(), "1.2.3 is neither an IP/CIDR nor a host name");
    // Trusting a large part of the internet is refused; the limits themselves are fine.
    for big in [
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/7",
        "128.0.0.0/1",
        "2000::/15",
        "fd00::/8",
    ] {
        assert!(n(big).unwrap_err().contains("too large"), "{big:?} must be rejected");
    }
    assert_eq!(n("2001:db8::/16").unwrap(), "2001::/16");

    let t = trust(&["172.18.0.0/16", "fd00::/8"]);
    assert!(t.contains("172.18.4.4"));
    assert!(!t.contains("172.19.0.1"));
    assert!(!t.contains("unknown"));
    assert!(t.contains("fd00::1"));
    // An IPv4-mapped peer matches an IPv4 network.
    assert!(t.contains("::ffff:172.18.4.4"));
    let p = net::peer_with(&t, ip("::ffff:172.18.4.4"));
    assert!(p.trusted);
    assert_eq!(p.addr, ip("172.18.4.4"));
}

#[test]
fn xff_lines_are_joined() {
    let t = trust(&["10.0.0.0/8"]);
    let trusted = |s: &str| t.contains(s);
    let proxy = net::peer_with(&t, ip("10.0.0.1"));

    // Two lines from a trusted peer: the right-most untrusted hop wins.
    let h = headers(&[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "84.150.3.10")]);
    assert_eq!(net::client_ip(&proxy, &h, trusted), "84.150.3.10");
    // Trusted hops on the right are skipped.
    let h = headers(&[("x-forwarded-for", "6.6.6.6, 84.150.3.10, 10.0.0.2")]);
    assert_eq!(net::client_ip(&proxy, &h, trusted), "84.150.3.10");
    // All hops trusted: the peer.
    let h = headers(&[("x-forwarded-for", "10.0.0.5, 10.0.0.2")]);
    assert_eq!(net::client_ip(&proxy, &h, trusted), "10.0.0.1");
    // Not an address: returned as it is.
    let h = headers(&[("x-forwarded-for", "unknown")]);
    assert_eq!(net::client_ip(&proxy, &h, trusted), "unknown");
    // An untrusted peer's header is ignored.
    let other = net::peer_with(&t, ip("8.8.8.8"));
    let h = headers(&[("x-forwarded-for", "6.6.6.6")]);
    assert_eq!(net::client_ip(&other, &h, trusted), "8.8.8.8");

    // Host and proto use every line.
    let h = headers(&[("x-forwarded-host", ""), ("x-forwarded-host", "asnb.example")]);
    assert_eq!(net::forwarded_host(&proxy, &h).as_deref(), Some("asnb.example"));
    assert_eq!(net::forwarded_host(&other, &h), None);
    let h = headers(&[("x-forwarded-proto", "http"), ("x-forwarded-proto", "HTTPS")]);
    assert!(net::is_https(&h));
    assert!(!net::is_https(&headers(&[("x-forwarded-proto", "http")])));
}

#[tokio::test]
async fn names_expire_and_lookups_are_bounded() {
    let res = FakeResolver::new();
    let f = common::fixture_with(res.clone());
    let state = f.state.clone();

    // A name that stops resolving is untrusted after 30 s.
    res.set_forward("gerbil", &[ip("10.0.0.7")]);
    set_proxies(&f, &["gerbil"]).await;
    assert!(net::peer(&state, ip("10.0.0.7")).await.trusted);
    res.remove_forward("gerbil");
    f.env.advance(29.0);
    assert!(net::peer(&state, ip("10.0.0.7")).await.trusted);
    f.env.advance(2.0);
    assert!(!net::peer(&state, ip("10.0.0.7")).await.trusted);

    // Eight slow lookups fill the slots; a ninth gets nothing and caches nothing.
    res.hold_ptr();
    let dns = || &state.net().dns;
    let mut tasks = Vec::new();
    for n in 1..=8 {
        let s = state.clone();
        tasks.push(tokio::spawn(async move {
            s.net()
                .dns
                .reverse_name(ip(&format!("10.1.0.{n}")), Duration::from_secs(30), Pool::Shared)
                .await
        }));
    }
    while res.ptr_calls() < 8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        dns()
            .reverse_name(ip("10.1.0.9"), Duration::from_secs(1), Pool::Shared)
            .await,
        None
    );
    assert_eq!(dns().ptr_cached(), 0);
    // A second request for a running address joins it and takes no slot.
    let s = state.clone();
    let join = tokio::spawn(async move {
        s.net()
            .dns
            .reverse_name(ip("10.1.0.1"), Duration::from_secs(30), Pool::Shared)
            .await
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(res.ptr_calls(), 8);
    res.release_ptr(100);
    for t in tasks {
        assert_eq!(t.await.unwrap(), None);
    }
    assert_eq!(join.await.unwrap(), None);
    // With the slots free again a confirmed name is found.
    res.set_ptr(ip("10.1.0.9"), "gerbil");
    res.set_forward("gerbil", &[ip("10.1.0.9")]);
    assert_eq!(
        dns()
            .reverse_name(ip("10.1.0.9"), Duration::from_secs(5), Pool::Shared)
            .await,
        Some("gerbil".to_owned())
    );
    // A PTR name that does not resolve back is refused.
    res.set_ptr(ip("10.1.0.10"), "liar");
    assert_eq!(
        dns()
            .reverse_name(ip("10.1.0.10"), Duration::from_secs(5), Pool::Shared)
            .await,
        None
    );
}

#[tokio::test]
async fn learning_converts_only_exact_private_entries() {
    let res = FakeResolver::new();
    let f = common::fixture_with(res.clone());
    let state = f.state.clone();
    res.set_ptr(ip("10.0.0.7"), "gerbil");
    res.set_forward("gerbil", &[ip("10.0.0.7")]);
    res.set_ptr(ip("84.150.3.10"), "edge");
    res.set_forward("edge", &[ip("84.150.3.10")]);

    // A CIDR entry is never converted, and no lookup is made for it.
    set_proxies(&f, &["10.0.0.0/24"]).await;
    net::learn_proxy_name(&state, ip("10.0.0.7")).await;
    assert_eq!(res.ptr_calls(), 0);
    // A public address keeps its entry.
    set_proxies(&f, &["84.150.3.10/32"]).await;
    net::learn_proxy_name(&state, ip("84.150.3.10")).await;
    assert_eq!(res.ptr_calls(), 0);

    // An exact private entry becomes the name, once, with an audit row.
    set_proxies(&f, &["10.0.0.7/32", "other"]).await;
    net::learn_proxy_name(&state, ip("10.0.0.7")).await;
    let list = f.db.read(|c| settings::get(c, &keys::TRUSTED_PROXIES)).await.unwrap();
    assert_eq!(list, ["gerbil", "other"]);
    let rows = f.db.read(|c| audit::list(c, 10, None)).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "proxy.name_learned");
    assert_eq!(rows[0].user, "system");
    assert_eq!(
        rows[0].detail.as_deref(),
        Some("{\"ip\":\"10.0.0.7\",\"name\":\"gerbil\"}")
    );
}
