#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_net::*;

fn n(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn a(s: &str) -> bool {
    is_global_addr(s.parse().unwrap())
}

#[test]
fn v4_private_blocks() {
    for ip in [
        "100.64.0.1",
        "100.127.255.255",
        "0.1.2.3",
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.0.170",
        "192.0.0.171",
        "192.0.2.5",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.7",
        "203.0.113.9",
        "240.0.0.1",
        "255.255.255.254",
        "255.255.255.255",
    ] {
        assert!(!a(ip), "{ip}");
    }
}

#[test]
fn v4_global_and_exceptions() {
    for ip in [
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.0",
        "192.0.0.9",
        "192.0.0.10",
        "224.0.0.1",
        "239.255.255.255",
        "172.15.255.255",
        "172.32.0.0",
        "1.1.1.1",
        "198.17.255.255",
        "198.20.0.0",
    ] {
        assert!(a(ip), "{ip}");
    }
}

#[test]
fn v6_rules() {
    for ip in [
        "::1",
        "::",
        "::ffff:10.0.0.1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "2002::1",
        "3fff::1",
        "fc00::1",
        "fdff::1",
        "fe80::1",
        "2001:1::3",
        "2001:1:0:1::1",
    ] {
        assert!(!a(ip), "{ip}");
    }
    for ip in [
        "::ffff:8.8.8.8",
        "2001:1::1",
        "2001:1::2",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:2f::1",
        "2001:30::1",
        "ff02::1",
        "2606:4700::1",
        "2001:200::1",
        "3fff:1000::1",
    ] {
        assert!(a(ip), "{ip}");
    }
}

#[test]
fn nets() {
    assert!(is_global_net(&n("0.0.0.0/0")));
    assert!(!is_global_net(&n("10.0.0.0/8")));
    assert!(!is_global_net(&n("10.1.0.0/16")));
    assert!(is_global_net(&n("8.0.0.0/7")));
    assert!(!is_global_net(&n("100.64.0.0/10")));
    assert!(!is_global_net(&n("100.64.0.0/16")));
    assert!(is_global_net(&n("100.0.0.0/8")));
    assert!(is_global_net(&n("192.0.0.0/23"))); // spans 192.0.0.0/24 and 192.0.1.x
    assert!(!is_global_net(&n("192.0.0.0/24")));
    assert!(!is_global_net(&n("192.0.0.8/29"))); // only the two ends are checked (D-3.8)
    assert!(is_global_net(&n("192.0.0.9/32")));
    assert!(!is_global_net(&n("192.0.0.0/29")));
    assert!(is_global_net(&n("172.0.0.0/8")));
    assert!(!is_global_net(&n("172.16.0.0/12")));
    assert!(is_global_net(&n("172.16.0.0/11")));
    assert!(is_global_net(&n("8.8.8.8/32")));
    assert!(!is_global_net(&n("fc00::/7")));
    assert!(is_global_net(&n("fc00::/6")));
    assert!(is_global_net(&n("2001:3::/32")));
    assert!(!is_global_net(&n("2001::/23")));
    assert!(is_global_net(&n("2606:4700::/32")));
    assert!(is_global_net(&n("::/0")));
    assert!(!is_global_net(&n("2001:db8::/32")));
}
