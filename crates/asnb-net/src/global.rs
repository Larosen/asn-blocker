//! Python-compatible `is_global` semantics (docs/rewrite/inventory/02-domain.md D-3.8).

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

const V4_PRIVATE: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.0.170/31",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "240.0.0.0/4",
    "255.255.255.255/32",
];
const V4_EXCEPT: &[&str] = &["192.0.0.9/32", "192.0.0.10/32"];
const V4_SHARED: &str = "100.64.0.0/10";

const V6_PRIVATE: &[&str] = &[
    "::1/128",
    "::/128",
    "::ffff:0:0/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
];
const V6_EXCEPT: &[&str] = &[
    "2001:1::1/128",
    "2001:1::2/128",
    "2001:3::/32",
    "2001:4:112::/48",
    "2001:20::/28",
    "2001:30::/28",
];

fn v4(list: &[&str]) -> Vec<Ipv4Net> {
    list.iter().filter_map(|s| s.parse().ok()).collect()
}
fn v6(list: &[&str]) -> Vec<Ipv6Net> {
    list.iter().filter_map(|s| s.parse().ok()).collect()
}

static P4: LazyLock<Vec<Ipv4Net>> = LazyLock::new(|| v4(V4_PRIVATE));
static X4: LazyLock<Vec<Ipv4Net>> = LazyLock::new(|| v4(V4_EXCEPT));
static S4: LazyLock<Vec<Ipv4Net>> = LazyLock::new(|| v4(&[V4_SHARED]));
static P6: LazyLock<Vec<Ipv6Net>> = LazyLock::new(|| v6(V6_PRIVATE));
static X6: LazyLock<Vec<Ipv6Net>> = LazyLock::new(|| v6(V6_EXCEPT));

fn in_any<N, A>(nets: &[N], ip: &A, contains: impl Fn(&N, &A) -> bool) -> bool {
    nets.iter().any(|n| contains(n, ip))
}

fn addr4(ip: Ipv4Addr) -> bool {
    if in_any(&S4, &ip, |n, a| n.contains(a)) {
        return false;
    }
    let private = in_any(&P4, &ip, |n, a| n.contains(a)) && !in_any(&X4, &ip, |n, a| n.contains(a));
    !private
}

fn addr6(ip: Ipv6Addr) -> bool {
    if let Some(v) = ip.to_ipv4_mapped() {
        return addr4(v);
    }
    let private = in_any(&P6, &ip, |n, a| n.contains(a)) && !in_any(&X6, &ip, |n, a| n.contains(a));
    !private
}

/// Python 3.13 `ipaddress.ip_address(..).is_global`, IPv4-mapped unwrapped.
pub fn is_global_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => addr4(a),
        IpAddr::V6(a) => addr6(a),
    }
}

/// Network variant: private iff both the network and broadcast address fall in the same
/// private block and neither is in an exception; IPv4 is also non-global when both ends
/// lie in 100.64.0.0/10.
pub fn is_global_net(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => {
            let (lo, hi) = (n.network(), n.broadcast());
            if S4.iter().any(|s| s.contains(&lo) && s.contains(&hi)) {
                return false;
            }
            let excepted = X4.iter().any(|x| x.contains(&lo) || x.contains(&hi));
            let private = P4.iter().any(|b| b.contains(&lo) && b.contains(&hi));
            !(private && !excepted)
        }
        IpNet::V6(n) => {
            let (lo, hi) = (n.network(), n.broadcast());
            let excepted = X6.iter().any(|x| x.contains(&lo) || x.contains(&hi));
            let private = P6.iter().any(|b| b.contains(&lo) && b.contains(&hi));
            !(private && !excepted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_sizes_are_pinned() {
        assert_eq!(P4.len(), 14);
        assert_eq!(X4.len(), 2);
        assert_eq!(P6.len(), 11);
        assert_eq!(X6.len(), 6);
    }
}
