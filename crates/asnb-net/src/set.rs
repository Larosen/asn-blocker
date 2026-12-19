//! Prefix set arithmetic: lenient parsing, collapsing, subtraction, membership.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Inclusive address interval, widened to `u128` for both families.
type Interval = (u128, u128);

/// Parse CIDRs or bare IPs; trims, zeroes host bits, drops invalid entries. Accepts exactly what Python's
/// `ipaddress.ip_network(str(v).strip(), strict=False)` accepts: a decimal prefix with any number of leading zeros, an
/// IPv4 netmask (`/255.255.0.0`) or hostmask (`/0.0.255.255`), an IPv6 zone (`fe80::1%eth0`, not kept: an `IpNet` has
/// none).
pub fn parse_lenient<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<IpNet> {
    values.into_iter().filter_map(parse_network).collect()
}

/// Behaves as Python's `ipaddress.ip_network(s, strict=True)`: the same grammar as [`parse_lenient`], but nothing is
/// stripped and a network with host bits set is refused (`192.0.2.1/24` is `None`, `192.0.2.1` is `192.0.2.1/32`).
pub fn parse_strict(s: &str) -> Option<IpNet> {
    let net = parse_split(s)?;
    (net.addr() == net.network()).then_some(net)
}

fn parse_network(v: &str) -> Option<IpNet> {
    // Python's str.strip() also removes U+001C..U+001F, which are not Unicode White_Space
    let v = v.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
    parse_split(v).map(|n| n.trunc())
}

/// Address and optional mask, host bits kept.
fn parse_split(v: &str) -> Option<IpNet> {
    let (addr, mask) = match v.split_once('/') {
        Some((addr, mask)) => (addr, Some(mask)),
        None => (v, None),
    };
    let addr = parse_address(addr)?;
    let prefix = match mask {
        None => max_prefix(addr),
        Some(mask) => parse_prefix(mask, addr)?,
    };
    IpNet::new(addr, prefix).ok()
}

fn max_prefix(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// IPv4 (no leading zeros, as in Python), or IPv6 with an optional zone that is dropped.
fn parse_address(s: &str) -> Option<IpAddr> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    let addr = match s.split_once('%') {
        Some((_, zone)) if zone.is_empty() || zone.contains('%') => return None,
        Some((addr, _)) => addr,
        None => s,
    };
    addr.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Python's `_make_netmask`: ASCII digits (leading zeros allowed) up to the family's length; for IPv4 also a dotted
/// netmask, else a dotted hostmask (so `0.0.0.0` is /0 and `255.255.255.255` is /32).
fn parse_prefix(mask: &str, addr: IpAddr) -> Option<u8> {
    if !mask.is_empty() && mask.bytes().all(|b| b.is_ascii_digit()) {
        let digits = mask.trim_start_matches('0');
        let len = if digits.is_empty() {
            0
        } else {
            digits.parse::<u8>().ok()?
        };
        return (len <= max_prefix(addr)).then_some(len);
    }
    let IpAddr::V4(_) = addr else {
        return None;
    };
    let bits = u32::from(mask.parse::<Ipv4Addr>().ok()?);
    netmask_len(bits).or_else(|| netmask_len(!bits))
}

/// The prefix length of a contiguous netmask (ones, then zeros), `None` for any other pattern.
fn netmask_len(bits: u32) -> Option<u8> {
    let ones = bits.leading_ones();
    (ones == 32 || bits << ones == 0).then_some(ones as u8)
}

fn net_interval(net: &IpNet) -> Interval {
    match net {
        IpNet::V4(n) => (u128::from(u32::from(n.network())), u128::from(u32::from(n.broadcast()))),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// Split nets into sorted, merged (overlapping or adjacent) intervals per family: (v4, v6).
fn intervals(nets: impl IntoIterator<Item = IpNet>) -> (Vec<Interval>, Vec<Interval>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for net in nets {
        match net {
            IpNet::V4(_) => v4.push(net_interval(&net)),
            IpNet::V6(_) => v6.push(net_interval(&net)),
        }
    }
    (merge(v4), merge(v6))
}

fn merge(mut v: Vec<Interval>) -> Vec<Interval> {
    v.sort_unstable();
    let mut out: Vec<Interval> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Minimal CIDR cover of an inclusive range (largest aligned block first).
fn range_to_nets(start: u128, end: u128, v6: bool, out: &mut Vec<IpNet>) {
    let bits: u32 = if v6 { 128 } else { 32 };
    let mut cur = start;
    while cur <= end {
        let span = end - cur;
        let fit = if span == u128::MAX {
            128
        } else {
            127 - (span + 1).leading_zeros()
        };
        let host = cur.trailing_zeros().min(fit).min(bits);
        let prefix = (bits - host) as u8;
        let net = if v6 {
            Ipv6Net::new(Ipv6Addr::from(cur), prefix).map(IpNet::V6)
        } else {
            Ipv4Net::new(Ipv4Addr::from(cur as u32), prefix).map(IpNet::V4)
        };
        match net {
            Ok(n) => out.push(n),
            Err(_) => return, // unreachable: prefix <= bits
        }
        if host >= 128 {
            return;
        }
        match cur.checked_add(1u128 << host) {
            Some(next) => cur = next,
            None => return,
        }
    }
}

fn to_nets(v4: &[Interval], v6: &[Interval]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for &(s, e) in v4 {
        range_to_nets(s, e, false, &mut out);
    }
    for &(s, e) in v6 {
        range_to_nets(s, e, true, &mut out);
    }
    out
}

/// Minimal CIDR cover of the union: all IPv4 ascending, then all IPv6 ascending.
pub fn collapse(nets: impl IntoIterator<Item = IpNet>) -> Vec<IpNet> {
    let (v4, v6) = intervals(nets);
    to_nets(&v4, &v6)
}

fn subtract_intervals(source: &[Interval], exempt: &[Interval]) -> Vec<Interval> {
    let mut out = Vec::new();
    let mut j = 0;
    for &(s, e) in source {
        // Skip exemptions entirely before this source interval (inputs are sorted).
        while j < exempt.len() && exempt[j].1 < s {
            j += 1;
        }
        let mut cur = s;
        let mut done = false;
        let mut k = j;
        while k < exempt.len() && exempt[k].0 <= e {
            let (xs, xe) = exempt[k];
            if xs > cur {
                out.push((cur, xs - 1));
            }
            if xe >= e {
                done = true;
                break;
            }
            cur = xe + 1;
            k += 1;
        }
        if !done {
            out.push((cur, e));
        }
    }
    out
}

/// `source` minus `exempt`, collapsed.
pub fn subtract(source: &[IpNet], exempt: &[IpNet]) -> Vec<IpNet> {
    let (s4, s6) = intervals(source.iter().copied());
    let (e4, e6) = intervals(exempt.iter().copied());
    to_nets(&subtract_intervals(&s4, &e4), &subtract_intervals(&s6, &e6))
}

/// IPv4-mapped IPv6 becomes IPv4; everything else is unchanged.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Nets containing `ip` as written or in its unmapped form, in input order.
pub fn containing(cidrs: &[IpNet], ip: IpAddr) -> Vec<&IpNet> {
    let plain = unmap(ip);
    cidrs.iter().filter(|n| n.contains(&ip) || n.contains(&plain)).collect()
}

/// Total number of IPv4 addresses (IPv6 nets ignored).
pub fn v4_addresses(nets: &[IpNet]) -> u64 {
    nets.iter()
        .map(|n| match n {
            IpNet::V4(n) => 1u64 << (32 - u32::from(n.prefix_len())),
            IpNet::V6(_) => 0,
        })
        .fold(0u64, u64::saturating_add)
}

/// Total IPv6 space in /48 units, each net counting at least one.
pub fn v6_units(nets: &[IpNet]) -> u128 {
    nets.iter()
        .map(|n| match n {
            IpNet::V6(n) => 1u128 << 48u32.saturating_sub(u32::from(n.prefix_len())),
            IpNet::V4(_) => 0,
        })
        .fold(0u128, u128::saturating_add)
}
