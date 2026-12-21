#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_net::{IpNet, map::*};
fn n(s: &str) -> IpNet {
    s.parse().unwrap()
}
#[test]
fn hilbert_corners() {
    assert_eq!(hilbert_d2xy(0), (0, 0));
    assert_eq!(hilbert_d2xy(u16::MAX), (255, 0));
    for d in [1u16, 777, 40000, 65534] {
        let (x, y) = hilbert_d2xy(d);
        assert_eq!(hilbert_xy2d(x, y), d);
    }
}
#[test]
fn hilbert_is_a_bijection() {
    let mut seen = vec![false; 65_536];
    for d in 0..=u16::MAX {
        let (x, y) = hilbert_d2xy(d);
        assert_eq!(hilbert_xy2d(x, y), d);
        seen[usize::from(x) * 256 + usize::from(y)] = true;
    }
    assert!(seen.iter().all(|&s| s));
}
#[test]
fn coverage_rules() {
    let c = Coverage::from_ranges(
        &[n("1.0.0.0/8"), n("2.3.0.0/24")],
        &[n("2.3.0.0/17"), n("2001:db8::/32")],
    );
    assert_eq!(c.ban(256), 1.0);
    assert!((c.ban(2 * 256 + 3) - 256.0 / 65536.0).abs() < 1e-6);
    assert_eq!(c.captcha(2 * 256 + 3), 0.5);
    assert_eq!(c.ban_addresses(), (1 << 24) + 256);
    assert_eq!(c.v6_ranges(), 1);
    let b = c.to_bytes();
    assert_eq!(b.len(), 131_072);
    assert_eq!(b[256], 255);
    assert_eq!(b[65_536 + 2 * 256 + 3], 128);
}
#[test]
fn duplicates_and_overlaps_count_once() {
    let c = Coverage::from_ranges(
        &[n("2.3.4.0/24"), n("2.3.4.0/24"), n("2.3.0.0/16"), n("2.3.4.0/25")],
        &[],
    );
    assert_eq!(c.ban_addresses(), 65_536);
    assert_eq!(c.ban(2 * 256 + 3), 1.0);
    let d = Coverage::from_ranges(&[n("2.3.4.0/24"), n("2.3.4.0/24")], &[]);
    assert_eq!(d.ban_addresses(), 256);
}
#[test]
fn whole_space_and_edges() {
    let c = Coverage::from_ranges(&[n("0.0.0.0/0")], &[n("255.255.255.255/32")]);
    assert_eq!(c.ban_addresses(), 1 << 32);
    assert_eq!(c.ban(65_535), 1.0);
    assert_eq!(c.captcha(65_535), 1.0 / 65_536.0);
    // a single address is still visible on the map
    assert_eq!(c.to_bytes()[131_071], 1);
    assert_eq!(c.to_bytes()[131_070], 0);
}
#[test]
fn reserved_blocks() {
    assert!(is_reserved_block(10 * 256));
    assert!(is_reserved_block(100 * 256 + 127));
    assert!(!is_reserved_block(100 * 256 + 128));
    assert!(is_reserved_block(255 * 256 + 255));
    assert!(!is_reserved_block(256));
    assert!(is_reserved_block(172 * 256 + 31));
    assert!(!is_reserved_block(172 * 256 + 32));
}
#[test]
fn coverage_of_200k_prefixes_under_200ms() {
    let nets: Vec<IpNet> = (0..200_000u32)
        .map(|i| n(&format!("{}.{}.{}.0/24", 1 + i / 65_536, (i / 256) % 256, i % 256)))
        .collect();
    let t = std::time::Instant::now();
    let c = Coverage::from_ranges(&nets, &[]);
    let el = t.elapsed();
    eprintln!("perf: {el:?}");
    assert!(c.ban_addresses() > 0);
    if !cfg!(debug_assertions) {
        assert!(el.as_millis() < 200, "{el:?}");
    }
}
