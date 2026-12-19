//! The routing table file. `build_streams` reads `VmHWM`, which is per process, so the other tests in this binary
//! run in parallel threads and must stay small: they build a handful of prefixes and add no measurable memory.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use asnb_net::IpNet;
use asnb_store::StoreError;
use asnb_store::routes::{RouteHit, Routes, RoutesBuilder};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn build(dir: &Path, rows: &[(&str, u32)]) -> (u64, u64) {
    let mut b = RoutesBuilder::begin(dir).unwrap();
    for (p, a) in rows {
        b.insert(&net(p), *a).unwrap();
    }
    b.finish(|_, _| Ok(())).unwrap()
}

#[test]
fn routes_build_swap_and_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let routes = Routes::open(dir.path());
    assert!(!routes.exists());
    assert_eq!(routes.prefixes(1).unwrap(), None);
    assert_eq!(routes.prefixes_many(&[1]).unwrap(), None);
    assert_eq!(routes.lookup(ip("11.0.1.1")).unwrap(), None);

    let counts = build(
        dir.path(),
        &[
            ("11.0.0.0/8", 1),
            ("11.0.0.0/16", 2),
            ("11.0.0.0/16", 3),
            ("2a00::/32", 4),
        ],
    );
    assert_eq!(counts, (2, 1));
    assert!(routes.exists());
    let want = Some(RouteHit {
        asns: vec![2, 3],
        prefix: Some(net("11.0.0.0/16")),
    });
    assert_eq!(routes.lookup(ip("11.0.1.1")).unwrap(), want);
    assert_eq!(routes.lookup(ip("::ffff:11.0.1.1")).unwrap(), want);
    assert_eq!(
        routes.lookup(ip("11.9.9.9")).unwrap(),
        Some(RouteHit {
            asns: vec![1],
            prefix: Some(net("11.0.0.0/8"))
        })
    );
    assert_eq!(
        routes.lookup(ip("2a00:0:1::1")).unwrap(),
        Some(RouteHit {
            asns: vec![4],
            prefix: Some(net("2a00::/32"))
        })
    );
    assert_eq!(
        routes.lookup(ip("12.0.0.1")).unwrap(),
        Some(RouteHit {
            asns: vec![],
            prefix: None
        })
    );
    assert_eq!(routes.prefixes(1).unwrap(), Some(vec!["11.0.0.0/8".to_owned()]));
    assert_eq!(routes.prefixes(99).unwrap(), Some(vec![]));
    assert_eq!(
        routes.prefixes_many(&[1, 2, 99]).unwrap(),
        Some(BTreeMap::from([
            (1, vec!["11.0.0.0/8".to_owned()]),
            (2, vec!["11.0.0.0/16".to_owned()]),
            (99, vec![])
        ]))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("routes.db")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // a second build replaces the file, and the open Routes sees it
    build(dir.path(), &[("11.0.0.0/8", 5)]);
    assert_eq!(routes.prefixes(1).unwrap(), Some(vec![]));
    assert_eq!(routes.prefixes(5).unwrap(), Some(vec!["11.0.0.0/8".to_owned()]));
    assert!(!dir.path().join("routes.db.new").exists());
}

#[test]
fn many_asns_are_read_in_chunks() {
    let dir = tempfile::tempdir().unwrap();
    build(dir.path(), &[("11.0.0.0/8", 1200)]);
    let asns: Vec<u32> = (1..=1300).collect();
    let got = Routes::open(dir.path()).prefixes_many(&asns).unwrap().unwrap();
    assert_eq!(got.len(), 1300);
    assert_eq!(got[&1200], ["11.0.0.0/8"]);
    assert!(got[&1].is_empty());
}

#[test]
fn aborted_build_leaves_the_old_file() {
    let dir = tempfile::tempdir().unwrap();
    build(dir.path(), &[("11.0.0.0/8", 1)]);
    let before = fs::read(dir.path().join("routes.db")).unwrap();
    let mut b = RoutesBuilder::begin(dir.path()).unwrap();
    b.insert(&net("12.0.0.0/8"), 2).unwrap();
    assert!(dir.path().join("routes.db.new").exists());
    drop(b);
    assert_eq!(fs::read(dir.path().join("routes.db")).unwrap(), before);
    assert!(!dir.path().join("routes.db.new").exists());
}

#[test]
fn implausible_build_is_discarded_and_counts_are_unique() {
    let dir = tempfile::tempdir().unwrap();
    build(dir.path(), &[("11.0.0.0/8", 1)]);
    let before = fs::read(dir.path().join("routes.db")).unwrap();
    let mut b = RoutesBuilder::begin(dir.path()).unwrap();
    for (p, a) in [("11.0.0.0/16", 1), ("11.0.0.0/16", 2), ("2a00::/32", 3)] {
        b.insert(&net(p), a).unwrap();
    }
    let err = b
        .finish(|v4, v6| {
            assert_eq!((v4, v6), (1, 1));
            Err("too small".to_owned())
        })
        .unwrap_err();
    assert!(matches!(&err, StoreError::Invalid(m) if m == "too small"), "{err:?}");
    assert_eq!(fs::read(dir.path().join("routes.db")).unwrap(), before);
    assert!(!dir.path().join("routes.db.new").exists());
}

/// Peak resident memory (`VmHWM`, kB) of this process.
#[cfg(target_os = "linux")]
fn vm_hwm_kb() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// 1.6 million prefixes (about the size of the real table) are inserted one at a time; the builder must not hold them.
/// Only meaningful in an optimised build: the debug build returns early.
#[test]
#[cfg(target_os = "linux")]
fn build_streams() {
    if cfg!(debug_assertions) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let before = vm_hwm_kb();
    let mut b = RoutesBuilder::begin(dir.path()).unwrap();
    for i in 0..1_600_000_u32 {
        // distinct /24s over 11.0.0.0 .. 111.x, and /48s for the rest
        let prefix = if i < 1_000_000 {
            IpNet::new(IpAddr::from((0x0B00_0000_u32 + (i << 8)).to_be_bytes()), 24).unwrap()
        } else {
            let hi = u128::from(0x2a00_0000_u32 + (i - 1_000_000)) << 96;
            IpNet::new(IpAddr::from(hi.to_be_bytes()), 32).unwrap()
        };
        b.insert(&prefix, 64_500 + i % 5_000).unwrap();
    }
    let counts = b.finish(|_, _| Ok(())).unwrap();
    assert_eq!(counts, (1_000_000, 600_000));
    let grown = vm_hwm_kb().saturating_sub(before);
    eprintln!("RSS growth: {grown} kB");
    assert!(grown < 64 * 1024, "peak RSS grew by {grown} kB");
}
