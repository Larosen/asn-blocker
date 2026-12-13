#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_net::*;
use proptest::prelude::*;

fn n(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn size4(v: &[IpNet]) -> u64 {
    v4_addresses(v)
}

#[test]
fn subtract_carves_hole() {
    let r = subtract(&[n("10.0.0.0/16")], &[n("10.0.5.0/24")]);
    assert_eq!(size4(&r), 65536 - 256);
    assert!(
        r.iter()
            .all(|x| !x.contains(&n("10.0.5.0/24")) && !n("10.0.5.0/24").contains(x))
    );
}
#[test]
fn subtract_full_cover_and_disjoint() {
    assert!(subtract(&[n("10.0.0.0/24")], &[n("10.0.0.0/16")]).is_empty());
    assert_eq!(
        subtract(&[n("10.0.0.0/24")], &[n("192.168.0.0/16")]),
        vec![n("10.0.0.0/24")]
    );
}
#[test]
fn subtract_mixed_versions_and_many_exemptions() {
    let mut ex: Vec<IpNet> = (0..256).step_by(2).map(|i| n(&format!("10.{i}.0.0/16"))).collect();
    ex.push(n("2001:db8:1::/48"));
    let r = subtract(&[n("10.0.0.0/8"), n("2001:db8::/32")], &ex);
    assert_eq!(size4(&r), (1u64 << 24) / 2);
    assert!(
        r.iter()
            .all(|x| !x.contains(&n("2001:db8:1::/48")) && !n("2001:db8:1::/48").contains(x))
    );
}
#[test]
fn subtract_exemption_starting_before_source() {
    assert!(subtract(&[n("10.0.1.0/24")], &[n("10.0.0.0/23")]).is_empty());
}
#[test]
fn subtract_edges_of_address_space() {
    let r = subtract(&[n("0.0.0.0/0")], &[n("0.0.0.0/1")]);
    assert_eq!(r, vec![n("128.0.0.0/1")]);
    let r = subtract(&[n("::/0")], &[n("::/1")]);
    assert_eq!(r, vec![n("8000::/1")]);
    assert!(subtract(&[n("::/0")], &[n("::/0")]).is_empty());
    let r = subtract(
        &[n("255.255.255.255/32"), n("255.255.255.254/32")],
        &[n("255.255.255.255/32")],
    );
    assert_eq!(r, vec![n("255.255.255.254/32")]);
    assert_eq!(subtract(&[n("10.0.0.0/8")], &[]), vec![n("10.0.0.0/8")]);
}
#[test]
fn parse_lenient_zeroes_host_bits_and_drops_garbage() {
    assert_eq!(
        parse_lenient([" 5.9.1.1/16", "1.2.3.4", "2001:db8::1", "nope", "1.2.3.4/33"]),
        vec![n("5.9.0.0/16"), n("1.2.3.4/32"), n("2001:db8::1/128")]
    );
}
/// Exactly what Python's `ipaddress.ip_network(str(v).strip(), strict=False)` (app/netset.py) accepts. The expected
/// values are Python 3.13's output (scratch script in the final-fix report); a zone (`%eth0`) is not part of the
/// network: `IpNet` has none, and the address range is the same.
#[test]
fn parse_lenient_accepts_what_python_accepts() {
    let cases: &[(&str, Option<&str>)] = &[
        (" 5.9.1.1/16", Some("5.9.0.0/16")),
        ("1.2.3.4", Some("1.2.3.4/32")),
        ("2001:db8::1", Some("2001:db8::1/128")),
        ("nope", None),
        ("1.2.3.4/33", None),
        ("10.0.0.0/255.255.0.0", Some("10.0.0.0/16")),
        ("10.0.0.0/0.0.255.255", Some("10.0.0.0/16")),
        ("1.2.3.4/024", Some("1.2.3.0/24")),
        ("1.2.3.4/0000000000000000000024", Some("1.2.3.0/24")),
        ("1.2.3.4/032", Some("1.2.3.4/32")),
        ("1.2.3.4/00", Some("0.0.0.0/0")),
        ("1.2.3.4/0", Some("0.0.0.0/0")),
        ("1.2.3.4/+24", None),
        ("1.2.3.4/-0", None),
        ("1.2.3.4/ 24", None),
        ("1.2.3.4/24 ", Some("1.2.3.0/24")),
        ("1.2.3.4/", None),
        ("/24", None),
        ("1.2.3.4//24", None),
        ("1.2.3.4/24/1", None),
        ("1.2.3.4/0x18", None),
        ("1.2.3.4/24.0", None),
        ("1.2.3.4/1e1", None),
        ("1.2.3.4/\u{ff12}\u{ff14}", None),
        ("1.2.3.4/99999999999999999999", None),
        ("10.1.2.3/255.255.255.0", Some("10.1.2.0/24")),
        ("10.1.2.3/0.0.0.255", Some("10.1.2.0/24")),
        ("1.2.3.4/0.0.0.0", Some("0.0.0.0/0")),
        ("1.2.3.4/255.255.255.255", Some("1.2.3.4/32")),
        ("1.2.3.4/255.255.255.254", Some("1.2.3.4/31")),
        ("1.2.3.4/0.0.0.1", Some("1.2.3.4/31")),
        ("1.2.3.4/128.0.0.0", Some("0.0.0.0/1")),
        ("1.2.3.4/127.255.255.255", Some("0.0.0.0/1")),
        ("1.2.3.4/0.255.255.255", Some("1.0.0.0/8")),
        ("1.2.3.4/255.0.255.0", None),
        ("1.2.3.4/1.0.0.0", None),
        ("1.2.3.4/255.255.000.000", None),
        ("1.2.3.4/255.255.255.0.0", None),
        ("1.2.3.4/ 255.255.0.0", None),
        ("1.2.3.4/0.0.0.255 ", Some("1.2.3.0/24")),
        ("2001:db8::1/064", Some("2001:db8::/64")),
        ("2001:db8::1/0128", Some("2001:db8::1/128")),
        ("::/0000", Some("::/0")),
        ("2001:db8::1/129", None),
        ("2001:db8::1/+64", None),
        ("2001:db8::1/ffff:ffff::", None),
        ("2001:db8::/32/1", None),
        ("::ffff:1.2.3.4/120", Some("::ffff:1.2.3.0/120")),
        ("::1.2.3.4", Some("::102:304/128")),
        ("1:2:3:4:5:6:1.2.3.4", Some("1:2:3:4:5:6:102:304/128")),
        ("1::2:3:4:5:6:7", Some("1:0:2:3:4:5:6:7/128")),
        ("FE80::1", Some("fe80::1/128")),
        ("0001:0db8::", Some("1:db8::/128")),
        ("00001:db8::", None),
        ("1:2:3:4:5:6:7:8:9", None),
        (":1::", None),
        ("1:::2", None),
        ("[::1]", None),
        ("::ffff:01.2.3.4", None),
        ("fe80::1%eth0", Some("fe80::1/128")),
        ("fe80::1%eth0/64", Some("fe80::/64")),
        ("fe80::1%eth0/0064", Some("fe80::/64")),
        ("fe80::1%eth 0", Some("fe80::1/128")),
        ("::ffff:1.2.3.4%x", Some("::ffff:1.2.3.4/128")),
        ("::%x/0", Some("::/0")),
        ("fe80::1%", None),
        ("fe80::1%a%b", None),
        ("fe80::/64%eth0", None),
        ("1.2.3.4%eth0", None),
        ("1.2.3.4/32%x", None),
        ("01.2.3.4", None),
        ("1.2.3", None),
        ("1.2.3.4.5", None),
        ("", None),
        ("\u{1c}1.2.3.4\u{1f}", Some("1.2.3.4/32")),
        ("\u{a0}1.2.3.4\u{3000}", Some("1.2.3.4/32")),
        ("1.2.3.4/24\u{a}", Some("1.2.3.0/24")),
        ("\u{9}2001:db8::/32\u{d}\u{a}", Some("2001:db8::/32")),
        ("\u{180e}1.2.3.4", None),
        ("1.2.3.4\u{200b}", None),
        ("1.2.3.4 /24", None),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|&(input, want)| {
            let want: Vec<IpNet> = want.map(n).into_iter().collect();
            let got = parse_lenient([input]);
            (got != want).then(|| format!("{input:?}: got {got:?}, Python {want:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}
#[test]
fn collapse_orders_v4_before_v6_and_merges() {
    assert_eq!(
        collapse([
            n("2001:db8::/33"),
            n("10.0.1.0/24"),
            n("10.0.0.0/24"),
            n("2001:db8:8000::/33")
        ]),
        vec![n("10.0.0.0/23"), n("2001:db8::/32")]
    );
    assert_eq!(
        collapse([n("10.0.0.0/8"), n("10.1.0.0/16"), n("10.0.0.0/8")]),
        vec![n("10.0.0.0/8")]
    );
    assert_eq!(collapse([n("0.0.0.0/1"), n("128.0.0.0/1")]), vec![n("0.0.0.0/0")]);
    assert_eq!(collapse([n("::/1"), n("8000::/1")]), vec![n("::/0")]);
}
#[test]
fn containing_treats_ipv4_mapped_as_ipv4() {
    let c = [n("10.0.0.0/8"), n("192.168.0.0/16")];
    assert_eq!(containing(&c, "10.1.2.3".parse().unwrap()), vec![&c[0]]);
    let d = [n("1.2.3.0/24")];
    assert_eq!(containing(&d, "::ffff:1.2.3.4".parse().unwrap()), vec![&d[0]]);
    assert!(containing(&d, "::ffff:1.2.4.4".parse().unwrap()).is_empty());
    let m = [n("::ffff:0:0/96")];
    assert_eq!(containing(&m, "::ffff:1.2.3.4".parse().unwrap()), vec![&m[0]]);
    assert!(containing(&m, "1.2.3.4".parse().unwrap()).is_empty());
}
#[test]
fn unmap_only_mapped() {
    assert_eq!(
        unmap("::ffff:1.2.3.4".parse().unwrap()),
        "1.2.3.4".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(
        unmap("2001:db8::1".parse().unwrap()),
        "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
    );
}
#[test]
fn space_units() {
    assert_eq!(
        v6_units(&[n("2001:db8::/32"), n("2001:db8:1:2::/64")]),
        (1u128 << 16) + 1
    );
    assert_eq!(v6_units(&[n("::/0")]), 1u128 << 48);
    assert_eq!(v4_addresses(&[n("0.0.0.0/0"), n("::/0")]), 1u64 << 32);
}

fn arb_net() -> impl Strategy<Value = IpNet> {
    prop_oneof![
        (any::<u32>(), 0u8..=32)
            .prop_map(|(a, p)| { IpNet::new(std::net::Ipv4Addr::from(a).into(), p).unwrap().trunc() }),
        (any::<u128>(), 0u8..=128)
            .prop_map(|(a, p)| { IpNet::new(std::net::Ipv6Addr::from(a).into(), p).unwrap().trunc() }),
    ]
}

/// /24-granular v4 nets inside 10.0.0.0/16 for brute-force comparison.
fn arb_v4_24() -> impl Strategy<Value = IpNet> {
    (0u32..256).prop_map(|i| n(&format!("10.0.{i}.0/24")))
}

/// /48-granular v6 nets inside 2001:db8::/40.
fn arb_v6_48() -> impl Strategy<Value = IpNet> {
    (0u32..256).prop_map(|i| n(&format!("2001:db8:{i:x}::/48")))
}

fn want_len(s: &[IpNet], e: &[IpNet]) -> u128 {
    (0..256u32)
        .filter(|&i| {
            let x = n(&format!("2001:db8:{i:x}::/48"));
            s.iter().any(|c| c.contains(&x)) && !e.iter().any(|c| c.contains(&x))
        })
        .count() as u128
}

proptest! {
    #[test]
    fn no_panic_and_disjoint(s in prop::collection::vec(arb_net(), 0..12), e in prop::collection::vec(arb_net(), 0..12)) {
        let r = subtract(&s, &e);
        for x in &r {
            for y in &e {
                prop_assert!(!x.contains(y) && !y.contains(x));
            }
        }
        let _ = (v4_addresses(&r), v6_units(&r));
        let cs = collapse(s.clone());
        for x in &r {
            prop_assert!(cs.iter().any(|c| c.contains(x)), "{x} outside collapse(s)");
        }
    }

    #[test]
    fn subtract_accounts_for_intersection(s in prop::collection::vec(arb_v4_24(), 0..20), e in prop::collection::vec(arb_v4_24(), 0..20)) {
        let r = subtract(&s, &e);
        let covered = |set: &[IpNet], i: u32| {
            let x = n(&format!("10.0.{i}.0/24"));
            set.iter().any(|c| c.contains(&x))
        };
        let got: Vec<u32> = (0..256u32).filter(|&i| covered(&r, i)).collect();
        let want: Vec<u32> = (0..256u32).filter(|&i| covered(&s, i) && !covered(&e, i)).collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(v4_addresses(&r), (0..256u32).filter(|&i| covered(&s, i) && !covered(&e, i)).count() as u64 * 256);
    }

    #[test]
    fn subtract_v6_exact_membership(s in prop::collection::vec(arb_v6_48(), 0..20), e in prop::collection::vec(arb_v6_48(), 0..20)) {
        let r = subtract(&s, &e);
        let covered = |set: &[IpNet], i: u32| {
            let x = n(&format!("2001:db8:{i:x}::/48"));
            set.iter().any(|c| c.contains(&x))
        };
        let got: Vec<u32> = (0..256u32).filter(|&i| covered(&r, i)).collect();
        let want: Vec<u32> = (0..256u32).filter(|&i| covered(&s, i) && !covered(&e, i)).collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(v6_units(&r), want_len(&s, &e));
    }

    #[test]
    fn collapse_idempotent(s in prop::collection::vec(arb_net(), 0..16)) {
        let once = collapse(s);
        prop_assert_eq!(collapse(once.clone()), once);
    }
}

/// Expectations made by Python: `ipaddress.ip_network(s, strict=True)`, printed as "network_address/prefixlen"
/// (IPv6 zones removed: an `IpNet` has none), None where it raises ValueError. The one-liner is in the task report:
///   python -c 'import ipaddress,json,sys; ...' over these inputs.
const STRICT: &[(&str, Option<&str>)] = &[
    ("192.0.2.0/24", Some("192.0.2.0/24")),
    ("192.0.2.1/24", None),
    ("192.0.2.1", Some("192.0.2.1/32")),
    ("192.0.2.0/255.255.255.0", Some("192.0.2.0/24")),
    ("192.0.2.0/0.0.0.255", Some("192.0.2.0/24")),
    ("192.0.2.1/0.0.0.255", None),
    ("10.0.0.0/8", Some("10.0.0.0/8")),
    ("0.0.0.0/0", Some("0.0.0.0/0")),
    ("0.0.0.1/0", None),
    ("0.0.0.0/0.0.0.0", Some("0.0.0.0/0")),
    ("1.2.3.4/0.0.0.0", None),
    ("1.2.3.4/255.255.255.255", Some("1.2.3.4/32")),
    ("192.0.2.0/33", None),
    ("192.0.2.0/024", Some("192.0.2.0/24")),
    ("192.0.2.0/000", None),
    ("192.0.2.0/", None),
    ("/24", None),
    ("", None),
    ("192.0.2.0", Some("192.0.2.0/32")),
    (" 192.0.2.0/24", None),
    ("192.0.2.0/24 ", None),
    ("192.0.2.0/24\n", None),
    ("\t192.0.2.0/24", None),
    ("192.0.2.0/+24", None),
    ("192.0.2.0/2_4", None),
    ("192.0.2.0/\u{662}\u{664}", None),
    ("192.0.2.0//24", None),
    ("192.0.2.00/24", None),
    ("192.0.2.0/255.0.255.0", None),
    ("192.0.2.0/24/24", None),
    ("1.2.3/24", None),
    ("2001:db8::/32", Some("2001:db8::/32")),
    ("2001:db8::1/32", None),
    ("2001:db8::1", Some("2001:db8::1/128")),
    ("2001:db8::/129", None),
    ("2001:db8::/0.0.0.0", None),
    ("2001:db8::/ffff::", None),
    ("fe80::%eth0/64", Some("fe80::/64")),
    ("fe80::1%eth0/64", None),
    ("fe80::1%eth0", Some("fe80::1/128")),
    ("fe80::%/64", None),
    ("fe80::%a%b/64", None),
    ("::/0", Some("::/0")),
    ("::1/128", Some("::1/128")),
    ("::ffff:192.0.2.0/120", Some("::ffff:192.0.2.0/120")),
    ("::ffff:192.0.2.1/120", None),
    ("2001:DB8::/32", Some("2001:db8::/32")),
    ("2001:0db8:0:0:0:0:0:0/32", Some("2001:db8::/32")),
    ("2001:db8::/032", Some("2001:db8::/32")),
    ("1:2:3:4:5:6:7:8/128", Some("1:2:3:4:5:6:7:8/128")),
    ("1::2::3/64", None),
];

#[test]
fn parse_strict_matches_python() {
    for (input, expected) in STRICT {
        let want = expected.map(n);
        assert_eq!(parse_strict(input), want, "{input:?}");
    }
}

#[test]
fn parse_strict_is_stricter_than_lenient_only_in_trim_and_host_bits() {
    // what lenient accepts after trimming and truncating, strict refuses as is
    assert_eq!(parse_lenient([" 192.0.2.1/24 "]), vec![n("192.0.2.0/24")]);
    assert_eq!(parse_strict(" 192.0.2.1/24 "), None);
    assert_eq!(parse_strict("192.0.2.1/24"), None);
    // and where both accept, they agree
    for (input, expected) in STRICT.iter().filter(|(_, e)| e.is_some()) {
        assert_eq!(
            parse_lenient([*input]),
            vec![n(expected.unwrap_or_default())],
            "{input:?}"
        );
    }
}
