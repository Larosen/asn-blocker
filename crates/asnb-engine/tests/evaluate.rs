#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_engine::error::{EngineError, EvalError};
use asnb_engine::evaluate::{Drop, Evaluation, Ranges, evaluate, evaluate_with, status_of};
use asnb_engine::explain::{Decision, Explanation, explain};
use asnb_engine::gather::{Parts, gather};
use asnb_engine::inputs::{DropEntry, Inputs, Session, VpnIps};
use asnb_engine::lookup::{Mode, RoutingStatus};
use asnb_net::{IpNet, subtract};
use asnb_sources::vpn::VpnEntry;
use asnb_sources::{FakeData, FakeSources, SourceError, VpnList};
use asnb_store::policies::{Block, Effect, NewPolicy, Origin, Policy, Source, upsert};
use common::{T0, fixture_with};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn pol(id: i64, source: Source, value: &str, effect: Effect, locked: bool) -> Policy {
    Policy {
        id,
        source,
        value: value.to_owned(),
        effect,
        locked,
        name: String::new(),
        note: String::new(),
        origin: Origin::Manual,
        created: 0.0,
        updated: 0.0,
        expires_at: None,
    }
}

/// The prefixes and lists of test_engine.py and test_policy.py, with the given policies (listing order: source, value).
fn inputs(mut policies: Vec<Policy>) -> Inputs {
    policies.sort_by(|a, b| (a.source.as_str(), &a.value).cmp(&(b.source.as_str(), &b.value)));
    let prefixes = [
        (1, vec!["11.0.0.0/16"]),
        (2, vec!["11.0.0.0/8", "2a00:1::/32"]),
        (3, vec!["11.0.7.0/24"]),
        (5, vec!["11.5.0.0/16"]),
        (9, vec!["11.9.0.0/16"]),
    ];
    Inputs {
        now: T0,
        include_ipv6: false,
        vpn_modes: BTreeMap::new(),
        policies,
        prefixes: prefixes
            .into_iter()
            .map(|(a, p)| (a, p.into_iter().map(str::to_owned).collect()))
            .collect(),
        vpn: BTreeMap::from([(
            "nordvpn".to_owned(),
            VpnIps {
                name: "NordVPN".to_owned(),
                by_country: BTreeMap::from([("DE".to_owned(), vec!["11.0.5.9".to_owned()])]),
            },
        )]),
        spamhaus: Some(vec![DropEntry {
            asn: 9,
            name: "BADNET".to_owned(),
            cc: "XX".to_owned(),
        }]),
        sessions: Vec::new(),
        routing: RoutingStatus {
            fresh: false,
            prefixes: 0,
            updated: None,
        },
        asn_names: BTreeMap::from([(1, "One".to_owned()), (2, "Two".to_owned())]),
        problems: Vec::new(),
    }
}

fn expire(i: &mut Inputs, id: i64, at: f64) {
    i.policies.iter_mut().find(|p| p.id == id).unwrap().expires_at = Some(at);
}

fn session() -> Session {
    Session {
        ip: ip("11.0.9.9"),
        user: "root".to_owned(),
        line: "pts/0".to_owned(),
        since: 0,
    }
}

fn run(i: &Inputs) -> (Evaluation, Vec<String>) {
    let mut log = Vec::new();
    let e = evaluate(i, &mut |l| log.push(l)).unwrap();
    (e, log)
}

fn status(e: &Evaluation, ip_text: &str) -> Option<Block> {
    status_of(ip(ip_text), &e.ranges)
}

fn all_nets(r: &Ranges) -> impl Iterator<Item = &IpNet> {
    r.ban.iter().chain(&r.captcha)
}

/// test_engine.py: AS1 ban, AS2 captcha, exempt AS3, exempt 11.1.0.0/16, NordVPN DE 11.0.5.9 (exact), IPv6 off.
fn engine_policies() -> Vec<Policy> {
    vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Asn, "2", Effect::Captcha, false),
        pol(3, Source::Asn, "3", Effect::Allow, false),
        pol(4, Source::Cidr, "11.1.0.0/16", Effect::Allow, false),
        pol(5, Source::Vpn, "nordvpn:DE", Effect::Allow, false),
    ]
}

#[test]
fn engine_fixture_ranges() {
    let i = inputs(engine_policies());
    let (e, log) = run(&i);
    assert_eq!(status(&e, "11.0.5.9"), None, "exact VPN carve");
    assert_eq!(status(&e, "11.0.5.10"), Some(Block::Ban));
    assert_eq!(
        status(&e, "11.0.6.9"),
        Some(Block::Ban),
        "the unselected country is not exempt"
    );
    assert_eq!(status(&e, "11.0.7.1"), None, "exempt ASN");
    assert_eq!(status(&e, "11.1.2.3"), None, "manual exemption");
    assert_eq!(status(&e, "11.0.1.1"), Some(Block::Ban), "no captcha under a ban");
    assert_eq!(status(&e, "11.200.0.1"), Some(Block::Captcha));
    assert!(all_nets(&e.ranges).all(|n| n.addr().is_ipv4()), "IPv6 is off");
    assert!(
        e.ranges
            .ban
            .iter()
            .all(|b| e.ranges.captcha.iter().all(|c| !b.contains(c) && !c.contains(b)))
    );
    assert!(
        e.exempt
            .contains(&("11.0.5.9/32".to_owned(), "VPN NordVPN DE".to_owned()))
    );
    let pos = |t: &str| {
        log.iter()
            .position(|l| l.starts_with(t))
            .unwrap_or_else(|| panic!("no line {t}: {log:#?}"))
    };
    assert_eq!(log[0], "Collecting exemptions");
    assert_eq!(log[1], "  NordVPN DE: 1 server IPs");
    assert_eq!(log[2], "  Exempt AS3: 1 prefixes");
    assert_eq!(
        log[3],
        "  Self-protection: 0 IPs, 0 ASNs never blocked, 0 ASNs at most captcha"
    );
    assert_eq!(
        log[4],
        "Collecting ASN ranges – from RIPEstat (no current local routing table)"
    );
    assert_eq!(log[5], "  AS1 One -> ban: 1 prefixes");
    assert_eq!(log[6], "  AS2 Two -> captcha: 1 prefixes");
    assert_eq!(log[7], "Carving out exemptions");
    assert!(pos("  ban: ") == 8 && log.len() == 9, "{log:#?}");
    assert_eq!(
        log[8],
        format!(
            "  ban: {} ranges, captcha: {} ranges, 22 exempt networks",
            e.ranges.ban.len(),
            e.ranges.captcha.len()
        )
    );

    // the VPN as network: the whole /24 is exempt, and the log says so
    let mut net_mode = i.clone();
    net_mode
        .vpn_modes
        .insert("nordvpn".to_owned(), asnb_store::settings::VpnMode::Net);
    let (e, log) = run(&net_mode);
    assert_eq!(status(&e, "11.0.5.10"), None);
    assert_eq!(log[1], "  NordVPN DE: 1 server IPs (as network)");

    // IPv6 on: AS2's IPv6 prefix is captcha
    let mut v6 = i.clone();
    v6.include_ipv6 = true;
    assert_eq!(status(&run(&v6).0, "2a00:1::1"), Some(Block::Captcha));

    // poisoned prefixes are dropped with a warning; non-public space and a protected address are never blocked
    let mut poisoned = inputs(vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Ip, "8.8.8.8", Effect::Allow, true),
    ]);
    poisoned.include_ipv6 = true;
    poisoned.prefixes.insert(
        1,
        [
            "0.0.0.0/1",
            "::/0",
            "10.0.0.0/8",
            "127.0.0.0/8",
            "192.168.0.0/16",
            "8.8.8.0/24",
            "11.0.0.0/16",
        ]
        .map(str::to_owned)
        .to_vec(),
    );
    let (e, log) = run(&poisoned);
    assert!(
        log.contains(&"  WARNING AS1: ignored implausibly large prefixes 0.0.0.0/1, ::/0".to_owned()),
        "{log:#?}"
    );
    for blocked in ["10.1.1.1", "127.0.0.1", "192.168.1.1", "8.8.8.8", "1.1.1.1"] {
        assert_eq!(status(&e, blocked), None, "{blocked}");
    }
    assert_eq!(status(&e, "8.8.8.9"), Some(Block::Ban));
    assert_eq!(status(&e, "11.0.1.1"), Some(Block::Ban));

    // an implausible exemption is ignored, not applied
    let mut wide = i.clone();
    wide.prefixes.insert(3, vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]);
    let (e, log) = run(&wide);
    assert!(
        log.iter()
            .any(|l| l.starts_with("  WARNING exempt AS3: ignored implausibly large prefixes"))
    );
    assert_eq!(status(&e, "11.0.1.1"), Some(Block::Ban));

    // protecting ::ffff:11.0.1.5 protects 11.0.1.5
    let mut mapped = i.clone();
    mapped
        .policies
        .push(pol(9, Source::Ip, "::ffff:11.0.1.5", Effect::Allow, true));
    let (e, _) = run(&mapped);
    assert_eq!(status(&e, "11.0.1.5"), None);
    assert_eq!(status(&e, "11.0.1.6"), Some(Block::Ban));
    assert_eq!(e.guard, vec![(net("11.0.1.5/32"), "Self-protection".to_owned())]);
    assert_eq!(status(&e, "::ffff:11.0.1.6"), Some(Block::Ban), "status_of unmaps");
}

fn explained(i: &Inputs, ip_text: &str) -> Explanation {
    let (e, _) = run(i);
    explain(i, &e, ip(ip_text))
}

fn ids(x: &Explanation) -> Vec<(i64, bool)> {
    x.matches.iter().map(|m| (m.policy.id, m.wins)).collect()
}

#[test]
fn policy_fixture_explain() {
    // AS1 ban + AS2 captcha
    let i = inputs(vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Asn, "2", Effect::Captcha, false),
    ]);
    let x = explained(&i, "11.0.1.1");
    assert_eq!(x.decision, Some(Decision::Ban));
    assert_eq!(ids(&x), [(1, true), (2, false)]);
    assert_eq!(x.matches[0].via, "11.0.0.0/16");
    let x = explained(&i, "11.200.0.1");
    assert_eq!(x.decision, Some(Decision::Captcha));
    assert_eq!(ids(&x), [(2, true)]);
    let x = explained(&i, "12.0.0.1");
    assert_eq!((x.decision, x.matches.len(), x.implicit.len()), (None, 0, 0));

    // allow beats everything; the VPN server and the SSH session
    let mut i = inputs(vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(3, Source::Asn, "3", Effect::Allow, false),
        pol(5, Source::Vpn, "nordvpn:DE", Effect::Allow, false),
    ]);
    i.sessions = vec![session()];
    let x = explained(&i, "11.0.7.1");
    assert_eq!(x.decision, Some(Decision::Allow));
    assert_eq!(ids(&x), [(3, true), (1, false)]);
    let x = explained(&i, "11.0.5.9");
    assert_eq!(x.decision, Some(Decision::Allow));
    assert_eq!(
        (
            x.matches[0].policy.id,
            x.matches[0].policy.value.as_str(),
            x.matches[0].wins
        ),
        (5, "nordvpn:DE", true)
    );
    assert_eq!(x.matches[0].via, "11.0.5.9/32");
    // D-11.1: allowed by an SSH session only, so the ban covering the address does not "win"
    let x = explained(&i, "11.0.9.9");
    assert_eq!(x.decision, Some(Decision::Allow));
    assert_eq!(x.implicit, ["SSH session root@pts/0"]);
    assert_eq!(ids(&x), [(1, false)]);
    let x = explained(&i, "10.1.2.3");
    assert_eq!(
        (x.decision, x.implicit),
        (Some(Decision::Allow), vec!["Non-public range".to_owned()])
    );

    // cap: AS2 ban + AS5 locked cap
    let i = inputs(vec![
        pol(2, Source::Asn, "2", Effect::Ban, false),
        pol(5, Source::Asn, "5", Effect::Cap, true),
    ]);
    let x = explained(&i, "11.5.1.1");
    assert_eq!(x.decision, Some(Decision::Captcha));
    assert!(x.capped);
    assert_eq!(ids(&x), [(5, false), (2, true)]);
    assert_eq!(x.matches[0].policy.source, Source::Asn);
    assert_eq!(x.matches[0].policy.effect, Effect::Cap);
    let (e, _) = run(&i);
    assert_eq!(status(&e, "11.5.1.1"), Some(Block::Captcha));
    assert_eq!(status(&e, "11.6.1.1"), Some(Block::Ban));
    let x = explained(&i, "11.6.1.1");
    assert!(!x.capped && x.decision == Some(Decision::Ban));

    // a locked allow ranks before an unlocked one
    let i = inputs(vec![
        pol(7, Source::Cidr, "11.0.1.0/24", Effect::Allow, false),
        pol(6, Source::Ip, "11.0.1.5", Effect::Allow, true),
    ]);
    let x = explained(&i, "11.0.1.5");
    assert_eq!(ids(&x), [(6, true), (7, false)]);
    assert_eq!(x.matches[0].via, "11.0.1.5");

    // Spamhaus: the list matches through the ASN on it; an expired rule does not match
    let mut i = inputs(vec![
        pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false),
        pol(1, Source::Asn, "1", Effect::Ban, false),
    ]);
    expire(&mut i, 1, 1.0);
    let x = explained(&i, "11.9.0.1");
    assert_eq!(x.decision, Some(Decision::Ban));
    assert_eq!(
        (x.matches[0].policy.source, x.matches[0].policy.value.as_str()),
        (Source::List, "spamhaus-asndrop")
    );
    assert_eq!(x.matches[0].via, "AS9 on the list");
    assert!(x.matches[0].wins);
    let x = explained(&i, "11.0.1.1");
    assert_eq!((x.decision, x.matches.len()), (None, 0), "AS1's rule expired");

    // an explicit captcha rule beats the list, in the run and in the explanation
    let i = inputs(vec![
        pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false),
        pol(9, Source::Asn, "9", Effect::Captcha, false),
    ]);
    let x = explained(&i, "11.9.0.1");
    assert_eq!(x.decision, Some(Decision::Captcha));
    assert_eq!(ids(&x), [(9, true)]);
    assert_eq!(status(&run(&i).0, "11.9.0.1"), Some(Block::Captcha));

    // a match whose network was dropped is shown and never wins
    let mut i = inputs(vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Asn, "2", Effect::Captcha, false),
    ]);
    let x = explained(&i, "2a00:1::5");
    assert_eq!((x.decision, ids(&x)), (None, vec![(2, false)]));
    assert_eq!(x.matches[0].dropped, Some(Drop::Ipv6Off));
    i.include_ipv6 = true;
    let x = explained(&i, "2a00:1::5");
    assert_eq!((x.decision, ids(&x)), (Some(Decision::Captcha), vec![(2, true)]));
}

#[test]
fn evaluation_and_explanation_agree() {
    let base = vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Asn, "2", Effect::Captcha, false),
        pol(3, Source::Asn, "3", Effect::Allow, false),
        pol(4, Source::Cidr, "11.1.0.0/16", Effect::Allow, false),
        pol(5, Source::Asn, "5", Effect::Cap, true),
        pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false),
    ];
    let mut i = inputs(base.clone());
    i.sessions = vec![session()];
    let (e, _) = run(&i);
    let ips = [
        "11.0.1.1",
        "11.0.7.1",
        "11.1.2.3",
        "11.5.1.1",
        "11.9.0.1",
        "11.200.0.1",
        "11.0.9.9",
        "12.0.0.1",
    ];
    for s in ips {
        let x = explain(&i, &e, ip(s));
        let from_decision = match x.decision {
            Some(Decision::Ban) => Some(Block::Ban),
            Some(Decision::Captcha) => Some(Block::Captcha),
            Some(Decision::Allow) | None => None,
        };
        assert_eq!(from_decision, status(&e, s), "{s}");
    }
    let x = explain(&i, &e, ip("11.0.9.9"));
    assert!(x.decision == Some(Decision::Allow) && x.matches.iter().all(|m| !m.wins));
    assert_eq!(explain(&i, &e, ip("11.5.1.1")).decision, Some(Decision::Captcha));
    assert_eq!(explain(&i, &e, ip("11.9.0.1")).decision, Some(Decision::Ban));
    assert_eq!(explain(&i, &e, ip("11.1.2.3")).decision, Some(Decision::Allow));

    // D-11.2a: a /7 from a ban ASN is implausible; the run ignores it and so does the explanation
    let mut wide = inputs(vec![pol(4, Source::Asn, "4", Effect::Ban, false)]);
    wide.prefixes.insert(4, vec!["4.0.0.0/7".to_owned()]);
    let (e, _) = run(&wide);
    assert_eq!(status(&e, "4.0.0.1"), None);
    let x = explain(&wide, &e, ip("4.0.0.1"));
    assert_eq!(x.decision, None);
    assert_eq!(
        (x.matches.len(), x.matches[0].dropped, x.matches[0].wins),
        (1, Some(Drop::Implausible), false)
    );

    // D-11.2b: the list blocks all prefixes of its ASNs, also where another ASN announces a more specific one
    let mut spec = inputs(vec![pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false)]);
    spec.prefixes.insert(7, vec!["11.9.0.0/24".to_owned()]);
    let (e, _) = run(&spec);
    assert_eq!(status(&e, "11.9.0.77"), Some(Block::Ban));
    let x = explain(&spec, &e, ip("11.9.0.77"));
    assert_eq!(
        (x.decision, x.matches[0].via.as_str()),
        (Some(Decision::Ban), "AS9 on the list")
    );
}

#[test]
fn protection_holds_for_every_rule_mix() {
    // 11.6/16 and 2a00:6::/32 belong to a protected ASN 6; AS10 announces non-public space
    let guard_ips = ["11.0.9.9", "11.9.0.5"];
    for mask in 0..16u8 {
        let (spamhaus, cidr, capped, v6) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0, mask & 8 != 0);
        let mut policies = vec![
            pol(1, Source::Asn, "1", Effect::Ban, false),
            pol(2, Source::Asn, "2", Effect::Ban, false),
            pol(6, Source::Asn, "6", Effect::Allow, true),
            pol(10, Source::Asn, "10", Effect::Ban, false),
            pol(11, Source::Ip, "11.9.0.5", Effect::Allow, true),
        ];
        if spamhaus {
            policies.push(pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false));
        }
        if cidr {
            policies.push(pol(12, Source::Cidr, "11.0.9.0/24", Effect::Ban, false));
            policies.push(pol(13, Source::Cidr, "0.0.0.0/0", Effect::Ban, false));
        }
        if capped {
            policies.push(pol(5, Source::Asn, "5", Effect::Cap, true));
        }
        let mut i = inputs(policies);
        i.include_ipv6 = v6;
        i.sessions = vec![session()];
        i.prefixes
            .insert(6, vec!["11.6.0.0/16".to_owned(), "2a00:6::/32".to_owned()]);
        i.prefixes.insert(
            10,
            vec![
                "10.0.0.0/8".to_owned(),
                "192.168.0.0/16".to_owned(),
                "fe80::/10".to_owned(),
            ],
        );
        i.spamhaus = Some(
            [6, 9, 5, 10]
                .map(|asn| DropEntry {
                    asn,
                    name: String::new(),
                    cc: String::new(),
                })
                .to_vec(),
        );
        let (e, _) = run(&i);
        let protected: Vec<IpNet> = guard_ips
            .iter()
            .map(|s| IpNet::from(ip(s)))
            .chain(["11.6.0.0/16", "2a00:6::/32"].map(net))
            .chain(["10.0.0.0/8", "192.168.0.0/16", "fe80::/10", "224.0.0.0/3", "0.0.0.0/8"].map(net))
            .collect();
        for p in protected {
            for r in [&e.ranges.ban, &e.ranges.captcha] {
                assert_eq!(subtract(&[p], r), vec![p], "mask {mask}: {p} touched");
            }
        }
        if capped {
            let cap = [net("11.5.0.0/16")];
            assert_eq!(
                subtract(&cap, &e.ranges.ban),
                cap.to_vec(),
                "mask {mask}: the capped set holds a ban"
            );
        }
        assert!(all_nets(&e.ranges).all(|n| v6 || n.addr().is_ipv4()));
        assert!(
            e.ranges
                .ban
                .iter()
                .all(|b| e.ranges.captcha.iter().all(|c| !b.contains(c) && !c.contains(b)))
        );
    }
}

#[test]
fn broken_subtract_aborts() {
    let mut i = inputs(engine_policies());
    i.sessions = vec![session()];
    let err = evaluate_with(&i, &mut |_| {}, &|a, _| a.to_vec()).unwrap_err();
    assert_eq!(
        err,
        EvalError::SelfProtectionViolated(
            "Self-protection violated: 11.0.9.9 (SSH session root@pts/0) would be hit by ban – run aborted".to_owned()
        )
    );
    // locked networks and protected ASNs are checked as well, not only addresses
    let mut p = inputs(vec![
        pol(1, Source::Asn, "1", Effect::Ban, false),
        pol(2, Source::Cidr, "11.0.0.0/20", Effect::Allow, true),
    ]);
    p.sessions.clear();
    let err = evaluate_with(&p, &mut |_| {}, &|a, _| a.to_vec()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Self-protection violated: 11.0.0.0/20 (Self-protection) would be hit by ban – run aborted"
    );
}

fn nord_ips(count: u32) -> Vec<String> {
    (0..count)
        .map(|k| format!("{}.{}.{}.1", 20 + (k >> 16), (k >> 8) & 255, k & 255))
        .collect()
}

#[tokio::test]
async fn fail_closed_and_limits() {
    // exempt and protected ASNs without prefixes stop the run
    for (policy, text) in [
        (
            pol(1, Source::Asn, "7", Effect::Allow, false),
            "Exempt AS7: no prefixes",
        ),
        (
            pol(1, Source::Asn, "7", Effect::Allow, true),
            "Self-protection AS7: no prefixes",
        ),
        (
            pol(1, Source::Asn, "7", Effect::Cap, false),
            "Self-protection AS7: no prefixes",
        ),
    ] {
        let mut i = inputs(vec![policy]);
        i.prefixes.insert(7, Vec::new());
        let err = evaluate(&i, &mut |_| {}).unwrap_err();
        assert_eq!(err, EvalError::NoPrefixes(text.to_owned()));
    }
    // missing entries are errors too, unless gathering named them as problems
    for (policy, text) in [
        (
            pol(1, Source::Asn, "3", Effect::Allow, false),
            "Exempt AS3: no prefixes",
        ),
        (
            pol(1, Source::Asn, "3", Effect::Allow, true),
            "Self-protection AS3: no prefixes",
        ),
        (
            pol(1, Source::Asn, "3", Effect::Cap, true),
            "Self-protection AS3: no prefixes",
        ),
    ] {
        let mut i = inputs(vec![policy]);
        i.prefixes.remove(&3);
        assert_eq!(
            evaluate(&i, &mut |_| {}).unwrap_err(),
            EvalError::NoPrefixes(text.to_owned())
        );
        i.problems.push("AS3: prefixes not loaded yet".to_owned());
        assert!(evaluate(&i, &mut |_| {}).is_ok());
    }
    let mut i = inputs(vec![pol(5, Source::Vpn, "nordvpn:DE", Effect::Allow, false)]);
    i.vpn.get_mut("nordvpn").unwrap().by_country.clear();
    assert_eq!(
        evaluate(&i, &mut |_| {}).unwrap_err().to_string(),
        "NordVPN DE: no server IPs found – the provider no longer lists this country; remove it under VPN exemptions"
    );
    i.vpn.clear();
    assert!(evaluate(&i, &mut |_| {}).is_err());
    i.problems.push("NordVPN server list not loaded yet".to_owned());
    assert!(evaluate(&i, &mut |_| {}).is_ok());
    let mut i = inputs(vec![pol(5, Source::Vpn, "bogus:DE", Effect::Allow, false)]);
    assert_eq!(
        evaluate(&i, &mut |_| {}).unwrap_err().to_string(),
        "Unknown VPN provider bogus – remove it under VPN exemptions"
    );
    i.problems
        .push("Unknown VPN provider bogus – remove it under VPN exemptions".to_owned());
    assert!(evaluate(&i, &mut |_| {}).is_ok());

    // ... but a block rule without prefixes just contributes nothing
    let mut i = inputs(vec![pol(1, Source::Asn, "7", Effect::Ban, false)]);
    i.prefixes.insert(7, Vec::new());
    assert!(run(&i).0.ranges.ban.is_empty());

    // the VPN space cap: 65,537 /24 networks are over 2^24 addresses, 65,536 are not
    let mut i = inputs(vec![pol(5, Source::Vpn, "nordvpn:DE", Effect::Allow, false)]);
    i.vpn_modes
        .insert("nordvpn".to_owned(), asnb_store::settings::VpnMode::Net);
    i.vpn
        .get_mut("nordvpn")
        .unwrap()
        .by_country
        .insert("DE".to_owned(), nord_ips(65_537));
    assert_eq!(
        evaluate(&i, &mut |_| {}).unwrap_err(),
        EvalError::VpnSpace(
            "VPN exemptions would cover 16,777,472 IPv4 addresses (limit 16,777,216) – a server list looks broken or \
             manipulated; run stopped, CrowdSec unchanged"
                .to_owned()
        )
    );
    i.vpn
        .get_mut("nordvpn")
        .unwrap()
        .by_country
        .insert("DE".to_owned(), nord_ips(65_536));
    assert!(evaluate(&i, &mut |_| {}).is_ok());

    // an expired Spamhaus list policy is inactive, and so are expired rules
    let mut i = inputs(vec![
        pol(8, Source::List, "spamhaus-asndrop", Effect::Ban, false),
        pol(1, Source::Asn, "1", Effect::Ban, false),
    ]);
    expire(&mut i, 8, T0 - 1.0);
    expire(&mut i, 1, T0);
    let (e, log) = run(&i);
    assert!(
        e.ranges.ban.is_empty() && !log.iter().any(|l| l.contains("Spamhaus")),
        "{log:#?}"
    );
    expire(&mut i, 8, T0 + 1.0);
    assert_eq!(status(&run(&i).0, "11.9.0.1"), Some(Block::Ban));

    // gather fails closed on an unknown provider and on a vanished country
    let data = FakeData {
        vpn: BTreeMap::from([(
            "nordvpn".to_owned(),
            VpnList {
                entries: vec![VpnEntry {
                    cc: "DE".to_owned(),
                    country: "Germany".to_owned(),
                    value: "11.0.5.9".to_owned(),
                }],
                source: None,
            },
        )]),
        ..FakeData::default()
    };
    let f = fixture_with(FakeSources::new(data));
    let parts = Parts {
        db: f.db.clone(),
        lookup: f.lookup.clone(),
        sources: f.sources.clone(),
        env: f.env.clone(),
    };
    let put = |value: &'static str| {
        let row = NewPolicy {
            source: Source::Vpn,
            value: value.to_owned(),
            effect: Effect::Allow,
            locked: false,
            name: String::new(),
            note: String::new(),
            origin: Origin::Manual,
            expires_at: None,
        };
        f.db.write(move |tx| upsert(tx, &[row], T0))
    };
    put("bogus:DE").await.unwrap();
    let err = gather(&parts, Mode::Fresh).await.unwrap_err();
    assert!(matches!(err, EngineError::Source(SourceError::Invalid(_))));
    assert_eq!(
        err.to_string(),
        "Unknown VPN provider bogus – remove it under VPN exemptions"
    );
    f.db.write(|tx| asnb_store::policies::delete(tx, &asnb_store::policies::Filter::default()))
        .await
        .unwrap();
    put("nordvpn:NO").await.unwrap();
    let err = gather(&parts, Mode::Fresh).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "NordVPN NO: no server IPs found – the provider no longer lists this country; remove it under VPN exemptions"
    );
    // the same data in local-only mode is a problem, not an error
    let i = gather(&parts, Mode::LocalOnly).await.unwrap();
    assert_eq!(i.problems.len(), 1, "{:?}", i.problems);
}

fn put_all(rows: &[(Source, &str, Effect, bool)]) -> Vec<NewPolicy> {
    rows.iter()
        .map(|(source, value, effect, locked)| NewPolicy {
            source: *source,
            value: (*value).to_owned(),
            effect: *effect,
            locked: *locked,
            name: String::new(),
            note: String::new(),
            origin: Origin::Manual,
            expires_at: None,
        })
        .collect()
}

fn parts_of(f: &common::Fixture) -> Parts {
    Parts {
        db: f.db.clone(),
        lookup: f.lookup.clone(),
        sources: f.sources.clone(),
        env: f.env.clone(),
    }
}

#[tokio::test]
async fn local_only_explain_does_no_io() {
    let rows = put_all(&[
        (Source::Asn, "64510", Effect::Allow, false),
        (Source::Asn, "64511", Effect::Ban, false),
        (Source::List, "spamhaus-asndrop", Effect::Ban, false),
        (Source::Vpn, "nordvpn:DE", Effect::Allow, false),
    ]);
    let nord = VpnList {
        entries: vec![VpnEntry {
            cc: "DE".to_owned(),
            country: "Germany".to_owned(),
            value: "30.0.0.9".to_owned(),
        }],
        source: None,
    };
    let data = FakeData {
        prefixes: BTreeMap::from([
            (64510, vec!["20.0.0.0/16".to_owned()]),
            (64511, vec!["21.0.0.0/16".to_owned()]),
            (64512, vec!["22.0.0.0/16".to_owned()]),
        ]),
        spamhaus: vec![asnb_sources::spamhaus::DropEntry {
            asn: 64512,
            name: "BAD".to_owned(),
            cc: "XX".to_owned(),
        }],
        vpn: BTreeMap::from([("nordvpn".to_owned(), nord)]),
        ..FakeData::default()
    };

    // nothing is loaded and every source fails: local-only gathering reports and does not call
    let mut failing = FakeSources::new(data.clone());
    for m in ["announced_prefixes", "network_info", "spamhaus_asndrop", "vpn_servers"] {
        failing.fail(m, SourceError::Invalid("must not be called".to_owned()));
    }
    let f = fixture_with(failing);
    let r = rows.clone();
    f.db.write(move |tx| upsert(tx, &r, T0)).await.unwrap();
    let i = gather(&parts_of(&f), Mode::LocalOnly).await.unwrap();
    assert!(f.sources.calls().is_empty(), "{:?}", f.sources.calls());
    assert_eq!(
        i.problems,
        [
            "NordVPN server list not loaded yet",
            "Spamhaus ASN-DROP list not loaded yet",
            "AS64510: prefixes not loaded yet",
            "AS64511: prefixes not loaded yet",
        ]
    );
    assert!(i.prefixes.is_empty() && i.vpn.is_empty() && i.spamhaus.is_none());
    let (e, _) = run(&i);
    let x = explain(&i, &e, ip("20.0.0.1"));
    assert_eq!((x.decision, x.matches.len(), x.problems.len()), (None, 0, 4));
    assert!(f.sources.calls().is_empty());

    // with the data cached, local-only gathering gives what a cached run gives, without further calls
    let g = fixture_with(FakeSources::new(data));
    let r = rows.clone();
    g.db.write(move |tx| upsert(tx, &r, T0)).await.unwrap();
    g.env.set_sessions(vec![session()]);
    let cached = gather(&parts_of(&g), Mode::Cached).await.unwrap();
    assert_eq!(cached.sessions, [session()]);
    assert!(
        asnb_engine::env::Env::system("/u".into(), "/s".into())
            .sessions()
            .is_empty()
    );
    let calls = g.sources.calls().len();
    assert!(calls > 0);
    let local = gather(&parts_of(&g), Mode::LocalOnly).await.unwrap();
    assert_eq!(g.sources.calls().len(), calls);
    assert_eq!(local, cached);
    assert!(local.problems.is_empty());
    assert_eq!(cached.spamhaus.as_ref().map(Vec::len), Some(1));
    let (e, _) = run(&local);
    // a hostname among a country's servers is reported in local-only mode even when addresses exist
    let mut mixed = nord_list_with_host();
    mixed.entries.push(VpnEntry {
        cc: "DE".to_owned(),
        country: "Germany".to_owned(),
        value: "de1.nordvpn.com".to_owned(),
    });
    let h = fixture_with(FakeSources::new(FakeData {
        vpn: BTreeMap::from([("nordvpn".to_owned(), mixed)]),
        ..FakeData::default()
    }));
    h.db.write(|tx| upsert(tx, &put_all(&[(Source::Vpn, "nordvpn:DE", Effect::Allow, false)]), T0))
        .await
        .unwrap();
    gather(&parts_of(&h), Mode::Cached).await.unwrap();
    let mixed_local = gather(&parts_of(&h), Mode::LocalOnly).await.unwrap();
    assert_eq!(
        mixed_local.problems,
        ["NordVPN DE: server addresses are hostnames and not resolved here"]
    );
    assert_eq!(mixed_local.vpn["nordvpn"].by_country["DE"], ["30.0.0.9"]);
    for (s, want) in [
        ("20.0.0.1", Some(Decision::Allow)),
        ("21.0.0.1", Some(Decision::Ban)),
        ("22.0.0.1", Some(Decision::Ban)),
        ("30.0.0.9", Some(Decision::Allow)),
        ("23.0.0.1", None),
    ] {
        assert_eq!(explain(&local, &e, ip(s)).decision, want, "{s}");
    }
    let x = explain(&local, &e, ip("22.0.0.1"));
    assert_eq!(
        (x.matches[0].via.as_str(), x.matches[0].wins),
        ("AS64512 on the list", true)
    );
    assert!(
        e.contributions
            .iter()
            .any(|c| c.kind == asnb_engine::evaluate::Kind::Spamhaus)
    );
}

fn nord_list_with_host() -> VpnList {
    VpnList {
        entries: vec![VpnEntry {
            cc: "DE".to_owned(),
            country: "Germany".to_owned(),
            value: "30.0.0.9".to_owned(),
        }],
        source: None,
    }
}
