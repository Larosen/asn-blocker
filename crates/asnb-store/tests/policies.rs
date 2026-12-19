#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_net::IpNet;
use asnb_store::Db;
use asnb_store::policies::exemptions::{self, Exempt};
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{
    Block, Effect, Filter, NewPolicy, Order, Origin, Source, expire, list, lists, set_effect, upsert, vpn,
};
use asnb_store::settings::{VpnMode, get, keys};

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    (dir, db)
}

fn rev(db: &Db) -> i64 {
    db.blocking_read(|c| get(c, &keys::CONFIG_REV)).unwrap()
}

fn all(db: &Db) -> Vec<asnb_store::policies::Policy> {
    db.blocking_read(|c| list(c, &Filter::default(), Order::Id)).unwrap()
}

fn new(source: Source, value: &str, effect: Effect, locked: bool) -> NewPolicy {
    NewPolicy {
        source,
        value: value.to_owned(),
        effect,
        locked,
        name: String::new(),
        note: String::new(),
        origin: Origin::Manual,
        expires_at: None,
    }
}

fn asn_rule(asn: u32, action: Block, expires_at: Option<f64>) -> NewAsnRule {
    NewAsnRule {
        asn,
        name: format!("AS{asn}"),
        action,
        note: String::new(),
        origin: Origin::Manual,
        expires_at,
    }
}

#[test]
fn upsert_keeps_created_and_skips_unchanged() {
    let (_d, db) = db();
    let row = |e| [new(Source::Asn, "64500", e, false)];
    let n = db.blocking_write(|tx| upsert(tx, &row(Effect::Ban), 1.0)).unwrap();
    assert_eq!((n.inserted, n.updated, n.unchanged), (1, 0, 0));
    assert_eq!(rev(&db), 1);
    let n = db.blocking_write(|tx| upsert(tx, &row(Effect::Ban), 2.0)).unwrap();
    assert_eq!((n.inserted, n.updated, n.unchanged), (0, 0, 1));
    assert_eq!(rev(&db), 1);
    assert_eq!(all(&db)[0].updated, 1.0);
    let n = db.blocking_write(|tx| upsert(tx, &row(Effect::Captcha), 3.0)).unwrap();
    assert_eq!((n.inserted, n.updated, n.unchanged), (0, 1, 0));
    let rows = all(&db);
    assert_eq!(rows.len(), 1, "ban and captcha are one group");
    assert_eq!(
        (rows[0].created, rows[0].updated, rows[0].effect),
        (1.0, 3.0, Effect::Captcha)
    );
    assert_eq!(rev(&db), 2);
}

#[test]
fn block_cap_and_allow_coexist_per_source() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        upsert(
            tx,
            &[
                new(Source::Asn, "1", Effect::Ban, false),
                new(Source::Asn, "1", Effect::Allow, false),
                new(Source::Asn, "1", Effect::Cap, true),
            ],
            1.0,
        )
    })
    .unwrap();
    assert_eq!(all(&db).len(), 3);
    assert_eq!(rev(&db), 1, "one bump per call");
    assert_eq!(
        db.blocking_read(|c| asnb_store::policies::count(
            c,
            &Filter {
                locked: Some(true),
                ..Filter::default()
            }
        ))
        .unwrap(),
        1
    );
}

#[test]
fn delete_returns_zero_for_nothing_and_does_not_bump() {
    let (_d, db) = db();
    db.blocking_write(|tx| rules::upsert(tx, &[asn_rule(5, Block::Ban, None)], 1.0))
        .unwrap();
    let before = rev(&db);
    assert_eq!(db.blocking_write(|tx| rules::delete(tx, &[6, 7])).unwrap(), 0);
    assert_eq!(rev(&db), before);
    assert_eq!(db.blocking_write(|tx| rules::delete(tx, &[5, 6])).unwrap(), 1);
    assert_eq!(rev(&db), before + 1);
    let none = Filter {
        source: Some(Source::Cidr),
        ..Filter::default()
    };
    assert_eq!(
        db.blocking_write(|tx| asnb_store::policies::delete(tx, &none)).unwrap(),
        0
    );
    assert_eq!(rev(&db), before + 1);
}

#[test]
fn expired_rules_are_inactive_everywhere() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        rules::upsert(
            tx,
            &[asn_rule(1, Block::Ban, Some(10.0)), asn_rule(2, Block::Captcha, None)],
            1.0,
        )?;
        // another expired policy is removed too, but is not an ASN rule
        upsert(
            tx,
            &[NewPolicy {
                expires_at: Some(5.0),
                ..new(Source::Cidr, "10.0.0.0/8", Effect::Allow, false)
            }],
            1.0,
        )
    })
    .unwrap();
    let r = db
        .blocking_read(|c| Ok((rules::active(c, 11.0)?, rules::count(c, 11.0)?, rules::list(c)?)))
        .unwrap();
    assert_eq!(r.0.keys().copied().collect::<Vec<_>>(), vec![2]);
    assert_eq!(r.1, 1);
    assert_eq!(
        r.2.len(),
        2,
        "list shows expired rules until the scheduler removes them"
    );
    let before = rev(&db);
    let gone = db.blocking_write(|tx| rules::expire(tx, 11.0)).unwrap();
    assert_eq!(gone, vec![(1, "AS1".to_owned(), Block::Ban)]);
    assert_eq!(rev(&db), before + 1);
    assert_eq!(all(&db).len(), 1);
    assert!(db.blocking_write(|tx| expire(tx, 11.0)).unwrap().is_empty());
    assert_eq!(rev(&db), before + 1);
}

#[test]
fn protect_is_one_transaction_and_replaces_the_mode() {
    let (_d, db) = db();
    let target = Protected::Asn(5);
    assert!(
        db.blocking_write(|tx| protection::add(tx, &target, "mine", ProtectMode::Exempt, 1.0))
            .unwrap()
    );
    assert!(
        db.blocking_write(|tx| protection::add(tx, &target, "mine", ProtectMode::Captcha, 2.0))
            .unwrap()
    );
    let rows = all(&db);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].locked);
    assert_eq!(rows[0].effect, Effect::Cap);
    let before = rev(&db);
    db.blocking_write(|tx| protection::add(tx, &target, "mine", ProtectMode::Captcha, 3.0))
        .unwrap();
    assert_eq!(rev(&db), before, "same protection again changes nothing");
    assert_eq!(all(&db)[0].id, rows[0].id);
    assert_eq!(
        db.blocking_write(|tx| protection::set_mode(tx, 9, ProtectMode::Exempt, 4.0))
            .unwrap(),
        None
    );
    assert_eq!(
        db.blocking_write(|tx| protection::set_mode(tx, 5, ProtectMode::Captcha, 4.0))
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        db.blocking_write(|tx| protection::set_mode(tx, 5, ProtectMode::Exempt, 5.0))
            .unwrap(),
        Some(true)
    );
    let p = db.blocking_read(protection::list).unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(
        (p[0].mode, p[0].note.as_str(), p[0].created),
        (ProtectMode::Exempt, "mine", 5.0)
    );
    let asns = |m| db.blocking_read(move |c| protection::asns(c, m)).unwrap();
    assert_eq!(asns(None).into_iter().collect::<Vec<_>>(), vec![5]);
    assert!(asns(Some(ProtectMode::Captcha)).is_empty());
    assert_eq!(db.blocking_write(|tx| protection::delete(tx, &target)).unwrap(), 1);
}

#[test]
fn protected_ips_are_stored_unmapped_and_read_as_written() {
    let (_d, db) = db();
    let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    db.blocking_write(|tx| protection::add(tx, &Protected::Ip(mapped), "ssh", ProtectMode::Captcha, 1.0))
        .unwrap();
    assert_eq!(all(&db)[0].value, "192.0.2.1");
    assert_eq!(all(&db)[0].effect, Effect::Allow, "an address is always exempt");
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO policies(source,value,effect,locked) VALUES('ip','198.51.100.7','allow',1)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let ips = db.blocking_read(protection::ips).unwrap();
    assert_eq!(
        ips.iter().map(|(ip, _)| ip.to_string()).collect::<Vec<_>>(),
        vec!["192.0.2.1", "198.51.100.7"]
    );
}

#[test]
fn apply_protection_turns_ban_into_captcha() {
    let (_d, db) = db();
    db.blocking_write(|tx| {
        rules::upsert(
            tx,
            &[asn_rule(7, Block::Ban, None), asn_rule(8, Block::Captcha, None)],
            1.0,
        )
    })
    .unwrap();
    let changed = db
        .blocking_write(|tx| rules::apply_protection(tx, &[7, 8, 9], ProtectMode::Captcha, 2.0))
        .unwrap();
    assert_eq!(changed, vec![7]);
    let rs = db.blocking_read(rules::list).unwrap();
    assert_eq!(
        rs.iter().map(|r| r.action).collect::<Vec<_>>(),
        vec![Block::Captcha, Block::Captcha]
    );
    assert_eq!(rs[0].updated, 2.0);
    let changed = db
        .blocking_write(|tx| rules::apply_protection(tx, &[7, 9], ProtectMode::Exempt, 3.0))
        .unwrap();
    assert_eq!(changed, vec![7]);
    assert_eq!(db.blocking_read(rules::list).unwrap().len(), 1);
    let none = Filter {
        source: Some(Source::Asn),
        ..Filter::default()
    };
    assert_eq!(
        db.blocking_write(|tx| set_effect(tx, &none, Effect::Ban, 4.0)).unwrap(),
        1
    );
}

#[test]
fn vpn_add_merges_modes() {
    let (_d, db) = db();
    db.blocking_write(|tx| vpn::select(tx, "nordvpn", &["DE".into(), "NL".into()], VpnMode::Net, 1.0))
        .unwrap();
    let modes = BTreeMap::from([("mullvad".to_owned(), VpnMode::Exact)]);
    let pairs = [
        ("mullvad".to_owned(), "SE".to_owned()),
        ("nordvpn".to_owned(), "DE".to_owned()),
    ];
    let n = db
        .blocking_write(|tx| vpn::add(tx, &pairs, &modes, Origin::Import, 2.0))
        .unwrap();
    assert_eq!(n, 1, "an existing pair is not added again");
    let stored = db.blocking_read(|c| get(c, &keys::VPN_MODES)).unwrap();
    assert_eq!(
        stored,
        BTreeMap::from([
            ("mullvad".to_owned(), VpnMode::Exact),
            ("nordvpn".to_owned(), VpnMode::Net)
        ])
    );
    let sel = db.blocking_read(vpn::selections).unwrap();
    assert_eq!(sel["nordvpn"], vec!["DE", "NL"]);
    assert_eq!(sel["mullvad"], vec!["SE"]);
    assert_eq!(db.blocking_read(vpn::count).unwrap(), 3);
}

#[test]
fn vpn_select_reports_changes_and_bumps_once() {
    let (_d, db) = db();
    let ccs = ["DE".to_owned(), "NL".to_owned()];
    assert!(
        db.blocking_write(|tx| vpn::select(tx, "nordvpn", &ccs, VpnMode::Net, 1.0))
            .unwrap()
    );
    assert_eq!(rev(&db), 1);
    assert!(
        !db.blocking_write(|tx| vpn::select(tx, "nordvpn", &ccs, VpnMode::Net, 2.0))
            .unwrap()
    );
    assert_eq!(rev(&db), 1);
    assert!(
        db.blocking_write(|tx| vpn::select(tx, "nordvpn", &ccs, VpnMode::Exact, 3.0))
            .unwrap()
    );
    assert!(
        db.blocking_write(|tx| vpn::select(tx, "nordvpn", &["DE".to_owned()], VpnMode::Exact, 4.0))
            .unwrap()
    );
    assert_eq!(db.blocking_read(vpn::selections).unwrap()["nordvpn"], vec!["DE"]);
    assert_eq!(rev(&db), 3);
}

#[test]
fn spamhaus_round_trip() {
    let (_d, db) = db();
    assert_eq!(db.blocking_read(lists::spamhaus).unwrap(), None);
    assert!(!db.blocking_write(|tx| lists::set_spamhaus(tx, None, 1.0)).unwrap());
    assert!(
        db.blocking_write(|tx| lists::set_spamhaus(tx, Some(Block::Ban), 1.0))
            .unwrap()
    );
    assert!(
        !db.blocking_write(|tx| lists::set_spamhaus(tx, Some(Block::Ban), 2.0))
            .unwrap()
    );
    assert!(
        db.blocking_write(|tx| lists::set_spamhaus(tx, Some(Block::Captcha), 3.0))
            .unwrap()
    );
    assert_eq!(db.blocking_read(lists::spamhaus).unwrap(), Some(Block::Captcha));
    assert_eq!(all(&db)[0].name, "Spamhaus ASN-DROP");
    assert!(db.blocking_write(|tx| lists::set_spamhaus(tx, None, 4.0)).unwrap());
    assert_eq!(db.blocking_read(lists::spamhaus).unwrap(), None);
}

/// Expected values from Python 3.13:
/// `python3 -c 'import ipaddress as i; [print(repr(x), str(i.ip_network(x, strict=False))) for x in [...]]'` for
/// networks, and `str(a.ipv4_mapped or a)` for addresses (`a = ip_address(x)`; IPv4 has no `ipv4_mapped`, so only
/// IPv6 inputs were mapped).
#[test]
fn canonical_text_matches_python() {
    let (_d, db) = db();
    let nets = [
        ("2001:DB8:0:0::/48", "2001:db8::/48"),
        ("10.1.2.3/8", "10.0.0.0/8"),
        ("2001:db8:0:1:0:0:0:1/64", "2001:db8:0:1::/64"),
        ("fe80::1%eth0/10", "fe80::/10"),
        ("0:0:0:0:0:0:0:1/128", "::1/128"),
        ("::/0", "::/0"),
        ("192.0.2.5/32", "192.0.2.5/32"),
    ];
    // Built directly, so host bits survive (parse_lenient already truncates): the store must do it.
    let items: Vec<_> = nets
        .iter()
        .map(|(input, _)| {
            let net = input
                .parse::<IpNet>()
                .unwrap_or_else(|_| asnb_net::parse_lenient([*input])[0]);
            (Exempt::Cidr(net), String::new())
        })
        .collect();
    assert_eq!("10.1.2.3/8".parse::<IpNet>().unwrap().addr().to_string(), "10.1.2.3");
    db.blocking_write(|tx| exemptions::add(tx, &items, Origin::Manual, 1.0))
        .unwrap();
    let mut stored: Vec<String> = all(&db).into_iter().map(|p| p.value).collect();
    let mut want: Vec<String> = nets.iter().map(|(_, w)| (*w).to_owned()).collect();
    stored.sort();
    want.sort();
    assert_eq!(stored, want);

    let ips = [
        ("::ffff:1.2.3.4", "1.2.3.4"),
        ("2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1"),
        ("2001:DB8::0:1", "2001:db8::1"),
        ("::1", "::1"),
        ("1.2.3.4", "1.2.3.4"),
    ];
    for (input, want) in ips {
        let ip: IpAddr = input.parse().unwrap();
        db.blocking_write(move |tx| protection::add(tx, &Protected::Ip(ip), "", ProtectMode::Exempt, 2.0))
            .unwrap();
        let stored = db
            .blocking_read(|c| {
                list(
                    c,
                    &Filter {
                        source: Some(Source::Ip),
                        ..Filter::default()
                    },
                    Order::Id,
                )
            })
            .unwrap();
        assert!(
            stored.iter().any(|p| p.value == want),
            "{input} -> {want}, stored {stored:?}"
        );
    }
}

#[test]
fn exemptions_roundtrip() {
    let (_d, db) = db();
    let net: IpNet = "203.0.113.0/24".parse().unwrap();
    let items = [
        (Exempt::Asn(64500), "isp".to_owned()),
        (Exempt::Cidr(net), "office".to_owned()),
    ];
    let n = db
        .blocking_write(|tx| exemptions::add(tx, &items, Origin::Manual, 1.0))
        .unwrap();
    assert_eq!(n.inserted, 2);
    assert_eq!(db.blocking_read(exemptions::count).unwrap(), 2);
    assert_eq!(db.blocking_read(exemptions::asns).unwrap(), vec![64500]);
    assert_eq!(
        db.blocking_read(exemptions::networks).unwrap(),
        vec![(net, "office".to_owned())]
    );
    assert_eq!(db.blocking_read(exemptions::list).unwrap(), items.to_vec());
    assert_eq!(
        db.blocking_write(|tx| exemptions::delete(tx, &Exempt::Asn(1))).unwrap(),
        0
    );
    assert_eq!(
        db.blocking_write(|tx| exemptions::delete(tx, &Exempt::Cidr(net)))
            .unwrap(),
        1
    );
}

#[test]
fn legacy_rows_read() {
    let (dir, _) = common::load_fixture("v0_quirks");
    let db = Db::open(dir.path()).unwrap();
    assert!(db.blocking_read(exemptions::asns).unwrap().contains(&0));
    db.blocking_read(rules::list).unwrap();
    db.blocking_read(protection::list).unwrap();
    db.blocking_read(vpn::selections).unwrap();
    db.blocking_read(lists::spamhaus).unwrap();
}

#[test]
fn unparsable_asn_value_is_an_error_naming_the_id() {
    let (_d, db) = db();
    let id = db
        .blocking_write(|tx| {
            tx.execute("INSERT INTO policies(source,value,effect) VALUES('asn','x','ban')", [])?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();
    let e = db.blocking_read(rules::list).unwrap_err().to_string();
    assert!(e.contains(&format!("policy {id}")), "{e}");
    let e = db.blocking_read(|c| rules::active(c, 1.0)).unwrap_err().to_string();
    assert!(e.contains(&format!("policy {id}")), "{e}");
}

#[test]
fn rules_delete_and_apply_protection_bump_once_per_call() {
    let (_d, db) = db();
    let three = [
        asn_rule(5, Block::Ban, None),
        asn_rule(6, Block::Ban, None),
        asn_rule(7, Block::Ban, None),
    ];
    db.blocking_write(|tx| rules::upsert(tx, &three, 1.0)).unwrap();
    let before = rev(&db);
    assert_eq!(
        db.blocking_write(|tx| rules::apply_protection(tx, &[5, 6], ProtectMode::Captcha, 2.0))
            .unwrap(),
        vec![5, 6]
    );
    assert_eq!(rev(&db), before + 1, "apply_protection over two ASNs");
    let before = rev(&db);
    assert_eq!(
        db.blocking_write(|tx| rules::apply_protection(tx, &[5, 6], ProtectMode::Captcha, 3.0))
            .unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(rev(&db), before, "already captcha: nothing changes");
    assert_eq!(
        db.blocking_write(|tx| rules::apply_protection(tx, &[5, 6], ProtectMode::Exempt, 4.0))
            .unwrap(),
        vec![5, 6]
    );
    assert_eq!(rev(&db), before + 1);
    let before = rev(&db);
    assert_eq!(db.blocking_write(|tx| rules::delete(tx, &[7, 8])).unwrap(), 1);
    assert_eq!(rev(&db), before + 1);
    db.blocking_write(|tx| rules::upsert(tx, &three, 5.0)).unwrap();
    let before = rev(&db);
    assert_eq!(db.blocking_write(|tx| rules::delete(tx, &[5, 6, 7])).unwrap(), 3);
    assert_eq!(rev(&db), before + 1, "delete of three present ASNs");
}

#[test]
fn set_effect_skips_rows_already_at_the_effect() {
    let (_d, db) = db();
    db.blocking_write(|tx| rules::upsert(tx, &[asn_rule(5, Block::Captcha, None)], 1.0))
        .unwrap();
    let before = rev(&db);
    let f = Filter {
        source: Some(Source::Asn),
        ..Filter::default()
    };
    assert_eq!(
        db.blocking_write(|tx| set_effect(tx, &f, Effect::Captcha, 9.0))
            .unwrap(),
        0
    );
    assert_eq!(rev(&db), before);
    assert_eq!(all(&db)[0].updated, 1.0);
}

#[test]
fn unparsable_network_values_are_skipped_and_removable_by_id() {
    let (dir, _) = common::load_fixture("prototype_tricky");
    let db = Db::open(dir.path()).unwrap();
    let junk = ["5", "None", "2.5", "False"];
    let cidrs = Filter {
        source: Some(Source::Cidr),
        ..Filter::default()
    };
    let rows = db.blocking_read(|c| list(c, &cidrs, Order::Id)).unwrap();
    let bad: Vec<_> = rows.iter().filter(|p| junk.contains(&p.value.as_str())).collect();
    assert_eq!(bad.len(), 4, "raw rows stay visible");
    let (nets, warnings) = common::capture_warnings(|| db.blocking_read(exemptions::networks).unwrap());
    assert!(
        nets.iter().all(|(n, _)| !junk.contains(&n.to_string().as_str())),
        "{nets:?}"
    );
    for p in &bad {
        let want = format!("policy={}", p.id);
        assert!(
            warnings.iter().any(|w| w.contains(&want)),
            "no warning names {want}: {warnings:?}"
        );
    }
    db.blocking_read(protection::list).unwrap();
    db.blocking_read(protection::ips).unwrap();
    let before = rev(&db);
    let id = bad[0].id;
    assert_eq!(
        db.blocking_write(|tx| asnb_store::policies::delete_by_id(tx, id))
            .unwrap(),
        1
    );
    assert_eq!(rev(&db), before + 1);
    assert_eq!(
        db.blocking_write(|tx| asnb_store::policies::delete_by_id(tx, id))
            .unwrap(),
        0
    );
    assert_eq!(rev(&db), before + 1);
    assert_eq!(
        db.blocking_read(|c| list(c, &cidrs, Order::Id)).unwrap().len(),
        rows.len() - 1
    );
}

#[test]
fn asn_values_are_read_with_python_int_semantics() {
    let (_d, db) = db();
    let good = [" 65001\n", "+65_001", "065001", "٦٥٠٠١"];
    let bad = ["65__001", "-1", "4294967296", "1.0", ""];
    for raw in good {
        db.blocking_write(move |tx| {
            tx.execute("INSERT INTO policies(source,value,effect) VALUES('asn',?,'ban')", [raw])?;
            Ok(())
        })
        .unwrap();
        assert_eq!(db.blocking_read(rules::list).unwrap()[0].asn, 65001, "{raw:?}");
        db.blocking_write(|tx| {
            tx.execute("DELETE FROM policies", [])?;
            Ok(())
        })
        .unwrap();
    }
    for raw in bad {
        let id = db
            .blocking_write(move |tx| {
                tx.execute("INSERT INTO policies(source,value,effect) VALUES('asn',?,'ban')", [raw])?;
                Ok(tx.last_insert_rowid())
            })
            .unwrap();
        let e = db.blocking_read(rules::list).unwrap_err().to_string();
        assert!(e.contains(&format!("policy {id}")), "{raw:?}: {e}");
        db.blocking_write(|tx| {
            tx.execute("DELETE FROM policies", [])?;
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn prototype_tricky_asn_exemptions_read() {
    let (dir, _) = common::load_fixture("prototype_tricky");
    let db = Db::open(dir.path()).unwrap();
    assert!(db.blocking_read(exemptions::asns).unwrap().contains(&65001));
    db.blocking_read(exemptions::list).unwrap();
}

#[test]
fn undecodable_vpn_modes_are_an_error_and_nothing_is_written() {
    let (_d, db) = db();
    db.blocking_write(|tx| vpn::select(tx, "nordvpn", &["DE".to_owned()], VpnMode::Net, 1.0))
        .unwrap();
    db.blocking_write(|tx| {
        tx.execute(
            "UPDATE settings SET value='{\"nordvpn\":\"net\",\"mullvad\":5}' WHERE key='vpn_modes'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let before = rev(&db);
    let e = db
        .blocking_write(|tx| vpn::select(tx, "ivpn", &["SE".to_owned()], VpnMode::Exact, 2.0))
        .unwrap_err();
    assert!(e.to_string().contains("vpn_modes"), "{e}");
    let pairs = [("ivpn".to_owned(), "SE".to_owned())];
    let e = db
        .blocking_write(|tx| vpn::add(tx, &pairs, &BTreeMap::new(), Origin::Import, 3.0))
        .unwrap_err();
    assert!(e.to_string().contains("vpn_modes"), "{e}");
    assert_eq!(rev(&db), before);
    assert_eq!(all(&db).len(), 1, "no policy written either");
    let raw: String = db
        .blocking_read(|c| Ok(c.query_row("SELECT value FROM settings WHERE key='vpn_modes'", [], |r| r.get(0))?))
        .unwrap();
    assert!(raw.contains("mullvad"), "stored value untouched: {raw}");
}

#[test]
fn upsert_rejects_a_non_finite_expiry() {
    let (_d, db) = db();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut row = new(Source::Asn, "64500", Effect::Ban, false);
        row.expires_at = Some(bad);
        let e = db.blocking_write(|tx| upsert(tx, &[row], 1.0)).unwrap_err();
        assert!(matches!(e, asnb_store::StoreError::Invalid(_)), "{e:?}");
        assert!(e.to_string().contains("expires_at"), "{e}");
    }
    assert!(all(&db).is_empty());
    assert_eq!(rev(&db), 0);
    let mut row = new(Source::Asn, "64500", Effect::Ban, false);
    row.expires_at = Some(50.0);
    db.blocking_write(|tx| upsert(tx, &[row.clone()], 1.0)).unwrap();
    assert_eq!(rev(&db), 1);
    db.blocking_write(|tx| upsert(tx, &[row], 2.0)).unwrap();
    assert_eq!(rev(&db), 1, "the same finite row is unchanged");
}

#[test]
fn protect_replaces_every_other_locked_row_of_the_target() {
    let (_d, db) = db();
    // an address with a leftover locked ban row (older data) and the locked allow row
    db.blocking_write(|tx| {
        tx.execute(
            "INSERT INTO policies(source,value,effect,locked) VALUES('ip','192.0.2.9','ban',1)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let ip: IpAddr = "192.0.2.9".parse().unwrap();
    let target = Protected::Ip(ip);
    let before = rev(&db);
    assert!(
        db.blocking_write(|tx| protection::add(tx, &target, "ssh", ProtectMode::Exempt, 1.0))
            .unwrap()
    );
    assert_eq!(rev(&db), before + 1);
    let rows = all(&db);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].effect, Effect::Allow);
    assert!(
        !db.blocking_write(|tx| protection::add(tx, &target, "ssh", ProtectMode::Exempt, 2.0))
            .unwrap(),
        "identical re-add changes nothing"
    );
    assert_eq!(rev(&db), before + 1);
}
