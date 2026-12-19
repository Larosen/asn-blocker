#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::net::IpAddr;

use asnb_engine::env::Env;
use asnb_engine::error::EngineError;
use asnb_engine::gather::Parts;
use asnb_engine::selfprotect::{self, logind, protect_ip, protect_overview, utmp};
use asnb_sources::ripe::IpInfo;
use asnb_sources::{FakeData, FakeSources, SourceError};
use asnb_store::asn_names::{self, AsnName};
use asnb_store::audit;
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin};
use common::{Fixture, fixture, fixture_with};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn record(typ: i16, user: &str, line: &str, host: &str, addr: Option<&str>) -> Vec<u8> {
    let mut r = vec![0u8; 384];
    r[0..2].copy_from_slice(&typ.to_le_bytes());
    r[4..8].copy_from_slice(&1234i32.to_le_bytes());
    r[8..8 + line.len()].copy_from_slice(line.as_bytes());
    r[44..44 + user.len()].copy_from_slice(user.as_bytes());
    r[76..76 + host.len()].copy_from_slice(host.as_bytes());
    r[340..344].copy_from_slice(&1_700_000_000i32.to_le_bytes());
    match addr.map(ip) {
        Some(IpAddr::V4(a)) => r[348..352].copy_from_slice(&a.octets()),
        Some(IpAddr::V6(a)) => r[348..364].copy_from_slice(&a.octets()),
        None => {}
    }
    r
}

fn utmp_file() -> Vec<u8> {
    [
        record(2, "reboot", "~", "6.8.0", None),
        record(7, "root", "pts/0", "10.0.5.77", Some("10.0.5.77")),
        record(7, "root", "pts/1", "88.198.50.23", Some("88.198.50.23")),
        record(7, "alice", "pts/2", "", Some("2001:4860::8888")),
        record(8, "bob", "pts/3", "203.0.113.9", Some("203.0.113.9")),
        // the host text is never trusted
        record(7, "mallory", "pts/4", "84.150.3.10", None),
        record(7, "carol", "pts/5", "", Some("::ffff:84.150.9.9")),
    ]
    .concat()
}

fn logind_session(dir: &std::path::Path, name: &str, kv: &[(&str, &str)]) {
    let body: String = kv.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(dir.join(name), format!("# This is private data. Do not parse.\n{body}")).unwrap();
}

fn view(s: &[asnb_engine::inputs::Session]) -> Vec<(String, String, String)> {
    s.iter()
        .map(|s| (s.ip.to_string(), s.user.clone(), s.line.clone()))
        .collect()
}

#[test]
fn session_sources() {
    let dir = tempfile::tempdir().unwrap();
    let t = |a: &str, b: &str, c: &str| (a.to_owned(), b.to_owned(), c.to_owned());

    // utmp: record layout, kinds, v6-only, mapped addresses, private and host-text-only entries
    let mut bytes = utmp_file();
    let want = vec![
        t("88.198.50.23", "root", "pts/1"),
        t("2001:4860::8888", "alice", "pts/2"),
        t("84.150.9.9", "carol", "pts/5"),
    ];
    let parsed = utmp::parse(&bytes);
    assert_eq!(view(&parsed), want);
    assert_eq!(parsed[0].since, 1_700_000_000);
    bytes.extend_from_slice(&[7, 0, 1]); // a truncated trailing record
    assert_eq!(view(&utmp::parse(&bytes)), want);
    assert!(utmp::parse(&[]).is_empty());

    // logind
    let sdir = dir.path().join("sessions");
    std::fs::create_dir(&sdir).unwrap();
    logind_session(
        &sdir,
        "3",
        &[
            ("USER", "root"),
            ("STATE", "active"),
            ("TTY", "pts/0"),
            ("REMOTE_HOST", "88.198.50.23"),
            ("REALTIME", "1700000000123456"),
        ],
    );
    logind_session(&sdir, "4", &[("USER", "alice"), ("REMOTE_HOST", "[2001:4860::8888]")]);
    logind_session(&sdir, "5", &[("USER", "bob"), ("REMOTE_HOST", "10.0.0.7")]);
    logind_session(&sdir, "6", &[("USER", "carol"), ("TTY", "tty1")]);
    logind_session(
        &sdir,
        "7",
        &[("USER", "dave"), ("STATE", "closing"), ("REMOTE_HOST", "84.150.3.10")],
    );
    logind_session(&sdir, "8", &[("USER", "eve"), ("REMOTE_HOST", "gateway.example.net")]);
    logind_session(
        &sdir,
        "9",
        &[("USER", "x"), ("REMOTE_HOST", "84.150.3.10"), ("REALTIME", "12x")],
    );
    std::fs::write(sdir.join("3.ref"), "").unwrap();
    std::fs::create_dir(sdir.join("subdir")).unwrap();
    let l = logind::parse_dir(&sdir).unwrap();
    assert_eq!(
        view(&l),
        vec![
            t("88.198.50.23", "root", "pts/0"),
            t("2001:4860::8888", "alice", "session 4"),
            t("84.150.3.10", "x", "session 9"),
        ]
    );
    assert_eq!((l[0].since, l[1].since, l[2].since), (1_700_000_000, 0, 0));
    assert!(logind::parse_dir(&dir.path().join("nope")).is_err());

    // merge and status
    let upath = dir.path().join("utmp");
    let nope = dir.path().join("nope");
    let env = |u: &std::path::Path, s: &std::path::Path| Env::system(u.to_owned(), s.to_owned());
    assert_eq!(
        selfprotect::sessions(&env(&nope, &nope)),
        (vec![], "not mounted".to_owned())
    );
    std::fs::create_dir(&upath).unwrap(); // what Docker creates for a missing host file
    assert_eq!(
        selfprotect::sessions(&env(&upath, &nope)),
        (vec![], "not mounted".to_owned())
    );
    std::fs::remove_dir(&upath).unwrap();
    std::fs::write(&upath, utmp_file()).unwrap();
    let (s, status) = selfprotect::sessions(&env(&upath, &nope));
    assert_eq!((view(&s).len(), status.as_str()), (3, "ok"));
    // logind adds an entry and repeats pts/1 (same address and line: counted once, utmp first)
    logind_session(
        &sdir,
        "10",
        &[("USER", "root"), ("TTY", "pts/1"), ("REMOTE_HOST", "88.198.50.23")],
    );
    logind_session(
        &sdir,
        "11",
        &[("USER", "root"), ("TTY", "pts/7"), ("REMOTE_HOST", "84.150.3.10")],
    );
    let e = env(&upath, &sdir);
    let (s, status) = selfprotect::sessions(&e);
    assert_eq!(status, "ok");
    let got: Vec<(String, String)> = s.iter().map(|s| (s.ip.to_string(), s.line.clone())).collect();
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(
        got,
        vec![
            pair("88.198.50.23", "pts/1"),
            pair("2001:4860::8888", "pts/2"),
            pair("84.150.9.9", "pts/5"),
            pair("84.150.3.10", "pts/7"),
            pair("88.198.50.23", "pts/0"),
            pair("2001:4860::8888", "session 4"),
            pair("84.150.3.10", "session 9"),
        ]
    );
    // the system Env reads through the same code
    assert_eq!(e.sessions(), s);
    // only logind readable
    assert_eq!(selfprotect::sessions(&env(&nope, &sdir)).1, "ok");

    // garbage: nothing panics, whatever the bytes and wherever a record is cut
    assert!(utmp::parse(&[0xff; 384 * 3 + 17]).is_empty());
    assert!(utmp::parse(&[0; 384 * 3]).is_empty());
    let mut hostile = record(7, "root", "pts/1", "", Some("88.198.50.23"));
    for n in 0..=hostile.len() {
        assert_eq!(utmp::parse(&hostile[..n]).len(), usize::from(n == 384));
    }
    hostile[8..40].fill(0xff);
    hostile[44..76].fill(0xff);
    let got = utmp::parse(&hostile);
    assert_eq!(got.len(), 1);
    assert!(got[0].user.chars().count() <= 65 && got[0].line.chars().count() <= 65);
    let esc = record(7, "ro\x1bot", "pts/1", "", Some("88.198.50.23"));
    assert_eq!(utmp::parse(&esc)[0].user, "ro?ot");

    // an oversized file: only the first MiB is read, and at most 256 sessions are kept
    let filler = record(8, "x", "y", "", None).repeat(2731); // just over 1 MiB
    let far = [filler, record(7, "late", "pts/9", "", Some("88.198.50.23"))].concat();
    std::fs::write(&upath, &far).unwrap();
    assert_eq!(selfprotect::sessions(&env(&upath, &nope)), (vec![], "ok".to_owned()));
    let many: Vec<u8> = (0..300u32)
        .flat_map(|i| {
            record(
                7,
                "u",
                &format!("pts/{i}"),
                "",
                Some(&format!("88.198.{}.{}", i / 200, i % 200 + 1)),
            )
        })
        .collect();
    std::fs::write(&upath, &many).unwrap();
    let (s, status) = selfprotect::sessions(&env(&upath, &nope));
    assert_eq!((s.len(), status.as_str()), (256, "ok"));
    assert_eq!(s[255].line, "pts/255");
    let big = dir.path().join("big");
    std::fs::create_dir(&big).unwrap();
    for i in 0..300 {
        logind_session(
            &big,
            &format!("s{i:03}"),
            &[("REMOTE_HOST", "88.198.50.23"), ("TTY", &format!("pts/{i}"))],
        );
    }
    assert_eq!(logind::parse_dir(&big).unwrap().len(), 256);
    let junk = dir.path().join("junk");
    std::fs::create_dir(&junk).unwrap();
    std::fs::write(junk.join("1"), [0xff; 64]).unwrap();
    std::fs::write(junk.join("2"), [0u8; 64]).unwrap();
    let mut huge = b"REMOTE_HOST=88.198.50.23\n".to_vec();
    huge.resize(2 * 1024 * 1024, b'x');
    std::fs::write(junk.join("3"), &huge).unwrap();
    assert_eq!(logind::parse_dir(&junk).unwrap().len(), 1);

    // a hostile user name and tty from logind
    let evil = dir.path().join("evil");
    std::fs::create_dir(&evil).unwrap();
    let user = format!("evil\x1b[31m\u{202e}{}", "x".repeat(100));
    logind_session(
        &evil,
        "1",
        &[("USER", &user), ("TTY", &user), ("REMOTE_HOST", "88.198.50.23")],
    );
    let e = logind::parse_dir(&evil).unwrap();
    assert_eq!(e[0].user, format!("evil?[31m?{}\u{2026}", "x".repeat(54)));
    assert_eq!((e[0].user.chars().count(), &e[0].line), (65, &e[0].user));
}

fn parts(f: &Fixture) -> Parts {
    Parts {
        db: f.db.clone(),
        lookup: f.lookup.clone(),
        sources: f.sources.clone(),
        env: f.env.clone(),
    }
}

fn new_rule(asn: u32) -> NewAsnRule {
    NewAsnRule {
        asn,
        name: String::new(),
        action: Block::Ban,
        note: String::new(),
        origin: Origin::Manual,
        expires_at: None,
    }
}

async fn seed(f: &Fixture) {
    f.db.write(|tx| {
        rules::upsert(tx, &[new_rule(64500), new_rule(64501)], 1.0)?;
        asn_names::replace_all(
            tx,
            &[AsnName {
                asn: 64500,
                name: "Own Net".into(),
                class: String::new(),
                cc: String::new(),
            }],
        )
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn protect_ip_is_one_transaction() {
    let mut data = FakeData::default();
    data.ip_info.insert(
        ip("1.0.0.7"),
        IpInfo {
            asns: vec![64500],
            prefix: "1.0.0.0/24".into(),
        },
    );
    let mut sources = FakeSources::new(data);
    sources.fail("network_info", SourceError::Invalid("down".into()));
    let f = fixture_with(sources);
    seed(&f).await;
    let counts = |f: &Fixture| {
        let db = f.db.clone();
        async move {
            db.read(|c| Ok((protection::list(c)?.len(), audit::list(c, 10, None)?.len())))
                .await
                .unwrap()
        }
    };

    // the origin lookup fails: nothing is saved
    let err = protect_ip(&parts(&f), ip("1.0.0.7"), "home", Some(ProtectMode::Exempt), "admin")
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Lookup(_)));
    assert_eq!(counts(&f).await, (0, 0));

    // a non-public address cannot protect an ASN, and nothing is saved either
    let err = protect_ip(&parts(&f), ip("10.1.2.3"), "lan", Some(ProtectMode::Captcha), "admin")
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::NotGlobal(_)));
    assert_eq!(counts(&f).await, (0, 0));
    // ... but the address alone is fine
    let p = protect_ip(&parts(&f), ip("10.1.2.3"), "", None, "admin").await.unwrap();
    assert!(p.asns.is_empty() && p.removed.is_empty());

    // with the lookup working: IP, ASN, rule change and one audit row together; mapped input is stored unmapped
    let f = fixture(FakeData {
        ip_info: [(
            ip("1.0.0.7"),
            IpInfo {
                asns: vec![64500],
                prefix: "1.0.0.0/24".into(),
            },
        )]
        .into(),
        ..FakeData::default()
    });
    seed(&f).await;
    let p = protect_ip(
        &parts(&f),
        ip("::ffff:1.0.0.7"),
        "home",
        Some(ProtectMode::Exempt),
        "admin",
    )
    .await
    .unwrap();
    assert_eq!(p.ip, ip("1.0.0.7"));
    assert_eq!(p.asns, vec![(64500, "Own Net".to_owned())]);
    assert_eq!((p.removed.clone(), p.downgraded.clone()), (vec![64500], vec![]));
    let (rows, audits, rules_left, rev_ips) =
        f.db.read(|c| {
            Ok((
                protection::list(c)?,
                audit::list(c, 10, None)?,
                rules::list(c)?.into_iter().map(|r| r.asn).collect::<Vec<_>>(),
                protection::ips(c)?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rev_ips, vec![(ip("1.0.0.7"), "home".to_owned())]);
    assert_eq!(rules_left, vec![64501]);
    assert_eq!(audits.len(), 1);
    assert_eq!(
        (audits[0].action.as_str(), audits[0].user.as_str()),
        ("protect.add", "admin")
    );
    let detail: serde_json::Value = serde_json::from_str(audits[0].detail.as_deref().unwrap()).unwrap();
    assert_eq!(detail["ip"], "1.0.0.7");
    assert_eq!(detail["asns"], serde_json::json!([64500]));
    assert_eq!(detail["asn_mode"], "exempt");

    // captcha mode downgrades a ban instead of deleting it
    f.db.write(|tx| rules::upsert(tx, &[new_rule(64500)], 2.0).map(|_| ()))
        .await
        .unwrap();
    let p = protect_ip(&parts(&f), ip("1.0.0.7"), "", Some(ProtectMode::Captcha), "admin")
        .await
        .unwrap();
    assert_eq!((p.removed, p.downgraded), (vec![], vec![64500]));
    let action = f.db.read(|c| Ok(rules::list(c)?[0].action)).await.unwrap();
    assert_eq!(action, Block::Captcha);
    let modes =
        f.db.read(|c| protection::asns(c, Some(ProtectMode::Captcha)))
            .await
            .unwrap();
    assert_eq!(modes.into_iter().collect::<Vec<_>>(), vec![64500]);
    assert!(
        f.db.read(protection::list)
            .await
            .unwrap()
            .iter()
            .any(|r| r.target == Protected::Ip(ip("1.0.0.7")) && r.note == "by admin")
    );

    // the overview: sessions with status and origin, protections with names
    f.env.set_sessions(vec![asnb_engine::inputs::Session {
        ip: ip("1.0.0.7"),
        user: "root".into(),
        line: "pts/0".into(),
        since: 5,
    }]);
    let v = protect_overview(&parts(&f), Some(ip("::ffff:1.0.0.9"))).await.unwrap();
    assert_eq!(v.client_ip, Some(ip("1.0.0.9")));
    assert_eq!(
        protect_overview(&parts(&f), Some(ip("10.0.0.1")))
            .await
            .unwrap()
            .client_ip,
        None
    );
    assert_eq!(v.sessions.len(), 1);
    assert_eq!(v.sessions[0].status, None);
    assert_eq!(
        (
            v.sessions[0].asns[0].asn,
            v.sessions[0].asns[0].protected,
            v.sessions[0].asns[0].name.as_str()
        ),
        (64500, Some("captcha"), "Own Net")
    );
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["protected"][0]["kind"], "asn");
    assert_eq!(json["protected"][0]["name"], "Own Net");
    assert!(json["protected"][1].get("name").is_none());
    assert_eq!(json["protected"][1]["mode"], "exempt");
}

#[tokio::test]
async fn protect_ip_bumps_config_rev_once() {
    let f = fixture(FakeData {
        ip_info: [(
            ip("1.0.0.7"),
            IpInfo {
                asns: vec![64500, 64501],
                prefix: "1.0.0.0/24".into(),
            },
        )]
        .into(),
        ..FakeData::default()
    });
    seed(&f).await;
    let rev = |f: &Fixture| {
        let db = f.db.clone();
        async move {
            db.read(|c| asnb_store::settings::get(c, &asnb_store::settings::keys::CONFIG_REV))
                .await
                .unwrap()
        }
    };
    let before = rev(&f).await;
    protect_ip(&parts(&f), ip("1.0.0.7"), "home", Some(ProtectMode::Exempt), "admin")
        .await
        .unwrap();
    assert_eq!(rev(&f).await, before + 1);
}
