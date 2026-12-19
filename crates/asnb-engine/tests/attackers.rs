#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use asnb_crowdsec::{Alert, AlertSource, FakeLapi, format_utc};
use asnb_engine::attackers::{Kind, PAGE};
use asnb_engine::engine::{Engine, EngineParts, LapiConfig};
use asnb_engine::events::{Event, Events};
use asnb_engine::notify::fake::FakeNotifier;
use asnb_engine::notify::{Level, Link};
use asnb_sources::ripe::IpInfo;
use asnb_sources::{FakeData, FakeSources};
use asnb_store::asn_names::{self, AsnName};
use asnb_store::attackers::{self as history, DayHit};
use asnb_store::day::days_before;
use asnb_store::policies::exemptions::{self, Exempt};
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin};
use asnb_store::settings::{self, AttackersAuto, CrowdsecMode, keys};
use asnb_store::{audit, cache};
use common::{T0, fixture_with};

struct T {
    f: common::Fixture,
    engine: Engine,
    lapi: Arc<FakeLapi>,
    notifier: Arc<FakeNotifier>,
    next_id: AtomicI64,
}

fn info(asn: u32) -> IpInfo {
    IpInfo {
        asns: vec![asn],
        prefix: "1.2.0.0/16".to_owned(),
    }
}

/// An engine over fake sources that know the origin of 8.8.4.4 and 9.9.9.8, a fake CrowdSec and a fake notifier.
/// Notifications are off until a test sets `notify_url`.
async fn fixture() -> T {
    let data = FakeData {
        ip_info: BTreeMap::from([
            ("8.8.4.4".parse::<IpAddr>().unwrap(), info(14061)),
            ("9.9.9.8".parse::<IpAddr>().unwrap(), info(16509)),
        ]),
        ..FakeData::default()
    };
    let f = fixture_with(FakeSources::new(data));
    f.db.write(|tx| {
        settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi))?;
        Ok(())
    })
    .await
    .unwrap();
    let lapi = Arc::new(FakeLapi::new());
    lapi.set_now(T0);
    let notifier = Arc::new(FakeNotifier::new());
    let shared = lapi.clone();
    let engine = Engine::new(EngineParts {
        db: f.db.clone(),
        routes: Arc::new(asnb_store::routes::Routes::open(f.dir.path())),
        sources: f.sources.clone(),
        lapi: Arc::new(move |_cfg: &LapiConfig| Ok(shared.clone())),
        notifier: notifier.clone(),
        env: f.env.clone(),
        events: Events::new(),
        user_agent: "asn-blocker/test".to_owned(),
    });
    T {
        f,
        engine,
        lapi,
        notifier,
        next_id: AtomicI64::new(1),
    }
}

fn source(scope: &str, ip: &str, asn: &str, name: &str) -> AlertSource {
    AlertSource {
        scope: scope.to_owned(),
        value: Some(ip.to_owned()),
        ip: Some(ip.to_owned()),
        as_number: Some(asn.to_owned()),
        as_name: Some(name.to_owned()),
    }
}

impl T {
    fn alert(&self, ip: &str, scenario: &str, asn: &str, name: &str, scope: &str) -> Alert {
        let stamp = format_utc(self.f.env.now() - 60.0);
        Alert {
            id: Some(self.next_id.fetch_add(1, Ordering::Relaxed)),
            scenario: scenario.to_owned(),
            simulated: false,
            source: source(scope, ip, asn, name),
            start_at: Some(stamp.clone()),
            created_at: Some(stamp),
            paths: Vec::new(),
        }
    }

    /// A detection of `ip` by ssh-bf, with the ASN CrowdSec's enrichment gave it.
    fn push(&self, ip: &str, asn: &str, name: &str) {
        self.lapi
            .push_alert(self.alert(ip, "crowdsecurity/ssh-bf", asn, name, "Ip"));
    }

    /// `n` IPs of one network, one detection each.
    fn attack(&self, asn: u32, name: &str, n: usize) {
        for k in 0..n {
            self.push(&format!("{}.{k}.0.1", 100 + asn % 50), &asn.to_string(), name);
        }
    }

    fn advance(&self, seconds: f64) {
        self.f.env.advance(seconds);
        self.lapi.set_now(self.f.env.now());
    }

    async fn names(&self, rows: &[(u32, &str, &str)]) {
        let rows: Vec<AsnName> = rows
            .iter()
            .map(|(asn, name, class)| AsnName {
                asn: *asn,
                name: (*name).to_owned(),
                class: (*class).to_owned(),
                cc: "DE".to_owned(),
            })
            .collect();
        self.f
            .db
            .write(move |tx| asn_names::replace_all(tx, &rows))
            .await
            .unwrap();
    }

    /// `(ip, asn, alerts, scenarios)` of the history.
    async fn history(&self) -> Vec<(String, Option<u32>, i64, String)> {
        self.f
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT ip, asn, alerts, scenarios FROM attack_ips ORDER BY ip, day")?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .await
            .unwrap()
    }

    async fn setting<V: Send + 'static>(&self, f: impl FnOnce(&rusqlite::Connection) -> V + Send + 'static) -> V {
        self.f.db.read(move |c| Ok(f(c))).await.unwrap()
    }

    async fn use_notifications(&self) {
        self.f
            .db
            .write(|tx| {
                settings::put(tx, &keys::NOTIFY_URL, &"http://notify.invalid/topic".to_owned())?;
                Ok(())
            })
            .await
            .unwrap();
    }

    fn sent(&self, title: &str) -> usize {
        self.notifier.sent().iter().filter(|m| m.title == title).count()
    }
}

#[tokio::test]
async fn collection_counts_only_local_detections() {
    let t = fixture().await;
    let l = &t.lapi;
    l.push_alert(t.alert("5.9.0.1", "crowdsecurity/ssh-bf", "24940", "HETZNER-AS", "Ip"));
    l.push_alert(t.alert("5.9.0.2", "crowdsecurity/http-probing", "24940", "HETZNER-AS", "Ip"));
    let capi = "update : +15000/-0 IPs";
    l.push_alert(t.alert("5.9.0.3", capi, "24940", "H", "crowdsecurity/community-blocklist"));
    l.push_alert(t.alert("5.9.0.4", "manual 'ban' from 'localhost'", "24940", "H", "Ip"));
    l.push_alert(t.alert("asn-blocker ban", "asn-blocker ban", "", "", "asn-blocker"));
    let mut simulated = t.alert("5.9.0.6", "crowdsecurity/ssh-bf", "24940", "H", "Ip");
    simulated.simulated = true;
    l.push_alert(simulated);
    l.push_alert(t.alert("10.0.0.1", "crowdsecurity/ssh-bf", "24940", "H", "Ip"));
    l.push_alert(t.alert("5.9.0.8", "crowdsecurity/../x", "24940", "H", "Ip"));

    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 2);
    let ips: Vec<_> = t.history().await.into_iter().map(|r| r.0).collect();
    assert_eq!(ips, ["5.9.0.1", "5.9.0.2"]);
    let q = l.alert_queries();
    assert_eq!(q.len(), 1);
    assert_eq!(
        (q[0].since, q[0].until, q[0].limit),
        (Duration::from_secs(168 * 3600), None, PAGE)
    );

    // incremental: the same alerts count nothing, a new one is merged into its row
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 0);
    let hostile = format!("EVIL\u{7}\u{202e}{}", "a".repeat(200));
    l.push_alert(t.alert("5.9.0.1", "crowdsecurity/http-bad-user-agent", "24940", &hostile, "Ip"));
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 1);
    let rows = t.history().await;
    assert_eq!((rows[0].0.as_str(), rows[0].2), ("5.9.0.1", 2));
    assert!(rows[0].3.contains("crowdsecurity/ssh-bf") && rows[0].3.contains("crowdsecurity/http-bad-user-agent"));
    assert_eq!(l.alert_queries().last().unwrap().since, Duration::from_secs(2 * 3600));
    // outside text is cleaned before it is stored
    let name: String = t
        .setting(|c| {
            c.query_row("SELECT as_name FROM attack_ips WHERE ip='5.9.0.1'", [], |r| r.get(0))
                .unwrap()
        })
        .await;
    assert_eq!(name, format!("EVIL??{}…", "a".repeat(114)));
    let (updated, err) = t
        .setting(|c| {
            (
                settings::get(c, &keys::ATTACKERS_UPDATED).unwrap(),
                settings::get(c, &keys::ATTACKERS_ERROR).unwrap(),
            )
        })
        .await;
    assert_eq!((updated, err), (Some(T0), None));

    // a missing ASN is looked up once per IP
    l.push_alert(t.alert("8.8.4.4", "crowdsecurity/ssh-bf", "", "", "Ip"));
    l.push_alert(t.alert("8.8.4.4", "crowdsecurity/ssh-bf", "", "", "Ip"));
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 2);
    assert_eq!(t.f.calls("network_info"), 1);
    let row = t.history().await.into_iter().find(|r| r.0 == "8.8.4.4").unwrap();
    assert_eq!((row.1, row.2), (Some(14061), 2));

    // D-11.18: no time for lookups leaves the ASN empty; a later alert of the same IP and day fills it
    l.push_alert(t.alert("9.9.9.9", "crowdsecurity/ssh-bf", "", "", "Ip"));
    assert_eq!(
        t.engine
            .collect_attackers_within("admin", Duration::ZERO)
            .await
            .unwrap(),
        1
    );
    assert_eq!(t.f.calls("network_info"), 1);
    l.push_alert(t.alert("9.9.9.9", "crowdsecurity/ssh-bf", "19281", "QUAD9", "Ip"));
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 1);
    let row = t.history().await.into_iter().find(|r| r.0 == "9.9.9.9").unwrap();
    assert_eq!((row.1, row.2), (Some(19281), 2));

    // a budget that ran out is made up for by the next collection, without new alerts
    l.push_alert(t.alert("9.9.9.8", "crowdsecurity/ssh-bf", "", "", "Ip"));
    assert_eq!(
        t.engine
            .collect_attackers_within("admin", Duration::ZERO)
            .await
            .unwrap(),
        1
    );
    let row = t.history().await.into_iter().find(|r| r.0 == "9.9.9.8").unwrap();
    assert_eq!(row.1, None);
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 0);
    let row = t.history().await.into_iter().find(|r| r.0 == "9.9.9.8").unwrap();
    assert_eq!(row.1, Some(16509));
    assert_eq!(t.f.calls("network_info"), 2);

    // a CrowdSec error is kept for the report and returned
    l.fail_next(asnb_crowdsec::LapiError::LoginFailed(401));
    let e = t.engine.collect_attackers("admin").await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "LAPI login failed (HTTP 401) – check machine ID and password"
    );
    let report = t.engine.attackers_report(7).await.unwrap();
    assert_eq!(
        report.error.as_deref(),
        Some("LAPI login failed (HTTP 401) – check machine ID and password")
    );
}

#[tokio::test]
async fn collection_pages_and_survives_reset() {
    let t = fixture().await;
    let total = 12_000;
    for i in 1..=total {
        let stamp = format_utc(T0 - 60.0 - f64::from(total - i));
        let ip = format!("5.{}.{}.{}", i / 65_536 % 256, i / 256 % 256, i % 256);
        // every tenth alert started hours before it was created (a long-running detection)
        let start = if i % 10 == 0 && i <= 11_000 {
            format_utc(T0 - 60.0 - f64::from(total - i) - 10_000.0)
        } else {
            stamp.clone()
        };
        t.lapi.push_alert(Alert {
            id: Some(i64::from(i)),
            scenario: "crowdsecurity/ssh-bf".to_owned(),
            simulated: false,
            source: source("Ip", &ip, "24940", "HETZNER-AS"),
            start_at: Some(start),
            created_at: Some(stamp),
            paths: Vec::new(),
        });
    }
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 12_000);
    let q = t.lapi.alert_queries();
    assert!(q.len() >= 3 && q[0].until.is_none() && q[1].until.is_some());
    assert_eq!(t.history().await.len(), 12_000);
    let last = t.setting(|c| settings::get(c, &keys::ATTACKERS_LAST_ID).unwrap()).await;
    assert_eq!(last, 12_000);

    // nothing new: the first page already reaches the stored id
    let before = t.lapi.alert_queries().len();
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 0);
    assert_eq!(t.lapi.alert_queries().len(), before + 1);

    // CrowdSec started its ids over: the stored id is above every alert. Only alerts newer than the last collection
    // count; the old ones are not counted twice.
    t.f.db
        .write(|tx| settings::put(tx, &keys::ATTACKERS_LAST_ID, &50_000).map(drop))
        .await
        .unwrap();
    t.advance(300.0);
    t.next_id.store(12_001, Ordering::Relaxed);
    for i in 1..=3 {
        t.push(&format!("6.6.6.{i}"), "24940", "HETZNER-AS");
    }
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 3);
    let last = t.setting(|c| settings::get(c, &keys::ATTACKERS_LAST_ID).unwrap()).await;
    assert_eq!(last, 12_003);
    let sum: i64 = t.history().await.iter().map(|r| r.2).sum();
    assert_eq!(sum, 12_003);

    // without a last collection time everything counts
    t.f.db
        .write(|tx| {
            settings::put(tx, &keys::ATTACKERS_LAST_ID, &50_000)?;
            settings::put(tx, &keys::ATTACKERS_UPDATED, &None)?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(t.engine.collect_attackers("admin").await.unwrap(), 12_003);
}

#[tokio::test]
async fn report_and_recommend() {
    let t = fixture().await;
    t.names(&[
        (24940, "HETZNER-AS", "Content"),
        (3320, "DTAG", "Eyeball"),
        (16509, "AMAZON-02", "Content"),
        (14061, "DIGITALOCEAN", "Content"),
        (51167, "CONTABO", "Content"),
        (12876, "SCALEWAY", "Content"),
        (64501, "EXPIRED", "Content"),
        (8075, "MICROSOFT", "Content"),
        (1299, "TELIA", "Carrier"),
    ])
    .await;
    t.f.db
        .write(|tx| {
            cache::put(tx, &cache::asnsize_key(16509), &(1u64 << 26), T0)?;
            let rule = |asn, name: &str, action, expires_at| NewAsnRule {
                asn,
                name: name.to_owned(),
                action,
                note: String::new(),
                origin: Origin::Manual,
                expires_at,
            };
            rules::upsert(
                tx,
                &[
                    rule(51167, "CONTABO", Block::Ban, None),
                    rule(64501, "EXPIRED", Block::Ban, Some(T0 - 10.0)),
                ],
                T0 - 100.0,
            )?;
            exemptions::add(tx, &[(Exempt::Asn(12876), String::new())], Origin::Manual, T0)?;
            protection::add(tx, &Protected::Asn(8075), "", ProtectMode::Captcha, T0)?;
            Ok(())
        })
        .await
        .unwrap();
    for (asn, name, n) in [
        (24940, "HETZNER-AS", 6),
        (3320, "DTAG", 9),
        (16509, "AMAZON-02", 7),
        (14061, "DIGITALOCEAN", 2),
        (51167, "CONTABO", 5),
        (12876, "SCALEWAY", 5),
        (64501, "EXPIRED", 4),
    ] {
        t.attack(asn, name, n);
    }
    t.engine.collect_attackers("admin").await.unwrap();

    let rep = t.engine.attackers_report(7).await.unwrap();
    let rec: BTreeMap<u32, _> = rep.rows.iter().map(|r| (r.asn, r.recommendation.clone())).collect();
    assert_eq!(
        (rec[&24940].kind, rec[&24940].action),
        (Kind::Recommend, Some(Block::Ban))
    );
    assert!(rec[&24940].reason.contains("6 attacking IPs in 7 days, mostly ssh-bf"));
    assert_eq!(rec[&3320].kind, Kind::Watch);
    assert!(rec[&3320].reason.contains("Consumer network"));
    assert_eq!(rec[&16509].action, Some(Block::Captcha));
    assert!(rec[&16509].reason.ends_with("; large network with legitimate services"));
    assert_eq!(rec[&14061].kind, Kind::Watch);
    assert_eq!((rec[&51167].kind, rec[&51167].action), (Kind::Active, Some(Block::Ban)));
    assert_eq!(rec[&12876].kind, Kind::Protected);
    // D-11.20: an expired rule is no rule
    assert_eq!(rec[&64501].kind, Kind::Watch);
    assert_eq!(rep.recommended, 2);
    assert_eq!(rep.rows[0].asn, 3320);
    assert_eq!(rep.rows[1].asn, 16509);
    assert_eq!(
        (rep.days, rep.rows[0].name.as_str(), rep.rows[0].class.as_str()),
        (7, "DTAG", "Eyeball")
    );
    assert_eq!(rep.history_since.as_deref(), Some(days_before(T0, 0).as_str()));
    let js = serde_json::to_value(&rep.rows[1]).unwrap();
    assert_eq!(js["recommendation"]["kind"], "recommend");
    assert_eq!(js["recommendation"]["action"], "captcha");
    assert_eq!(js["size"], 1u64 << 26);
    assert!(js["rule"].is_null());

    let ips = t.engine.attacker_ips(24940, 7).await.unwrap();
    assert_eq!(ips.len(), 6);
    assert_eq!(ips[0].scenarios, ["crowdsecurity/ssh-bf"]);

    // protection against bans and transit networks get captcha at most
    t.attack(8075, "MICROSOFT", 6);
    t.attack(1299, "TELIA", 5);
    t.engine.collect_attackers("admin").await.unwrap();
    let rep = t.engine.attackers_report(7).await.unwrap();
    let by: BTreeMap<u32, _> = rep.rows.iter().map(|r| (r.asn, r)).collect();
    assert!(
        by[&8075].capped
            && by[&8075]
                .recommendation
                .reason
                .ends_with("; protected against bans – at most captcha")
    );
    assert_eq!(by[&8075].recommendation.action, Some(Block::Captcha));
    assert!(by[&1299].recommendation.reason.ends_with("; transit network"));
    assert_eq!(rep.recommended, 4);

    // windows: a row 20 days old counts for 30 and 90 days but not for 7
    t.f.db
        .write(|tx| {
            history::record(
                tx,
                &[DayHit {
                    day: days_before(T0, 20),
                    ip: "5.9.9.9".parse().unwrap(),
                    asn: Some(64999),
                    as_name: "OLD".to_owned(),
                    alerts: 3,
                    scenarios: BTreeSet::from(["a/b".to_owned()]),
                    paths: Default::default(),
                    last_seen: T0,
                }],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let has = |r: &asnb_engine::attackers::Report| r.rows.iter().any(|x| x.asn == 64999);
    assert!(!has(&t.engine.attackers_report(7).await.unwrap()));
    assert!(has(&t.engine.attackers_report(30).await.unwrap()));
    assert_eq!(t.engine.attackers_report(5).await.unwrap().days, 7);

    // the overview count is kept until a collection, a rule change or a new day
    assert_eq!(t.engine.recommended_count().await.unwrap(), 4);
    t.f.db
        .write(|tx| {
            let hits: Vec<DayHit> = (0..5)
                .map(|k| DayHit {
                    day: days_before(T0, 0),
                    ip: format!("7.7.0.{k}").parse().unwrap(),
                    asn: Some(64998),
                    as_name: "NEW".to_owned(),
                    alerts: 1,
                    scenarios: BTreeSet::from(["a/b".to_owned()]),
                    paths: Default::default(),
                    last_seen: T0,
                })
                .collect();
            history::record(tx, &hits)?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(t.engine.recommended_count().await.unwrap(), 4);
    t.f.db
        .write(|tx| settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(T0 + 1.0)).map(drop))
        .await
        .unwrap();
    // a network without a class (names not loaded) is treated like an eyeball network: never a ban
    assert_eq!(t.engine.recommended_count().await.unwrap(), 4);
    let rep = t.engine.attackers_report(7).await.unwrap();
    let new = rep.rows.iter().find(|r| r.asn == 64998).unwrap();
    assert_eq!((new.class.as_str(), new.ips), ("", 5));
    assert_eq!(
        (new.recommendation.kind, new.recommendation.action),
        (Kind::Watch, None)
    );
    assert!(new.recommendation.reason.contains("names not loaded"));
    assert_eq!(rep.recommended, 4);
}

#[tokio::test]
async fn auto_rules_and_notifications() {
    let t = fixture().await;
    t.names(&[
        (24940, "HETZNER-AS", "Content"),
        (3320, "DTAG", "Eyeball"),
        (12876, "SCALEWAY", "Content"),
        (64_500, "NET-0", "Content"),
        (64_501, "NET-1", "Content"),
        (64_502, "NET-2", "Content"),
        (64_503, "NET-3", "Content"),
        (64_504, "NET-4", "Content"),
        (64_505, "NET-5", "Content"),
        (64_506, "NET-6", "Content"),
        (64_507, "NET-7", "Content"),
        (64_508, "NET-8", "Content"),
        (64_509, "NET-9", "Content"),
        (64_510, "NET-10", "Content"),
        (64_511, "NET-11", "Content"),
    ])
    .await;
    t.f.db
        .write(|tx| exemptions::add(tx, &[(Exempt::Asn(12876), String::new())], Origin::Manual, T0).map(drop))
        .await
        .unwrap();
    t.attack(24940, "HETZNER-AS", 6);
    t.attack(3320, "DTAG", 9);
    t.attack(12876, "SCALEWAY", 5);

    // off by default; no notification without a URL; a finished collection tells the UI
    let changes = t.engine.events().subscribe();
    let before = *changes.borrow();
    t.engine.collect_attackers("admin").await.unwrap();
    assert!(*changes.borrow() > before, "the history write bumps the UI revision");
    assert!(t.f.db.read(rules::list).await.unwrap().is_empty());
    assert!(t.engine.take_auto_added().is_empty());
    assert!(t.notifier.sent().is_empty());
    let seen = t
        .setting(|c| settings::get(c, &keys::ATTACKERS_NOTIFIED).unwrap())
        .await;
    assert!(seen.is_empty());

    // with a URL, the network that qualifies is reported once
    t.use_notifications().await;
    t.engine.collect_attackers("admin").await.unwrap();
    t.engine.collect_attackers("admin").await.unwrap();
    let sent = t.notifier.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].title, "asn-blocker: 1 network keep attacking");
    assert_eq!(
        sent[0].message,
        "AS24940 HETZNER-AS: 6 attacking IPs – block\nReview them under Attackers."
    );
    assert_eq!((sent[0].level, sent[0].link), (Level::Warning, Link::Page("attackers")));

    // switching it on while a collection runs adds the recommended network once
    assert!(matches!(
        t.engine.set_auto(Some(AttackersAuto::Recommended), 0, "admin").await,
        Err(asnb_engine::error::EngineError::Invalid(_))
    ));
    let (added, collected) = tokio::join!(
        t.engine.set_auto(Some(AttackersAuto::Recommended), 30, "admin"),
        t.engine.collect_attackers("admin")
    );
    assert!(added.unwrap() <= 1);
    collected.unwrap();
    assert_eq!(t.sent("asn-blocker: 1 attacking network added automatically"), 1);
    let audited = t.f.db.read(|c| audit::list(c, 50, None)).await.unwrap();
    assert_eq!(audited.iter().filter(|a| a.action == "attackers.auto").count(), 1);
    let list = t.f.db.read(rules::list).await.unwrap();
    assert_eq!(list.len(), 1, "never the consumer or the exempt network");
    let r = &list[0];
    assert_eq!((r.asn, r.action, &r.origin), (24940, Block::Ban, &Origin::Attackers));
    assert!(r.note.starts_with("automatic: 6 attacking IPs"));
    assert_eq!(r.expires_at, Some(T0 + 30.0 * 86_400.0));
    assert_eq!(t.engine.take_auto_added(), [24940]);
    assert!(t.engine.take_auto_added().is_empty());
    assert_eq!(
        t.engine
            .set_auto(Some(AttackersAuto::Recommended), 30, "admin")
            .await
            .unwrap(),
        0
    );
    let sent = t.notifier.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].title, "asn-blocker: 1 attacking network added automatically");
    assert_eq!(
        sent[1].message,
        "AS24940 HETZNER-AS – block\nThe rules expire after 30 days. Removing one under ASNs keeps it off for that long."
    );
    assert_eq!(sent[1].link, Link::Page("asns"));
    let log = t.f.db.read(|c| audit::list(c, 20, None)).await.unwrap();
    let auto = log.iter().find(|a| a.action == "attackers.auto").unwrap();
    assert_eq!(auto.user, "automatic");
    assert!(auto.detail.as_deref().unwrap().contains("\"asn\":24940"));
    let put = log.iter().find(|a| a.action == "attackers.auto.put").unwrap();
    assert_eq!(put.user, "admin");
    assert_eq!(t.sent("asn-blocker: 1 network keep attacking"), 1);

    // a removed automatic rule stays removed for its lifetime, and comes back after it
    t.f.db.write(|tx| rules::delete(tx, &[24940])).await.unwrap();
    t.advance(86_400.0);
    assert_eq!(
        t.engine
            .set_auto(Some(AttackersAuto::Recommended), 30, "admin")
            .await
            .unwrap(),
        0
    );
    t.advance(30.0 * 86_400.0);
    assert_eq!(
        t.engine
            .set_auto(Some(AttackersAuto::Captcha), 7, "admin")
            .await
            .unwrap(),
        0,
        "no recent attacks"
    );
    t.attack(24940, "HETZNER-AS", 6);
    t.engine.collect_attackers("admin").await.unwrap();
    let list = t.f.db.read(rules::list).await.unwrap();
    assert_eq!((list[0].asn, list[0].action), (24940, Block::Captcha));
    assert_eq!(list[0].expires_at, Some(t.f.env.now() + 7.0 * 86_400.0));
    assert_eq!(t.engine.take_auto_added(), [24940]);

    // at most MAX_AUTO per round; a network of unknown class (13th, no name list entry) is never added
    let nets: Vec<(u32, String)> = (0..13).map(|k| (64_500 + k, format!("NET-{k}"))).collect();
    for (asn, name) in &nets {
        t.attack(*asn, name, 5);
    }
    let mut events = t.engine.events().broadcast();
    t.engine.collect_attackers("admin").await.unwrap();
    assert_eq!(t.engine.take_auto_added().len(), 10);
    // the automatic rules were announced with the revision they produced
    let rev = t.setting(|c| settings::get(c, &keys::CONFIG_REV).unwrap()).await;
    let mut seen = Vec::new();
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(seen.contains(&Event::ConfigChanged { rev }), "{seen:?} rev {rev}");
    assert_eq!(
        t.engine
            .set_auto(Some(AttackersAuto::Captcha), 7, "admin")
            .await
            .unwrap(),
        2
    );
    assert_eq!(t.f.db.read(rules::list).await.unwrap().len(), 13);
}

#[tokio::test]
async fn unknown_size_and_own_networks_never_get_a_ban() {
    let t = fixture().await;
    t.names(&[
        (24940, "HETZNER-AS", "Content"),
        (51167, "CONTABO", "Content"),
        (64500, "ADMIN-NET", "Content"),
    ])
    .await;
    t.attack(24940, "HETZNER-AS", 6);
    t.attack(51167, "CONTABO", 6);
    t.attack(64500, "ADMIN-NET", 6);
    // the routing table puts 1.0.0.5 into AS64500
    t.f.table_updated(60.0).await;
    t.f.env.set_sessions(vec![asnb_engine::inputs::Session {
        ip: "1.0.0.5".parse().unwrap(),
        user: "admin".to_owned(),
        line: "pts/0".to_owned(),
        since: 0,
    }]);
    t.engine.collect_attackers("admin").await.unwrap();
    // the size of AS24940 could not be fetched; that of AS51167 is known
    t.f.db
        .write(|tx| {
            tx.execute("DELETE FROM cache WHERE key = ?", [cache::asnsize_key(24940)])?;
            cache::put(tx, &cache::asnsize_key(51167), &(1u64 << 12), T0)
        })
        .await
        .unwrap();
    let rep = t.engine.attackers_report(7).await.unwrap();
    let by: BTreeMap<u32, _> = rep.rows.iter().map(|r| (r.asn, r)).collect();

    let unknown = &by[&24940].recommendation;
    assert_eq!((unknown.kind, unknown.action), (Kind::Recommend, Some(Block::Captcha)));
    assert!(unknown.reason.contains("size unknown"), "{}", unknown.reason);
    let known = &by[&51167].recommendation;
    assert_eq!((known.kind, known.action), (Kind::Recommend, Some(Block::Ban)));
    let own = &by[&64500].recommendation;
    assert_eq!((own.kind, own.action), (Kind::Protected, None));

    t.engine
        .set_auto(Some(AttackersAuto::Recommended), 30, "admin")
        .await
        .unwrap();
    let asns: Vec<u32> = t.f.db.read(rules::list).await.unwrap().iter().map(|r| r.asn).collect();
    assert_eq!(
        asns,
        [51167],
        "no automatic rule for the unknown size or the session's network"
    );
}
