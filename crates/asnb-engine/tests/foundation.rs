#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::collections::BTreeMap;
use std::net::IpAddr;

use asnb_engine::env::Env;
use asnb_engine::error::LookupError;
use asnb_engine::events::{Event, Events, RunState};
use asnb_engine::lookup::Mode;
use asnb_engine::notify::fake::FakeNotifier;
use asnb_engine::notify::{Deduper, Level, Link, Message, NotifyConfig, NotifyError, send_logged};
use asnb_sources::ripe::IpInfo;
use asnb_sources::spamhaus::DropEntry;
use asnb_sources::vpn::{self, VpnEntry};
use asnb_sources::{FakeData, VpnList};
use asnb_store::cache;
use asnb_store::runs::{Phase, RunKind};
use asnb_store::settings::{self, NotifyFormat, keys};
use common::{T0, fixture};

#[tokio::test]
async fn env_and_events() {
    let env = Env::manual(5.0).with_tz(Some("UTC"));
    assert_eq!(env.now(), 5.0);
    env.advance(2.5);
    assert_eq!(env.now(), 7.5);
    env.set_now(5.0);
    assert_eq!(env.local_hms(5.0), "00:00:05");
    assert_eq!(env.local_hms(86_399.0 + 86_400.0), "23:59:59");
    // POSIX offsets are seconds west of UTC
    assert_eq!(env.clone().with_tz(Some("CET-1")).local_hms(5.0), "01:00:05");
    assert_eq!(env.clone().with_tz(Some("<-03>3")).local_hms(5.0), "21:00:05");
    // named zones come from the bundled database, with daylight-saving time
    let berlin = env.clone().with_tz(Some("Europe/Berlin"));
    assert_eq!(berlin.local_hms(5.0), "01:00:05");
    assert_eq!(berlin.local_hms(1_720_000_000.0), "11:46:40");
    assert_eq!(env.clone().with_tz(Some("Not/AZone")).local_hms(5.0), "00:00:05");
    assert_eq!(env.random(), 0.5);
    env.push_random(&[0.1, 0.9]);
    env.push_random(&[0.3]);
    assert_eq!(
        [env.random(), env.random(), env.random(), env.random()],
        [0.1, 0.9, 0.3, 0.5]
    );
    let sys = Env::system("/utmp".into(), "/sessions".into());
    let r = sys.random();
    assert!((0.0..1.0).contains(&r));
    assert!(sys.now() > 1.7e9);
    assert_eq!(sys.utmp_path().to_str(), Some("/utmp"));
    assert_eq!(sys.sessions_path().to_str(), Some("/sessions"));

    let ev = Events::new();
    let mut rev = ev.subscribe();
    let mut bus = ev.broadcast();
    assert_eq!(*rev.borrow_and_update(), 0);
    ev.changed();
    assert!(rev.has_changed().unwrap());
    assert_eq!(*rev.borrow_and_update(), 1);
    assert_eq!(ev.current_run(), None);

    let run = RunState {
        id: 7,
        kind: RunKind::Apply,
        phase: Phase::Push,
        progress: Some(0.5),
    };
    ev.run_state(Some(run.clone()));
    assert_eq!(ev.current_run(), Some(run.clone()));
    assert_eq!(*rev.borrow_and_update(), 2);
    ev.emit(Event::RunLog {
        run_id: 7,
        line: "00:00:05 hi".into(),
    });
    ev.run_state(None);
    assert_eq!(ev.current_run(), None);
    assert_eq!(*rev.borrow_and_update(), 4);
    assert_eq!(bus.recv().await.unwrap(), Event::RunPhase(run));
    assert!(matches!(bus.recv().await.unwrap(), Event::RunLog { run_id: 7, .. }));
    assert_eq!(bus.recv().await.unwrap(), Event::RunFinished { run_id: 7 });
    ev.run_state(None); // nothing running: no event
    assert!(bus.try_recv().is_err());
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
async fn lookup_order() {
    let nord = vpn::provider("nordvpn").unwrap();
    let nord_list = VpnList {
        entries: vec![VpnEntry {
            cc: "DE".into(),
            country: "Germany".into(),
            value: "9.9.9.9".into(),
        }],
        source: None,
    };
    let data = FakeData {
        prefixes: BTreeMap::from([(64500, strs(&["10.0.0.0/8"])), (64502, strs(&["11.0.0.0/8"]))]),
        ip_info: BTreeMap::from([(
            ip("8.8.8.8"),
            IpInfo {
                asns: vec![15169],
                prefix: "8.8.8.0/24".into(),
            },
        )]),
        holders: BTreeMap::from([(ip("8.8.8.8"), "Google LLC".into())]),
        spamhaus: vec![DropEntry {
            asn: 64666,
            name: "Bad".into(),
            cc: "ZZ".into(),
        }],
        vpn: BTreeMap::from([("nordvpn".to_owned(), nord_list.clone())]),
        ..FakeData::default()
    };
    let fx = fixture(data);
    let lk = &fx.lookup;

    // no table yet: nothing is local
    let st = lk.routing_status().await.unwrap();
    assert!(!st.fresh && st.updated.is_none());
    assert!(matches!(
        lk.prefixes_many(&[64500], Mode::LocalOnly).await,
        Err(LookupError::NotLoaded(_))
    ));
    assert!(matches!(
        lk.spamhaus(Mode::LocalOnly).await,
        Err(LookupError::NotLoaded(_))
    ));
    assert!(fx.sources.calls().is_empty());

    // fresh table: answers come from it, even in Fresh mode, and no source is called
    fx.table_updated(3600.0).await;
    let st = lk.routing_status().await.unwrap();
    assert!(st.fresh && st.prefixes == 3 && st.updated == Some(T0 - 3600.0));
    let got = lk.prefixes_many(&[64500, 64501, 64999], Mode::Fresh).await.unwrap();
    assert_eq!(
        got,
        BTreeMap::from([
            (64500, strs(&["1.0.0.0/24", "1.0.1.0/24"])),
            (64501, strs(&["2.0.0.0/16"])),
            (64999, vec![]),
        ])
    );
    let info = lk.ip_info(ip("1.0.1.9"), Mode::LocalOnly).await.unwrap();
    assert_eq!((info.asns, info.prefix.as_str()), (vec![64500], "1.0.1.0/24"));
    let none = lk.ip_info(ip("3.3.3.3"), Mode::Fresh).await.unwrap();
    assert!(none.asns.is_empty() && none.prefix.is_empty());
    assert!(fx.sources.calls().is_empty());

    // stale table (older than 3 days): RIPEstat, then the cache
    fx.table_updated(4.0 * 86_400.0).await;
    assert!(!lk.routing_status().await.unwrap().fresh);
    let got = lk.prefixes_many(&[64500], Mode::Cached).await.unwrap();
    assert_eq!(got[&64500], strs(&["10.0.0.0/8"]));
    assert_eq!(fx.calls("announced_prefixes"), 1);
    let now = fx.env.now();
    let stored: Option<Vec<String>> = fx
        .db
        .read(move |c| cache::get(c, "prefixes:64500", 60.0, now))
        .await
        .unwrap();
    assert_eq!(stored, Some(strs(&["10.0.0.0/8"])));
    lk.prefixes_many(&[64500], Mode::Cached).await.unwrap();
    assert_eq!(fx.calls("announced_prefixes"), 1);
    lk.prefixes_many(&[64500], Mode::Fresh).await.unwrap();
    assert_eq!(fx.calls("announced_prefixes"), 2);
    // LocalOnly uses the cache but never fetches
    assert_eq!(
        lk.prefixes_many(&[64500], Mode::LocalOnly).await.unwrap()[&64500].len(),
        1
    );
    assert!(matches!(
        lk.prefixes_many(&[64500, 64502], Mode::LocalOnly).await,
        Err(LookupError::NotLoaded(_))
    ));
    assert_eq!(fx.calls("announced_prefixes"), 2);
    // a mix: the cached ASN is not asked again, the others are (more than the 4 in flight)
    let many: Vec<u32> = (64500..64512).collect();
    let got = lk.prefixes_many(&many, Mode::Cached).await.unwrap();
    assert_eq!(got.len(), 12);
    assert_eq!(got[&64502], strs(&["11.0.0.0/8"]));
    assert!(got[&64511].is_empty());
    assert_eq!(fx.calls("announced_prefixes"), 2 + 11);
    // after 6 h the cached prefixes are stale
    fx.env.advance(6.0 * 3600.0 + 1.0);
    lk.prefixes_many(&[64500], Mode::Cached).await.unwrap();
    assert_eq!(fx.calls("announced_prefixes"), 2 + 11 + 1);

    // ip_info: 24 h cache
    let google = ip("8.8.8.8");
    assert!(matches!(
        lk.ip_info(google, Mode::LocalOnly).await,
        Err(LookupError::NotLoaded(_))
    ));
    assert_eq!(lk.ip_info(google, Mode::Cached).await.unwrap().asns, vec![15169]);
    assert_eq!(fx.calls("network_info"), 1);
    fx.env.advance(23.0 * 3600.0);
    lk.ip_info(google, Mode::Cached).await.unwrap();
    lk.ip_info(google, Mode::LocalOnly).await.unwrap();
    assert_eq!(fx.calls("network_info"), 1);
    fx.env.advance(2.0 * 3600.0);
    lk.ip_info(google, Mode::Cached).await.unwrap();
    assert_eq!(fx.calls("network_info"), 2);
    lk.ip_info(google, Mode::Fresh).await.unwrap();
    assert_eq!(fx.calls("network_info"), 3);
    assert_eq!(lk.holder(google).await.unwrap(), "Google LLC");
    assert_eq!(lk.holder(google).await.unwrap(), "Google LLC");
    assert_eq!(fx.calls("whois_holder"), 1);

    // Spamhaus: 6 h cache
    let list = lk.spamhaus(Mode::Cached).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].asn, 64666);
    fx.env.advance(5.0 * 3600.0);
    lk.spamhaus(Mode::Cached).await.unwrap();
    lk.spamhaus(Mode::LocalOnly).await.unwrap();
    assert_eq!(fx.calls("spamhaus_asndrop"), 1);
    fx.env.advance(3600.0 + 1.0);
    lk.spamhaus(Mode::Cached).await.unwrap();
    assert_eq!(fx.calls("spamhaus_asndrop"), 2);
    lk.spamhaus(Mode::Fresh).await.unwrap();
    assert_eq!(fx.calls("spamhaus_asndrop"), 3);

    // VPN lists: any mode but LocalOnly uses a cache younger than 1 h (Python's row format is understood)
    let now = fx.env.now();
    let rows = serde_json::json!([["DE", "Germany", "1.1.1.1"]]);
    let put = |age: f64| {
        let rows = rows.clone();
        let db = fx.db.clone();
        async move {
            db.write(move |tx| cache::put(tx, &cache::vpn_key("nordvpn"), &rows, now - age))
                .await
                .unwrap();
        }
    };
    put(1800.0).await;
    let got = lk.vpn_list(nord, Mode::Fresh).await.unwrap();
    assert_eq!(got.entries[0].value, "1.1.1.1");
    assert_eq!(fx.calls("vpn_servers"), 0);
    put(7200.0).await;
    assert_eq!(lk.vpn_list(nord, Mode::Fresh).await.unwrap(), nord_list);
    assert_eq!(fx.calls("vpn_servers"), 1);
    assert_eq!(lk.vpn_list(nord, Mode::Cached).await.unwrap(), nord_list);
    assert_eq!(fx.calls("vpn_servers"), 1);
    fx.env.advance(10.0 * 3600.0);
    assert_eq!(lk.vpn_list(nord, Mode::LocalOnly).await.unwrap(), nord_list);
    assert_eq!(lk.vpn_list(nord, Mode::Cached).await.unwrap(), nord_list);
    assert_eq!(fx.calls("vpn_servers"), 2);
    let other = vpn::provider("protonvpn").unwrap();
    assert!(matches!(
        lk.vpn_list(other, Mode::LocalOnly).await,
        Err(LookupError::NotLoaded(_))
    ));
    // a source failure keeps its own text
    let e = lk.vpn_list(other, Mode::Cached).await.unwrap_err();
    assert!(matches!(e, LookupError::Source(_)));
    assert!(e.to_string().contains("no fake server list"));
}

#[tokio::test]
async fn notify_dedup_and_fake() {
    let d = Deduper::new();
    let t = T0;
    assert!(d.should_send("run failed", true, t));
    assert!(!d.should_send("run failed", true, t + 3600.0));
    assert!(d.should_send("run failed", true, t + 86_401.0));
    assert!(d.should_send("run failed", false, t + 86_500.0)); // recovery, once
    assert!(!d.should_send("run failed", false, t + 86_600.0));
    assert!(d.should_send("other", true, t)); // keys are independent
    assert!(!d.should_send("never failed", false, t));

    let cfg = NotifyConfig {
        url: "http://ntfy.example/topic-secret".into(),
        format: NotifyFormat::Ntfy,
        token: "tk-secret".into(),
        public_url: Some("http://asnb".into()),
    };
    assert_eq!(cfg.link(Link::Run(7)).as_deref(), Some("http://asnb/#/runs/7"));
    assert_eq!(
        cfg.link(Link::Page("attackers")).as_deref(),
        Some("http://asnb/#/attackers")
    );
    let shown = format!("{cfg:?}");
    assert!(!shown.contains("secret"), "{shown}");
    let m = Message {
        title: "asn-blocker: run failed".into(),
        message: "boom".into(),
        level: Level::Error,
        link: Link::Run(1),
    };
    let n = FakeNotifier::new();
    n.fail_next(NotifyError("ntfy server answered HTTP 500".into()));
    send_logged(&n, &cfg, &m).await; // logged, not returned
    assert!(n.sent().is_empty());
    send_logged(&n, &cfg, &m).await;
    assert_eq!(n.sent(), vec![m]);

    let fx = fixture(FakeData::default());
    assert_eq!(fx.db.read(NotifyConfig::load).await.unwrap(), None);
    fx.db
        .write(|tx| {
            settings::put(tx, &keys::NOTIFY_URL, &"http://h/t".to_owned())?;
            settings::put(tx, &keys::NOTIFY_FORMAT, &NotifyFormat::Gotify)?;
            settings::put(tx, &keys::NOTIFY_TOKEN, &"tk".to_owned())?;
            settings::put(tx, &keys::PUBLIC_URL, &Some("http://asnb".to_owned()))?;
            Ok(())
        })
        .await
        .unwrap();
    let loaded = fx.db.read(NotifyConfig::load).await.unwrap().unwrap();
    assert_eq!(
        (
            loaded.url.as_str(),
            loaded.format,
            loaded.token.as_str(),
            loaded.public_url.as_deref()
        ),
        ("http://h/t", NotifyFormat::Gotify, "tk", Some("http://asnb"))
    );
}
