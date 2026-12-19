#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asnb_crowdsec::{Alert, AlertQuery, DecisionType, FakeDecision, FakeLapi, Lapi, LapiError, OwnDecision};
use asnb_engine::engine::{AsnInfo, Engine, EngineParts, LapiConfig, StartError, VpnNear};
use asnb_engine::events::Events;
use asnb_engine::explain::Decision;
use asnb_engine::inputs::Session;
use asnb_engine::notify::fake::FakeNotifier;
use asnb_sources::vpn::VpnEntry;
use asnb_sources::{FakeData, FakeSources, VpnList};
use asnb_store::policies::{Effect, Filter, NewPolicy, Origin, Source, delete, set_effect, upsert};
use asnb_store::routes::Routes;
use asnb_store::runs::{self, RunDetail, RunKind, RunStatus};
use asnb_store::settings::{self, CrowdsecMode, VpnMode, keys};
use asnb_store::{asn_names, audit, cache, watch};
use common::{T0, fixture_with};
use futures_core::future::BoxFuture;
use serde_json::json;

const BAN: &str = "asn-blocker ban";
const CAPTCHA: &str = "asn-blocker captcha";

type Hook = Box<dyn FnMut(&str, &FakeLapi) + Send>;

/// A [`FakeLapi`] that follows the engine's clock and lets a test act on every call.
struct Hooked {
    inner: Arc<FakeLapi>,
    env: asnb_engine::env::Env,
    hook: Arc<Mutex<Hook>>,
}

impl Hooked {
    fn pre(&self, name: &str) {
        self.inner.set_now(self.env.now());
        (self.hook.lock().unwrap_or_else(PoisonError::into_inner))(name, &self.inner);
    }
}

impl Lapi for Hooked {
    fn test(&self) -> BoxFuture<'_, Result<(), LapiError>> {
        self.pre("test");
        self.inner.test()
    }
    fn add<'a>(
        &'a self,
        values: &'a [String],
        kind: DecisionType,
        reason: &'a str,
        duration: Duration,
    ) -> BoxFuture<'a, Result<(), LapiError>> {
        self.pre("add");
        self.inner.add(values, kind, reason, duration)
    }
    fn list_own<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<OwnDecision>, LapiError>> {
        self.pre("list_own");
        self.inner.list_own(reason)
    }
    fn delete_ids<'a>(&'a self, ids: &'a [i64]) -> BoxFuture<'a, Result<(), LapiError>> {
        self.pre("delete_ids");
        self.inner.delete_ids(ids)
    }
    fn alerts(&self, q: AlertQuery) -> BoxFuture<'_, Result<Vec<Alert>, LapiError>> {
        self.pre("alerts");
        self.inner.alerts(q)
    }
    fn foreign_ids<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<i64>, LapiError>> {
        self.pre("foreign_ids");
        self.inner.foreign_ids(reason)
    }
    fn delete_by_scenario<'a>(
        &'a self,
        scenario: &'a str,
        origins: &'a [&'a str],
    ) -> BoxFuture<'a, Result<u64, LapiError>> {
        self.pre("delete_by_scenario");
        self.inner.delete_by_scenario(scenario, origins)
    }
}

struct T {
    f: common::Fixture,
    engine: Engine,
    lapi: Arc<FakeLapi>,
    notifier: Arc<FakeNotifier>,
    hook: Arc<Mutex<Hook>>,
}

fn pol(source: Source, value: &str, effect: Effect) -> NewPolicy {
    NewPolicy {
        source,
        value: value.to_owned(),
        effect,
        locked: false,
        name: String::new(),
        note: String::new(),
        origin: Origin::Manual,
        expires_at: None,
    }
}

fn vpn_list() -> VpnList {
    let e = |cc: &str, v: &str| VpnEntry {
        cc: cc.to_owned(),
        country: cc.to_owned(),
        value: v.to_owned(),
    };
    VpnList {
        entries: vec![e("DE", "11.0.5.9"), e("NO", "11.0.6.9")],
        source: None,
    }
}

/// test_engine.py: AS1 ban 11.0.0.0/16, AS2 captcha 11.0.0.0/8 + 2a00:1::/32, AS3 11.0.7.0/24 exempt, 11.1.0.0/16
/// exempt, NordVPN DE 11.0.5.9 exempt (NO 11.0.6.9 not), IPv6 off. CrowdSec set up, notifications on.
async fn fixture() -> T {
    let data = FakeData {
        prefixes: BTreeMap::from([
            (1, vec!["11.0.0.0/16".to_owned()]),
            (2, vec!["11.0.0.0/8".to_owned(), "2a00:1::/32".to_owned()]),
            (3, vec!["11.0.7.0/24".to_owned()]),
        ]),
        vpn: BTreeMap::from([("nordvpn".to_owned(), vpn_list())]),
        ..FakeData::default()
    };
    let f = fixture_with(FakeSources::new(data));
    f.db.write(|tx| {
        upsert(
            tx,
            &[
                pol(Source::Asn, "1", Effect::Ban),
                pol(Source::Asn, "2", Effect::Captcha),
                pol(Source::Asn, "3", Effect::Allow),
                pol(Source::Cidr, "11.1.0.0/16", Effect::Allow),
                pol(Source::Vpn, "nordvpn:DE", Effect::Allow),
            ],
            T0,
        )?;
        settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi))?;
        settings::put(tx, &keys::LAPI_PASSWORD, &"secret-password".to_owned())?;
        settings::put(tx, &keys::NOTIFY_URL, &"http://notify.invalid/topic".to_owned())?;
        Ok(())
    })
    .await
    .unwrap();
    let lapi = Arc::new(FakeLapi::new());
    lapi.set_now(T0);
    let hook: Arc<Mutex<Hook>> = Arc::new(Mutex::new(Box::new(|_, _| {})));
    let wrapped: Arc<dyn Lapi> = Arc::new(Hooked {
        inner: lapi.clone(),
        env: f.env.clone(),
        hook: hook.clone(),
    });
    let notifier = Arc::new(FakeNotifier::new());
    let engine = Engine::new(EngineParts {
        db: f.db.clone(),
        routes: Arc::new(Routes::open(f.dir.path())),
        sources: f.sources.clone(),
        lapi: Arc::new(move |_cfg: &LapiConfig| Ok(wrapped.clone())),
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
        hook,
    }
}

impl T {
    async fn run(&self, kind: RunKind) -> RunDetail {
        let id = self.engine.start_run(kind, "admin", None, None).await.unwrap();
        self.engine.wait_idle().await;
        self.detail(id).await
    }

    async fn detail(&self, id: i64) -> RunDetail {
        self.f.db.read(move |c| runs::get(c, id)).await.unwrap().unwrap()
    }

    fn set_hook(&self, h: impl FnMut(&str, &FakeLapi) + Send + 'static) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Box::new(h);
    }

    fn values(&self, reason: &str) -> BTreeSet<String> {
        self.lapi
            .decisions()
            .into_iter()
            .filter(|d| d.scenario == reason)
            .map(|d| d.value)
            .collect()
    }

    async fn applied(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let a = self.f.db.read(runs::applied).await.unwrap();
        (a.ban.into_iter().collect(), a.captcha.into_iter().collect())
    }

    /// The write calls to CrowdSec since `from`.
    fn writes_since(&self, from: usize) -> Vec<&'static str> {
        self.lapi.calls()[from..]
            .iter()
            .copied()
            .filter(|c| matches!(*c, "add" | "delete_ids" | "delete_by_scenario"))
            .collect()
    }

    fn sent(&self, title: &str) -> usize {
        self.notifier.sent().iter().filter(|m| m.title == title).count()
    }

    async fn sql(&self, sql: &'static str) {
        self.f
            .db
            .write(move |tx| {
                tx.execute(sql, [])?;
                Ok(())
            })
            .await
            .unwrap();
    }

    async fn delete_policy(&self, source: Source, value: &'static str) {
        self.f
            .db
            .write(move |tx| {
                delete(
                    tx,
                    &Filter {
                        source: Some(source),
                        value: Some(value),
                        ..Filter::default()
                    },
                )
            })
            .await
            .unwrap();
    }

    async fn add_policy(&self, p: NewPolicy) {
        self.f.db.write(move |tx| upsert(tx, &[p], T0)).await.unwrap();
    }

    async fn effect(&self, value: &'static str, effect: Effect) {
        self.f
            .db
            .write(move |tx| {
                set_effect(
                    tx,
                    &Filter {
                        source: Some(Source::Asn),
                        value: Some(value),
                        ..Filter::default()
                    },
                    effect,
                    T0,
                )
            })
            .await
            .unwrap();
    }
}

fn log_has(d: &RunDetail, text: &str) -> bool {
    d.log.iter().any(|l| l.contains(text))
}

fn num(d: &RunDetail, key: &str) -> u64 {
    d.run.summary.as_ref().unwrap()[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} in {:?}", d.run.summary))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn index_of(calls: &[&str], name: &str) -> usize {
    calls.iter().position(|c| *c == name).unwrap()
}

#[tokio::test]
async fn apply_lifecycle() {
    let t = fixture().await;
    let day = 86_400.0;
    assert!(
        !format!(
            "{:?}",
            LapiConfig {
                url: "http://x".into(),
                machine_id: "m".into(),
                password: "secret-password".into()
            }
        )
        .contains("secret")
    );

    // Adoption (§7.5): the first apply adds the full state, then deletes the decisions of the Docker-socket mode.
    for (id, scenario) in [(500, BAN), (501, CAPTCHA)] {
        t.lapi.push_decision(FakeDecision {
            id,
            value: format!("9.{id}.0.0/16"),
            kind: Some(DecisionType::Ban),
            scenario: scenario.to_owned(),
            origin: "cscli".to_owned(),
            scope: "crowdsec".to_owned(),
            until: T0 + 1e7,
        });
    }
    t.f.db
        .write(|tx| settings::put(tx, &keys::ADOPT_CSCLI_DECISIONS, &true))
        .await
        .unwrap();
    let first = t.run(RunKind::Apply).await;
    assert_eq!(first.run.status, RunStatus::Ok, "{:?}", first.log);
    assert!(log_has(&first, "Adopted 2 decisions from the Docker-socket mode"));
    let calls = t.lapi.calls();
    assert!(index_of(&calls, "add") < index_of(&calls, "foreign_ids"));
    assert!(index_of(&calls, "foreign_ids") < index_of(&calls, "delete_ids"));
    assert!(t.lapi.decisions().iter().all(|d| d.origin != "cscli"));
    let rows = t.f.db.read(|c| audit::list(c, 10, None)).await.unwrap();
    let adopt = rows.iter().find(|r| r.action == "crowdsec.adopt").unwrap();
    assert_eq!(adopt.detail.as_deref(), Some(r#"{"deleted":2}"#));
    assert!(rows.iter().any(|r| r.action == "run.apply" && r.user == "admin"));
    assert!(
        !t.f.db
            .read(|c| settings::get(c, &keys::ADOPT_CSCLI_DECISIONS))
            .await
            .unwrap()
    );
    // the applied state is what CrowdSec has
    let (ban, captcha) = t.applied().await;
    assert!(!ban.is_empty() && !captcha.is_empty());
    assert_eq!((t.values(BAN), t.values(CAPTCHA)), (ban.clone(), captcha.clone()));
    assert_eq!(num(&first, "ban") as usize, ban.len());
    assert!(first.run.summary.as_ref().unwrap()["v4"].as_u64().unwrap() > 0);
    assert!(log_has(&first, "  ban: ") && log_has(&first, " active"));

    // a second identical apply changes nothing
    let n = t.lapi.calls().len();
    let second = t.run(RunKind::Apply).await;
    assert_eq!(second.run.status, RunStatus::Ok);
    assert!(t.writes_since(n).is_empty(), "{:?}", t.writes_since(n));
    assert_eq!((num(&second, "ban_added"), num(&second, "captcha_removed")), (0, 0));

    // removing the exemption changes both counts
    t.delete_policy(Source::Cidr, "11.1.0.0/16").await;
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    assert!(num(&r, "captcha_added") > 0, "{:?}", r.run.summary);
    assert_eq!((num(&r, "ban_added"), num(&r, "ban_removed")), (0, 0));
    assert_eq!(num(&r, "captcha"), num(&second, "captcha") + 1);
    assert_eq!(
        t.engine.explain(ip("11.1.2.3")).await.unwrap().status,
        Some(asnb_store::policies::Block::Captcha)
    );

    // AS2 captcha -> ban: every addition before any deletion
    t.effect("2", Effect::Ban).await;
    let n = t.lapi.calls().len();
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    let writes = t.writes_since(n);
    assert!(writes.contains(&"add") && writes.contains(&"delete_ids"), "{writes:?}");
    assert!(writes.iter().rposition(|c| *c == "add") < writes.iter().position(|c| *c == "delete_ids"));
    assert!(t.values(CAPTCHA).is_empty());

    // inside the refresh window the ranges are renewed without a delete
    t.f.env.advance(80.0 * 3600.0);
    let n = t.lapi.calls().len();
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    assert_eq!(t.writes_since(n).iter().filter(|c| **c != "add").count(), 0);
    assert!(num(&r, "ban_refreshed") > 0);
    let now = t.f.env.now();
    for v in t.values(BAN) {
        assert!(t.lapi.decisions().iter().any(|d| d.value == v && d.until > now + day));
    }

    // a source error fails the run and notifies once; the same failure again is quiet; recovery clears the state
    let before = t.lapi.decisions();
    t.add_policy(pol(Source::Vpn, "nosuchvpn:DE", Effect::Allow)).await;
    let f1 = t.run(RunKind::Apply).await;
    assert_eq!(f1.run.status, RunStatus::Failed);
    assert!(log_has(&f1, "ERROR: Unknown VPN provider nosuchvpn"), "{:?}", f1.log);
    assert_eq!(t.lapi.decisions(), before);
    assert_eq!(t.sent("asn-blocker: run failed"), 1);
    t.f.env.advance(3600.0);
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Failed);
    assert_eq!(t.sent("asn-blocker: run failed"), 1);
    t.delete_policy(Source::Vpn, "nosuchvpn:DE").await;
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);
    assert_eq!(t.notifier.sent().len(), 1, "no recovery message");
    t.add_policy(pol(Source::Vpn, "nosuchvpn:DE", Effect::Allow)).await;
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Failed);
    assert_eq!(t.sent("asn-blocker: run failed"), 2);
    t.delete_policy(Source::Vpn, "nosuchvpn:DE").await;
    let m = t.notifier.sent();
    assert!(m[0].message.ends_with(". The active decisions stay until they expire."));

    // watch IPs, also one written as an IPv4-mapped address
    t.sql("INSERT INTO watch_ips(ip, note) VALUES('::ffff:11.0.9.9', ''), ('11.0.5.9', '')")
        .await;
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    assert_eq!(
        r.run.summary.as_ref().unwrap()["watch_hits"],
        json!(["::ffff:11.0.9.9"])
    );
    assert!(log_has(&r, "WARNING watch IP ::ffff:11.0.9.9 would be affected: ban"));
    let status: BTreeMap<String, Option<watch::WatchStatus>> =
        t.f.db
            .read(|c| Ok(watch::list(c)?.into_iter().map(|w| (w.ip, w.last_status)).collect()))
            .await
            .unwrap();
    assert_eq!(status["::ffff:11.0.9.9"], Some(watch::WatchStatus::Ban));
    assert_eq!(status["11.0.5.9"], Some(watch::WatchStatus::Clear));
    assert_eq!(t.sent("asn-blocker: watch IP affected"), 1);

    // an extra own decision: verify reports it, the next run deletes it
    let env = t.f.env.clone();
    let mut lists = 0;
    t.set_hook(move |name, lapi| {
        if name == "list_own" {
            lists += 1;
            if lists == 3 {
                lapi.push_decision(FakeDecision {
                    id: 9000,
                    value: "99.0.0.0/24".to_owned(),
                    kind: Some(DecisionType::Ban),
                    scenario: BAN.to_owned(),
                    origin: "cscli-import".to_owned(),
                    scope: "asn-blocker".to_owned(),
                    until: env.now() + 1e6,
                });
            }
        }
    });
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok);
    assert!(log_has(&r, ", EXTRA 1"), "{:?}", r.log);
    assert!(t.values(BAN).contains("99.0.0.0/24"));
    t.set_hook(|_, _| {});
    let r = t.run(RunKind::Apply).await;
    assert!(!log_has(&r, "EXTRA"));
    assert!(!t.values(BAN).contains("99.0.0.0/24"));

    // an own decision of a type this app does not write is deleted as extra
    t.lapi.push_decision(FakeDecision {
        id: 9100,
        value: "98.0.0.0/24".to_owned(),
        kind: None,
        scenario: BAN.to_owned(),
        origin: "cscli-import".to_owned(),
        scope: "asn-blocker".to_owned(),
        until: t.f.env.now() + 1e6,
    });
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);
    assert!(t.lapi.decisions().iter().all(|d| d.id != 9100));

    // a partial push fails the run; the next apply heals it
    let ids: Vec<i64> = t.lapi.decisions().iter().map(|d| d.id).collect();
    t.lapi.delete_ids(&ids).await.unwrap();
    // a stale decision that the run would delete once the additions are through
    t.lapi.push_decision(FakeDecision {
        id: 9200,
        value: "97.0.0.0/24".to_owned(),
        kind: Some(DecisionType::Ban),
        scenario: BAN.to_owned(),
        origin: "cscli-import".to_owned(),
        scope: "asn-blocker".to_owned(),
        until: t.f.env.now() + 1e6,
    });
    // two lifetimes for the first two ranges make two additions
    t.f.env.push_random(&[0.0, 0.99]);
    let mut adds = 0;
    t.set_hook(move |name, lapi| {
        if name == "add" {
            adds += 1;
            if adds == 2 {
                lapi.fail_next(LapiError::Unreachable {
                    base: None,
                    kind: "connect",
                });
            }
        }
    });
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Failed);
    assert!(log_has(&r, "ERROR: LAPI not reachable: connect"), "{:?}", r.log);
    assert!(!t.values(BAN).is_empty());
    assert!(
        t.values(BAN).contains("97.0.0.0/24"),
        "no deletion before the additions are through"
    );
    t.set_hook(|_, _| {});
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    assert!(!t.values(BAN).contains("97.0.0.0/24"));
    let (ban, captcha) = t.applied().await;
    assert_eq!((t.values(BAN), t.values(CAPTCHA)), (ban, captcha));

    // a restart ends runs that were still going
    let id =
        t.f.db
            .write(|tx| runs::create(tx, RunKind::Apply, "admin", T0))
            .await
            .unwrap();
    assert_eq!(t.engine.startup().await.unwrap(), vec![id]);
    let d = t.detail(id).await;
    assert_eq!(d.run.status, RunStatus::Failed);
    assert!(d.log.last().unwrap().ends_with("ERROR: interrupted by a restart"));
}

#[tokio::test]
async fn blocked_and_confirm() {
    let t = fixture().await;
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);
    let before = t.lapi.decisions();

    // a big change stops the run
    t.delete_policy(Source::Asn, "2").await;
    let blocked = t.run(RunKind::Apply).await;
    assert_eq!(blocked.run.status, RunStatus::Blocked);
    assert_eq!(t.lapi.decisions(), before);
    let stopped = blocked.run.summary.as_ref().unwrap()["stopped"]
        .as_array()
        .unwrap()
        .clone();
    assert!(stopped.len() >= 2 && stopped.iter().any(|r| r.as_str().unwrap().contains("Range count")));
    assert!(log_has(&blocked, "STOPPED: ") && log_has(&blocked, "CrowdSec unchanged"));
    assert_eq!(t.sent("asn-blocker: run stopped"), 1);
    let m = &t.notifier.sent()[0];
    assert!(
        m.message
            .ends_with(". CrowdSec is unchanged – review and confirm the run.")
    );

    // a confirmation whose numbers drifted goes through the checks again
    let id = blocked.run.id;
    t.sql("UPDATE runs SET summary = json_set(summary, '$.ban', json_extract(summary, '$.ban') + 50) WHERE status='blocked'")
        .await;
    let c = t
        .engine
        .start_run(RunKind::Apply, "admin", Some(id), None)
        .await
        .unwrap();
    t.engine.wait_idle().await;
    let drifted = t.detail(c).await;
    assert_eq!(drifted.run.status, RunStatus::Blocked);
    assert!(log_has(&drifted, "since the run you confirmed"), "{:?}", drifted.log);
    assert_eq!(t.lapi.decisions(), before);
    assert_eq!(
        t.sent("asn-blocker: run stopped"),
        1,
        "the same stop within 24 h is quiet"
    );

    // only the latest run can be confirmed
    let old = t.engine.start_run(RunKind::Apply, "admin", Some(id), None).await;
    assert!(matches!(old, Err(StartError::NotLatestBlocked)), "{old:?}");
    assert!(!t.engine.is_running());
    let c2 = t
        .engine
        .start_run(RunKind::Apply, "admin", Some(c), None)
        .await
        .unwrap();
    t.engine.wait_idle().await;
    let ok = t.detail(c2).await;
    assert_eq!(ok.run.status, RunStatus::Ok, "{:?}", ok.log);
    assert!(log_has(&ok, &format!("Confirmed by admin after review of run #{c}")));
    assert!(t.values(CAPTCHA).is_empty());
    let none = t.engine.start_run(RunKind::Apply, "admin", Some(c2), None).await;
    assert!(matches!(none, Err(StartError::NotLatestBlocked)));

    // one run at a time; the first keeps its id and result
    let first = t.engine.start_run(RunKind::Plan, "admin", None, None).await.unwrap();
    assert!(t.engine.is_running());
    let busy = t.engine.start_run(RunKind::Apply, "admin", None, None).await;
    assert!(matches!(busy, Err(StartError::Busy)));
    assert_eq!(StartError::Busy.to_string(), "A run is already in progress");
    t.engine.wait_idle().await;
    assert_eq!(t.detail(first).await.run.status, RunStatus::Ok);

    // an apply needs the CrowdSec connection
    t.f.db
        .write(|tx| settings::put(tx, &keys::CROWDSEC_MODE, &None))
        .await
        .unwrap();
    let e = t
        .engine
        .start_run(RunKind::Apply, "admin", None, None)
        .await
        .unwrap_err();
    assert_eq!(e.to_string(), "CrowdSec connection is not set up yet");
    assert!(!t.engine.is_running());
}

#[tokio::test]
async fn plan_and_preview_without_lapi() {
    let t = fixture().await;
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);
    let p0 = t.engine.preview().await.unwrap();
    assert_eq!(
        (p0.ban.add, p0.ban.remove, p0.captcha.add, p0.captcha.remove),
        (0, 0, 0, 0)
    );
    assert!(p0.ban.total > 0 && p0.captcha.total > 0 && p0.would_stop.is_empty());

    // LAPI down: a plan run falls back to the applied state and shows what an apply would do
    t.set_hook(|_, lapi| {
        lapi.fail_next(LapiError::Unreachable {
            base: None,
            kind: "connect",
        });
    });
    t.delete_policy(Source::Asn, "2").await;
    let n = t.lapi.calls().len();
    let before = t.lapi.decisions();
    let plan = t.run(RunKind::Plan).await;
    assert_eq!(plan.run.status, RunStatus::Ok, "{:?}", plan.log);
    assert!(log_has(
        &plan,
        "LAPI not reachable – planned against the last applied state"
    ));
    assert!(
        !plan.run.summary.as_ref().unwrap()["would_stop"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(log_has(&plan, "WOULD STOP an apply: "));
    assert!(t.writes_since(n).is_empty());
    assert_eq!(t.lapi.decisions(), before);
    assert_eq!(t.sent("asn-blocker: run failed"), 0, "plan runs never notify");
    let p1 = t.engine.preview().await.unwrap();
    assert_eq!((p1.captcha.total, p1.captcha.add), (0, 0));
    assert!(p1.captcha.remove > 0 && !p1.would_stop.is_empty());
    assert_eq!(p1.rev, p0.rev + 1);
    t.set_hook(|_, _| {});

    // the cache: reused while nothing it depends on changed, recomputed when something did
    t.add_policy(pol(Source::Asn, "2", Effect::Captcha)).await;
    let p2 = t.engine.preview().await.unwrap();
    assert_eq!(p2.rev, p1.rev + 1);
    assert_eq!((p2.captcha.add, p2.captcha.remove), (0, 0));
    t.sql("UPDATE policies SET effect='ban' WHERE source='asn' AND value='2'")
        .await;
    assert_eq!(t.engine.preview().await.unwrap(), p2, "no revision change: reused");
    t.f.db.write(|tx| settings::bump_rev(tx).map(drop)).await.unwrap();
    let p3 = t.engine.preview().await.unwrap();
    assert_eq!((p3.captcha.total, p3.ban.total > p2.ban.total), (0, true));
    // a new SSH session
    t.f.env.set_sessions(vec![Session {
        ip: ip("11.0.9.9"),
        user: "root".to_owned(),
        line: "pts/0".to_owned(),
        since: 0,
    }]);
    let p4 = t.engine.preview().await.unwrap();
    assert_ne!(p4.ban.total, p3.ban.total);
    assert_eq!(t.engine.preview().await.unwrap(), p4);
    // include_ipv6 changes the result without bumping the revision: the cache must not hide it
    let ipv6 = |on: bool| {
        t.f.db
            .write(move |tx| settings::put(tx, &keys::INCLUDE_IPV6, &on).map(drop))
    };
    ipv6(true).await.unwrap();
    let p4v6 = t.engine.preview().await.unwrap();
    assert_eq!(p4v6.rev, p4.rev);
    assert!(p4v6.ban.total > p4.ban.total, "AS2's IPv6 network is banned now");
    ipv6(false).await.unwrap();
    assert_eq!(t.engine.preview().await.unwrap(), p4);
    // the cached lists age out
    let calls = t.f.calls("vpn_servers");
    t.f.env.advance(3700.0);
    t.engine.preview().await.unwrap();
    assert_eq!(t.f.calls("vpn_servers"), calls + 1);
    // a finished apply
    t.effect("2", Effect::Captcha).await;
    t.f.db
        .write(|tx| settings::put(tx, &keys::SANITY_PERCENT, &100))
        .await
        .unwrap();
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Ok, "{:?}", r.log);
    let p5 = t.engine.preview().await.unwrap();
    assert_eq!(
        (p5.ban.add, p5.ban.remove, p5.captcha.add, p5.captcha.remove),
        (0, 0, 0, 0)
    );
}

#[tokio::test]
async fn apply_the_preview() {
    let t = fixture().await;
    t.f.db
        .write(|tx| settings::put(tx, &keys::SANITY_PERCENT, &100))
        .await
        .unwrap();
    // a plan and an apply within an hour share the VPN list; an unreadable SSH source is shown in the log
    t.f.env.set_sessions_status("not mounted");
    let p1 = t.run(RunKind::Plan).await;
    assert_eq!(p1.run.status, RunStatus::Ok);
    assert!(log_has(&p1, "SSH sessions: not mounted"));
    t.f.env.set_sessions_status("ok");
    assert!(t.lapi.decisions().is_empty());
    assert_eq!(t.f.calls("vpn_servers"), 1);
    let first = t.run(RunKind::Apply).await;
    assert_eq!(first.run.status, RunStatus::Ok);
    assert!(
        !log_has(&first, "SSH sessions"),
        "nothing to report when the source is fine"
    );
    assert_eq!(t.f.calls("vpn_servers"), 1);

    // the stored plan is pushed as it is
    t.add_policy(pol(Source::Cidr, "12.0.0.0/16", Effect::Ban)).await;
    let p2 = t.run(RunKind::Plan).await;
    let id = p2.run.id;
    let plan = t.f.db.read(move |c| runs::load_plan(c, id)).await.unwrap().unwrap();
    assert!(plan.ban.contains(&"12.0.0.0/16".to_owned()));
    t.sql("DELETE FROM plan_snapshot WHERE value='12.0.0.0/16'").await;
    let a = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(id))
        .await
        .unwrap();
    t.engine.wait_idle().await;
    let applied = t.detail(a).await;
    assert_eq!(applied.run.status, RunStatus::Ok, "{:?}", applied.log);
    assert!(log_has(&applied, &format!("Applying the stored plan of run #{id}")));
    assert!(!t.values(BAN).contains("12.0.0.0/16"));
    assert_eq!(t.values(BAN).len(), plan.ban.len() - 1);
    assert_eq!(
        t.engine.explain(ip("11.0.1.1")).await.unwrap().status,
        Some(asnb_store::policies::Block::Ban)
    );

    // an SSH session that opened after the plan is not exempt in it: the plan is outdated
    let p_s = t.run(RunKind::Plan).await;
    t.f.env.set_sessions(vec![Session {
        ip: ip("11.0.9.9"),
        user: "root".to_owned(),
        line: "pts/0".to_owned(),
        since: 0,
    }]);
    let e = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(p_s.run.id))
        .await;
    assert!(matches!(e, Err(StartError::PlanOutdated)), "{e:?}");
    let p_s = t.run(RunKind::Plan).await;
    let a = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(p_s.run.id))
        .await
        .unwrap();
    t.engine.wait_idle().await;
    assert_eq!(t.detail(a).await.run.status, RunStatus::Ok);
    t.f.env.set_sessions(Vec::new());

    // include_ipv6 does not bump the revision, but a plan made without it is outdated
    let p_v6 = t.run(RunKind::Plan).await;
    assert_eq!(p_v6.run.summary.as_ref().unwrap()["include_ipv6"], json!(false));
    t.f.db
        .write(|tx| settings::put(tx, &keys::INCLUDE_IPV6, &true).map(drop))
        .await
        .unwrap();
    let e = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(p_v6.run.id))
        .await;
    assert!(matches!(e, Err(StartError::PlanOutdated)), "{e:?}");
    t.f.db
        .write(|tx| settings::put(tx, &keys::INCLUDE_IPV6, &false).map(drop))
        .await
        .unwrap();

    // a changed configuration, or an older plan, is refused
    let p3 = t.run(RunKind::Plan).await;
    t.add_policy(pol(Source::Cidr, "13.0.0.0/16", Effect::Ban)).await;
    for plan_id in [p3.run.id, id] {
        let e = t.engine.start_run(RunKind::Apply, "admin", None, Some(plan_id)).await;
        let e = e.unwrap_err();
        assert!(matches!(e, StartError::PlanOutdated));
        assert_eq!(
            e.to_string(),
            "The configuration changed since this preview – start a new preview"
        );
    }
    assert!(!t.engine.is_running());
}

#[tokio::test]
async fn check_ip() {
    let t = fixture().await;
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);
    let calls = t.f.sources.calls().len();
    let lapi_calls = t.lapi.calls().len();

    let c = t.engine.explain(ip("11.0.6.200")).await.unwrap();
    assert_eq!(c.status, Some(asnb_store::policies::Block::Ban));
    assert_eq!(c.explain.decision, Some(Decision::Ban));
    assert_eq!(c.ranges.ban.len(), 1);
    assert!(c.global && c.asns.is_empty());
    assert!(
        c.lookup_error.as_deref().unwrap().contains("not loaded"),
        "{:?}",
        c.lookup_error
    );
    assert_eq!(
        c.vpn_near,
        [VpnNear {
            provider: "nordvpn".to_owned(),
            name: "NordVPN".to_owned(),
            country: "NO".to_owned(),
            selected: false,
            mode: VpnMode::Exact,
        }]
    );
    assert!(t.engine.explain(ip("11.0.9.9")).await.unwrap().vpn_near.is_empty());

    // the applied state and the explanation agree
    for (s, want) in [
        ("11.0.5.9", None),
        ("11.0.7.1", None),
        ("11.1.2.3", None),
        ("11.0.1.1", Some(Decision::Ban)),
        ("11.200.0.1", Some(Decision::Captcha)),
        ("12.0.0.1", None),
    ] {
        let c = t.engine.explain(ip(s)).await.unwrap();
        let status = c.status.map(|b| match b {
            asnb_store::policies::Block::Ban => Decision::Ban,
            asnb_store::policies::Block::Captcha => Decision::Captcha,
        });
        assert_eq!(status, want, "{s}");
        let explained = c.explain.decision.filter(|d| *d != Decision::Allow);
        assert_eq!(explained, want, "{s}");
    }
    let c = t.engine.explain(ip("11.0.5.9")).await.unwrap();
    assert_eq!(c.explain.decision, Some(Decision::Allow));
    assert!(!c.exempt.is_empty());

    // an address that is not public, written as an IPv4-mapped address
    let c = t.engine.explain(ip("::ffff:10.20.30.4")).await.unwrap();
    assert_eq!((c.ip, c.global, c.status), (ip("10.20.30.4"), false, None));
    assert!(!c.explain.implicit.is_empty());
    assert!(c.asns.is_empty() && c.vpn_near.is_empty() && c.prefix.is_none());

    // origin data that is at hand
    t.f.db
        .write(|tx| {
            cache::put(
                tx,
                &cache::ipinfo_key(ip("11.0.6.200")),
                &json!({"asns": [1], "prefix": "11.0.0.0/16"}),
                T0,
            )?;
            asn_names::replace_all(
                tx,
                &[asn_names::AsnName {
                    asn: 1,
                    name: "One".to_owned(),
                    class: "ISP".to_owned(),
                    cc: "XX".to_owned(),
                }],
            )
        })
        .await
        .unwrap();
    let c = t.engine.explain(ip("11.0.6.200")).await.unwrap();
    assert_eq!(c.prefix.as_deref(), Some("11.0.0.0/16"));
    assert_eq!(c.lookup_error, None);
    assert_eq!(
        c.asns,
        [AsnInfo {
            asn: 1,
            name: "One".to_owned(),
            class: "ISP".to_owned(),
            rule: Some(asnb_store::policies::Block::Ban),
        }]
    );
    assert_eq!(t.f.sources.calls().len(), calls, "no network");
    assert_eq!(t.lapi.calls().len(), lapi_calls, "no CrowdSec");
}

#[tokio::test]
async fn abandoned_start_does_not_lock() {
    let t = fixture().await;
    // the caller gives up while the run is being accepted
    let mut fut = Box::pin(t.engine.start_run(RunKind::Plan, "admin", None, None));
    std::future::poll_fn(|cx| {
        let _ = fut.as_mut().poll(cx);
        std::task::Poll::Ready(())
    })
    .await;
    drop(fut);
    t.engine.wait_idle().await;
    assert!(!t.engine.is_running());
    // the run was not left behind, and a new one starts
    let all = t.f.db.read(|c| runs::list(c, 10)).await.unwrap();
    assert!(all.iter().all(|r| r.status != RunStatus::Running), "{all:?}");
    assert_eq!(t.run(RunKind::Plan).await.run.status, RunStatus::Ok);

    // a run whose task panics ends as failed and notifies like a failed run: once, then deduplicated
    t.set_hook(|name, _| {
        assert!(name != "add", "the run task panics");
    });
    let r = t.run(RunKind::Apply).await;
    assert_eq!(r.run.status, RunStatus::Failed);
    assert!(log_has(&r, "ERROR (unexpected): the run task stopped"));
    assert!(!t.engine.is_running());
    assert_eq!(t.sent("asn-blocker: run failed"), 1);
    assert!(
        t.notifier
            .sent()
            .iter()
            .any(|m| m.message.contains("unexpected error: the run task stopped"))
    );
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Failed);
    assert_eq!(t.sent("asn-blocker: run failed"), 1, "the same failure stays quiet");
}

#[tokio::test]
async fn a_stored_plan_older_than_an_hour_is_refused() {
    let t = fixture().await;
    let plan = t.run(RunKind::Plan).await;
    t.f.env.advance(3601.0);
    let e = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(plan.run.id))
        .await
        .unwrap_err();
    assert!(matches!(e, StartError::PlanTooOld), "{e:?}");
    assert_eq!(
        e.to_string(),
        "The preview is more than an hour old – start a new preview"
    );
    assert!(!t.engine.is_running());
}

#[tokio::test]
async fn a_stored_plan_is_checked_against_self_protection() {
    let t = fixture().await;
    let plan = t.run(RunKind::Plan).await;
    let id = plan.run.id;
    // the stored ranges no longer match what the guard allows: a non-public range
    t.f.db
        .write(move |tx| {
            tx.execute("INSERT INTO plan_snapshot VALUES(?, 'ban', '10.0.0.0/8')", [id])?;
            Ok(())
        })
        .await
        .unwrap();
    let a = t
        .engine
        .start_run(RunKind::Apply, "admin", None, Some(id))
        .await
        .unwrap();
    t.engine.wait_idle().await;
    let applied = t.detail(a).await;
    assert_eq!(applied.run.status, RunStatus::Failed, "{:?}", applied.log);
    assert!(
        log_has(&applied, "Self-protection violated: 10.0.0.0/8"),
        "{:?}",
        applied.log
    );
    assert!(t.lapi.decisions().is_empty());
}

#[tokio::test]
async fn a_stopped_run_says_when_coverage_lapses() {
    let t = fixture().await;
    t.f.db
        .write(|tx| {
            settings::put(tx, &keys::INTERVAL_HOURS, &48)?;
            settings::put(tx, &keys::DECISION_HOURS, &168)?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(t.run(RunKind::Apply).await.run.status, RunStatus::Ok);

    // plenty of lifetime left: stopped, but nothing runs out before the next run
    t.f.env.advance(10.0 * 3600.0);
    t.delete_policy(Source::Asn, "2").await;
    let early = t.run(RunKind::Apply).await;
    assert_eq!(early.run.status, RunStatus::Blocked);
    assert!(early.run.summary.as_ref().unwrap().get("coverage_lapses_at").is_none());
    assert!(!t.notifier.sent()[0].message.contains("Coverage will lapse"));

    // the oldest decision ends before the next run could renew it
    t.f.env.advance(140.0 * 3600.0);
    let late = t.run(RunKind::Apply).await;
    assert_eq!(late.run.status, RunStatus::Blocked);
    assert!(
        late.run.summary.as_ref().unwrap()["coverage_lapses_at"]
            .as_f64()
            .unwrap()
            > t.f.env.now()
    );
    let sent = t.notifier.sent();
    assert!(
        sent.last()
            .unwrap()
            .message
            .contains("Coverage will lapse: the oldest active decision expires in "),
        "{:?}",
        sent.last()
    );
}
