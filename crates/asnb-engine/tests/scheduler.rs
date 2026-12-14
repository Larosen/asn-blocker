#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asnb_crowdsec::{FakeLapi, Lapi, LapiError};
use asnb_engine::engine::{Engine, EngineParts, LapiConfig};
use asnb_engine::events::{Event, Events, Load};
use asnb_engine::lookup::Mode;
use asnb_engine::notify::fake::FakeNotifier;
use asnb_engine::routing::RefreshError;
use asnb_engine::scheduler::{AttackersPoll, Hooks};
use asnb_sources::bgptools::AsnRow;
use asnb_sources::ripe::{IpInfo, NameHit};
use asnb_sources::spamhaus::DropEntry;
use asnb_sources::vpn::Provider;
use asnb_sources::{FakeData, FakeSources, SourceError, Sources, VpnList};
use asnb_store::policies::{Effect, NewPolicy, Origin, Source, upsert};
use asnb_store::routes::Routes;
use asnb_store::runs::{self, RunStatus};
use asnb_store::settings::{self, CrowdsecMode, keys};
use asnb_store::{asn_names, audit};
use common::{Fixture, T0, fixture_with};
use futures_core::future::BoxFuture;
use tokio::sync::{Notify, broadcast};

const HOUR: f64 = 3600.0;
const DAY: f64 = 86_400.0;

/// The fake sources, plus what the scheduler tests need: a routing download that waits for a gate or fails, a table
/// the test chooses, and an ASN-name list that can fail.
struct Wrapped {
    inner: Arc<FakeSources>,
    gate: Mutex<Option<Arc<Notify>>>,
    table: Mutex<Vec<String>>,
    download_fails: AtomicBool,
    names_fail: AtomicBool,
}

impl Wrapped {
    fn arm_gate(&self) -> Arc<Notify> {
        let g = Arc::new(Notify::new());
        *self.gate.lock().unwrap() = Some(g.clone());
        g
    }
    fn calls(&self, name: &str) -> usize {
        self.inner.calls().iter().filter(|c| *c == name).count()
    }
}

impl Sources for Wrapped {
    fn announced_prefixes(&self, asn: u32) -> BoxFuture<'_, Result<Vec<String>, SourceError>> {
        self.inner.announced_prefixes(asn)
    }
    fn network_info(&self, ip: IpAddr) -> BoxFuture<'_, Result<IpInfo, SourceError>> {
        self.inner.network_info(ip)
    }
    fn whois_holder(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, SourceError>> {
        self.inner.whois_holder(ip)
    }
    fn search_names<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<NameHit>, SourceError>> {
        self.inner.search_names(query)
    }
    fn as_overview(&self, asn: u32) -> BoxFuture<'_, Result<Option<String>, SourceError>> {
        self.inner.as_overview(asn)
    }
    fn asn_names(&self) -> BoxFuture<'_, Result<Vec<AsnRow>, SourceError>> {
        if self.names_fail.load(Ordering::SeqCst) {
            drop(self.inner.asn_names()); // counted as a call
            return Box::pin(std::future::ready(Err(SourceError::Invalid("names down".to_owned()))));
        }
        self.inner.asn_names()
    }
    fn spamhaus_asndrop(&self) -> BoxFuture<'_, Result<Vec<DropEntry>, SourceError>> {
        self.inner.spamhaus_asndrop()
    }
    fn vpn_servers(&self, provider: &'static Provider) -> BoxFuture<'_, Result<VpnList, SourceError>> {
        self.inner.vpn_servers(provider)
    }
    fn download_routing_table<'a>(&'a self, dest: &'a Path) -> BoxFuture<'a, Result<u64, SourceError>> {
        drop(self.inner.download_routing_table(dest)); // counted as a call
        let gate = self.gate.lock().unwrap().take();
        Box::pin(async move {
            if let Some(g) = gate {
                g.notified().await;
            }
            if self.download_fails.load(Ordering::SeqCst) {
                return Err(SourceError::Fetch {
                    url: "https://bgp.tools/table.jsonl".to_owned(),
                    reason: "response larger than 256 MB".to_owned(),
                });
            }
            let mut text = self.table.lock().unwrap().join("\n");
            text.push('\n');
            tokio::fs::write(dest, &text).await.unwrap();
            Ok(text.len() as u64)
        })
    }
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<IpAddr>> {
        self.inner.resolve(host)
    }
}

struct T {
    f: Fixture,
    engine: Engine,
    lapi: Arc<FakeLapi>,
    notifier: Arc<FakeNotifier>,
    src: Arc<Wrapped>,
}

fn pol(source: Source, value: &str, effect: Effect, expires_at: Option<f64>) -> NewPolicy {
    NewPolicy {
        source,
        value: value.to_owned(),
        effect,
        locked: false,
        name: String::new(),
        note: String::new(),
        origin: Origin::Manual,
        expires_at,
    }
}

fn names(n: u32) -> Vec<AsnRow> {
    (1..=n)
        .map(|asn| AsnRow {
            asn,
            name: format!("Name {asn}"),
            class: "ISP".to_owned(),
            cc: "DE".to_owned(),
        })
        .collect()
}

/// CrowdSec is set up, AS64500 is banned (the fixture table has its prefixes), notifications are on, the routing table and the ASN names count
/// as just updated (so no load is due).
async fn fixture() -> T {
    let data = FakeData {
        // the table goes stale during the test (its load fails): RIPEstat gives the same ranges
        prefixes: BTreeMap::from([
            (64500, vec!["1.0.0.0/24".to_owned(), "1.0.1.0/24".to_owned()]),
            (64501, vec!["2.0.0.0/16".to_owned()]),
        ]),
        asn_names: names(3),
        ..FakeData::default()
    };
    let f = fixture_with(FakeSources::new(data.clone()));
    let src = Arc::new(Wrapped {
        inner: f.sources.clone(),
        gate: Mutex::new(None),
        table: Mutex::new(Vec::new()),
        download_fails: AtomicBool::new(false),
        names_fail: AtomicBool::new(false),
    });
    f.db.write(|tx| {
        upsert(tx, &[pol(Source::Asn, "64500", Effect::Ban, None)], T0)?;
        settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi))?;
        settings::put(tx, &keys::LAPI_PASSWORD, &"secret-password".to_owned())?;
        settings::put(tx, &keys::NOTIFY_URL, &"http://notify.invalid/topic".to_owned())?;
        settings::put(tx, &keys::ASN_NAMES_UPDATED, &T0)?;
        Ok(())
    })
    .await
    .unwrap();
    f.table_updated(0.0).await;
    let lapi = Arc::new(FakeLapi::new());
    lapi.set_now(T0);
    let shared: Arc<dyn Lapi> = lapi.clone();
    let notifier = Arc::new(FakeNotifier::new());
    let engine = Engine::new(EngineParts {
        db: f.db.clone(),
        routes: Arc::new(Routes::open(f.dir.path())),
        sources: src.clone(),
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
        src,
    }
}

impl T {
    /// The newest apply run.
    async fn last(&self) -> runs::Run {
        self.f.db.read(|c| runs::last_apply(c, false)).await.unwrap().unwrap()
    }

    async fn apply_count(&self) -> i64 {
        self.f
            .db
            .read(|c| Ok(c.query_row("SELECT count(*) FROM runs WHERE kind='apply'", [], |r| r.get(0))?))
            .await
            .unwrap()
    }

    async fn count(&self, sql: &'static str) -> i64 {
        self.f
            .db
            .read(move |c| Ok(c.query_row(sql, [], |r| r.get(0))?))
            .await
            .unwrap()
    }

    /// Moves the clock and ticks; loads the tick started finish before this returns.
    async fn tick_after(&self, h: &asnb_engine::scheduler::SchedulerHandle, seconds: f64) {
        // the table counts as just updated: no routing load is due
        self.f.env.advance(seconds);
        self.f.table_updated(0.0).await;
        self.tick_nowait(h, 0.0).await;
        self.engine.wait_loads().await;
    }

    async fn tick_nowait(&self, h: &asnb_engine::scheduler::SchedulerHandle, seconds: f64) {
        self.f.env.advance(seconds);
        h.tick_now().await;
    }

    /// Like `tick_run`, for a load that is meant to hang.
    async fn tick_run_nowait(&self, h: &asnb_engine::scheduler::SchedulerHandle, seconds: f64) -> i64 {
        let before = self.apply_count().await;
        self.tick_nowait(h, seconds).await;
        self.engine.wait_idle().await;
        self.apply_count().await - before
    }

    /// Waits for the run a tick may have started.
    async fn tick_run(&self, h: &asnb_engine::scheduler::SchedulerHandle, seconds: f64) -> i64 {
        let before = self.apply_count().await;
        self.tick_after(h, seconds).await;
        self.engine.wait_idle().await;
        self.apply_count().await - before
    }

    fn sent(&self, title: &str) -> usize {
        self.notifier.sent().iter().filter(|m| m.title == title).count()
    }
}

/// The poll the scheduler is given: counts its calls, answers from a queue (then `Ok(false)`) and records the
/// collection time like the real one.
struct Polls {
    calls: Arc<Mutex<usize>>,
    answers: Arc<Mutex<VecDeque<Result<bool, String>>>>,
}

impl Polls {
    fn hook(&self, t: &T) -> Hooks {
        let (calls, answers) = (self.calls.clone(), self.answers.clone());
        let (db, env) = (t.f.db.clone(), t.f.env.clone());
        let poll: AttackersPoll = Arc::new(move || {
            *calls.lock().unwrap() += 1;
            let answer = answers.lock().unwrap().pop_front().unwrap_or(Ok(false));
            let (db, now) = (db.clone(), env.now());
            Box::pin(async move {
                if answer.is_ok() {
                    db.write(move |tx| settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(now)))
                        .await
                        .unwrap();
                }
                answer
            })
        });
        Hooks { attackers: Some(poll) }
    }
    fn count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

fn loads(rx: &mut broadcast::Receiver<Event>) -> Vec<(Load, bool)> {
    let mut out = Vec::new();
    while let Ok(e) = rx.try_recv() {
        if let Event::LoadFinished { what, ok } = e {
            out.push((what, ok));
        }
    }
    out
}

#[tokio::test]
async fn scheduler_cadence() {
    let t = fixture().await;
    let polls = Polls {
        calls: Arc::default(),
        answers: Arc::default(),
    };
    let mut rx = t.engine.events().broadcast();
    let h = t.engine.spawn_scheduler_with(polls.hook(&t));
    assert_eq!(t.engine.next_run().await.unwrap(), None);

    // first tick: no run before a manual apply; the clean-up runs, and then only daily
    t.f.db
        .write(|tx| asnb_store::cache::put(tx, "old", &1, T0 - 8.0 * DAY))
        .await
        .unwrap();
    assert_eq!(t.tick_run(&h, 0.0).await, 0);
    assert_eq!(t.count("SELECT count(*) FROM cache WHERE key='old'").await, 0);
    t.f.db
        .write(|tx| asnb_store::cache::put(tx, "old", &1, T0 - 8.0 * DAY))
        .await
        .unwrap();
    // a rule that expires before the first manual apply must not make a run due after it
    t.f.db
        .write(|tx| upsert(tx, &[pol(Source::Asn, "64502", Effect::Captcha, Some(T0 + 30.0))], T0))
        .await
        .unwrap();
    assert_eq!(t.tick_run(&h, 60.0).await, 0);
    assert_eq!(t.count("SELECT count(*) FROM policies WHERE value='64502'").await, 0);
    assert_eq!(t.count("SELECT count(*) FROM cache WHERE key='old'").await, 1);
    assert_eq!(polls.count(), 1, "the first tick collects attackers");
    assert_eq!(t.tick_run(&h, DAY).await, 0);
    assert_eq!(t.count("SELECT count(*) FROM cache WHERE key='old'").await, 0);

    // due `interval_hours` after an ok run
    let id = t
        .engine
        .start_run(runs::RunKind::Apply, "admin", None, None)
        .await
        .unwrap();
    t.engine.wait_idle().await;
    let first = t.f.db.read(move |c| runs::get(c, id)).await.unwrap().unwrap().run;
    assert_eq!(first.status, RunStatus::Ok);
    assert_eq!(t.engine.next_run().await.unwrap(), Some(first.started_at + 48.0 * HOUR));
    assert_eq!(t.tick_run(&h, 47.0 * HOUR).await, 0);
    assert_eq!(t.tick_run(&h, HOUR + 1.0).await, 1);
    let second = t.last().await;
    assert_eq!(
        (second.triggered_by.as_str(), second.status),
        ("scheduler", RunStatus::Ok)
    );

    // after a failed run: one hour; the failure notifies once in 24 h, and again after that
    let fail = || {
        t.lapi.fail_next(LapiError::Unreachable {
            base: None,
            kind: "timeout",
        })
    };
    t.f.env.advance(48.0 * HOUR);
    fail();
    assert_eq!(t.tick_run(&h, 0.0).await, 1);
    let failed = t.last().await;
    assert_eq!(failed.status, RunStatus::Failed);
    assert_eq!(t.engine.next_run().await.unwrap(), Some(failed.started_at + HOUR));
    assert_eq!(t.sent("asn-blocker: run failed"), 1);
    assert_eq!(t.tick_run(&h, HOUR - 2.0).await, 0);
    fail();
    assert_eq!(t.tick_run(&h, 3.0).await, 1);
    assert_eq!(t.last().await.status, RunStatus::Failed);
    assert_eq!(t.sent("asn-blocker: run failed"), 1, "the same failure stays quiet");
    t.f.env.advance(25.0 * HOUR);
    fail();
    assert_eq!(t.tick_run(&h, 0.0).await, 1);
    assert_eq!(t.sent("asn-blocker: run failed"), 2, "and notifies again after 24 h");
    assert_eq!(t.tick_run(&h, HOUR + 1.0).await, 1);
    assert_eq!(t.last().await.status, RunStatus::Ok);

    // an expiring rule: audited, and the apply starts on the same tick
    t.f.db
        .write(|tx| {
            upsert(
                tx,
                &[pol(Source::Asn, "64501", Effect::Captcha, Some(T0 + 1000.0 * DAY))],
                T0,
            )
        })
        .await
        .unwrap();
    let soon = t.f.env.now() + 100.0;
    t.f.db
        .write(move |tx| {
            tx.execute("UPDATE policies SET expires_at=? WHERE value='64501'", [soon])?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(t.tick_run(&h, 50.0).await, 0);
    assert_eq!(
        t.count("SELECT count(*) FROM audit_log WHERE action='asn.expired'")
            .await,
        1
    );
    assert_eq!(t.tick_run(&h, 60.0).await, 1);
    let row = t.f.db.read(|c| audit::list(c, 50, None)).await.unwrap();
    let expired = row.iter().find(|r| r.action == "asn.expired").unwrap();
    assert_eq!(expired.user, "scheduler");
    assert_eq!(expired.detail.as_deref(), Some(r#"[{"action":"captcha","asn":64501}]"#));
    assert_eq!(t.count("SELECT count(*) FROM policies WHERE value='64501'").await, 0);
    assert_eq!(t.last().await.triggered_by, "scheduler");

    // attackers: hourly, a failed collection is retried after 15 minutes, automatic rules apply right away
    let base = polls.count();
    polls.answers.lock().unwrap().push_back(Err("CrowdSec down".to_owned()));
    assert_eq!(t.tick_run(&h, 2.0 * HOUR).await, 0);
    assert_eq!(polls.count(), base + 1);
    assert_eq!(t.tick_run(&h, 899.0).await, 0);
    assert_eq!(polls.count(), base + 1);
    t.tick_run(&h, 2.0).await;
    assert_eq!(polls.count(), base + 2);
    t.tick_run(&h, 3000.0).await;
    assert_eq!(polls.count(), base + 2, "an hour has not passed since the collection");
    polls.answers.lock().unwrap().push_back(Ok(true));
    assert_eq!(
        t.tick_run(&h, 700.0).await,
        0,
        "the collection ran, the run follows on the next tick"
    );
    assert_eq!(polls.count(), base + 3);
    assert_eq!(t.tick_run(&h, 0.0).await, 1);
    assert_eq!(t.last().await.triggered_by, "scheduler");
    assert_eq!(t.tick_run(&h, 0.0).await, 0);
    let seen = loads(&mut rx);
    assert!(seen.contains(&(Load::Attackers, false)) && seen.contains(&(Load::Attackers, true)));

    // ASN names: weekly, a failure is retried after a day
    let calls = t.src.calls("asn_names");
    t.f.env.advance(8.0 * DAY);
    t.src.names_fail.store(true, Ordering::SeqCst);
    t.tick_after(&h, 0.0).await;
    assert_eq!(t.src.calls("asn_names"), calls + 1);
    t.tick_after(&h, 23.0 * HOUR).await;
    assert_eq!(t.src.calls("asn_names"), calls + 1);
    t.src.names_fail.store(false, Ordering::SeqCst);
    t.tick_after(&h, HOUR + 1.0).await;
    assert_eq!(t.src.calls("asn_names"), calls + 2);
    assert_eq!(t.f.db.read(asn_names::count).await.unwrap(), 3);
    t.tick_after(&h, 6.0 * DAY).await;
    assert_eq!(t.src.calls("asn_names"), calls + 2);
    t.tick_after(&h, DAY + 1.0).await;
    assert_eq!(t.src.calls("asn_names"), calls + 3);
    let seen = loads(&mut rx);
    assert!(seen.contains(&(Load::AsnNames, false)) && seen.contains(&(Load::AsnNames, true)));

    h.stop().await;
}

/// The table is due while a download hangs: runs are not delayed, and a run that needs the table waits for it.
#[tokio::test]
async fn routing_load_and_runs() {
    let t = fixture().await;
    t.engine.set_routing_plausibility(|_, _| Ok(()));
    *t.src.table.lock().unwrap() = vec![r#"{"CIDR":"5.9.0.0/16","ASN":24940,"Hits":100}"#.to_owned()];
    let h = t.engine.spawn_scheduler();
    let id = t
        .engine
        .start_run(runs::RunKind::Apply, "admin", None, None)
        .await
        .unwrap();
    t.engine.wait_idle().await;
    assert!(id > 0);
    // the table is 2 days old: usable, but a new one is due; the download never finishes
    t.f.env.advance(2.0 * DAY);
    t.f.table_updated(2.0 * DAY).await;
    t.f.db
        .write(|tx| settings::put(tx, &keys::ROUTES_TRIED, &Some(T0)))
        .await
        .unwrap();
    let gate = t.src.arm_gate();
    assert_eq!(t.tick_run_nowait(&h, 0.0).await, 1, "the due run starts");
    t.f.env.advance(1.0);
    assert!(matches!(
        t.engine.refresh_routing(Some("admin")).await,
        Err(RefreshError::Running)
    ));
    t.f.env.advance(49.0 * HOUR);
    t.f.table_updated(2.0 * DAY).await;
    assert_eq!(
        t.tick_run_nowait(&h, 0.0).await,
        1,
        "a second due run, the load is still hanging"
    );
    assert_eq!(t.src.calls("download_routing_table"), 1);

    // too old to use: the run waits for the load in progress instead of starting its own
    let old = t.f.env.now() - 4.0 * DAY;
    t.f.db
        .write(move |tx| settings::put(tx, &keys::ROUTES_UPDATED, &Some(old)))
        .await
        .unwrap();
    assert_eq!(t.tick_run_nowait(&h, 49.0 * HOUR).await, 0);
    assert_eq!(t.src.calls("download_routing_table"), 1);
    gate.notify_one();
    t.engine.wait_loads().await;
    assert!(t.engine.lookup().routing_status().await.unwrap().fresh);
    assert_eq!(t.tick_run(&h, 0.0).await, 1);
    assert_eq!(t.src.calls("download_routing_table"), 1);
    h.stop().await;
}

fn jsonl(cidr: &str, asn: u32, hits: i64) -> String {
    format!(r#"{{"CIDR":"{cidr}","ASN":{asn},"Hits":{hits}}}"#)
}

/// Filler that passes the lowered plausibility check, then `extra`.
fn table(v4: usize, v6: usize, extra: &[String]) -> Vec<String> {
    let mut t: Vec<String> = (0..v4)
        .map(|i| {
            jsonl(
                &format!("{}.{}.{}.0/24", 11 + i / 65536, i / 256 % 256, i % 256),
                64600 + (i % 7) as u32,
                100,
            )
        })
        .collect();
    t.extend((0..v6).map(|i| jsonl(&format!("2a0{}:{:x}::/48", i / 65536 % 10, i % 65536), 64700, 100)));
    t.extend(extra.iter().cloned());
    t
}

fn lowered(v4: u64, v6: u64) -> Result<(), String> {
    if v4 >= 2000 && v6 >= 200 {
        Ok(())
    } else {
        Err(format!("implausible routing table ({v4} IPv4 and {v6} IPv6 prefixes)"))
    }
}

#[tokio::test]
async fn routing_refresh() {
    let t = fixture().await;
    t.engine.set_routing_plausibility(lowered);
    let mut rx = t.engine.events().broadcast();
    let dir = t.f.dir.path().to_owned();
    let leftovers = || {
        std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().into_string().ok())
            .filter(|n| n.ends_with(".new") || n.ends_with(".part"))
            .count()
    };
    // no usable table yet
    t.f.db
        .write(|tx| settings::put(tx, &keys::ROUTES_UPDATED, &None))
        .await
        .unwrap();
    assert!(!t.engine.lookup().routing_status().await.unwrap().fresh);

    // test_routing.py: prefixes, longest match, MOAS, filters
    let extra: Vec<String> = vec![
        jsonl("5.9.0.0/16", 24940, 3000),
        jsonl("5.9.8.0/24", 64999, 3000),
        jsonl("2a01:4f8::/32", 24940, 3000),
        jsonl("5.9.0.0/16", 64998, 3000),
        jsonl("94.130.0.0/16", 24940, 2),
        jsonl("4.0.0.0/7", 64997, 3000),
        jsonl("10.0.0.0/8", 64996, 3000),
        jsonl("5.9.1.1/16", 64995, 3000),
        r#"{"CIDR":"6.0.0.0/16","ASN":"AS1","Hits":3000}"#.to_owned(),
        "not json".to_owned(),
    ];
    *t.src.table.lock().unwrap() = table(3000, 300, &extra);
    t.engine.refresh_routing(Some("admin")).await.unwrap();
    let asns = [24940, 64999, 64998, 64997, 64996, 64995];
    let p = t.engine.lookup().prefixes_many(&asns, Mode::LocalOnly).await.unwrap();
    assert_eq!(p[&24940], ["2a01:4f8::/32", "5.9.0.0/16"]);
    assert_eq!(p[&64998], ["5.9.0.0/16"]);
    assert!(p[&64997].is_empty() && p[&64996].is_empty() && p[&64995].is_empty());
    let info = |ip: &str| {
        let ip: IpAddr = ip.parse().unwrap();
        let l = t.engine.lookup().clone();
        async move { l.ip_info(ip, Mode::LocalOnly).await.unwrap() }
    };
    let hit = info("5.9.0.1").await;
    assert_eq!((hit.asns, hit.prefix), (vec![24940, 64998], "5.9.0.0/16".to_owned()));
    assert_eq!(info("5.9.8.7").await.asns, [64999]);
    assert_eq!(info("::ffff:5.9.8.7").await.asns, [64999]);
    assert_eq!(info("2a01:4f8:1::1").await.asns, [24940]);
    let none = info("94.130.1.1").await;
    assert!(none.asns.is_empty() && none.prefix.is_empty());
    let st = t.engine.lookup().routing_status().await.unwrap();
    // the repeated 5.9.0.0/16 counts once (D-11.23)
    assert!(st.fresh && st.prefixes == 3000 + 300 + 3 && st.updated == Some(t.f.env.now()));
    let (error, tried) =
        t.f.db
            .read(|c| {
                Ok((
                    settings::get(c, &keys::ROUTES_ERROR)?,
                    settings::get(c, &keys::ROUTES_TRIED)?,
                ))
            })
            .await
            .unwrap();
    assert_eq!((error, tried), (None, Some(T0)));
    let audit_rows = t.f.db.read(|c| audit::list(c, 10, None)).await.unwrap();
    assert!(
        audit_rows
            .iter()
            .any(|r| r.action == "routing.refresh" && r.user == "admin")
    );
    assert_eq!(leftovers(), 0);
    assert_eq!(loads(&mut rx), [(Load::Routing, true)]);

    // a manual refresh within 600 s of the last try is refused, the scheduler's is not
    t.f.env.advance(599.0);
    assert!(matches!(
        t.engine.refresh_routing(Some("admin")).await,
        Err(RefreshError::TooSoon)
    ));
    assert_eq!(t.src.calls("download_routing_table"), 1);
    assert!(loads(&mut rx).is_empty());

    // an implausible table: the old one stays, the error is stored
    t.f.env.advance(2.0);
    *t.src.table.lock().unwrap() = table(1000, 300, &extra);
    let e = t.engine.refresh_routing(Some("admin")).await.unwrap_err();
    assert!(
        matches!(&e, RefreshError::Failed(m) if m == "implausible routing table (1002 IPv4 and 301 IPv6 prefixes)"),
        "{e}"
    );
    assert_eq!(
        t.engine
            .lookup()
            .prefixes_many(&[24940], Mode::LocalOnly)
            .await
            .unwrap()[&24940]
            .len(),
        2
    );
    let stored = t.f.db.read(|c| settings::get(c, &keys::ROUTES_ERROR)).await.unwrap();
    assert!(stored.unwrap().contains("implausible"));
    assert_eq!(leftovers(), 0);
    assert_eq!(loads(&mut rx), [(Load::Routing, false)]);

    // a failed download
    t.f.env.advance(601.0);
    t.src.download_fails.store(true, Ordering::SeqCst);
    let e = t.engine.refresh_routing(None).await.unwrap_err();
    assert!(
        matches!(&e, RefreshError::Failed(m) if m.contains("response larger than 256 MB")),
        "{e}"
    );
    assert!(t.engine.lookup().routing_status().await.unwrap().fresh);
    assert_eq!(info("5.9.0.1").await.asns, [24940, 64998]);
    let stored = t.f.db.read(|c| settings::get(c, &keys::ROUTES_ERROR)).await.unwrap();
    assert!(stored.unwrap().contains("response larger than 256 MB"));
    t.src.download_fails.store(false, Ordering::SeqCst);
    assert_eq!(loads(&mut rx), [(Load::Routing, false)]);

    // lines split like Python's splitlines()
    t.f.env.advance(601.0);
    let seps = [
        "\r\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\u{85}", "\u{2028}", "\u{2029}",
    ];
    let mut joined = jsonl("20.0.0.0/16", 65000, 100);
    for (i, sep) in seps.iter().enumerate() {
        joined.push_str(sep);
        joined.push_str(&jsonl(&format!("20.{}.0.0/16", i + 1), 65001 + i as u32, 100));
    }
    *t.src.table.lock().unwrap() = table(3000, 300, &[joined]);
    t.engine.refresh_routing(Some("admin")).await.unwrap();
    let ids: Vec<u32> = (65000..=65010).collect();
    let p = t.engine.lookup().prefixes_many(&ids, Mode::LocalOnly).await.unwrap();
    assert!(p.values().all(|v| v.len() == 1), "{p:?}");
    assert_eq!(
        t.engine.lookup().routing_status().await.unwrap().prefixes,
        3000 + 300 + 11
    );

    // duplicates do not make a plausible table
    t.f.env.advance(601.0);
    let one = jsonl("30.0.0.0/16", 65100, 100);
    *t.src.table.lock().unwrap() = vec![one; 3000];
    let e = t.engine.refresh_routing(Some("admin")).await.unwrap_err();
    assert!(
        matches!(&e, RefreshError::Failed(m) if m == "implausible routing table (1 IPv4 and 0 IPv6 prefixes)"),
        "{e}"
    );

    // a line over 64 KiB fails the load; the old table stays
    t.f.env.advance(601.0);
    let mut huge = table(3000, 300, &extra);
    huge.push(format!("{}{}", jsonl("31.0.0.0/16", 65200, 100), " ".repeat(70 * 1024)));
    *t.src.table.lock().unwrap() = huge;
    let e = t.engine.refresh_routing(Some("admin")).await.unwrap_err();
    assert!(
        matches!(&e, RefreshError::Failed(m) if m.contains("longer than 64 KiB")),
        "{e}"
    );
    assert_eq!(info("20.5.0.1").await.asns, [65005]);
    assert!(info("31.0.0.1").await.asns.is_empty());
    assert_eq!(leftovers(), 0);

    // a load in progress: a manual refresh gets Running, then the load completes
    t.f.env.advance(601.0);
    *t.src.table.lock().unwrap() = table(3000, 300, &extra);
    let gate = t.src.arm_gate();
    t.engine.start_routing_refresh(Some("admin")).await.unwrap();
    t.f.env.advance(700.0);
    assert!(matches!(
        t.engine.refresh_routing(Some("admin")).await,
        Err(RefreshError::Running)
    ));
    gate.notify_one();
    t.engine.wait_loads().await;
    assert_eq!(info("5.9.0.1").await.asns, [24940, 64998]);
    assert_eq!(
        loads(&mut rx),
        [
            (Load::Routing, true),
            (Load::Routing, false),
            (Load::Routing, false),
            (Load::Routing, true)
        ]
    );
}

/// The timer itself: a due run starts without `tick_now`, about every 30 s.
#[tokio::test(start_paused = true)]
async fn timer_ticks() {
    let t = fixture().await;
    let id = t
        .engine
        .start_run(runs::RunKind::Apply, "admin", None, None)
        .await
        .unwrap();
    t.engine.wait_idle().await;
    assert!(id > 0);
    let h = t.engine.spawn_scheduler();
    t.f.env.advance(49.0 * HOUR);
    let mut started = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_secs(10)).await;
        if t.last().await.triggered_by == "scheduler" {
            started = true;
            break;
        }
    }
    assert!(started);
    t.engine.wait_idle().await;
    h.stop().await;
}
