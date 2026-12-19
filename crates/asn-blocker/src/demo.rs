//! `asn-blocker demo`: the real server over fixed data, for the UI tests and screenshots. No network, no CrowdSec,
//! no scheduler. Documentation addresses and private-use ASNs only (as `tests/ui/server.py` did).

use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;

use asnb_crowdsec::FakeLapi;
use asnb_engine::engine::{Engine, EngineParts, LapiConfig};
use asnb_engine::env::Env;
use asnb_engine::events::Events;
use asnb_engine::notify::fake::FakeNotifier;
use asnb_net::IpNet;
use asnb_sources::bgptools::AsnRow;
use asnb_sources::ripe::IpInfo;
use asnb_sources::spamhaus::DropEntry;
use asnb_sources::vpn::{PROVIDERS, VpnEntry};
use asnb_sources::{FakeData, FakeSources, VpnList};
use asnb_store::attackers::{self, DayHit};
use asnb_store::policies::exemptions::{self, Exempt};
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin, vpn};
use asnb_store::runs::RunKind;
use asnb_store::settings::{self, AttackersAuto, AuthMode, CrowdsecMode, VpnMode, keys};
use asnb_store::{Db, asn_names, audit, watch};
use asnb_web::net::{FakeResolver, normalize_proxy};
use asnb_web::oidc::fake::FakeProvider;
use asnb_web::{AppState, WebConfig};
use clap::ValueEnum;

const USER: &str = "admin";
const PASSWORD: &str = "demo-password-1";
const CLIENT_ID: &str = "asn-blocker";
const CLIENT_SECRET: &str = "demo-client-secret";
const DAY: f64 = 86_400.0;

#[derive(Clone, Copy, ValueEnum)]
pub enum Auth {
    Local,
    Proxy,
    Oidc,
}

/// (asn, name, class, cc)
const NAMES: [(u32, &str, &str, &str); 10] = [
    (64500, "EXAMPLE-CLOUD", "Content", "US"),
    (64501, "EXAMPLE-HOSTING", "Content", "DE"),
    (64502, "EXAMPLE-VPS", "Content", "NL"),
    (64503, "EXAMPLE-TRANSIT", "Transit/Access", "GB"),
    (64504, "EXAMPLE-HOME-ISP", "Eyeball", "DE"),
    (64505, "EXAMPLE-MOBILE", "Eyeball", "FR"),
    (64506, "EXAMPLE-SCRAPER", "Content", "SG"),
    (64507, "EXAMPLE-BULLETPROOF", "Content", "RU"),
    (64508, "EXAMPLE-VPN", "Content", "SE"),
    (64509, "EXAMPLE-CDN", "Content", "US"),
];

/// VPN server addresses must be globally routable or the engine drops them, so these are not from the
/// documentation ranges. They are never contacted: the demo has no network.
const VPN_ROWS: [(&str, &str, &str); 5] = [
    ("SE", "Sweden", "45.83.220.10"),
    ("SE", "Sweden", "45.83.220.11"),
    ("DE", "Germany", "45.83.221.20"),
    ("NL", "Netherlands", "45.83.222.30"),
    ("US", "United States", "45.83.223.40"),
];

fn name_of(asn: u32) -> &'static str {
    NAMES.iter().find(|n| n.0 == asn).map_or("", |n| n.1)
}

/// A few /16 to /22 networks per ASN, spread over the public IPv4 space; the same on every start.
fn prefixes(asn: u32) -> Vec<String> {
    let mut x = u64::from(asn).wrapping_mul(2_654_435_761);
    let mut out: Vec<String> = (0..4 + asn % 8)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut a = 11 + (x >> 33) % 180;
            if matches!(a, 100 | 127 | 169 | 172 | 192 | 198 | 203) {
                a += 1;
            }
            format!("{a}.{}.0.0/{}", (x >> 41) % 256, 16 + (x >> 50) % 7)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn fake_sources() -> Result<FakeData, String> {
    let ip = |s: &str| s.parse::<IpAddr>().map_err(|e| e.to_string());
    let mut d = FakeData::default();
    for (asn, name, class, cc) in NAMES {
        d.prefixes.insert(asn, prefixes(asn));
        d.asn_names.push(AsnRow {
            asn,
            name: name.to_owned(),
            class: class.to_owned(),
            cc: cc.to_owned(),
        });
    }
    d.spamhaus.push(DropEntry {
        asn: 64507,
        name: name_of(64507).to_owned(),
        cc: "RU".to_owned(),
    });
    for (addr, asn) in [("203.0.113.7", 64500), ("203.0.113.9", 64501), ("198.51.100.42", 64504)] {
        d.ip_info.insert(
            ip(addr)?,
            IpInfo {
                asns: vec![asn],
                prefix: format!("{}.0/24", addr.rsplit_once('.').map_or("", |p| p.0)),
            },
        );
        d.holders.insert(ip(addr)?, "Example Registry".to_owned());
    }
    for p in &PROVIDERS {
        let entries = VPN_ROWS
            .iter()
            .map(|(cc, country, value)| VpnEntry {
                cc: (*cc).to_owned(),
                country: (*country).to_owned(),
                value: (*value).to_owned(),
            })
            .collect();
        d.vpn.insert(p.id.to_owned(), VpnList { entries, source: None });
    }
    Ok(d)
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn day_of(t: f64) -> Result<String, String> {
    #[allow(clippy::cast_possible_truncation)]
    let ts = jiff::Timestamp::from_second(t as i64).map_err(|e| e.to_string())?;
    Ok(ts.strftime("%Y-%m-%d").to_string())
}

/// Settings, rules, exemptions, protection and attacker history.
fn seed(db: &Db, auth: Auth, issuer: Option<String>) -> impl std::future::Future<Output = Result<(), String>> {
    let now = now_secs();
    let hash = asnb_web::auth::hash_password(PASSWORD).map_err(|e| format!("{e:?}"));
    let db = db.clone();
    async move {
        let hash = hash?;
        let mut hits = Vec::new();
        for d in 0..20_u32 {
            let t = now - f64::from(d) * DAY;
            for i in 0..=d % 4 {
                for (asn, n) in [(64506_u32, 6), (64501, 3), (64504, 2), (64508, 5)] {
                    if i < n {
                        hits.push(DayHit {
                            day: day_of(t)?,
                            ip: format!("{}.{d}.{i}.{}", 11 + asn % 50, asn % 200)
                                .parse()
                                .map_err(|e| format!("{e}"))?,
                            asn: Some(asn),
                            as_name: name_of(asn).to_owned(),
                            alerts: u64::from(3 + d % 5),
                            scenarios: ["crowdsecurity/ssh-bf", "crowdsecurity/http-probing"]
                                .map(str::to_owned)
                                .into(),
                            paths: Default::default(),
                            last_seen: t - f64::from(i) * 600.0,
                        });
                    }
                }
            }
        }
        let partner: IpNet = "203.0.113.0/28".parse().map_err(|e| format!("{e:?}"))?;
        let trusted = normalize_proxy("127.0.0.1")?;
        db.write(move |tx| {
            let mode = match auth {
                Auth::Local => AuthMode::Local,
                Auth::Proxy => AuthMode::Proxy,
                Auth::Oidc => AuthMode::Oidc,
            };
            settings::put(tx, &keys::AUTH_MODE, &Some(mode))?;
            settings::put(tx, &keys::LOCAL_USER, &USER.to_owned())?;
            settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(hash))?;
            if matches!(auth, Auth::Proxy) {
                settings::put(tx, &keys::TRUSTED_PROXIES, &vec![trusted])?;
            }
            if let Some(issuer) = issuer {
                settings::put(tx, &keys::OIDC_ISSUER, &Some(issuer))?;
                settings::put(tx, &keys::OIDC_CLIENT_ID, &CLIENT_ID.to_owned())?;
                settings::put(tx, &keys::OIDC_CLIENT_SECRET, &CLIENT_SECRET.to_owned())?;
                settings::put(tx, &keys::OIDC_ALLOW_ANY, &true)?;
                settings::put(tx, &keys::OIDC_LOCAL_FALLBACK, &true)?;
            }
            settings::put(tx, &keys::CROWDSEC_MODE, &Some(CrowdsecMode::Lapi))?;
            settings::put(tx, &keys::LAPI_MACHINE_ID, &"asn-blocker".to_owned())?;
            settings::put(tx, &keys::LAPI_PASSWORD, &"demo-lapi-password".to_owned())?;
            settings::put(tx, &keys::ASN_NAMES_UPDATED, &now)?;
            settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(now))?;
            settings::put(tx, &keys::ATTACKERS_AUTO, &Some(AttackersAuto::Recommended))?;
            asn_names::replace_all(
                tx,
                &NAMES.map(|(asn, name, class, cc)| asn_names::AsnName {
                    asn,
                    name: name.to_owned(),
                    class: class.to_owned(),
                    cc: cc.to_owned(),
                }),
            )?;
            let rule = |asn, action, note: &str, days: Option<f64>| NewAsnRule {
                asn,
                name: name_of(asn).to_owned(),
                action,
                note: note.to_owned(),
                origin: Origin::Manual,
                expires_at: days.map(|d| now + d * DAY),
            };
            rules::upsert(
                tx,
                &[
                    rule(64500, Block::Ban, "scrapers", None),
                    rule(64501, Block::Ban, "", None),
                    rule(64502, Block::Captcha, "", Some(30.0)),
                    rule(64503, Block::Captcha, "transit", None),
                    rule(64506, Block::Ban, "attacking network", Some(90.0)),
                ],
                now,
            )?;
            exemptions::add(
                tx,
                &[
                    (Exempt::Cidr(partner), "partner".to_owned()),
                    (Exempt::Asn(64509), "CDN".to_owned()),
                ],
                Origin::Manual,
                now,
            )?;
            vpn::select(tx, "nordvpn", &["SE".to_owned(), "DE".to_owned()], VpnMode::Exact, now)?;
            vpn::select(tx, "mullvad", &["NL".to_owned()], VpnMode::Exact, now)?;
            let home: IpAddr = IpAddr::from([198, 51, 100, 42]);
            protection::add(tx, &Protected::Ip(home), "home", ProtectMode::Exempt, now)?;
            protection::add(tx, &Protected::Asn(64504), "home ISP", ProtectMode::Captcha, now)?;
            watch::add(tx, &[(IpAddr::from([203, 0, 113, 7]), "monitoring".to_owned())])?;
            attackers::record(tx, &hits)?;
            audit::record(tx, now, "system", "demo.seed", None)?;
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
        return std::future::pending().await;
    };
    tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
}

pub async fn run(data: std::path::PathBuf, port: u16, auth: Auth) -> ExitCode {
    match serve(data, port, auth).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("demo: {e}");
            ExitCode::from(1)
        }
    }
}

async fn serve(data: std::path::PathBuf, port: u16, auth: Auth) -> Result<(), String> {
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let db = {
        let dir = data.clone();
        tokio::task::spawn_blocking(move || Db::open(&dir))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
    };
    let lapi = Arc::new(FakeLapi::new());
    lapi.set_now(now_secs());
    let engine = Engine::new(EngineParts {
        db: db.clone(),
        routes: Arc::new(asnb_store::routes::Routes::open(&data)),
        sources: Arc::new(FakeSources::new(fake_sources()?)),
        lapi: Arc::new(move |_c: &LapiConfig| Ok(lapi.clone())),
        notifier: Arc::new(FakeNotifier::new()),
        env: Env::system("/nonexistent/utmp".into(), "/nonexistent/sessions".into()),
        events: Events::new(),
        user_agent: "asn-blocker/demo".to_owned(),
    });
    let state = AppState::with_resolver(
        engine.clone(),
        db.clone(),
        WebConfig {
            demo: true,
            version: env!("CARGO_PKG_VERSION"),
        },
        FakeResolver::new(),
    );

    if db
        .read(|c| settings::get_strict(c, &keys::AUTH_MODE))
        .await
        .map_err(|e| e.to_string())?
        .is_none()
    {
        let idp = match auth {
            Auth::Oidc => Some(
                FakeProvider::start(now_secs(), CLIENT_ID, CLIENT_SECRET)
                    .await
                    .map_err(|e| e.to_string())?,
            ),
            _ => None,
        };
        seed(&db, auth, idp.as_ref().map(FakeProvider::issuer)).await?;
        // a real run against the fake CrowdSec: ranges, history, map; then a change it has not applied
        match engine.start_run(RunKind::Apply, "setup", None, None).await {
            Ok(_) => engine.wait_idle().await,
            Err(e) => eprintln!("demo: the first run did not start: {e}"),
        }
        let at = now_secs();
        db.write(move |tx| {
            rules::upsert(
                tx,
                &[NewAsnRule {
                    asn: 64501,
                    name: name_of(64501).to_owned(),
                    action: Block::Ban,
                    note: "edited after the run".to_owned(),
                    origin: Origin::Manual,
                    expires_at: None,
                }],
                at,
            )
            .map(drop)
        })
        .await
        .map_err(|e| e.to_string())?;
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    println!("Demo on http://{addr}  sign in as {USER} / {PASSWORD}");
    let token = state.shutdown().clone();
    let served = asnb_web::serve(state, addr, async move {
        shutdown_signal().await;
        token.cancel();
    })
    .await;
    engine.wait_idle().await;
    let _ = tokio::task::spawn_blocking(move || db.close()).await;
    served.map_err(|e| e.to_string())
}
