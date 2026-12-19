//! The command line (spec §10, H-5). Output texts follow the Python version with `python -m app.cli` replaced by
//! `asn-blocker`.

use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use asnb_net::{clean, is_global_addr, unmap};
use asnb_sources::vpn::PROVIDERS;
use asnb_store::policies::protection::ProtectMode;
use asnb_store::settings::{self, keys};
use asnb_store::{Db, audit, migrate};
use asnb_web::net::normalize_proxy;
use asnb_web::{AppState, WebConfig};
use clap::{Parser, Subcommand};

use crate::wiring::{self, Wired};

/// The user of audit rows the command line writes.
const CLI_USER: &str = "cli";

/// Block unwanted networks (ASNs) in CrowdSec.
#[derive(Parser)]
#[command(name = "asn-blocker", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the web interface and the scheduler (the default).
    Serve,
    /// Exit 0 if the server on this host answers `/healthz` (for the container's HEALTHCHECK).
    Healthcheck,
    /// Show what an upgrade of the database would do, on a copy.
    Migrate {
        #[arg(long, required = true)]
        dry_run: bool,
    },
    /// Forget the sign-in setup and print a new setup token.
    ResetAuth,
    /// Trust a reverse proxy: `<container name | IP | CIDR>`.
    TrustProxy {
        #[arg(num_args = 0.., allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Stop trusting a reverse proxy.
    UntrustProxy {
        #[arg(num_args = 0.., allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Protect an address (and with --asn / --asn-exempt its ASN), or list the protections (--list).
    Protect {
        /// The address to protect; without it `SSH_CLIENT` or `SSH_CONNECTION` is used.
        ip: Option<String>,
        /// Also protect the address's ASN at most captcha.
        #[arg(long, conflicts_with_all = ["asn_exempt", "list"])]
        asn: bool,
        /// Also exempt the address's ASN: never blocked.
        #[arg(long, conflicts_with = "list")]
        asn_exempt: bool,
        /// List the protections instead.
        #[arg(long, conflicts_with = "ip")]
        list: bool,
    },
    /// Check every external data source.
    CheckSources,
    /// The real server over fixed fake data, for UI tests and screenshots.
    #[cfg(feature = "demo")]
    Demo {
        #[arg(long)]
        data: std::path::PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(long, value_enum, default_value = "local")]
        auth: crate::demo::Auth,
    },
}

fn fail(text: impl AsRef<str>) -> ExitCode {
    println!("{}", text.as_ref());
    ExitCode::from(1)
}

fn open_db() -> Result<Db, String> {
    Db::open(&wiring::data_dir()).map_err(|e| e.to_string())
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Runs a command other than `serve`.
pub async fn run(command: Command) -> ExitCode {
    let result = match command {
        Command::Serve => return crate::serve::run().await,
        Command::Healthcheck => return healthcheck().await,
        Command::Migrate { .. } => return migrate_dry_run(),
        Command::ResetAuth => reset_auth().await,
        Command::TrustProxy { args } => trust_proxy(&args).await,
        Command::UntrustProxy { args } => untrust_proxy(&args).await,
        Command::Protect {
            ip,
            asn,
            asn_exempt,
            list,
        } => protect(ip, asn, asn_exempt, list).await,
        Command::CheckSources => check_sources().await,
        #[cfg(feature = "demo")]
        Command::Demo { data, port, auth } => return crate::demo::run(data, port, auth).await,
    };
    match result {
        Ok(code) => code,
        Err(e) => fail(format!("Error: {}", clean(&e, 300))),
    }
}

/// A state for the commands that use web helpers (the setup token).
fn state_of(w: &Wired, db: &Db) -> AppState {
    AppState::new(
        w.engine.clone(),
        db.clone(),
        WebConfig {
            demo: false,
            version: env!("CARGO_PKG_VERSION"),
        },
    )
}

async fn healthcheck() -> ExitCode {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = crate::serve::listen_addr();
    let port = addr.port();
    let probe = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        let req = format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.ok()?;
        let mut head = [0_u8; 32];
        let mut n = 0;
        while n < head.len() {
            match s.read(&mut head[n..]).await {
                Ok(0) | Err(_) => break,
                Ok(k) => n += k,
            }
        }
        head.get(..n).map(|h| h.starts_with(b"HTTP/1.1 200"))
    };
    match tokio::time::timeout(Duration::from_secs(4), probe).await {
        Ok(Some(true)) => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}

/// Opens a copy of the database in a temp directory, so that nothing changes on disk.
fn migrate_dry_run() -> ExitCode {
    match dry_run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(format!("Error: {}", clean(&e, 300))),
    }
}

fn dry_run() -> Result<(), String> {
    let dir = wiring::data_dir();
    let file = dir.join("asn-blocker.db");
    if !file.is_file() {
        println!(
            "No database in {} yet: a new one would be created at schema {}.",
            dir.display(),
            migrate::LATEST
        );
        return Ok(());
    }
    let tmp = temp_in(&dir)?;
    for name in [
        "asn-blocker.db",
        "asn-blocker.db-wal",
        "asn-blocker.db-shm",
        "config.json",
    ] {
        copy_if_present(&dir, tmp.path(), name)?;
    }
    let db = Db::open(tmp.path()).map_err(|e| e.to_string())?;
    let report = db.migration_report().clone();
    db.close().map_err(|e| e.to_string())?;
    println!("Database: {}", file.display());
    if report.from == report.to {
        println!("Schema {} is current; nothing to do.", report.to);
    } else {
        println!("Schema {} -> {}. Steps that would run:", report.from, report.to);
        for (n, what) in migrate::steps(report.from, report.to) {
            println!("  {n}: {what}");
        }
    }
    for b in &report.backups {
        let name = b
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        println!("Backup that would be made: {name}");
    }
    for note in &report.notes {
        println!("Note: {}", clean(note, 300));
    }
    Ok(())
}

/// A scratch directory inside the data directory: `/tmp` is a small tmpfs in the shipped compose file. Removed when
/// the returned guard is dropped.
fn temp_in(dir: &Path) -> Result<tempfile::TempDir, String> {
    tempfile::Builder::new()
        .prefix(".asnb-tmp-")
        .tempdir_in(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))
}

fn copy_if_present(from: &Path, to: &Path, name: &str) -> Result<(), String> {
    let src = from.join(name);
    if src.is_file() {
        std::fs::copy(&src, to.join(name)).map_err(|e| format!("{}: {e}", src.display()))?;
    }
    Ok(())
}

async fn reset_auth() -> Result<ExitCode, String> {
    let db = open_db()?;
    let w = wiring::wire(db.clone(), &wiring::data_dir())?;
    let state = state_of(&w, &db);
    let token = asnb_web::auth::new_setup_token(&state)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let at = now();
    db.write(move |tx| {
        settings::put(tx, &keys::AUTH_MODE, &None)?;
        // A wrong public URL would reject every POST of the setup page as an Origin mismatch.
        settings::put(tx, &keys::PUBLIC_URL, &None)?;
        asnb_store::sessions::delete_all(tx)?;
        audit::record(tx, at, CLI_USER, "auth.reset", None)
    })
    .await
    .map_err(|e| e.to_string())?;
    println!("Sign-in reset. Open the web UI and complete the setup with this setup token:\n  {token}");
    println!("(Any older setup token is no longer valid.)");
    Ok(ExitCode::SUCCESS)
}

fn list_or_dash(entries: &[String]) -> String {
    if entries.is_empty() {
        "-".to_owned()
    } else {
        entries.join(", ")
    }
}

async fn trust_proxy(args: &[String]) -> Result<ExitCode, String> {
    let [entry] = args else {
        return Ok(fail(
            "Usage: asn-blocker trust-proxy <container name | IP | CIDR>   e.g. trust-proxy gerbil",
        ));
    };
    let entry = match normalize_proxy(entry) {
        Ok(e) => e,
        Err(e) => return Ok(fail(e)),
    };
    if entry.parse::<asnb_net::IpNet>().is_err() {
        let mut addrs: Vec<String> = match tokio::net::lookup_host((entry.as_str(), 0)).await {
            Ok(found) => found.map(|a| a.ip().to_string()).collect(),
            Err(_) => Vec::new(),
        };
        addrs.sort();
        addrs.dedup();
        if addrs.is_empty() {
            return Ok(fail(format!(
                "{entry} does not resolve from inside this container – is the proxy on a shared Docker network?"
            )));
        }
        println!("{entry} -> {}", addrs.join(", "));
    }
    let db = open_db()?;
    let (at, e) = (now(), entry.clone());
    let list = db
        .write(move |tx| {
            let mut list = settings::get_strict(tx, &keys::TRUSTED_PROXIES)?;
            if !list.contains(&e) {
                list.push(e.clone());
                settings::put(tx, &keys::TRUSTED_PROXIES, &list)?;
                audit::record(
                    tx,
                    at,
                    CLI_USER,
                    "proxy.trust",
                    Some(&serde_json::json!({ "entry": e })),
                )?;
            }
            Ok(list)
        })
        .await
        .map_err(|e| e.to_string())?;
    println!("Trusted proxies: {}", list_or_dash(&list));
    let others: Vec<String> = list
        .iter()
        .filter(|x| **x != entry && x.parse::<asnb_net::IpNet>().is_ok())
        .cloned()
        .collect();
    if !others.is_empty() {
        println!(
            "If {} no longer belongs to your proxy, remove it under Settings → Access: whatever gets that address next would be trusted.",
            others.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn untrust_proxy(args: &[String]) -> Result<ExitCode, String> {
    let [entry] = args else {
        return Ok(fail("Usage: asn-blocker untrust-proxy <entry as listed>"));
    };
    let entry = match normalize_proxy(entry) {
        Ok(e) => e,
        Err(e) => return Ok(fail(e)),
    };
    let db = open_db()?;
    let at = now();
    let (found, list) = db
        .write(move |tx| {
            let mut list = settings::get_strict(tx, &keys::TRUSTED_PROXIES)?;
            let same = |x: &String| *x == entry || normalize_proxy(x).is_ok_and(|n| n == entry);
            let found = list.iter().any(same);
            if found {
                list.retain(|x| !same(x));
                settings::put(tx, &keys::TRUSTED_PROXIES, &list)?;
                audit::record(
                    tx,
                    at,
                    CLI_USER,
                    "proxy.untrust",
                    Some(&serde_json::json!({ "entry": entry })),
                )?;
            }
            Ok((found, list))
        })
        .await
        .map_err(|e| e.to_string())?;
    if !found {
        return Ok(fail(format!(
            "{} is not a trusted proxy. Trusted proxies: {}",
            clean(&args[0], 200),
            list_or_dash(&list)
        )));
    }
    println!("Trusted proxies: {}", list_or_dash(&list));
    Ok(ExitCode::SUCCESS)
}

fn mode_text(mode: &str) -> &'static str {
    if mode == "exempt" {
        "never blocked"
    } else {
        "at most captcha"
    }
}

async fn protect(given: Option<String>, asn: bool, asn_exempt: bool, list: bool) -> Result<ExitCode, String> {
    let db = open_db()?;
    let w = wiring::wire(db, &wiring::data_dir())?;
    if list {
        return protect_list(&w).await;
    }
    let ssh = |name: &str| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.split_whitespace().next().map(str::to_owned))
    };
    let Some(text) = given.or_else(|| ssh("SSH_CLIENT")).or_else(|| ssh("SSH_CONNECTION")) else {
        return Ok(fail(
            "No IP given and no SSH session found. Pass an address, or run it over SSH with your session's address:\n  docker exec -e SSH_CLIENT=\"$SSH_CLIENT\" asn-blocker asn-blocker protect [--asn | --asn-exempt]",
        ));
    };
    let Ok(ip) = text.parse::<IpAddr>() else {
        return Ok(fail(format!("Not a valid IP: {}", clean(&text, 200))));
    };
    let ip = unmap(ip);
    if !is_global_addr(ip) {
        return Ok(fail(format!(
            "{ip} is not a public address. Protect the public IP your SSH session is seen from instead."
        )));
    }
    let mode = if asn_exempt {
        Some(ProtectMode::Exempt)
    } else if asn {
        Some(ProtectMode::Captcha)
    } else {
        None
    };
    let done = match w.engine.protect_ip(ip, "SSH (CLI)", mode, CLI_USER).await {
        Ok(d) => d,
        Err(asnb_engine::error::EngineError::Lookup(e)) => {
            // the address itself is still protected
            w.engine
                .protect_ip(ip, "SSH (CLI)", None, CLI_USER)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(fail(format!(
                "IP {ip} protected, could not determine ASN: {}",
                clean(&e.to_string(), 200)
            )));
        }
        Err(e) => return Err(e.to_string()),
    };
    let mut line = format!("Protected: {ip}");
    for (asn, name) in &done.asns {
        let how = mode_text(mode.map_or("", ProtectMode::as_str));
        let name = clean(name, 100);
        if name.is_empty() {
            line.push_str(&format!(", AS{asn} ({how})"));
        } else {
            line.push_str(&format!(", AS{asn} {name} ({how})"));
        }
    }
    println!("{line}");
    let list = |v: &[u32]| v.iter().map(|a| format!("AS{a}")).collect::<Vec<_>>().join(", ");
    if !done.removed.is_empty() {
        println!("Removed block rules: {}", list(&done.removed));
    }
    if !done.downgraded.is_empty() {
        println!("Block rules changed to captcha: {}", list(&done.downgraded));
    }
    println!("Takes effect on the next run – click 'Apply' in the web UI.");
    Ok(ExitCode::SUCCESS)
}

async fn protect_list(w: &Wired) -> Result<ExitCode, String> {
    let view = w.engine.protect_overview(None).await.map_err(|e| e.to_string())?;
    println!("SSH sessions ({}):", clean(&view.utmp, 200));
    for s in &view.sessions {
        println!(
            "  {:<40} {}@{}",
            s.ip.to_string(),
            clean(&s.user, 100),
            clean(&s.line, 100)
        );
    }
    println!("Protected:");
    for r in &view.protected {
        let mode = if r.kind == "asn" { mode_text(r.mode) } else { "" };
        println!(
            "  {:<4} {:<40} {:<16} {}",
            r.kind,
            clean(&r.value, 100),
            mode,
            clean(&r.note, 200)
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn check_sources() -> Result<ExitCode, String> {
    let db = open_db()?;
    let w = wiring::wire(db, &wiring::data_dir())?;
    let s = w.sources.clone();
    let google: IpAddr = IpAddr::from([8, 8, 8, 8]);
    let tmp = temp_in(&wiring::data_dir())?;
    let mut rows: Vec<(String, f64, Result<String, String>)> = Vec::new();
    let mut add = |name: &str, started: Instant, r: Result<String, String>| {
        rows.push((name.to_owned(), started.elapsed().as_secs_f64(), r));
    };
    let t = Instant::now();
    let r = s.download_routing_table(&tmp.path().join("table")).await;
    add(
        "bgp.tools routing table",
        t,
        r.map(|n| format!("{n} bytes")).map_err(|e| e.to_string()),
    );
    let t = Instant::now();
    let r = s.announced_prefixes(3320).await;
    add(
        "RIPEstat announced-prefixes",
        t,
        r.map(|p| format!("{} prefixes", p.len())).map_err(|e| e.to_string()),
    );
    let t = Instant::now();
    let r = s.network_info(google).await;
    add(
        "RIPEstat network-info",
        t,
        r.map(|i| format!("{:?} {}", i.asns, i.prefix))
            .map_err(|e| e.to_string()),
    );
    let t = Instant::now();
    let r = s.search_names("telekom").await;
    add(
        "RIPEstat searchcomplete",
        t,
        r.map(|h| format!("{} hits", h.len())).map_err(|e| e.to_string()),
    );
    let t = Instant::now();
    let r = w.engine.refresh_asn_names(CLI_USER).await;
    add(
        "bgp.tools asns.csv",
        t,
        r.map(|n| format!("{n} names")).map_err(|e| e.to_string()),
    );
    let t = Instant::now();
    let r = s.spamhaus_asndrop().await;
    add(
        "Spamhaus ASN-DROP",
        t,
        r.map(|d| format!("{} entries", d.len())).map_err(|e| e.to_string()),
    );
    for p in &PROVIDERS {
        let t = Instant::now();
        let r = s.vpn_servers(p).await;
        add(
            &format!("VPN {}", p.name),
            t,
            r.map(|l| format!("{} servers", l.entries.len()))
                .map_err(|e| e.to_string()),
        );
    }
    let total = rows.len();
    let mut ok = 0;
    for (name, secs, r) in &rows {
        let (mark, detail) = match r {
            Ok(d) => {
                ok += 1;
                ("OK  ", d.as_str())
            }
            Err(d) => ("FAIL", d.as_str()),
        };
        println!("{mark} {name:<30}  {secs:5.1}s  {}", clean(detail, 200));
    }
    println!("\n{ok}/{total} sources OK");
    Ok(if ok == total {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
