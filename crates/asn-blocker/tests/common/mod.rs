//! Helpers for running the binary.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rusqlite::Connection;

pub const BIN: &str = env!("CARGO_BIN_EXE_asn-blocker");

/// scrypt of "correct horse battery staple" with the salt 00..0f, made by Python's hashlib.scrypt (S-4.1).
pub const VECTOR: &str = "scrypt$000102030405060708090a0b0c0d0e0f$7a8e34241db898d59175c696538c417467a975ffe569068425f16188d3159c58f43ee3448f79d47748ec9844f3199527f2a72c7c0864831e812be862e9c95fa2";
/// A session cookie value Python issued, and the SHA-256 hash it stored.
pub const PY_TOKEN: &str = "python-session-token-0123456789abcdefghij";
pub const PY_TOKEN_HASH: &str = "9ef244f47fdd96e64d0fe420a5ec890c88981e35a06e3e2cd5e690b19f283cdc";

pub fn command(dir: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.env("DATA_DIR", dir)
        .env("HOST_UTMP", "/nonexistent/utmp")
        .env("HOST_SESSIONS", "/nonexistent/sessions")
        .env("ASNB_FAKE_SOURCES", "1")
        .env_remove("SSH_CLIENT")
        .env_remove("SSH_CONNECTION")
        .env_remove("LOG_FORMAT")
        .env_remove("LOG_LEVEL");
    c
}

/// Runs a command to the end: exit code and stdout.
pub fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = command(dir).args(args).output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

pub fn db(dir: &Path) -> Connection {
    Connection::open(dir.join("asn-blocker.db")).unwrap()
}

pub fn count(dir: &Path, action: &str) -> i64 {
    db(dir)
        .query_row("SELECT count(*) FROM audit_log WHERE action = ?", [action], |r| {
            r.get(0)
        })
        .unwrap()
}

/// The v5 database Python 0.7.16 left (phase 1 fixture), in a new data directory.
pub fn v5_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let sql = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../asnb-store/tests/fixtures/v5_full/input.sql");
    let sql = std::fs::read_to_string(sql).unwrap();
    db(dir.path()).execute_batch(&sql).unwrap();
    dir
}

pub fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A running `serve`; killed when dropped.
pub struct Server {
    pub child: Child,
    pub port: u16,
    pub log: PathBuf,
}

impl Server {
    pub fn start(dir: &Path) -> Server {
        let port = free_port();
        let log = dir.join("serve.log");
        let out = std::fs::File::create(&log).unwrap();
        let child = command(dir)
            .env("ASNB_LISTEN", format!("127.0.0.1:{port}"))
            .arg("serve")
            .stdout(Stdio::from(out))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Server { child, port, log }
    }

    /// `asn-blocker demo` on a free port.
    pub fn start_demo(dir: &Path) -> Server {
        let port = free_port();
        let log = dir.join("demo.log");
        let out = std::fs::File::create(&log).unwrap();
        let child = command(dir)
            .args(["demo", "--port", &port.to_string(), "--data"])
            .arg(dir)
            .stdout(Stdio::from(out))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Server { child, port, log }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    pub async fn wait_ready(&self, client: &reqwest::Client) {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if let Ok(r) = client.get(self.url("/healthz")).send().await
                && r.status() == 200
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the server did not start; log:\n{}", self.log_text());
    }

    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
