//! The command line (H-5). Needs the `test-support` feature: `protect --asn` uses the fake sources.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{count, db, run, v5_dir};

fn setting(dir: &std::path::Path, key: &str) -> String {
    db(dir)
        .query_row("SELECT value FROM settings WHERE key = ?", [key], |r| r.get(0))
        .unwrap()
}

#[test]
fn cli_commands() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();

    // reset-auth: a token that is stored (hashed), sign-in forgotten, sessions gone
    let (code, out) = run(d, &["reset-auth"]);
    assert_eq!(code, 0, "{out}");
    let token = out.lines().nth(1).unwrap().trim().to_owned();
    assert_eq!(token.len(), 24, "{out}");
    assert!(out.starts_with("Sign-in reset. Open the web UI and complete the setup with this setup token:\n"));
    assert!(out.ends_with("(Any older setup token is no longer valid.)\n"));
    assert_ne!(setting(d, "setup_token_hash"), "null");
    assert!(!setting(d, "setup_token_hash").contains(&token));
    assert_eq!(count(d, "auth.reset"), 1);
    db(d)
        .execute_batch(
            "INSERT INTO sessions(token_hash, user, expires) VALUES('x', 'admin', 9e12);
             INSERT OR REPLACE INTO settings(key, value) VALUES('auth_mode', '\"local\"');
             INSERT OR REPLACE INTO settings(key, value) VALUES('public_url', '\"https://wrong.example\"');",
        )
        .unwrap();
    let (code, out2) = run(d, &["reset-auth"]);
    assert_eq!(code, 0);
    assert_ne!(out2.lines().nth(1), out.lines().nth(1), "a new token each time");
    assert_eq!(setting(d, "auth_mode"), "null");
    // A wrong public URL would reject every POST of the new setup page.
    assert_eq!(setting(d, "public_url"), "null");
    let sessions: i64 = db(d)
        .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sessions, 0);
    assert_eq!(count(d, "auth.reset"), 2);

    // trust-proxy and untrust-proxy
    let (code, out) = run(d, &["trust-proxy"]);
    assert_eq!(code, 1);
    assert!(out.starts_with("Usage: asn-blocker trust-proxy "), "{out}");
    let (code, out) = run(d, &["trust-proxy", "10.1.2.3"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Trusted proxies: 10.1.2.3/32"), "{out}");
    assert_eq!(count(d, "proxy.trust"), 1);
    let (code, _) = run(d, &["trust-proxy", "10.1.2.3"]);
    assert_eq!(code, 0);
    assert_eq!(count(d, "proxy.trust"), 1, "audited only when added");
    let (code, out) = run(d, &["trust-proxy", "10.0.0.0/8"]);
    assert_eq!(code, 0);
    assert!(out.contains("If 10.1.2.3/32 no longer belongs to your proxy"), "{out}");
    let (code, out) = run(d, &["trust-proxy", "bad name!"]);
    assert_eq!(code, 1, "{out}");
    let (code, out) = run(d, &["untrust-proxy"]);
    assert_eq!(code, 1);
    assert!(out.starts_with("Usage: asn-blocker untrust-proxy "), "{out}");
    let (code, out) = run(d, &["untrust-proxy", "10.1.2.3"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Trusted proxies: 10.0.0.0/8"), "{out}");
    assert_eq!(count(d, "proxy.untrust"), 1);
    let (code, out) = run(d, &["untrust-proxy", "10.1.2.3"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("is not a trusted proxy. Trusted proxies: 10.0.0.0/8"),
        "{out}"
    );
    assert_eq!(count(d, "proxy.untrust"), 1);

    // protect
    let (code, out) = run(d, &["protect", "--list"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("SSH sessions (not mounted):\n"), "{out}");
    assert!(out.contains("Protected:\n"));
    let (code, out) = run(d, &["protect"]);
    assert_eq!(code, 1);
    assert!(out.contains("docker exec -e SSH_CLIENT"), "{out}");
    let (code, out) = run(d, &["protect", "nonsense"]);
    assert_eq!(code, 1);
    assert!(out.contains("Not a valid IP: nonsense"), "{out}");
    let (code, out) = run(d, &["protect", "10.0.0.1"]);
    assert_eq!(code, 1);
    assert!(out.contains("not a public address"), "{out}");
    assert_eq!(count(d, "protect.add"), 0);
    // a typo or a second address is a usage error, not a silent protect of the IP alone
    for args in [
        &["protect", "8.8.8.8", "--asn-exmpt"][..],
        &["protect", "8.8.8.8", "1.1.1.1"],
        &["protect", "8.8.8.8", "--list"],
        &["protect", "--asn", "--asn-exempt", "8.8.8.8"],
    ] {
        let (code, out) = run(d, args);
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    assert_eq!(count(d, "protect.add"), 0);
    let (code, out) = run(d, &["protect", "8.8.8.8", "--asn"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Protected: 8.8.8.8, AS15169 (at most captcha)"), "{out}");
    assert!(out.contains("Takes effect on the next run"), "{out}");
    assert_eq!(count(d, "protect.add"), 1);
    let (_, out) = run(d, &["protect", "--list"]);
    assert!(
        out.contains("8.8.8.8") && out.contains("15169") && out.contains("at most captcha"),
        "{out}"
    );

    // the dry run changes nothing on disk
    let v5 = v5_dir();
    let before = std::fs::read(v5.path().join("asn-blocker.db")).unwrap();
    let names = |p: &std::path::Path| {
        let mut n: Vec<_> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name()).collect();
        n.sort();
        n
    };
    let listing = names(v5.path());
    let (code, out) = run(v5.path(), &["migrate", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Schema 5 -> 7"), "{out}");
    assert_eq!(std::fs::read(v5.path().join("asn-blocker.db")).unwrap(), before);
    assert_eq!(names(v5.path()), listing);

    // clap's usage error
    let (code, _) = run(d, &["frobnicate"]);
    assert_eq!(code, 2);
}

#[test]
fn migrate_dry_run_works_in_the_data_dir_and_leaves_nothing() {
    let dir = v5_dir();
    let d = dir.path();
    let before: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
    // /tmp is unusable: the scratch copy must live in the data directory
    let out = common::command(d)
        .env("TMPDIR", "/nonexistent")
        .args(["migrate", "--dry-run"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("Schema 5 -> 7"), "{text}");
    let mut after: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
    let mut before = before;
    before.sort();
    after.sort();
    assert_eq!(before, after, "no scratch directory or backup left in the data dir");
}
