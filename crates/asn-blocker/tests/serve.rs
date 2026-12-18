//! `serve` as a process: first start on Python data and the graceful shutdown.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::{PY_TOKEN, PY_TOKEN_HASH, Server, VECTOR, client, count, db, v5_dir};

#[tokio::test]
async fn first_start_on_python_data() {
    let dir = v5_dir();
    let d = dir.path();
    // the fixture is set up in proxy mode: make it local with Python's session and password hash
    db(d)
        .execute_batch(&format!(
            "UPDATE settings SET value = '\"local\"' WHERE key = 'auth_mode';
             UPDATE settings SET value = '\"{VECTOR}\"' WHERE key = 'local_password_hash';
             INSERT INTO sessions(token_hash, user, expires) VALUES('{PY_TOKEN_HASH}', 'admin', 9e12);"
        ))
        .unwrap();
    let server = Server::start(d);
    let http = client();
    server.wait_ready(&http).await;

    let anon = http.get(server.url("/")).send().await.unwrap();
    assert_ne!(anon.status(), 200, "not signed in without the cookie");
    let page = http
        .get(server.url("/"))
        .header("Cookie", format!("asnb_session={PY_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 200, "the session Python issued is still valid");

    assert_eq!(count(d, "migrate"), 1);
    let log = server.log_text();
    assert!(!log.contains("setup token"), "the fixture is set up:\n{log}");
    assert!(
        !log.contains("/healthz"),
        "the access log skips the health check:\n{log}"
    );
    assert!(log.contains("GET /"), "{log}");
}

#[tokio::test]
async fn shutdown_ends_streams_and_closes_db() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let mut server = Server::start(d);
    let http = client();
    server.wait_ready(&http).await;
    // a fresh database: the setup token is logged at WARN
    assert!(
        server.log_text().contains("Initial setup: setup token = "),
        "{}",
        server.log_text()
    );

    // /events needs a sign-in. The setup state lives in memory, so stop, set it up in the database and start again.
    server.signal("TERM");
    while server.child.try_wait().unwrap().is_none() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    db(d)
        .execute_batch(&format!(
            "INSERT OR REPLACE INTO settings(key, value) VALUES('auth_mode', '\"local\"');
             INSERT OR REPLACE INTO settings(key, value) VALUES('local_password_hash', '\"{VECTOR}\"');
             INSERT INTO sessions(token_hash, user, expires) VALUES('{PY_TOKEN_HASH}', 'admin', 9e12);"
        ))
        .unwrap();
    let mut server = Server::start(d);
    server.wait_ready(&http).await;
    let mut stream = http
        .get(server.url("/events"))
        .header("Cookie", format!("asnb_session={PY_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), 200);
    assert!(stream.chunk().await.unwrap().is_some(), "the stream starts");

    let started = Instant::now();
    server.signal("TERM");
    let drain = tokio::spawn(async move { while let Ok(Some(_)) = stream.chunk().await {} });
    let status = loop {
        if let Some(s) = server.child.try_wait().unwrap() {
            break s;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "still running after 5 s");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(status.success(), "{status:?}");
    tokio::time::timeout(Duration::from_secs(1), drain)
        .await
        .unwrap()
        .unwrap();
    assert!(!d.join("asn-blocker.db-wal").exists(), "no WAL left behind");
}

#[tokio::test]
async fn demo_mode_serves_seeded_data() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let demo = Server::start_demo(d);
    let http = client();
    demo.wait_ready(&http).await;
    db(d)
        .execute(
            "INSERT INTO sessions(token_hash, user, expires) VALUES(?, 'admin', 9e12)",
            [PY_TOKEN_HASH],
        )
        .unwrap();
    let cookie = format!("asnb_session={PY_TOKEN}");

    let anon = http.get(demo.url("/__demo/state")).send().await.unwrap();
    assert_ne!(anon.status(), 200, "the state needs a sign-in");
    let text = http
        .get(demo.url("/__demo/state"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let state: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(state["running"], false, "{text}");
    assert_eq!(state["last_run"]["kind"], "apply", "{text}");
    assert_eq!(state["last_run"]["status"], "ok", "{text}");
    assert!(
        state["rev"].as_i64() > state["applied_rev"].as_i64(),
        "an unapplied change is left: {text}"
    );
    let counts = &state["counts"];
    assert_eq!(counts["rules"], 5, "{text}");
    assert_eq!(counts["exemptions"], 2, "{text}");
    assert_eq!(counts["vpn"], 3, "{text}");
    assert_eq!(counts["protected"], 2, "{text}");
    assert_eq!(counts["watched"], 1, "{text}");
    assert_eq!(counts["asn_names"], 10, "{text}");
    assert!(state["audit"].as_array().unwrap().len() <= 20);

    // a normal serve has no such route, even for a signed-in user
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let server = Server::start(d);
    server.wait_ready(&http).await;
    db(d)
        .execute_batch(&format!(
            "UPDATE settings SET value = '\"local\"' WHERE key = 'auth_mode';
             INSERT INTO sessions(token_hash, user, expires) VALUES('{PY_TOKEN_HASH}', 'admin', 9e12);"
        ))
        .unwrap();
    let r = http
        .get(server.url("/__demo/state"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
}
