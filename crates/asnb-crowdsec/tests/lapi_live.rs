//! Runs against a real CrowdSec LAPI (`cargo test -p asnb-crowdsec --test lapi_live -- --ignored`). Needs
//! `CROWDSEC_LAPI_URL` (without `/v1`), `CROWDSEC_MACHINE_ID` and `CROWDSEC_PASSWORD`. Every test asserts that they are
//! set, so a run with `--ignored` cannot pass by skipping. Neither the password nor a token is ever printed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asnb_crowdsec::{AlertQuery, DecisionType, Lapi, LapiClient, MANUAL_ORIGINS, format_utc};
use serde_json::json;

fn var(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("{name} must be set for the live LAPI tests"),
    }
}

fn client() -> LapiClient {
    LapiClient::new(
        &var("CROWDSEC_LAPI_URL"),
        &var("CROWDSEC_MACHINE_ID"),
        &var("CROWDSEC_PASSWORD"),
        "asn-blocker-live-test",
    )
    .unwrap()
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

#[tokio::test]
#[ignore = "needs a real CrowdSec LAPI"]
async fn roundtrip() {
    let lapi = client();
    let reason = "asn-blocker integration-test";
    lapi.delete_by_scenario(reason, &MANUAL_ORIGINS).await.unwrap();

    let values: Vec<String> = ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]
        .map(str::to_owned)
        .to_vec();
    lapi.add(&values, DecisionType::Captcha, reason, Duration::from_secs(3600))
        .await
        .unwrap();

    let cur = lapi.list_own(reason).await.unwrap();
    let got: BTreeSet<&str> = cur.iter().map(|d| d.value.as_str()).collect();
    assert_eq!(got, values.iter().map(String::as_str).collect::<BTreeSet<_>>());
    let t = now();
    assert!(cur.iter().all(|d| d.kind == DecisionType::Captcha && d.until > t));

    lapi.delete_ids(&[cur[0].id]).await.unwrap();
    assert_eq!(lapi.list_own(reason).await.unwrap().len(), 2);
    assert_eq!(lapi.delete_by_scenario(reason, &MANUAL_ORIGINS).await.unwrap(), 2);
    assert!(lapi.list_own(reason).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "needs a real CrowdSec LAPI"]
async fn alerts_carry_ids_and_sources() {
    let lapi = client();
    let ip = "8.8.4.4";
    let at = format_utc(now());
    let detection = json!({
        "scenario": "crowdsecurity/ssh-bf", "scenario_hash": "", "scenario_version": "", "message": "test detection",
        "events": [], "events_count": 1, "capacity": 5, "leakspeed": "10s", "simulated": false,
        "start_at": at, "stop_at": at, "created_at": at,
        "source": {"scope": "Ip", "value": ip, "ip": ip, "as_number": "15169", "as_name": "GOOGLE"},
        "decisions": [{"duration": "60s", "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "scope": "Ip",
                       "type": "ban", "value": ip}],
    });
    lapi.post_alerts_raw(&json!([detection])).await.unwrap();

    let q = AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 100,
    };
    let alerts = lapi.alerts(q).await.unwrap();
    let found = alerts
        .iter()
        .find(|a| a.source.value.as_deref() == Some(ip) && a.scenario == "crowdsecurity/ssh-bf")
        .expect("the posted alert is listed");
    assert!(found.id.is_some());
    assert_eq!(found.source.as_number.as_deref(), Some("15169"));
}

#[tokio::test]
#[ignore = "needs a real CrowdSec LAPI"]
async fn token_from_a_real_login_has_a_lifetime() {
    let lapi = client();
    assert_eq!(lapi.token_expires_at(), None);
    let before = now();
    lapi.test().await.unwrap();
    let lifetime = lapi.token_expires_at().expect("a token after login") - before;
    // the expiry comes from the login answer: in the future, but not the 3000 s used when the answer has none
    assert!(lifetime > 60.0 && lifetime < 86_400.0, "lifetime {lifetime:.0} s");
    assert!(
        (lifetime - 3000.0).abs() > 30.0,
        "lifetime {lifetime:.0} s is the fallback"
    );
}
