#![allow(clippy::unwrap_used)]
use std::time::Duration;

use asnb_crowdsec::{Alert, AlertQuery, AlertSource, DecisionType, FakeDecision, FakeLapi, Lapi, LapiError};

fn foreign(id: i64, scenario: &str, origin: &str) -> FakeDecision {
    FakeDecision {
        id,
        value: format!("9.{id}.0.0/16"),
        kind: Some(DecisionType::Ban),
        scenario: scenario.to_owned(),
        origin: origin.to_owned(),
        scope: "crowdsec".to_owned(),
        until: 1_000_000.0,
    }
}

#[tokio::test]
async fn add_then_list_own_then_delete() {
    let f = FakeLapi::new();
    f.set_now(1000.0);
    let values = vec!["1.0.0.0/24".to_owned(), "2.0.0.0/24".to_owned()];
    f.add(&values, DecisionType::Ban, "r", Duration::from_secs(60))
        .await
        .unwrap();
    let own = f.list_own("r").await.unwrap();
    assert_eq!(own.len(), 2);
    assert_eq!((own[0].id, own[1].id), (1, 2));
    assert_eq!(own[0].value, "1.0.0.0/24");
    assert_eq!(own[0].kind, Some(DecisionType::Ban));
    assert_eq!(own[0].until, 1060.0);
    assert!(f.list_own("other").await.unwrap().is_empty());

    f.delete_ids(&[1]).await.unwrap();
    let own = f.list_own("r").await.unwrap();
    assert_eq!(own.iter().map(|d| d.id).collect::<Vec<_>>(), [2]);

    f.set_now(1061.0);
    assert!(f.list_own("r").await.unwrap().is_empty(), "expired decisions are gone");
    assert_eq!(f.decisions().len(), 1, "the inspection helper still sees it");
    f.add(&values[..1], DecisionType::Captcha, "r", Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(f.decisions().last().unwrap().id, 3, "ids keep counting");
}

#[tokio::test]
async fn own_decisions_are_those_of_our_scope_not_our_origin() {
    let f = FakeLapi::new();
    f.set_now(10.0);
    f.push_decision(foreign(100, "r", "cscli-import"));
    f.add(
        &["1.0.0.0/24".to_owned()],
        DecisionType::Ban,
        "r",
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    let own = f.list_own("r").await.unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].value, "1.0.0.0/24");
    let d = &f.decisions()[1];
    assert_eq!(
        (d.origin.as_str(), d.scope.as_str(), d.scenario.as_str()),
        ("cscli-import", "asn-blocker", "r")
    );
}

#[tokio::test]
async fn delete_by_scenario_only_touches_the_given_origins() {
    let f = FakeLapi::new();
    f.set_now(10.0);
    f.push_decision(foreign(1, "r", "cscli"));
    f.push_decision(foreign(2, "r", "cscli-import"));
    f.push_decision(foreign(3, "r", "crowdsec"));
    f.push_decision(foreign(4, "r", "CAPI"));
    f.push_decision(foreign(5, "other", "cscli"));
    let n = f.delete_by_scenario("r", &["cscli", "cscli-import"]).await.unwrap();
    assert_eq!(n, 2);
    let left: Vec<i64> = f.decisions().iter().map(|d| d.id).collect();
    assert_eq!(left, [3, 4, 5]);
    assert_eq!(f.delete_by_scenario("r", &[]).await.unwrap(), 0);
}

#[tokio::test]
async fn alerts_come_newest_first_up_to_the_limit_and_fail_next_fails_once() {
    let f = FakeLapi::new();
    for i in 1..=3 {
        f.push_alert(Alert {
            id: Some(i),
            scenario: format!("s{i}"),
            source: AlertSource {
                scope: "Ip".into(),
                ..AlertSource::default()
            },
            ..Alert::default()
        });
    }
    let q = AlertQuery {
        since: Duration::from_secs(3600),
        until: None,
        limit: 2,
    };
    let got = f.alerts(q).await.unwrap();
    assert_eq!(got.iter().map(|a| a.id).collect::<Vec<_>>(), [Some(3), Some(2)]);

    f.fail_next(LapiError::Unreachable {
        base: None,
        kind: "connect",
    });
    assert!(matches!(f.test().await, Err(LapiError::Unreachable { .. })));
    f.test().await.unwrap();
    assert_eq!(f.calls(), ["alerts", "test", "test"]);
}

#[tokio::test]
async fn alerts_honour_since_and_until_by_their_time() {
    let f = FakeLapi::new();
    f.set_now(1_800_000_000.0);
    // 08:00:00 UTC is 1_800_000_000; ids 1..=3 are 3 h, 1 h and 10 min old, id 4 has no time
    for (id, at) in [
        (1, Some("2027-01-15T05:00:00Z")),
        (2, Some("2027-01-15T07:00:00Z")),
        (3, Some("2027-01-15T07:50:00Z")),
        (4, None),
    ] {
        f.push_alert(Alert {
            id: Some(id),
            created_at: at.map(str::to_owned),
            paths: Vec::new(),
            ..Alert::default()
        });
    }
    // created 5 min ago, started 4 h ago: ordered by creation, filtered by start
    f.push_alert(Alert {
        id: Some(5),
        created_at: Some("2027-01-15T07:55:00Z".to_owned()),
        start_at: Some("2027-01-15T04:00:00Z".to_owned()),
        paths: Vec::new(),
        ..Alert::default()
    });
    let ids = |q: AlertQuery| {
        let f = &f;
        async move {
            f.alerts(q)
                .await
                .unwrap()
                .iter()
                .filter_map(|a| a.id)
                .collect::<Vec<_>>()
        }
    };
    let hours = |h: u64| Duration::from_secs(h * 3600);
    let q = |since, until| AlertQuery { since, until, limit: 0 };
    assert_eq!(ids(q(hours(2), None)).await, [4, 3, 2]);
    assert_eq!(ids(q(hours(4), Some(hours(1)))).await, [4, 5, 2, 1]);
    assert_eq!(ids(q(hours(5), None)).await, [4, 5, 3, 2, 1]);
    assert_eq!(f.alert_queries().len(), 3);
}
