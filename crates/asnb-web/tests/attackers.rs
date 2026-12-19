#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;

use asnb_store::asn_names::{self, AsnName};
use asnb_store::attackers::{self, DayHit};
use asnb_store::day::utc_day;
use asnb_store::policies::protection::{self, ProtectMode, Protected};
use asnb_store::policies::rules;
use asnb_store::settings::{self, AttackersAuto, keys};
use axum::http::StatusCode;

async fn seed(w: &common::Web) {
    w.f.db
        .write(|tx| {
            let name = |asn, name: &str, class: &str| AsnName {
                asn,
                name: name.into(),
                class: class.into(),
                cc: "DE".into(),
            };
            asn_names::replace_all(
                tx,
                &[
                    name(24940, "Hetzner Online GmbH", "Content"),
                    name(3320, "Deutsche Telekom", "Eyeball"),
                    name(64500, "<script>alert(1)</script> Net", "Content"),
                ],
            )?;
            let day = utc_day(common::T0);
            let mut hits = Vec::new();
            for (asn, base) in [(24940_u32, 10_u8), (3320, 20), (64500, 30)] {
                for i in 0..6_u8 {
                    hits.push(DayHit {
                        day: day.clone(),
                        ip: format!("203.0.{base}.{i}").parse().unwrap(),
                        asn: Some(asn),
                        as_name: String::new(),
                        alerts: 2,
                        scenarios: BTreeSet::from(["crowdsecurity/ssh-bf".to_owned()]),
                        paths: BTreeSet::new(),
                        last_seen: common::T0 - 60.0,
                    });
                }
            }
            attackers::record(tx, &hits)?;
            // a collection caches the network sizes; without one the recommendation stays at captcha
            for asn in [24940_u32, 64500] {
                asnb_store::cache::put(
                    tx,
                    &asnb_store::cache::asnsize_key(asn),
                    &65_536_u64,
                    common::T0 - 100.0,
                )?;
            }
            // A collection sets this, and the overview hint is cached per collection.
            settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(common::T0 - 100.0)).map(|_| ())
        })
        .await
        .unwrap();
}

async fn stored(w: &common::Web) -> Vec<(u32, bool, String, bool)> {
    w.f.db
        .read(|c| {
            Ok(rules::list(c)?
                .into_iter()
                .map(|r| {
                    (
                        r.asn,
                        r.action == asnb_store::policies::Block::Ban,
                        r.note,
                        r.expires_at.is_some(),
                    )
                })
                .collect())
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn attackers_page() {
    let w = common::Web::new().await;
    let empty = w.get("/attackers").await;
    assert_eq!(empty.status, StatusCode::OK);
    assert!(empty.text().contains("No local detections in this period."));
    assert!(empty.text().contains("Not collected yet"));
    assert!(!w.get("/").await.text().contains("keep attacking"));

    seed(&w).await;
    let page = w.get("/attackers").await;
    let html = page.text();
    assert!(html.contains("AS24940") && html.contains("Hetzner Online GmbH"));
    assert!(html.contains("Recommended: Block"));
    assert!(
        html.contains("Consumer network"),
        "eyeball networks are watched, not recommended"
    );
    assert!(!html.contains("<script>alert"), "names are escaped");
    assert!(html.contains("ssh-bf"));
    // The fragment (htmx) has no layout; a boosted navigation still gets the page.
    let frag = w
        .send("GET", "/attackers?period=30", &[("hx-request", "true")], String::new())
        .await;
    assert!(frag.text().starts_with("<div id=\"att\""));
    let boosted = w
        .send(
            "GET",
            "/attackers",
            &[("hx-request", "true"), ("hx-boosted", "true")],
            String::new(),
        )
        .await;
    assert!(boosted.text().contains("<h1>Attackers</h1>"));

    // Overview hint: two hosting networks are recommended (AS24940 and AS64500).
    let overview = w.get("/").await.text();
    assert!(overview.contains("2 networks keep attacking this server"));
    assert!(overview.contains("Review attackers"));

    // IP list of a network.
    let ips = w.get("/attackers/24940/ips?period=7").await.text();
    assert!(ips.contains("203.0.10.0") && ips.contains("203.0.10.5"));
    assert!(ips.contains("Hetzner Online GmbH"));
    assert_eq!(w.get("/attackers/panel").await.text(), "");

    // Add a rule with a lifetime; Undo removes it.
    let r = w.post("/attackers/rule", "asn=24940&action=ban&life=30&period=7").await;
    assert_eq!(r.status, StatusCode::OK);
    let toast = r.headers["hx-trigger"].to_str().unwrap().to_owned();
    assert!(toast.contains("AS24940 added as Block") && toast.contains("/attackers/rule/24940/delete"));
    assert_eq!(
        stored(&w).await,
        vec![(24940, true, "attacking network".to_owned(), true)]
    );
    assert_eq!(w.audit_count("asn.put").await, 1);
    assert!(r.text().contains("Already a rule") || r.text().contains("tag block"));
    let again = w.post("/attackers/rule", "asn=24940&action=ban&life=30").await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(w.audit_count("asn.put").await, 1);
    let r = w.post("/attackers/rule/24940/delete", "life=30&period=7").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(stored(&w).await.is_empty());
    assert_eq!(w.audit_count("asn.delete").await, 1);
    let gone = w.post("/attackers/rule/24940/delete", "").await;
    assert_eq!(gone.status, StatusCode::CONFLICT);

    // A consumer network needs the confirmation.
    let dlg = w.get("/attackers/3320/confirm?action=ban").await.text();
    assert!(
        dlg.contains("eyeball network")
            && dlg.contains("autofocus")
            && (dlg.contains("\"confirm\":\"1\"") || dlg.contains("&#34;confirm&#34;:&#34;1&#34;"))
    );
    assert_eq!(
        w.post("/attackers/rule", "asn=3320&action=ban&life=7").await.status,
        StatusCode::CONFLICT
    );
    assert!(stored(&w).await.is_empty());
    assert_eq!(
        w.post("/attackers/rule", "asn=3320&action=captcha&life=7&confirm=1")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        stored(&w).await,
        vec![(3320, false, "attacking network".to_owned(), true)]
    );

    // Protected networks are refused; bad input is 422.
    w.f.db
        .write(|tx| protection::add(tx, &Protected::Asn(64500), "mine", ProtectMode::Exempt, 1.0).map(|_| ()))
        .await
        .unwrap();
    assert_eq!(
        w.post("/attackers/rule", "asn=64500&action=captcha").await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        w.post("/attackers/rule", "asn=x&action=ban").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        w.post("/attackers/rule", "asn=24940&action=ban&life=5").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // No CSRF token, no write.
    let no_token = w
        .send(
            "POST",
            "/attackers/rule",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("hx-request", "true"),
            ],
            "asn=24940&action=ban".to_owned(),
        )
        .await;
    assert_eq!(no_token.status, StatusCode::FORBIDDEN);

    // Automatic rules: switching on asks first, then saves with one audit row.
    let ask = w.post("/attackers/auto", "mode=captcha&days=30&period=7").await;
    assert_eq!(ask.status, StatusCode::OK);
    assert_eq!(ask.headers["hx-retarget"], "#dialog");
    assert!(ask.text().contains("Add rules automatically?") && ask.text().contains("Switch on"));
    let mode = |w: &common::Web| {
        let db = w.f.db.clone();
        async move { db.read(|c| settings::get(c, &keys::ATTACKERS_AUTO)).await.unwrap() }
    };
    assert_eq!(mode(&w).await, None);
    assert_eq!(w.audit_count("attackers.auto.put").await, 0);
    let on = w.post("/attackers/auto", "mode=captcha&days=30&confirm=1").await;
    assert_eq!(on.status, StatusCode::OK);
    assert_eq!(mode(&w).await, Some(AttackersAuto::Captcha));
    assert_eq!(w.audit_count("attackers.auto.put").await, 1);
    // Switching off needs no question.
    let off = w.post("/attackers/auto", "mode=off&days=7").await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(mode(&w).await, None);
    assert_eq!(
        w.post("/attackers/auto", "mode=off&days=5").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        w.post("/attackers/auto", "mode=all&days=7").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn attackers_refresh_limits() {
    let w = common::Web::new().await;
    // Without a CrowdSec connection there is nothing to collect from.
    let r = w.post("/attackers/refresh", "period=7").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.text().contains("not connected"));
    // A collection less than 30 seconds ago is not repeated.
    w.f.db
        .write(|tx| settings::put(tx, &keys::ATTACKERS_UPDATED, &Some(common::T0 - 5.0)).map(|_| ()))
        .await
        .unwrap();
    let r = w.post("/attackers/refresh", "period=7").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        w.get("/attackers").await.text().contains("Updated 1 min ago")
            || w.get("/attackers").await.text().contains("Updated under a minute ago")
    );
}
