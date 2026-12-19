#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use asnb_sources::vpn::VpnEntry;
use asnb_sources::{FakeData, VpnList};
use asnb_store::asn_names::{self, AsnName};
use asnb_store::policies::protection::{self, ProtectMode};
use asnb_store::policies::rules::{self, NewAsnRule};
use asnb_store::policies::{Block, Origin, exemptions, vpn};
use asnb_store::runs;
use asnb_store::settings::{self, VpnMode, keys};
use axum::http::StatusCode;

/// The address of the signed-in user in these tests, and the network it belongs to.
const ME: &str = "93.184.216.34";
const MY_ASN: u32 = 64500;

fn data() -> FakeData {
    let mut d = FakeData::default();
    d.ip_info.insert(
        ME.parse().unwrap(),
        asnb_sources::ripe::IpInfo {
            asns: vec![MY_ASN],
            prefix: "93.184.216.0/24".to_owned(),
        },
    );
    let entry = |cc: &str, country: &str, value: &str| VpnEntry {
        cc: cc.to_owned(),
        country: country.to_owned(),
        value: value.to_owned(),
    };
    d.vpn.insert(
        "nordvpn".to_owned(),
        VpnList {
            entries: vec![
                entry("SE", "Sweden", "198.51.100.1"),
                entry("SE", "Sweden", "198.51.100.2"),
                entry("DE", "Germany", "198.51.100.3"),
                entry("US", "United States", "198.51.100.4"),
            ],
            source: None,
        },
    );
    d
}

async fn from_me_get(w: &common::Web) -> common::Reply {
    w.send("GET", "/", &[("x-forwarded-for", ME)], String::new()).await
}

/// A POST that comes from `ip` behind the trusted proxy.
async fn post_from(w: &common::Web, ip: &str, uri: &str, form: &str) -> common::Reply {
    let token = w.get("/csrf").await.text();
    w.send(
        "POST",
        uri,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("hx-request", "true"),
            ("x-csrf-token", &token),
            ("x-forwarded-for", ip),
        ],
        form.to_owned(),
    )
    .await
}

fn toast(r: &common::Reply) -> String {
    r.headers
        .get("hx-trigger")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn rev(w: &common::Web) -> i64 {
    w.f.db.read(|c| settings::get(c, &keys::CONFIG_REV)).await.unwrap()
}

async fn rule(w: &common::Web, asn: u32, action: Block) {
    w.f.db
        .write(move |tx| {
            rules::upsert(
                tx,
                &[NewAsnRule {
                    asn,
                    name: String::new(),
                    action,
                    note: String::new(),
                    origin: Origin::Manual,
                    expires_at: None,
                }],
                1.0,
            )
            .map(|_| ())
        })
        .await
        .unwrap();
}

async fn rule_actions(w: &common::Web) -> Vec<(u32, Block)> {
    w.f.db
        .read(|c| Ok(rules::list(c)?.into_iter().map(|r| (r.asn, r.action)).collect()))
        .await
        .unwrap()
}

#[tokio::test]
async fn allow_flow() {
    let w = common::Web::with_data(data()).await;
    w.f.db
        .write(|tx| {
            asn_names::replace_all(
                tx,
                &[AsnName {
                    asn: MY_ASN,
                    name: "<b>Home</b> ISP".into(),
                    class: String::new(),
                    cc: "US".into(),
                }],
            )
        })
        .await
        .unwrap();
    let page = w.get("/rules/allow").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("Nothing is protected yet"));
    assert!(page.text().contains("No remote SSH session is active") || page.text().contains("not available"));

    // Protect an address.
    let r = w.post("/rules/allow/protect", "ip=198.51.100.7&note=%3Cb%3Ehome").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(toast(&r).contains("198.51.100.7 protected"));
    assert!(r.text().contains("198.51.100.7") && !r.text().contains("<b>home"));
    assert_eq!(rev(&w).await, 1);
    assert_eq!(w.audit_count("protect.add").await, 1);
    assert_eq!(
        w.post("/rules/allow/protect", "ip=nonsense").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Protect the browser address and its network: the ban rule of the network becomes a captcha.
    rule(&w, MY_ASN, Block::Ban).await;
    let page = w
        .send("GET", "/rules/allow", &[("x-forwarded-for", ME)], String::new())
        .await
        .text();
    assert!(page.contains(&format!("Protect my browser IP {ME}")));
    let r = post_from(
        &w,
        ME,
        "/rules/allow/protect",
        &format!("ip={ME}&with_asn=on&mode=captcha"),
    )
    .await;
    assert!(
        toast(&r).contains("AS64500 protected (at most captcha)"),
        "{}",
        toast(&r)
    );
    assert_eq!(rule_actions(&w).await, vec![(MY_ASN, Block::Captcha)]);
    assert!(r.text().contains("&#60;b&#62;Home") || r.text().contains("&lt;b&gt;Home"));
    assert_eq!(w.audit_count("protect.add").await, 2);

    // A block rule for a protected network is refused.
    let r = w.post("/rules/networks", "asn=64500&action=ban").await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Switch the mode: never blocked removes the rule. A missing protection is a conflict.
    let r = w.post("/rules/allow/protect/mode", "asn=64500&mode=exempt").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(rule_actions(&w).await.is_empty());
    assert_eq!(w.audit_count("protect.mode").await, 1);
    let audits = w.audit_count("protect.mode").await;
    assert_eq!(
        w.post("/rules/allow/protect/mode", "asn=64999&mode=exempt")
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(w.audit_count("protect.mode").await, audits);

    // Remove, then undo the removal with the values of the toast.
    let r = w.post("/rules/allow/protect/delete", "kind=asn&value=64500").await;
    assert!(toast(&r).contains("no longer protected") && toast(&r).contains("undo"));
    assert_eq!(w.audit_count("protect.delete").await, 1);
    assert_eq!(
        w.post("/rules/allow/protect/delete", "kind=asn&value=64500")
            .await
            .status,
        StatusCode::CONFLICT
    );
    w.post("/rules/allow/protect", "asn=64500&mode=exempt&note=back").await;
    let asns =
        w.f.db
            .read(|c| protection::asns(c, Some(ProtectMode::Exempt)))
            .await
            .unwrap();
    assert!(asns.contains(&MY_ASN));
    assert_eq!(w.audit_count("protect.add").await, 3);

    // Exemptions.
    let before = rev(&w).await;
    let r = w.post("/rules/allow/exempt", "kind=asn&value=AS207137&note=nord").await;
    assert_eq!(r.status, StatusCode::OK);
    w.post("/rules/allow/exempt", "kind=cidr&value=203.0.113.9%2F24").await;
    assert_eq!(rev(&w).await, before + 2);
    let page = w.get("/rules/allow").await.text();
    assert!(page.contains("AS207137") && page.contains("203.0.113.0/24"));
    assert_eq!(
        w.post("/rules/allow/exempt", "kind=cidr&value=8.0.0.0%2F7")
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        w.post("/rules/allow/exempt", "kind=asn&value=x").await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(w.audit_count("exemption.add").await, 2);
    let r = w
        .post("/rules/allow/exempt/delete", "kind=cidr&value=203.0.113.0%2F24")
        .await;
    assert!(toast(&r).contains("no longer exempt"));
    assert_eq!(
        w.post("/rules/allow/exempt/delete", "kind=cidr&value=203.0.113.0%2F24")
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(w.audit_count("exemption.delete").await, 1);
    let left = w.f.db.read(exemptions::asns).await.unwrap();
    assert_eq!(left, vec![207_137]);
}

#[tokio::test]
async fn allow_own_network_guard() {
    let w = common::Web::with_data(data()).await;

    // A rule for the network the request comes from stops until it is confirmed.
    let r = post_from(&w, ME, "/rules/networks", "asn=64500&action=ban").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["hx-retarget"], "#dialog");
    let t = r.text();
    assert!(
        t.contains("connected from")
            && t.contains("Block anyway")
            && t.contains("confirm_own")
            && t.contains("autofocus"),
        "{t}"
    );
    assert!(rule_actions(&w).await.is_empty());
    assert_eq!(w.audit_count("asn.put").await, 0);

    // Another network is not guarded, and neither is a request from elsewhere.
    assert_eq!(
        post_from(&w, ME, "/rules/networks", "asn=64501&action=ban")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        post_from(&w, "8.8.4.4", "/rules/networks", "asn=64502&action=ban")
            .await
            .status,
        StatusCode::OK
    );

    // Confirmed: saved, and the audit row says so.
    let r = post_from(&w, ME, "/rules/networks", "asn=64500&action=ban&confirm_own=1").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(rule_actions(&w).await.len(), 3);
    let detail =
        w.f.db
            .read(|c| {
                Ok(asnb_store::audit::list(c, 100, None)?
                    .into_iter()
                    .filter(|a| a.action == "asn.put")
                    .map(|a| a.detail.map(|d| d.to_string()).unwrap_or_default())
                    .collect::<Vec<_>>())
            })
            .await
            .unwrap();
    assert_eq!(detail.iter().filter(|d| d.contains("confirmed_own_network")).count(), 1);

    // An existing rule can be changed without asking.
    assert_eq!(
        post_from(&w, ME, "/rules/networks/64500", "action=captcha")
            .await
            .status,
        StatusCode::OK
    );

    // IP and network rules cannot block or captcha.
    for value in ["198.51.100.7", "198.51.100.0%2F24", "2001:db8::1"] {
        let r = w.post("/rules/networks", &format!("asn={value}&action=ban")).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{value}");
        assert!(r.text().contains("cannot block or captcha"));
    }
}

#[tokio::test]
async fn allow_overview_warns_about_own_ip() {
    let w = common::Web::with_data(data()).await;
    let desired = runs::Ranges {
        ban: vec!["93.184.216.0/24".to_owned()],
        captcha: vec![],
    };
    w.f.db
        .write(move |tx| runs::commit_apply(tx, &desired, &[], &Default::default(), 0))
        .await
        .unwrap();
    let page = from_me_get(&w).await.text();
    assert!(page.contains(&format!("Your IP {ME} is affected by Block")), "{page}");
    assert!(!w.get("/").await.text().contains("is affected by"));
    post_from(&w, ME, "/rules/allow/protect", &format!("ip={ME}")).await;
    assert!(!from_me_get(&w).await.text().contains("is affected by"));
}

#[tokio::test]
async fn allow_vpn_flow() {
    let w = common::Web::with_data(data()).await;
    let page = w.get("/rules/allow/vpn/nordvpn").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("NordVPN") && page.text().contains("AS207137"));
    assert_eq!(w.get("/rules/allow/vpn/nope").await.status, StatusCode::NOT_FOUND);
    assert_eq!(w.get("/rules/allow/vpn").await.status, StatusCode::OK);

    let list = w.get("/rules/allow/vpn/nordvpn/countries").await.text();
    assert!(list.contains("Sweden") && list.contains("Germany") && list.contains("Europe"));
    assert!(list.contains("North America"));
    // The saved page shows the list at once once it is cached.
    assert!(w.get("/rules/allow/vpn/nordvpn").await.text().contains("Sweden"));
    // A provider without a list shows the error.
    let r = w.get("/rules/allow/vpn/mullvad/countries").await.text();
    assert!(r.contains("could not be loaded"));

    let r = w
        .post("/rules/allow/vpn/nordvpn", "country=SE&country=de&mode=net")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(toast(&r).contains("NordVPN: 2 countries saved"), "{}", toast(&r));
    let (sel, modes) =
        w.f.db
            .read(|c| Ok((vpn::selections(c)?, settings::get_strict(c, &keys::VPN_MODES)?)))
            .await
            .unwrap();
    assert_eq!(sel["nordvpn"], vec!["DE".to_owned(), "SE".to_owned()]);
    assert_eq!(modes["nordvpn"], VpnMode::Net);
    assert_eq!(rev(&w).await, 1);
    assert_eq!(w.audit_count("vpn.put").await, 1);
    assert!(r.text().contains("Whole network exempts"));

    // One country, saved the same way; then clear.
    let r = w.post("/rules/allow/vpn/nordvpn", "country=SE&mode=exact").await;
    assert!(toast(&r).contains("1 country saved"));
    assert_eq!(
        w.post("/rules/allow/vpn/nordvpn", "country=XYZ&mode=exact")
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let r = w
        .post("/rules/allow/vpn/nordvpn", "country=SE&clear=1&mode=exact")
        .await;
    assert!(toast(&r).contains("no countries selected"));
    assert!(w.f.db.read(vpn::selections).await.unwrap().is_empty());
    assert_eq!(w.audit_count("vpn.put").await, 3);
    assert_eq!(
        w.post("/rules/allow/vpn/nope", "mode=exact").await.status,
        StatusCode::NOT_FOUND
    );
}

fn undo_of(r: &common::Reply) -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(&toast(r)).unwrap()["toast"]["undo"].clone()
}

/// The form an Undo button posts: its values as `k=v` pairs.
fn undo_form(undo: &serde_json::Value) -> String {
    undo["values"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap().replace(' ', "%20")))
        .collect::<Vec<_>>()
        .join("&")
}

#[tokio::test]
async fn exempt_delete_works_for_any_stored_size() {
    let w = common::Web::with_data(data()).await;
    // Stored before the size limit existed (or by an import): too large to add, but it can be removed.
    w.f.db
        .write(|tx| {
            let big = [(exemptions::Exempt::Cidr("32.0.0.0/4".parse().unwrap()), String::new())];
            exemptions::add(tx, &big, Origin::Manual, 1.0).map(|_| ())
        })
        .await
        .unwrap();
    let r = w
        .post("/rules/allow/exempt/delete", "kind=cidr&value=32.0.0.0%2F4")
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(w.f.db.read(exemptions::networks).await.unwrap().len(), 0);
    // Adding one that large is still refused.
    let r = w.post("/rules/allow/exempt", "kind=cidr&value=32.0.0.0%2F4").await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn attackers_add_guards_the_own_network() {
    let w = common::Web::with_data(data()).await;
    let r = post_from(&w, ME, "/attackers/rule", "asn=64500&action=ban").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["hx-retarget"], "#dialog");
    let t = r.text();
    assert!(
        t.contains("connected from") && t.contains("Block anyway") && t.contains("confirm_own"),
        "{t}"
    );
    assert!(rule_actions(&w).await.is_empty());
    assert_eq!(w.audit_count("asn.put").await, 0);
    // Another network, and a request from elsewhere, are not stopped.
    assert_eq!(
        post_from(&w, ME, "/attackers/rule", "asn=64501&action=ban")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(rule_actions(&w).await, vec![(64501, Block::Ban)]);
    // Confirmed.
    let r = post_from(&w, ME, "/attackers/rule", "asn=64500&action=ban&confirm_own=1").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(rule_actions(&w).await.len(), 2);
}

#[tokio::test]
async fn undo_of_an_add_that_replaced_restores_the_old_rule() {
    let w = common::Web::with_data(data()).await;
    w.f.db
        .write(|tx| {
            rules::upsert(
                tx,
                &[NewAsnRule {
                    asn: 64510,
                    name: "Old Net".to_owned(),
                    action: Block::Ban,
                    note: "first".to_owned(),
                    origin: Origin::Import,
                    expires_at: None,
                }],
                1.0,
            )
            .map(|_| ())
        })
        .await
        .unwrap();
    let r = w.post("/rules/networks", "asn=64510&action=captcha&note=second").await;
    assert_eq!(r.status, StatusCode::OK);
    let undo = undo_of(&r);
    assert_eq!(undo["url"], "/rules/networks", "{undo}");
    let r = w.post("/rules/networks", &undo_form(&undo)).await;
    assert_eq!(r.status, StatusCode::OK);
    let kept =
        w.f.db
            .read(|c| Ok(rules::list(c)?.into_iter().find(|r| r.asn == 64510).unwrap()))
            .await
            .unwrap();
    assert_eq!(
        (kept.action, kept.note.as_str(), kept.origin.as_str()),
        (Block::Ban, "first", "import")
    );
    // A new rule is undone by deleting it.
    let r = w.post("/rules/networks", "asn=64511&action=ban").await;
    assert_eq!(undo_of(&r)["url"], "/rules/networks/64511/delete");

    // The undo of a removal keeps the origin.
    let r = w.post("/rules/networks/64510/delete", "").await;
    let undo = undo_of(&r);
    assert_eq!(undo["values"]["origin"], "import", "{undo}");
    w.post("/rules/networks", &undo_form(&undo)).await;
    let back =
        w.f.db
            .read(|c| Ok(rules::list(c)?.into_iter().find(|r| r.asn == 64510).unwrap()))
            .await
            .unwrap();
    assert_eq!(back.origin.as_str(), "import");
}

#[tokio::test]
async fn undo_of_an_exemption_keeps_note_and_origin() {
    let w = common::Web::with_data(data()).await;
    w.f.db
        .write(|tx| {
            let old = [(
                exemptions::Exempt::Cidr("203.0.113.0/24".parse().unwrap()),
                "first".to_owned(),
            )];
            exemptions::add(tx, &old, Origin::Import, 1.0).map(|_| ())
        })
        .await
        .unwrap();
    let origin_of = || async {
        w.f.db
            .read(|c| {
                Ok(asnb_store::policies::list(
                    c,
                    &asnb_store::policies::Filter {
                        source: Some(asnb_store::policies::Source::Cidr),
                        ..Default::default()
                    },
                    asnb_store::policies::Order::Id,
                )?
                .into_iter()
                .map(|p| (p.note, p.origin.as_str().to_owned()))
                .collect::<Vec<_>>())
            })
            .await
            .unwrap()
    };
    // Re-adding replaces note and origin; its undo puts them back.
    let r = w
        .post("/rules/allow/exempt", "kind=cidr&value=203.0.113.0%2F24&note=second")
        .await;
    assert_eq!(origin_of().await, vec![("second".to_owned(), "manual".to_owned())]);
    let undo = undo_of(&r);
    assert_eq!(undo["url"], "/rules/allow/exempt", "{undo}");
    w.post("/rules/allow/exempt", &undo_form(&undo)).await;
    assert_eq!(origin_of().await, vec![("first".to_owned(), "import".to_owned())]);
    // The undo of a removal keeps the origin too.
    let r = w
        .post("/rules/allow/exempt/delete", "kind=cidr&value=203.0.113.0%2F24")
        .await;
    let undo = undo_of(&r);
    assert_eq!(undo["values"]["origin"], "import", "{undo}");
    w.post("/rules/allow/exempt", &undo_form(&undo)).await;
    assert_eq!(origin_of().await, vec![("first".to_owned(), "import".to_owned())]);
}
