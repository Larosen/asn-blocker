#![allow(clippy::unwrap_used)]
use asnb_sources::vpn::{self, VpnEntry, provider};
use asnb_sources::{FakeData, FakeSources};

fn entry(cc: &str, country: &str, value: &str) -> VpnEntry {
    VpnEntry {
        cc: cc.into(),
        country: country.into(),
        value: value.into(),
    }
}

fn surfshark() -> &'static vpn::Provider {
    provider("surfshark").unwrap()
}

#[tokio::test]
async fn vpn_ips_resolve_only_own_hostnames() {
    let mut data = FakeData::default();
    data.dns.insert(
        "de-fra.prod.surfshark.com".into(),
        vec!["1.2.3.4".parse().unwrap(), "10.1.1.1".parse().unwrap()],
    );
    data.dns.insert("evil.example".into(), vec!["9.9.9.9".parse().unwrap()]);
    let fake = FakeSources::new(data);
    let entries = [
        entry("DE", "Germany", "de-fra.prod.surfshark.com"),
        entry("DE", "Germany", "evil.example"),
        entry("DE", "Germany", "10.0.0.1"),
        entry("DE", "Germany", "8.8.8.8"),
        entry("FR", "France", "5.5.5.5"),
    ];
    let ips = vpn::ips(&fake, surfshark(), &entries, "DE").await.unwrap();
    assert_eq!(ips, ["1.2.3.4", "8.8.8.8"]);
    assert_eq!(fake.calls(), ["resolve"], "evil.example is never resolved");
}

#[tokio::test]
async fn vpn_ips_fail_when_dns_gives_nothing() {
    let fake = FakeSources::new(FakeData::default());
    let entries = [entry("DE", "Germany", "de-fra.prod.surfshark.com")];
    let err = vpn::ips(&fake, surfshark(), &entries, "DE").await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "Surfshark DE: DNS resolution failed for 1 hostnames (e.g. de-fra.prod.surfshark.com) – does the container have DNS?"
    );
}

#[tokio::test]
async fn too_many_hostnames() {
    let fake = FakeSources::new(FakeData::default());
    let entries: Vec<_> = (0..3001)
        .map(|i| entry("DE", "Germany", &format!("h{i}.surfshark.com")))
        .collect();
    let err = vpn::ips(&fake, surfshark(), &entries, "DE").await.unwrap_err();
    assert_eq!(err.to_string(), "Surfshark DE: implausible number of hostnames (3001)");
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn many_hosts_are_all_resolved_and_capped_per_host() {
    let mut data = FakeData::default();
    for i in 0..40 {
        data.dns.insert(
            format!("h{i}.surfshark.com"),
            vec![format!("8.8.8.{i}").parse().unwrap()],
        );
    }
    let big: Vec<std::net::IpAddr> = (0..100u8).map(|i| format!("9.9.9.{i}").parse().unwrap()).collect();
    data.dns.insert("big.surfshark.com".into(), big);
    let fake = FakeSources::new(data);
    let mut entries: Vec<_> = (0..40)
        .map(|i| entry("DE", "Germany", &format!("H{i}.surfshark.com")))
        .collect();
    entries.push(entry("DE", "Germany", "big.surfshark.com"));
    let ips = vpn::ips(&fake, surfshark(), &entries, "DE").await.unwrap();
    assert_eq!(fake.calls().len(), 41);
    assert_eq!(ips.len(), 40 + 64, "64 addresses of the big host");
    assert!(ips.windows(2).all(|w| w[0] < w[1]), "sorted strings, no duplicates");
}

#[test]
fn countries_aggregate() {
    let entries = [
        entry("DE", "Germany", "1.1.1.1"),
        entry("FR", "France", "2.2.2.2"),
        entry("de", "Germany", "3.3.3.3"),
    ];
    let c = vpn::countries(&entries);
    let got: Vec<_> = c
        .iter()
        .map(|c| (c.code.as_str(), c.name.as_str(), c.servers, c.continent))
        .collect();
    assert_eq!(got, [("FR", "France", 1, "EU"), ("DE", "Germany", 2, "EU")]);
}
