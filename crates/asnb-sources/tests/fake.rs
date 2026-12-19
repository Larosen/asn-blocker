#![allow(clippy::unwrap_used)]
use asnb_sources::{FakeData, FakeSources, SourceError, Sources};

#[tokio::test]
async fn fake_answers_and_logs_calls() {
    let mut data = FakeData::default();
    data.prefixes.insert(1, vec!["10.0.0.0/8".to_string()]);
    let fake = FakeSources::new(data);
    let src: &dyn Sources = &fake;
    assert_eq!(src.announced_prefixes(1).await.unwrap(), ["10.0.0.0/8"]);
    assert_eq!(fake.calls(), ["announced_prefixes"]);
}

#[tokio::test]
async fn fake_failure_is_returned() {
    let mut fake = FakeSources::new(FakeData::default());
    fake.fail("spamhaus_asndrop", SourceError::Invalid("boom".into()));
    let err = fake.spamhaus_asndrop().await.unwrap_err();
    assert_eq!(err.to_string(), "boom");
    assert!(fake.asn_names().await.is_ok(), "only the named method fails");
}

#[tokio::test]
async fn fake_routing_table_is_written_and_dns_is_a_map() {
    let mut data = FakeData {
        routing_table: vec!["a".into(), "b".into()],
        ..FakeData::default()
    };
    data.dns.insert("h.example".into(), vec!["1.2.3.4".parse().unwrap()]);
    let fake = FakeSources::new(data);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("table");
    assert_eq!(fake.download_routing_table(&dest).await.unwrap(), 4);
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "a\nb\n");
    assert_eq!(
        fake.resolve("h.example").await,
        ["1.2.3.4".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(fake.resolve("other.example").await.is_empty());
}
