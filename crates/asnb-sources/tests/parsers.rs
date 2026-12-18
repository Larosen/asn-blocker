//! Every parser against the expectations that the Python code made from the same samples
//! (`scripts/rewrite/make_source_fixtures.py`, removed with the Python code in 1.0; the files stay, files under `tests/fixtures`).
#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_sources::{bgptools, ripe, spamhaus};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;

fn dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(case)
}
fn text(case: &str, file: &str) -> String {
    fs::read_to_string(dir(case).join(file)).unwrap()
}
fn json_file(case: &str, file: &str) -> Value {
    serde_json::from_str(&text(case, file)).unwrap()
}
fn expected(case: &str) -> Value {
    json_file(case, "expected.json")
}

#[test]
fn table_lines_match_python() {
    let input = text("table", "input.jsonl");
    let mut lines: Vec<&str> = input.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let want = expected("table");
    let want = want["results"].as_array().unwrap();
    assert_eq!(lines.len(), want.len());
    for (line, want) in lines.iter().zip(want) {
        let got = bgptools::table_line(line).map(|(net, asn)| json!([net.to_string(), asn]));
        assert_eq!(got.unwrap_or(Value::Null), *want, "line {line:?}");
    }
}

fn row_json(r: &bgptools::AsnRow) -> Value {
    json!([r.asn, r.name, r.class, r.cc])
}

/// The sample with `n` filler rows right after the header (the sample's last row has an unterminated quote).
fn names_input(n: u64) -> String {
    let sample = text("names", "input.csv");
    let cut = sample.find('\n').unwrap() + 1;
    let filler: String = (0..n)
        .map(|i| format!("{},filler-{i},Eyeball,US\n", 4_000_000_000 + i))
        .collect();
    format!("{}{filler}{}", &sample[..cut], &sample[cut..])
}

#[test]
fn names_csv_matches_python() {
    let want = expected("names");
    let pad = want["pad"].as_u64().unwrap();
    let rows = bgptools::names_csv(&names_input(pad)).unwrap();
    assert_eq!(rows.len(), bgptools::NAMES_MIN_ROWS);
    let sample: Vec<Value> = rows
        .iter()
        .filter(|r| !r.name.starts_with("filler-"))
        .map(row_json)
        .collect();
    assert_eq!(Value::Array(sample), want["rows"]);
    let filler: Vec<_> = rows.iter().filter(|r| r.name.starts_with("filler-")).collect();
    assert_eq!(filler.len() as u64, pad);
    assert!(
        filler
            .iter()
            .all(|r| r.class == "Eyeball" && r.cc == "US" && r.asn >= 4_000_000_000)
    );
}

#[test]
fn names_csv_one_row_short_is_implausible() {
    let want = expected("names");
    let pad = want["pad"].as_u64().unwrap();
    let err = bgptools::names_csv(&names_input(pad - 1)).unwrap_err();
    assert_eq!(err.to_string(), want["short_error"].as_str().unwrap());
    assert_eq!(err.to_string(), "bgp.tools asns.csv implausible (9999 rows)");
}

#[test]
fn names_csv_without_a_header_row_of_the_right_names_is_empty() {
    assert_eq!(
        bgptools::names_csv("").unwrap_err().to_string(),
        "bgp.tools asns.csv implausible (0 rows)"
    );
    // a leading blank line is the header (no field names): no row has an "asn"
    let err = bgptools::names_csv("\nasn,name,class,cc\n1,a,b,c\n").unwrap_err();
    assert_eq!(err.to_string(), "bgp.tools asns.csv implausible (0 rows)");
}

#[test]
fn names_csv_stray_carriage_return_is_an_error_not_a_panic() {
    // Python's csv raises "new-line character seen in unquoted field"
    assert!(bgptools::names_csv("asn,name\n1,a\rb\n").is_err());
}

#[test]
fn plausible_thresholds_and_message() {
    assert_eq!(bgptools::plausible(500_000, 100_000), Ok(()));
    assert_eq!(bgptools::plausible(1_200_000, 300_000), Ok(()));
    assert_eq!(
        bgptools::plausible(499_999, 100_000),
        Err("implausible routing table (499,999 IPv4 and 100,000 IPv6 prefixes)".to_string())
    );
    assert_eq!(
        bgptools::plausible(1_234_567, 99_999),
        Err("implausible routing table (1,234,567 IPv4 and 99,999 IPv6 prefixes)".to_string())
    );
    assert_eq!(
        bgptools::plausible(0, 7),
        Err("implausible routing table (0 IPv4 and 7 IPv6 prefixes)".to_string())
    );
    assert_eq!(
        bgptools::plausible(1_000, 123_456_789),
        Err("implausible routing table (1,000 IPv4 and 123,456,789 IPv6 prefixes)".to_string())
    );
}

#[test]
fn urls() {
    assert_eq!(bgptools::TABLE_URL, "https://bgp.tools/table.jsonl");
    assert_eq!(bgptools::NAMES_URL, "https://bgp.tools/asns.csv");
    assert_eq!(spamhaus::URL, "https://www.spamhaus.org/drop/asndrop.json");
    assert_eq!(
        ripe::url("as-overview"),
        "https://stat.ripe.net/data/as-overview/data.json"
    );
    assert_eq!(
        ripe::url("searchcomplete"),
        "https://stat.ripe.net/data/searchcomplete/data.json"
    );
}

fn drop_json(e: &spamhaus::DropEntry) -> Value {
    json!({"asn": e.asn, "cc": e.cc, "name": e.name})
}

#[test]
fn spamhaus_matches_python() {
    let want = expected("spamhaus");
    let input = text("spamhaus", "input.ndjson");
    let got: Vec<Value> = spamhaus::parse(&input).unwrap().iter().map(drop_json).collect();
    assert_eq!(Value::Array(got), want["entries"]);
    // exactly the maximum is fine, one more is not
    let pad = want["pad"].as_u64().unwrap();
    let filler = |n: u64| -> String {
        (0..n)
            .map(|i| {
                format!(
                    "{{\"asn\": {}, \"asname\": \"filler-{i}\", \"cc\": \"ZZ\"}}\n",
                    4_000_000_000 + i
                )
            })
            .collect()
    };
    assert_eq!(
        spamhaus::parse(&format!("{input}{}", filler(pad))).unwrap().len(),
        20_000
    );
    let err = spamhaus::parse(&format!("{input}{}", filler(pad + 1))).unwrap_err();
    assert_eq!(err.to_string(), want["over_error"].as_str().unwrap());
}

#[test]
fn spamhaus_without_entries_is_an_error() {
    let want = expected("spamhaus_empty");
    let err = spamhaus::parse(&text("spamhaus_empty", "input.ndjson")).unwrap_err();
    assert_eq!(err.to_string(), want["error"].as_str().unwrap());
}

/// Runs `check(case_input, python_result)` for every case of a RIPE sample; `result` is "ok", "error" or "raises".
fn ripe_cases(case: &str, mut check: impl FnMut(&Value, &Value)) {
    let input = json_file(case, "input.json");
    let want = expected(case);
    let (input, want) = (input.as_array().unwrap(), want.as_array().unwrap());
    assert_eq!(input.len(), want.len());
    for (i, w) in input.iter().zip(want) {
        assert_eq!(i["name"], w["name"]);
        check(i, w);
    }
}

#[test]
fn announced_prefixes_match_python() {
    ripe_cases("ripe_prefixes", |i, w| {
        let asn = u32::try_from(i["asn"].as_u64().unwrap()).unwrap();
        let got = ripe::announced_prefixes(asn, &i["body"]);
        if let Some(ok) = w.get("ok") {
            let got: Vec<Value> = got.unwrap().into_iter().map(Value::String).collect();
            assert_eq!(Value::Array(got), *ok, "{}", i["name"]);
        } else if let Some(msg) = w.get("error") {
            assert_eq!(got.unwrap_err().to_string(), msg.as_str().unwrap(), "{}", i["name"]);
        } else {
            // Python crashes (AttributeError); Rust reports the same invalid response
            assert_eq!(
                got.unwrap_err().to_string(),
                format!("AS{}: invalid response from RIPEstat", i["asn"])
            );
        }
    });
}

#[test]
fn network_info_matches_python() {
    ripe_cases("ripe_info", |i, w| {
        let got = ripe::network_info(&i["body"]);
        match w.get("ok") {
            Some(ok) => assert_eq!(json!({"asns": got.asns, "prefix": got.prefix}), *ok, "{}", i["name"]),
            None => assert_eq!(
                got,
                ripe::IpInfo {
                    asns: vec![],
                    prefix: String::new()
                },
                "{}",
                i["name"]
            ),
        }
    });
}

#[test]
fn whois_holder_matches_python() {
    ripe_cases("ripe_holder", |i, w| {
        let got = ripe::whois_holder(&i["body"]);
        match w.get("ok") {
            Some(ok) => assert_eq!(json!(got), *ok, "{}", i["name"]),
            None => assert_eq!(got, "", "{}", i["name"]),
        }
    });
}

#[test]
fn search_matches_python() {
    ripe_cases("ripe_search", |i, w| {
        let ok = w.get("ok");
        if i["kind"] == "overview" {
            let got = ripe::as_overview_holder(&i["body"]);
            assert_eq!(json!(got), *ok.unwrap(), "{}", i["name"]);
        } else {
            let limit = usize::try_from(i["limit"].as_u64().unwrap()).unwrap();
            let got = ripe::search_complete(&i["body"], limit);
            match ok {
                Some(ok) => {
                    let got: Vec<Value> = got.iter().map(|h| json!({"asn": h.asn, "name": h.name})).collect();
                    assert_eq!(Value::Array(got), *ok, "{}", i["name"]);
                }
                None => assert!(got.is_empty(), "{}", i["name"]),
            }
        }
    });
}

#[test]
fn python_crashes_are_the_only_raises() {
    // every "raises" in the expectations is an AttributeError on a body of the wrong shape
    for case in ["ripe_prefixes", "ripe_info", "ripe_holder", "ripe_search"] {
        for w in expected(case).as_array().unwrap() {
            if let Some(r) = w.get("raises") {
                assert_eq!(r, "AttributeError", "{case}/{}", w["name"]);
            }
        }
    }
}
