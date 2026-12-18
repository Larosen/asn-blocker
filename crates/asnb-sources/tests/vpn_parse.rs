//! The VPN providers against the Python code: every provider's sample is parsed and normalised and compared with what
//! `Provider.fetch()` and `Provider.entries()` made of it (`scripts/rewrite/make_source_fixtures.py`, removed with the Python code in 1.0; the files stay, files under
//! `tests/fixtures/vpn`), plus the registry, the country-name table and the IPVanish zip reader.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use asnb_sources::vpn::{
    self, Format, PROVIDERS, VpnEntry, continent, country_code, country_name, ipvanish_names, ipvanish_rows, normalise,
    parse, parse_gluetun, provider,
};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn dir(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vpn")
        .join(case)
}
fn bytes(case: &str, file: &str) -> Vec<u8> {
    fs::read(dir(case).join(file)).unwrap()
}
fn json_file(case: &str, file: &str) -> Value {
    serde_json::from_slice(&bytes(case, file)).unwrap()
}
fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}
fn triple(v: &Value) -> (String, String, String) {
    let a = strings(v);
    assert_eq!(a.len(), 3);
    (a[0].clone(), a[1].clone(), a[2].clone())
}

/// Providers whose country code is a field of the payload. The others derive it (`country_code()` or a file-name
/// pattern), so their code is always valid or empty and the D-11.21 fix cannot change their list.
const PAYLOAD_CC: [&str; 9] = [
    "nordvpn",
    "mullvad",
    "surfshark",
    "ivpn",
    "pia",
    "airvpn",
    "protonvpn",
    "windscribe",
    "ovpn",
];

fn rows_of(p: &vpn::Provider, want: &Value) -> Vec<(String, String, String)> {
    if p.format == Format::IpVanish {
        let names = ipvanish_names(&bytes(p.id, "input.zip")).unwrap();
        assert_eq!(names, strings(&want["names"]));
        return ipvanish_rows(&names);
    }
    let file = if p.format == Format::Pia {
        "input.txt"
    } else {
        "input.json"
    };
    parse(p, &bytes(p.id, file)).unwrap()
}

#[test]
fn every_provider_matches_python() {
    for p in &PROVIDERS {
        let want = json_file(p.id, "expected.json");
        let rows = rows_of(p, &want);
        let want_rows: Vec<_> = want["rows"].as_array().unwrap().iter().map(triple).collect();
        assert_eq!(rows, want_rows, "{}: raw rows", p.id);

        // Python's entries; the rows whose cc is not two ASCII letters are the ones the D-11.21 fix drops
        // ("USA" became "US…" in Python)
        let (valid, invalid): (Vec<_>, Vec<_>) = want["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(triple)
            .partition(|(cc, _, _)| cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()));
        let got: Vec<_> = normalise(p, rows)
            .unwrap()
            .into_iter()
            .map(|VpnEntry { cc, country, value }| (cc, country, value))
            .collect();
        assert_eq!(got, valid, "{}: entries", p.id);
        if PAYLOAD_CC.contains(&p.id) {
            assert!(!invalid.is_empty(), "{}: the sample needs a row with a bad cc", p.id);
        } else {
            assert!(
                invalid.is_empty(),
                "{}: a derived cc is valid or empty: {invalid:?}",
                p.id
            );
        }
    }
}

#[test]
fn requests_match_python() {
    for p in &PROVIDERS {
        let req = &json_file(p.id, "expected.json")["request"];
        assert_eq!(
            p.timeout,
            Duration::from_secs(req["timeout"].as_u64().unwrap()),
            "{}: timeout",
            p.id
        );
        let (base, query) = p.url.split_once('?').unwrap_or((p.url, ""));
        assert_eq!(base, req["url"].as_str().unwrap(), "{}: url", p.id);
        // the query is Python's params dict (key order is not compared)
        let mut got: Vec<&str> = query.split('&').filter(|q| !q.is_empty()).collect();
        let mut want: Vec<String> = req["params"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| format!("{k}={}", v.as_str().map_or_else(|| v.to_string(), str::to_string)))
            .collect();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "{}: params", p.id);
    }
}

#[test]
fn registry_is_complete() {
    let ids: Vec<_> = PROVIDERS.iter().map(|p| p.id).collect();
    assert_eq!(
        ids,
        [
            "nordvpn",
            "mullvad",
            "surfshark",
            "ivpn",
            "pia",
            "airvpn",
            "protonvpn",
            "windscribe",
            "ipvanish",
            "privado",
            "ovpn",
            "purevpn",
            "expressvpn",
            "cyberghost",
            "torguard",
            "privatevpn",
            "vyprvpn",
            "fastestvpn",
            "vpnunlimited",
            "vpnsecure"
        ]
    );
    // names, notes, exit ASN and host suffix come from the Python classes
    let want = json_file("", "registry.json");
    let want = want.as_array().unwrap();
    assert_eq!(want.len(), PROVIDERS.len());
    for (p, w) in PROVIDERS.iter().zip(want) {
        assert_eq!(w["id"], p.id);
        assert_eq!(w["name"], p.name, "{}", p.id);
        assert_eq!(w["note"], p.note, "{}", p.id);
        assert_eq!(w["exit_asn"].as_u64().map(|a| a as u32), p.exit_asn, "{}", p.id);
        assert_eq!(w["host_suffix"].as_str(), p.host_suffix, "{}", p.id);
        match (p.format, w["file"].as_str()) {
            (Format::Gluetun(file), Some(want_file)) => {
                assert_eq!(file, want_file);
                let url = format!(
                    "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/{}.json",
                    file.replace(' ', "%20")
                );
                assert_eq!(p.url, url, "{}", p.id);
            }
            (Format::Gluetun(_), None) | (_, Some(_)) => panic!("{}: gluetun in one registry only", p.id),
            (_, None) => {}
        }
        assert_eq!(provider(p.id).map(|q| q.id), Some(p.id));
    }
    assert!(provider("nope").is_none());
    assert_eq!(
        provider("vpnunlimited").map(|p| p.format),
        Some(Format::Gluetun("vpn unlimited"))
    );
}

#[test]
fn broken_payload_per_provider_is_a_format_error() {
    for p in &PROVIDERS {
        for body in [&b"{}"[..], b"[1]", b"", b"not json", b"null", b"[]", b"\"x\""] {
            let got = parse(p, body).and_then(|rows| normalise(p, rows));
            let err = got
                .expect_err(&format!("{} {body:?}: must not be a list", p.id))
                .to_string();
            assert!(
                err.starts_with(&format!("{}: unexpected server list format (", p.name))
                    || err == format!("{}: empty server list", p.name),
                "{} {body:?}: {err}",
                p.id
            );
        }
    }
}

#[test]
fn error_kinds_are_fixed_words() {
    let p = |id| provider(id).unwrap();
    let msg = |id, body: &[u8]| parse(p(id), body).unwrap_err().to_string();
    assert_eq!(
        msg("mullvad", b"[1]"),
        "Mullvad: unexpected server list format (wrong type)"
    );
    assert_eq!(
        msg("mullvad", b"{"),
        "Mullvad: unexpected server list format (not JSON)"
    );
    assert_eq!(
        msg("airvpn", b"[1]"),
        "AirVPN: unexpected server list format (wrong type)"
    );
    assert_eq!(msg("airvpn", b"{"), "AirVPN: unexpected server list format (not JSON)");
    assert_eq!(
        msg("pia", b"[1]\nsig"),
        "Private Internet Access: unexpected server list format (wrong type)"
    );
    assert_eq!(
        msg("pia", b"nope\nsig"),
        "Private Internet Access: unexpected server list format (not JSON)"
    );
    assert_eq!(
        msg("nordvpn", br#"[{"locations": {"a": 1}}]"#),
        "NordVPN: unexpected server list format (missing key)"
    );
    assert_eq!(
        msg("ipvanish", b"[]"),
        "IPVanish: unexpected server list format (wrong type)"
    );
    assert_eq!(
        parse_gluetun("IPVanish", b"[]").unwrap_err().to_string(),
        "IPVanish: unexpected server list format (wrong type)"
    );
    assert_eq!(
        normalise(p("ovpn"), vec![]).unwrap_err().to_string(),
        "OVPN: empty server list"
    );
    let rows = vec![("DE".to_string(), "Germany".to_string(), "1.2.3.4".to_string()); 50_001];
    assert_eq!(
        normalise(p("ovpn"), rows.clone()).unwrap_err().to_string(),
        "OVPN: implausible server list (50001 entries)"
    );
    assert_eq!(normalise(p("ovpn"), rows[..50_000].to_vec()).unwrap().len(), 50_000);
}

#[test]
fn normalise_cleans_and_validates() {
    let p = provider("mullvad").unwrap();
    let row = |cc: &str, name: &str, value: &str| (cc.to_string(), name.to_string(), value.to_string());
    let long = "x".repeat(300);
    let got = normalise(
        p,
        vec![
            row("de", "Germany", "1.1.1.1"),
            row("USA", "Odd", "2.2.2.2"), // D-11.21: not two letters, dropped (Python made it "US…")
            row("U1", "Odd", "2.2.2.3"),  // not letters
            row("É", "Odd", "2.2.2.4"),   // one non-ASCII letter
            row("ÉÉ", "Odd", "2.2.2.5"),  // two non-ASCII letters
            row(" fr ", "France", "3.3.3.3"), // trimmed
            row("", "NoCode", "4.4.4.4"),
            row("SE", "NoValue", ""),
            row("NO", &long, &long),
            row("GB", "A\u{202e}B\nC", "ab\u{0}c"),
        ],
    )
    .unwrap();
    let flat: Vec<_> = got
        .iter()
        .map(|e| (e.cc.as_str(), e.country.as_str(), e.value.as_str()))
        .collect();
    let cut60 = format!("{}…", "x".repeat(60));
    let cut255 = format!("{}…", "x".repeat(255));
    assert_eq!(
        flat,
        [
            ("DE", "Germany", "1.1.1.1"),
            ("FR", "France", "3.3.3.3"),
            ("NO", cut60.as_str(), cut255.as_str()),
            ("GB", "A?B?C", "ab?c"),
        ]
    );
}

#[test]
fn gluetun_formats_use_the_same_reader() {
    let body = bytes("purevpn", "input.json");
    let via_provider = parse(provider("purevpn").unwrap(), &body).unwrap();
    assert_eq!(parse_gluetun("PureVPN", &body).unwrap(), via_provider);
    assert!(!via_provider.is_empty());
}

#[test]
fn country_code_matches_python() {
    let want = json_file("country_code", "expected.json");
    let cases = want.as_array().unwrap();
    assert_eq!(cases.len(), 40);
    for c in cases {
        let names = strings(&c["names"]);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(country_code(&names), c["cc"].as_str().unwrap(), "{names:?}");
    }
    assert!(cases.iter().any(|c| c["names"][0] == "USA Austin"));
    assert!(cases.iter().any(|c| c["names"][0] == "Korea (South)"));
    assert!(cases.iter().any(|c| c["names"] == serde_json::json!(["Hong", "Kong"])));
    assert!(
        cases
            .iter()
            .any(|c| c["names"][0].as_str().is_some_and(|n| n.chars().count() >= 80))
    );
}

#[test]
fn country_code_is_fast_on_hostile_input() {
    let hostile = [
        "(".repeat(80),
        " ".repeat(79) + "(",
        format!("{}(", " ".repeat(39)) + &"x".repeat(40),
        "a (".repeat(27)[..80].to_string(),
        "(a".repeat(40),
        "\u{1c} ".repeat(40),
        "ß İ ".repeat(20),
    ];
    for h in &hostile {
        assert_eq!(h.chars().count(), 80, "{h:?}");
    }
    let start = Instant::now();
    for i in 0..10_000 {
        std::hint::black_box(country_code(&[
            &hostile[i % hostile.len()],
            &hostile[(i + 1) % hostile.len()],
        ]));
    }
    let limit = if cfg!(debug_assertions) {
        Duration::from_secs(2)
    } else {
        Duration::from_millis(200)
    };
    assert!(start.elapsed() < limit, "{:?}", start.elapsed());
}

#[test]
fn country_tables() {
    assert_eq!(vpn::country_data_counts(), (276, 250, 251));
    assert_eq!(country_name("DE"), Some("Germany"));
    assert_eq!(country_name("de"), None);
    assert_eq!(country_name("ZZ"), None);
    assert_eq!(continent("DE"), "EU");
    assert_eq!(continent("AU"), "OC");
    assert_eq!(continent("ZZ"), "");
}

/// A zip with empty stored members (only the headers; nothing needs decompressing).
fn zip_with(names: &[&str]) -> Vec<u8> {
    fn le16(v: &mut Vec<u8>, n: u16) {
        v.extend_from_slice(&n.to_le_bytes());
    }
    fn le32(v: &mut Vec<u8>, n: u32) {
        v.extend_from_slice(&n.to_le_bytes());
    }
    let (mut body, mut dir) = (Vec::new(), Vec::new());
    for name in names {
        let offset = body.len() as u32;
        body.extend_from_slice(b"PK\x03\x04");
        for n in [20, 0, 0, 0, 0x21] {
            le16(&mut body, n); // version, flags, method (stored), time, date
        }
        for n in [0, 0, 0] {
            le32(&mut body, n); // crc, sizes
        }
        le16(&mut body, name.len() as u16);
        le16(&mut body, 0);
        body.extend_from_slice(name.as_bytes());

        dir.extend_from_slice(b"PK\x01\x02");
        for n in [20, 20, 0, 0, 0, 0x21] {
            le16(&mut dir, n);
        }
        for n in [0, 0, 0] {
            le32(&mut dir, n);
        }
        le16(&mut dir, name.len() as u16);
        for _ in 0..4 {
            le16(&mut dir, 0); // extra, comment, disk, internal attributes
        }
        le32(&mut dir, 0);
        le32(&mut dir, offset);
        dir.extend_from_slice(name.as_bytes());
    }
    let mut zip = body;
    let dir_offset = zip.len() as u32;
    zip.extend_from_slice(&dir);
    zip.extend_from_slice(b"PK\x05\x06");
    le16(&mut zip, 0);
    le16(&mut zip, 0);
    le16(&mut zip, names.len() as u16);
    le16(&mut zip, names.len() as u16);
    le32(&mut zip, dir.len() as u32);
    le32(&mut zip, dir_offset);
    le16(&mut zip, 0);
    zip
}

#[test]
fn ipvanish_zip_names() {
    let names = [
        "ipvanish-DE-Frankfurt-fra-a01.ovpn",
        "readme.txt",
        "ipvanish-US-New-York-nyc-a05.ovpn",
    ];
    let zip = zip_with(&names);
    assert_eq!(ipvanish_names(&zip).unwrap(), names);

    // 20,001 entries in the end-of-central-directory record: refused before anything is parsed
    let eocd = zip.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let mut many = zip.clone();
    many[eocd + 10..eocd + 12].copy_from_slice(&20_001u16.to_le_bytes());
    let err = ipvanish_names(&many).unwrap_err().to_string();
    assert!(err.contains("too many entries"), "{err}");
    // exactly 20,000 is allowed by the check (this zip then fails because it has 3 members, not 20,000)
    many[eocd + 10..eocd + 12].copy_from_slice(&20_000u16.to_le_bytes());
    assert!(!ipvanish_names(&many).is_err_and(|e| e.to_string().contains("too many entries")));

    // no end-of-central-directory record
    assert!(ipvanish_names(b"").is_err());
    assert!(ipvanish_names(b"not a zip at all").is_err());
    assert!(ipvanish_names(&zip[..eocd]).is_err());
    // an end record with a truncated count field
    assert!(ipvanish_names(&zip[..eocd + 11]).is_err());
}

#[test]
fn ipvanish_rows_follow_the_python_pattern() {
    let rows = |n: &[&str]| ipvanish_rows(&n.iter().map(ToString::to_string).collect::<Vec<_>>());
    let r = |cc: &str, name: &str, host: &str| (cc.to_string(), name.to_string(), host.to_string());
    assert_eq!(
        rows(&[
            "ipvanish-DE-Frankfurt-fra-a01.ovpn",
            "ipvanish-ZZ-X-xyz-b2.ovpn",
            "ipvanish-GB-London-Docklands-lon-c11.ovpn"
        ]),
        [
            r("DE", "Germany", "fra-a01.ipvanish.com"),
            r("ZZ", "ZZ", "xyz-b2.ipvanish.com"),
            r("GB", "United Kingdom", "lon-c11.ipvanish.com")
        ]
    );
    assert_eq!(rows(&["ipvanish-CA-Toronto-yyz-b07.ovpn\n"]).len(), 1); // `$` matches before a final newline
    for bad in [
        "ipvanish-de-Berlin-ber-a01.ovpn",         // lower-case cc
        "ipvanish-DEU-Berlin-ber-a01.ovpn",        // three letters
        "ipvanish-DE-ber-a01.ovpn",                // no city part
        "ipvanish-DE-Berlin-ber-a.ovpn",           // no digits
        "ipvanish-DE-Berlin-ber-01.ovpn",          // no letter
        "ipvanish-DE-Berlin-BER-a01.ovpn",         // upper-case group
        "ipvanish-DE-Berlin-ber-a01.ovpn.bak",     // suffix
        "configs/ipvanish-DE-Berlin-ber-a01.ovpn", // anchored at the start
        "ipvanish-DE-Berl\nin-ber-a01.ovpn",       // `.` does not match a newline
        "ipvanish-DE-Berlin-ber-a01.ovpn\n\n",
    ] {
        assert!(rows(&[bad]).is_empty(), "{bad:?}");
    }
}
