//! The Rust evaluator against the Python one: the golden files of `scripts/rewrite/make_engine_golden.py` (removed in 1.0 with the Python code; the files stay).
//!
//! Every file holds `inputs` and what `app.policy.evaluate` / `app.policy.explain` made of them. Ranges, exempt
//! networks and the log must be identical. Explain is compared per address and field. The intended differences are
//! listed in `ALLOWED` and in `tests/golden/MANIFEST.md`, each by case, address, field and reason; any other
//! difference fails with the first mismatch, and so does an allowance that is not needed any more.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use asnb_engine::evaluate::evaluate;
use asnb_engine::explain::{Decision, Explanation, explain};
use asnb_engine::inputs::Inputs;
use serde_json::{Value, json};

/// What Rust must show where it differs from Python.
#[derive(Debug)]
enum Want {
    /// No match wins (the decision comes from no policy, D-11.1).
    NoWins,
    /// This decision (`None`: nothing applies), exactly this many matches whose network the run drops, and none of
    /// the dropped ones wins.
    Rust(Option<&'static str>, usize),
}

/// (case, address, field, reason, expected Rust value). Address `*` is any. Fields: `wins` (only the `wins` flags of
/// the matches), `matches`, `decision`, `capped`, `implicit`.
const ALLOWED: &[(&str, &str, &str, &str, Want)] = &[
    (
        "policy_allow",
        "11.0.9.9",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "policy_agree",
        "11.0.9.9",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "selfprotect_asn_captcha",
        "88.198.50.23",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "selfprotect_asn_exempt",
        "88.198.50.23",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "selfprotect_ip_only",
        "88.198.50.23",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "selfprotect_other_rule_inside_cap",
        "88.198.50.23",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "selfprotect_ssh",
        "88.198.50.23",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_nonpublic_cidr",
        "10.1.2.3",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_nonpublic_cidr",
        "127.0.0.1",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_nonpublic_cidr",
        "192.168.1.5",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_nonpublic_cidr",
        "239.1.1.1",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_nonpublic_cidr",
        "fd00::1",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_ipv6",
        "2001:db8::1",
        "wins",
        "D-11.1: no wins on a block match when allow is implicit-only",
        Want::NoWins,
    ),
    (
        "edge_implausible",
        "4.0.0.1",
        "decision",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "4.0.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "5.0.0.1",
        "decision",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "5.0.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "50.0.0.1",
        "decision",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "50.0.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "60.0.0.1",
        "decision",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "60.0.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_implausible",
        "50.2.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(Some("allow"), 0),
    ),
    (
        "edge_implausible",
        "60.4.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(Some("allow"), 0),
    ),
    (
        "edge_implausible",
        "70.2.0.1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 0),
    ),
    (
        "edge_ipv6",
        "2000::1",
        "decision",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_ipv6",
        "2000::1",
        "matches",
        "D-11.2a: explain applies the run's plausibility check (decision, wins, via from the kept prefix)",
        Want::Rust(None, 1),
    ),
    (
        "edge_ipv6_off",
        "2a00:1::7",
        "matches",
        "D-11.2a: explain shows a match whose IPv6 network the run drops (IPv6 off); python hides it",
        Want::Rust(None, 2),
    ),
    (
        "edge_ipv6_off",
        "2a00:1::1",
        "matches",
        "D-11.2a: explain shows a match whose IPv6 network the run drops (IPv6 off); python hides it",
        Want::Rust(None, 2),
    ),
    (
        "engine",
        "2a00:1::5",
        "matches",
        "D-11.2a: explain shows a match whose IPv6 network the run drops (IPv6 off); python hides it",
        Want::Rust(None, 1),
    ),
    (
        "edge_spamhaus_capped",
        "11.5.130.1",
        "matches",
        "D-11.2b: explain follows Spamhaus over all prefixes of a listed ASN, not the address's origin ASN",
        Want::Rust(Some("captcha"), 0),
    ),
];

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn decision_text(x: &Explanation) -> Option<&'static str> {
    x.decision.map(|d| match d {
        Decision::Allow => "allow",
        Decision::Ban => "ban",
        Decision::Captcha => "captcha",
    })
}

/// What is wrong with Rust's explanation against the expectation of an allowed difference.
fn check(want: &Want, x: &Explanation) -> Option<String> {
    match want {
        Want::NoWins => x.matches.iter().any(|m| m.wins).then(|| "a match wins".to_owned()),
        Want::Rust(decision, dropped) => {
            let drops: Vec<_> = x.matches.iter().filter(|m| m.dropped.is_some()).collect();
            if decision_text(x) != *decision {
                Some(format!("decision {:?}, expected {decision:?}", decision_text(x)))
            } else if drops.len() != *dropped {
                Some(format!("{} dropped matches, expected {dropped}", drops.len()))
            } else if drops.iter().any(|m| m.wins) {
                Some("a dropped match wins".to_owned())
            } else {
                None
            }
        }
    }
}

fn explanation_json(x: &Explanation) -> Value {
    let decision = match x.decision {
        Some(Decision::Allow) => json!("allow"),
        Some(Decision::Ban) => json!("ban"),
        Some(Decision::Captcha) => json!("captcha"),
        None => Value::Null,
    };
    let matches: Vec<Value> = x
        .matches
        .iter()
        .map(|m| {
            json!([
                m.policy.source.as_str(),
                m.policy.value,
                m.policy.effect.as_str(),
                m.policy.locked,
                m.via,
                m.wins
            ])
        })
        .collect();
    json!({"decision": decision, "implicit": x.implicit, "capped": x.capped, "matches": matches})
}

fn without_wins(v: &Value) -> Value {
    let mut v = v.clone();
    for m in v.as_array_mut().unwrap() {
        m.as_array_mut().unwrap()[5] = Value::Null;
    }
    v
}

/// A readable first difference between two values.
fn first_diff(want: &Value, got: &Value) -> String {
    match (want, got) {
        (Value::Array(w), Value::Array(g)) => {
            for k in 0..w.len().max(g.len()) {
                if w.get(k) != g.get(k) {
                    return format!(
                        "first difference at [{k}] (python {} entries, rust {})\n  python: {}\n  rust:   {}",
                        w.len(),
                        g.len(),
                        w.get(k).map_or("<missing>".to_owned(), ToString::to_string),
                        g.get(k).map_or("<missing>".to_owned(), ToString::to_string)
                    );
                }
            }
            "equal".to_owned()
        }
        _ => format!("\n  python: {want}\n  rust:   {got}"),
    }
}

#[test]
fn golden_cases() {
    let mut used: BTreeSet<usize> = BTreeSet::new();
    let mut problems: Vec<String> = Vec::new();
    let mut files: Vec<PathBuf> = fs::read_dir(golden_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(files.len() >= 20, "golden files are missing: {files:?}");
    for path in files {
        let case = path.file_stem().unwrap().to_string_lossy().into_owned();
        let doc: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let inputs: Inputs = serde_json::from_value(doc["inputs"].clone()).unwrap();
        let mut log = Vec::new();
        let e = evaluate(&inputs, &mut |l| log.push(l)).unwrap_or_else(|err| panic!("{case}: evaluate failed: {err}"));

        let ranges = json!({
            "ban": e.ranges.ban.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "captcha": e.ranges.captcha.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        for t in ["ban", "captcha"] {
            assert!(
                doc["ranges"][t] == ranges[t],
                "{case}: ranges.{t}: {}",
                first_diff(&doc["ranges"][t], &ranges[t])
            );
        }
        let exempt = json!(e.exempt.iter().map(|(n, l)| json!([n, l])).collect::<Vec<_>>());
        assert!(
            doc["exempt"] == exempt,
            "{case}: exempt: {}",
            first_diff(&doc["exempt"], &exempt)
        );
        let log = json!(log);
        assert!(doc["log"] == log, "{case}: log: {}", first_diff(&doc["log"], &log));

        for (ip_text, want) in doc["explain"].as_object().unwrap() {
            let ip: IpAddr = ip_text.parse().unwrap();
            let x = explain(&inputs, &e, ip);
            if !x.problems.is_empty() {
                problems.push(format!("{case}: explain {ip_text}: problems {:?}", x.problems));
            }
            let got = explanation_json(&x);
            for field in ["decision", "implicit", "capped", "matches"] {
                if want[field] == got[field] {
                    continue;
                }
                let allowed = |f: &str| {
                    ALLOWED
                        .iter()
                        .position(|a| a.0 == case && (a.1 == ip_text || a.1 == "*") && a.2 == f)
                };
                if let Some(k) = allowed(field) {
                    used.insert(k);
                    if let Some(why) = check(&ALLOWED[k].4, &x) {
                        problems.push(format!("{case}: explain {ip_text}: {field}: {why}"));
                    }
                    continue;
                }
                if field == "matches"
                    && without_wins(&want[field]) == without_wins(&got[field])
                    && let Some(k) = allowed("wins")
                {
                    used.insert(k);
                    if let Some(why) = check(&ALLOWED[k].4, &x) {
                        problems.push(format!("{case}: explain {ip_text}: wins: {why}"));
                    }
                    continue;
                }
                problems.push(format!(
                    "{case}: explain {ip_text}: {field}: {}\n  (python decision {}, rust {})",
                    first_diff(&want[field], &got[field]),
                    want["decision"],
                    got["decision"]
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} unexpected explain difference(s); the first:\n{}\nall: {:#?}",
        problems.len(),
        problems[0],
        problems.iter().map(|p| p.replace("\n", " | ")).collect::<Vec<_>>()
    );
    let stale: Vec<_> = ALLOWED
        .iter()
        .enumerate()
        .filter(|(k, _)| !used.contains(k))
        .map(|(_, a)| a)
        .collect();
    assert!(
        stale.is_empty(),
        "allowed differences that no case hits any more: {stale:?}"
    );
}
