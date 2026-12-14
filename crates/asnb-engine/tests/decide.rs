use asnb_crowdsec::{DecisionType, OwnDecision};
use asnb_engine::diff::{diff, lifetimes};
use asnb_engine::env::Env;
use asnb_engine::sanity::{Caps, Confirmed, check};
use asnb_store::runs::Ranges;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn dec(id: i64, value: &str, until: f64) -> OwnDecision {
    OwnDecision {
        id,
        value: value.to_owned(),
        kind: Some(DecisionType::Ban),
        until,
    }
}

#[test]
fn diff_and_lifetimes() {
    let current = [
        dec(1, "a", 9e12),
        dec(2, "a", 8e12),
        dec(3, "b", 9e12),
        dec(4, "c", 100.0),
    ];
    let d = diff(&s(&["a", "c", "n"]), &current, 1000.0);
    assert_eq!(d.add, s(&["c", "n"]));
    assert_eq!(d.delete, vec![3]);
    assert_eq!(d.refreshed, 1);
    assert_eq!(d.new.into_iter().collect::<Vec<_>>(), s(&["n"]));
    assert_eq!(d.removed.into_iter().collect::<Vec<_>>(), s(&["b"]));

    let day = 86_400.0;
    let env = Env::manual(0.0);
    env.push_random(&[0.0, 0.5, 1.0]);
    let l = lifetimes(&s(&["x", "y", "z"]), 7.0 * day, 2.0 * day, &env);
    assert_eq!(
        l,
        vec![
            (7 * 86_400, s(&["x"])),
            (6 * 86_400 + 43_200, s(&["y"])),
            (6 * 86_400, s(&["z"]))
        ]
    );
    env.push_random(&[0.0, 0.3, 0.9, 0.99, 0.5]);
    let five = s(&["1", "2", "3", "4", "5"]);
    assert_eq!(lifetimes(&five, 4.0 * day, 2.0 * day, &env), vec![(4 * 86_400, five)]);

    let many: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
    let env = Env::manual(0.0);
    let draws: Vec<f64> = (0..1000).map(|i| f64::from(i) / 1000.0).collect();
    env.push_random(&draws);
    let l = lifetimes(&many, 168.0 * 3600.0, 48.0 * 3600.0, &env);
    assert!(l.len() > 10);
    assert_eq!(l.iter().map(|(_, v)| v.len()).sum::<usize>(), 1000);
    assert!(l.windows(2).all(|w| w[0].0 > w[1].0));
    assert!(
        l.iter()
            .all(|(t, _)| *t > 144 * 3600 && *t <= 168 * 3600 && t.is_multiple_of(3600))
    );
}

fn r(ban: &[&str], captcha: &[&str]) -> Ranges {
    Ranges {
        ban: s(ban),
        captcha: s(captcha),
    }
}

fn caps() -> Caps {
    Caps {
        max_ranges: 150_000,
        max_v4: 536_870_912,
        max_v6_units: 68_719_476_736,
    }
}

#[test]
fn sanity_rules() {
    let c = caps();
    let none = r(&[], &[]);
    let a = r(&["11.0.0.0/16", "11.1.0.0/16"], &["11.2.0.0/16"]);

    // Healthy and first run.
    assert!(check(&a, &a, 50, &c, true, None).is_empty());
    assert!(check(&a, &none, 50, &c, true, None).is_empty());

    // Hard caps, also on the first run.
    let tight = Caps { max_ranges: 2, ..c };
    assert_eq!(
        check(&a, &none, 50, &tight, true, None),
        s(&["3 ranges would be pushed, more than the limit of 2"])
    );
    assert_eq!(
        check(&r(&["0.0.0.0/1"], &[]), &none, 50, &c, true, None),
        s(&["2,147,483,648 IPv4 addresses would be blocked (50.0% of IPv4), more than the limit of 536,870,912"])
    );
    let v6caps = Caps {
        max_v6_units: 1000,
        ..c
    };
    assert_eq!(
        check(&r(&["2000::/16"], &[]), &none, 50, &v6caps, true, None),
        s(&["4,294,967,296 IPv6 /48 networks would be blocked, more than the limit of 1,000"])
    );

    // Zero check: only when rules exist; the first run is checked too.
    assert_eq!(
        check(&none, &none, 50, &c, true, None),
        s(&["Rules exist, but 0 ranges computed"])
    );
    assert!(check(&none, &none, 50, &c, false, None).is_empty());

    // Relative checks.
    let big = r(&["11.0.0.0/8"], &["11.2.0.0/16"]);
    assert_eq!(
        check(&big, &a, 50, &c, true, None),
        s(&["Blocked IPv4 address space changes by 8467 % (196,608 -> 16,842,752), limit 50 %"])
    );
    let few = r(&["11.0.0.0/16"], &[]);
    assert_eq!(
        check(&few, &a, 50, &c, true, None),
        s(&[
            "Blocked IPv4 address space changes by 67 % (196,608 -> 65,536), limit 50 %",
            "Range count changes by 67 % (3 -> 1), limit 50 %",
        ])
    );
    // IPv6 change and IPv6 newly enabled.
    let v6a = r(&["2001:db8::/32", "2001:db9::/32"], &[]);
    let v6b = r(&["2001:db8::/32"], &[]);
    assert_eq!(
        check(&v6b, &v6a, 40, &c, true, None),
        s(&[
            "Blocked IPv6 address space changes by 50 % (131,072 -> 65,536), limit 40 %",
            "Range count changes by 50 % (2 -> 1), limit 40 %",
        ])
    );
    // D-11.4: IPv4 grows from 0 counts addresses.
    let grow = check(&r(&["11.0.0.0/7"], &[]), &v6a, 100_000_000, &c, true, None);
    assert_eq!(
        grow[0],
        "Blocked IPv4 address space grows from 0 to 33,554,432 addresses"
    );
    let grow6 = check(
        &r(&["2000::/16", "2001:db8::/32"], &[]),
        &a,
        100_000_000,
        &c,
        true,
        None,
    );
    assert!(grow6.contains(
        &"Blocked IPv6 address space grows from 0 to 4,295,032,832 /48 networks (IPv6 newly enabled)".to_owned()
    ));

    // D-11.3: confirmed runs.
    let conf = Confirmed {
        run_id: 7,
        ban: 2,
        captcha: 1,
        v4: Some(196_608),
        v6: None,
    };
    // Within tolerance: relative checks skipped (would otherwise fail on count and space)...
    assert!(check(&a, &big, 1, &c, true, Some(&conf)).is_empty());
    // ...but the hard caps and the zero check still apply.
    assert_eq!(
        check(&a, &big, 1, &tight, true, Some(&conf)),
        s(&["3 ranges would be pushed, more than the limit of 2"])
    );
    let conf0 = Confirmed {
        run_id: 7,
        ban: 0,
        captcha: 0,
        v4: None,
        v6: None,
    };
    assert_eq!(
        check(&none, &a, 50, &c, true, Some(&conf0)),
        s(&["Rules exist, but 0 ranges computed"])
    );
    // Count drift: message first, then the checks it trips (none -> accepted).
    let drift = Confirmed {
        run_id: 7,
        ban: 10,
        captcha: 1,
        v4: None,
        v6: None,
    };
    assert!(check(&a, &a, 50, &c, true, Some(&drift)).is_empty());
    assert_eq!(
        check(&a, &a, 50, &tight, true, Some(&drift)),
        s(&[
            "ban ranges changed from 10 to 2 since the run you confirmed",
            "3 ranges would be pushed, more than the limit of 2",
        ])
    );
    // Same counts, different address space: no longer accepted blindly.
    let space = Confirmed {
        run_id: 7,
        ban: 2,
        captcha: 1,
        v4: Some(65_536),
        v6: None,
    };
    assert_eq!(
        check(&a, &few, 10, &c, true, Some(&space)),
        s(&[
            "IPv4 address space changed from 65,536 to 196,608 since the run you confirmed",
            "Blocked IPv4 address space changes by 200 % (65,536 -> 196,608), limit 10 %",
            "Range count changes by 200 % (1 -> 3), limit 10 %",
        ])
    );
}
