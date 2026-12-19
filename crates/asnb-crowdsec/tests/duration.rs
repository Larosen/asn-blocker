#![allow(clippy::unwrap_used)]
use asnb_crowdsec::{format_utc, go_duration, parse_rfc3339};

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9 * b.abs().max(1.0)
}

#[test]
fn go_duration_cases() {
    assert_eq!(go_duration("167h59m58.5s"), 604_798.5);
    assert_eq!(go_duration("-1s"), -1.0);
    assert_eq!(go_duration("1h30m"), 5400.0);
    assert_eq!(go_duration(""), 0.0);
    assert!(close(go_duration("5µs"), 5e-6));
    assert!(close(go_duration("5us"), 5e-6));
    assert!(close(go_duration("7ns"), 7e-9));
    assert!(close(go_duration("1m2ms"), 60.002));
    assert_eq!(go_duration("10h0m0s"), 36_000.0);
}

#[test]
fn go_duration_scans_like_the_python_regex() {
    // no unit: no match; garbage between matches is skipped
    assert_eq!(go_duration("12"), 0.0);
    assert_eq!(go_duration("abc 2s xx 3s"), 5.0);
    // more than 12 integer digits: the match starts one digit later
    assert_eq!(go_duration("1234567890123s"), 234_567_890_123.0);
    // more than 9 fraction digits: the fraction cannot match, the digits after the dot start a new match
    assert_eq!(go_duration("1.1234567891s"), 1_234_567_891.0);
    assert_eq!(go_duration("1.1234567891"), 0.0);
    // only the first 64 characters count
    let s = format!("{}1s", "x".repeat(63));
    assert_eq!(go_duration(&s), 0.0);
    let s = format!("{}1s", "x".repeat(62));
    assert_eq!(go_duration(&s), 1.0);
}

#[test]
fn time_helpers_round_trip() {
    assert_eq!(format_utc(0.0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc(1_781_258_400.0), "2026-06-12T10:00:00Z");
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0.0));
    assert_eq!(parse_rfc3339("2026-06-12T10:00:00Z"), Some(1_781_258_400.0));
    assert_eq!(parse_rfc3339("2026-06-12T12:00:00+02:00"), Some(1_781_258_400.0));
    assert_eq!(parse_rfc3339("2026-06-12T10:00:00.5Z"), Some(1_781_258_400.5));
    assert_eq!(parse_rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800.0));
    for bad in [
        "",
        "soon",
        "2026-13-01T00:00:00Z",
        "2026-06-12T10:00:00",
        "2026-06-12 10:00:00Z",
        "2026-06-12T10:00:00Zjunk",
    ] {
        assert_eq!(parse_rfc3339(bad), None, "{bad}");
    }
}
