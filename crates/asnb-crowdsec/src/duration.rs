//! Go durations as the LAPI prints them, and the two time formats this crate needs (no date-time dependency).

/// Seconds in a Go duration such as `167h59m58.5s` (negative once expired). Mirrors the Python regex
/// `(-?[0-9]{1,12}(?:\.[0-9]{1,9})?)(h|ms|m|s|us|µs|ns)` applied with `findall` to the first 64 characters.
pub fn go_duration(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().take(64).collect();
    let mut total = 0.0;
    let mut i = 0;
    while i < chars.len() {
        match match_at(&chars, i) {
            Some((value, end)) => {
                total += value;
                i = end;
            }
            None => i += 1,
        }
    }
    total
}

const UNITS: [(&str, f64); 7] = [
    ("h", 3600.0),
    ("ms", 1e-3),
    ("m", 60.0),
    ("s", 1.0),
    ("us", 1e-6),
    ("µs", 1e-6),
    ("ns", 1e-9),
];

fn digits_at(chars: &[char], from: usize) -> usize {
    chars.iter().skip(from).take_while(|c| c.is_ascii_digit()).count()
}

/// One match starting exactly at `start`: its value and the index after it.
fn match_at(chars: &[char], start: usize) -> Option<(f64, usize)> {
    let mut i = start;
    if chars.get(i) == Some(&'-') {
        i += 1;
    }
    // More than 12 digits cannot match from here: the regex would have to stop inside the run and a digit is no unit.
    let int = digits_at(chars, i);
    if !(1..=12).contains(&int) {
        return None;
    }
    i += int;
    if chars.get(i) == Some(&'.') {
        let frac = digits_at(chars, i + 1);
        if !(1..=9).contains(&frac) {
            return None;
        }
        i += 1 + frac;
    }
    let number: String = chars.get(start..i)?.iter().collect();
    let value: f64 = number.parse().ok()?;
    for (unit, factor) in UNITS {
        let n = unit.chars().count();
        if chars.get(i..i + n).is_some_and(|c| c.iter().copied().eq(unit.chars())) {
            return Some((value * factor, i + n));
        }
    }
    None
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `%Y-%m-%dT%H:%M:%SZ` in UTC for seconds since the epoch (fractions are dropped).
pub fn format_utc(epoch: f64) -> String {
    let secs = epoch.floor() as i64;
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t / 60 % 60, t % 60)
}

fn number(s: &str, from: usize, to: usize) -> Option<i64> {
    let part = s.get(from..to)?;
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// RFC 3339 (`2026-12-12T10:00:00Z`, with optional fraction and `+hh:mm` offset) as seconds since the epoch.
pub fn parse_rfc3339(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    if b.len() < 20 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || !matches!(b.get(10), Some(b'T' | b't')) {
        return None;
    }
    if b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
        return None;
    }
    let (y, mo, d) = (number(s, 0, 4)?, number(s, 5, 7)?, number(s, 8, 10)?);
    let (h, mi, sec) = (number(s, 11, 13)?, number(s, 14, 16)?, number(s, 17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut frac = 0.0;
    if b.get(i) == Some(&b'.') {
        let end = i + 1 + b.iter().skip(i + 1).take_while(|c| c.is_ascii_digit()).count();
        if end == i + 1 {
            return None;
        }
        frac = s.get(i..end)?.parse().ok()?;
        i = end;
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b.get(i + 3) == Some(&b':') => {
            let (oh, om) = (number(s, i + 1, i + 3)?, number(s, i + 4, i + 6)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let v = oh * 3600 + om * 60;
            if *sign == b'-' { -v } else { v }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    Some((days * 86_400 + h * 3600 + mi * 60 + sec - offset) as f64 + frac)
}
