//! UTC calendar days as text, like SQLite's `date(epoch, 'unixepoch')`. `attack_ips.day` holds these.

const SECONDS_PER_DAY: f64 = 86_400.0;

/// `YYYY-MM-DD` of the UTC day containing `epoch` (seconds since 1970-01-01).
pub fn utc_day(epoch: f64) -> String {
    civil(days_since_epoch(epoch))
}

/// The UTC day `n` days before the one containing `epoch`: `date(epoch, 'unixepoch', '-n days')`.
pub fn days_before(epoch: f64, n: u32) -> String {
    civil(days_since_epoch(epoch) - i64::from(n))
}

fn days_since_epoch(epoch: f64) -> i64 {
    // `as` saturates, and a NaN becomes 0: the epoch day
    (epoch / SECONDS_PER_DAY).floor() as i64
}

/// Days since 1970-01-01 to `YYYY-MM-DD` (the proleptic Gregorian calendar; Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> String {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}
