#![allow(clippy::unwrap_used, clippy::expect_used)]

use asnb_store::day::{days_before, utc_day};
use rusqlite::Connection;

#[test]
fn utc_day_matches_sqlite() {
    let c = Connection::open_in_memory().unwrap();
    let epochs = [
        0.0,
        951_782_400.0,
        1_765_540_000.5,
        4_102_444_799.0,
        86_399.999,
        86_400.0,
        -1.0,
        -86_400.0,
        -2_208_988_801.0,
        1_709_251_199.0,
        1_709_251_200.0,
    ];
    for e in epochs {
        let date = |modifier: &str| -> String {
            c.query_row(&format!("SELECT date(?, 'unixepoch'{modifier})"), [e], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(utc_day(e), date(""), "utc_day({e})");
        for n in [0_u32, 1, 7, 180, 366, 36_500] {
            assert_eq!(
                days_before(e, n),
                date(&format!(", '-{n} days'")),
                "days_before({e}, {n})"
            );
        }
    }
}

#[test]
fn known_days() {
    assert_eq!(utc_day(0.0), "1970-01-01");
    assert_eq!(utc_day(951_782_400.0), "2000-02-29");
    assert_eq!(days_before(951_782_400.0, 1), "2000-02-28");
    assert_eq!(days_before(1_765_540_000.5, 180), "2025-06-15");
}
