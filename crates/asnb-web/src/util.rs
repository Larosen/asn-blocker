//! Small helpers shared by the modules.

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// The bytes of a hex string, or `None` when it is not even-length hex.
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16)?;
            let lo = char::from(p[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// `n` random bytes as unpadded base64url.
pub(crate) fn random_token(n: usize) -> Result<String, crate::WebError> {
    use base64::Engine as _;
    let mut buf = vec![0_u8; n];
    getrandom::fill(&mut buf).map_err(|e| crate::WebError::Internal(format!("no random numbers: {e}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// UTC date and time of `t` (seconds since the epoch) as `2026-12-14 09:30 UTC`.
pub(crate) fn utc_text(t: f64) -> String {
    let secs = t.floor() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// A span of `secs` seconds as `5 min`, `3 h` or `2 d` (the largest unit that is at least 1).
pub(crate) fn span_text(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 60.0 {
        "under a minute".to_owned()
    } else if s < 3600.0 {
        format!("{} min", (s / 60.0).floor())
    } else if s < 86_400.0 {
        format!("{} h", (s / 3600.0).floor())
    } else {
        format!("{} d", (s / 86_400.0).floor())
    }
}

/// An address count as `49.9 M`, `512 K` or the plain number.
pub(crate) fn si(n: u64) -> String {
    let f = n as f64;
    if n >= 1_000_000_000 {
        format!("{:.1} G", f / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.1} M", f / 1e6)
    } else if n >= 1000 {
        format!("{:.0} K", f / 1e3)
    } else {
        n.to_string()
    }
}

/// The value of an `HX-Trigger` header that fires the client event `toast`. Non-ASCII text is written as `\u`
/// escapes, because htmx reads the header as Latin-1.
pub(crate) fn toast_header(toast: &serde_json::Value) -> axum::http::HeaderValue {
    let json = serde_json::json!({ "toast": toast }).to_string();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c);
        } else {
            let mut buf = [0_u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    axum::http::HeaderValue::from_str(&out).unwrap_or_else(|_| axum::http::HeaderValue::from_static("{}"))
}
