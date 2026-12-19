//! Spamhaus ASN-DROP: newline-delimited JSON, one `{"asn": …, "asname": …, "cc": …}` per line and a metadata line.

use serde_json::Value;

use crate::SourceError;

pub const URL: &str = "https://www.spamhaus.org/drop/asndrop.json";
/// More entries than this is not the ASN-DROP list.
pub const MAX_ENTRIES: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropEntry {
    pub asn: u32,
    pub name: String,
    pub cc: String,
}

/// The entries of the list as Python's `spamhaus_asndrop` reads them. A line is an entry if it is a JSON object whose
/// `asn` is an integer in `1..2^32` (not `"13335"`, `true` or `5.0`); every other line (the metadata line, blank or broken
/// lines) is skipped. `name` is `asname` and `cc` is `cc`, empty if missing or not text. Lines are split as Python's
/// `str.splitlines` does. No entries, or more than [`MAX_ENTRIES`], is an error.
pub fn parse(text: &str) -> Result<Vec<DropEntry>, SourceError> {
    let mut out = Vec::new();
    for line in splitlines(text) {
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(asn) = o.get("asn").and_then(Value::as_u64).and_then(|a| u32::try_from(a).ok()) else {
            continue;
        };
        if asn == 0 {
            continue;
        }
        let text = |key: &str| o.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
        out.push(DropEntry {
            asn,
            name: text("asname"),
            cc: text("cc"),
        });
    }
    if out.is_empty() || out.len() > MAX_ENTRIES {
        return Err(SourceError::Invalid(format!(
            "Spamhaus ASN-DROP: implausible list ({} entries)",
            out.len()
        )));
    }
    Ok(out)
}

/// Python's `str.splitlines()`: breaks at `\n`, `\r`, `\r\n`, `\v`, `\f`, `\x1c`-`\x1e`, `\x85`, ` ` and ` `.
fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        ) {
            continue;
        }
        lines.push(&text[start..i]);
        start = i + c.len_utf8();
        if c == '\r' && matches!(chars.peek(), Some((_, '\n'))) {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}
