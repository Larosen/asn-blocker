//! bgp.tools: the routing table (`table.jsonl`, one JSON object per line) and the ASN names (`asns.csv`).
//!
//! The accept rules are those of Python's `routing._rows` and `sources.refresh_asn_names`, checked against
//! `tests/fixtures` (made by the Python code). Counting unique prefixes (D-11.23) is the store's job.

use std::collections::HashMap;

use asnb_net::{IpNet, is_global_net, parse_strict};
use serde_json::value::RawValue;

use crate::SourceError;

pub const TABLE_URL: &str = "https://bgp.tools/table.jsonl";
pub const NAMES_URL: &str = "https://bgp.tools/asns.csv";

/// A table with fewer unique prefixes than this is a truncated or broken download.
const MIN_V4: u64 = 500_000;
const MIN_V6: u64 = 100_000;
/// Prefixes seen by fewer of bgp.tools' peers are leaks or noise; a missing `Hits` counts as this many.
const MIN_PEERS: i128 = 5;
/// Shorter prefixes are not routes.
const MIN_PREFIXLEN_V4: u8 = 8;
const MIN_PREFIXLEN_V6: u8 = 16;
/// `asns.csv` with fewer rows is broken.
pub const NAMES_MIN_ROWS: usize = 10_000;

/// A JSON number token that Python's `json` reads as `int` (no fraction, no exponent), by value; huge ones only by sign.
enum PyInt {
    Small(i128),
    Huge { negative: bool },
}

fn py_int(raw: &str) -> Option<PyInt> {
    let (negative, digits) = match raw.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, raw),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(match digits.parse::<i128>() {
        Ok(v) => PyInt::Small(if negative { -v } else { v }),
        Err(_) => PyInt::Huge { negative },
    })
}

/// The accepted `(prefix, asn)` of one `table.jsonl` line, `None` for a line Python's `_rows` skips: not a JSON object,
/// no `CIDR` string that parses strictly (no stripping, no host bits), an `ASN` that is not an integer in `1..2^32`, a
/// prefix shorter than /8 (IPv4) or /16 (IPv6), a non-global network, or `Hits` an integer below 5 (`true` and `false`
/// count as the integers 1 and 0; a missing, null, string or float `Hits` passes).
pub fn table_line(line: &str) -> Option<(IpNet, u32)> {
    // raw values: Python's int-versus-float distinction and its "last duplicate key wins" are kept
    let fields: HashMap<String, Box<RawValue>> = serde_json::from_str(line).ok()?;
    let cidr: String = serde_json::from_str(fields.get("CIDR")?.get()).ok()?;
    let net = parse_strict(&cidr)?;
    let asn = match py_int(fields.get("ASN")?.get())? {
        PyInt::Small(v) => u32::try_from(v).ok().filter(|&v| v > 0)?,
        PyInt::Huge { .. } => return None,
    };
    let min_len = match net {
        IpNet::V4(_) => MIN_PREFIXLEN_V4,
        IpNet::V6(_) => MIN_PREFIXLEN_V6,
    };
    if net.prefix_len() < min_len || !is_global_net(&net) {
        return None;
    }
    if let Some(hits) = fields.get("Hits") {
        let raw = hits.get();
        let few = match raw {
            "true" => 1 < MIN_PEERS,
            "false" => 0 < MIN_PEERS,
            _ => match py_int(raw) {
                Some(PyInt::Small(v)) => v < MIN_PEERS,
                Some(PyInt::Huge { negative }) => negative,
                None => false,
            },
        };
        if few {
            return None;
        }
    }
    Some((net, asn))
}

/// Whether a load with this many unique IPv4 and IPv6 prefixes is complete. The error is the message of the failed run.
pub fn plausible(v4: u64, v6: u64) -> Result<(), String> {
    if v4 >= MIN_V4 && v6 >= MIN_V6 {
        return Ok(());
    }
    Err(format!(
        "implausible routing table ({} IPv4 and {} IPv6 prefixes)",
        thousands(v4),
        thousands(v6)
    ))
}

/// Python's `f"{n:,}"`.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// One row of `asns.csv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnRow {
    pub asn: u32,
    pub name: String,
    pub class: String,
    pub cc: String,
}

/// The rows of `asns.csv` (header `asn,name,class,cc`) as Python's `csv.DictReader` reads them: the first record names
/// the columns (the last of equal names wins), blank lines are skipped, a short row misses its last columns. An ASN
/// column of `13335`, `AS13335` or `as13335` (1 to 10 digits, below 2^32) makes a row; any other row is skipped.
/// Fewer than [`NAMES_MIN_ROWS`] rows is an error.
pub fn names_csv(text: &str) -> Result<Vec<AsnRow>, SourceError> {
    let records = csv_records(text).map_err(|e| SourceError::Invalid(format!("bgp.tools asns.csv: {e}")))?;
    let mut records = records.into_iter();
    let header = records.next().unwrap_or_default();
    let column = |name: &str| header.iter().rposition(|h| h == name);
    let (asn_col, name_col, class_col, cc_col) = (column("asn"), column("name"), column("class"), column("cc"));
    let mut rows = Vec::new();
    for rec in records.filter(|r| !r.is_empty()) {
        let field = |col: Option<usize>| col.and_then(|i| rec.get(i)).map(String::as_str);
        let Some(asn) = field(asn_col).and_then(asn_number) else {
            continue;
        };
        rows.push(AsnRow {
            asn,
            name: field(name_col).unwrap_or_default().to_string(),
            class: field(class_col).unwrap_or_default().to_string(),
            cc: field(cc_col).unwrap_or_default().to_string(),
        });
    }
    if rows.len() < NAMES_MIN_ROWS {
        return Err(SourceError::Invalid(format!(
            "bgp.tools asns.csv implausible ({} rows)",
            rows.len()
        )));
    }
    Ok(rows)
}

/// Python: `s.upper().removeprefix("AS")`, then `[0-9]{1,10}` and `< 2**32`.
fn asn_number(s: &str) -> Option<u32> {
    let upper = s.to_uppercase();
    let digits = upper.strip_prefix("AS").unwrap_or(&upper);
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    StartRecord,
    StartField,
    InField,
    InQuoted,
    QuoteInQuoted,
    EatNewline,
}

/// The records of Python's `csv.reader` with the default dialect: `,` separated, `"` quotes that count only at the
/// start of a field, `""` inside quotes, quotes that close early and then go on as plain text (non-strict), `\n`, `\r`
/// and `\r\n` end a record outside quotes, an empty line is an empty record, an unterminated quote runs to the end.
/// Python raises for a `\r` inside a field that is followed by other text; that is the one error here.
fn csv_records(text: &str) -> Result<Vec<Vec<String>>, &'static str> {
    use State::{EatNewline, InField, InQuoted, QuoteInQuoted, StartField, StartRecord};
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut state = StartRecord;
    // Python feeds one line at a time and ends each with a marker (None here)
    let mut input: Vec<Option<char>> = Vec::with_capacity(text.len() + 1);
    for c in text.chars() {
        input.push(Some(c));
        if c == '\n' {
            input.push(None);
        }
    }
    if !text.is_empty() && !text.ends_with('\n') {
        input.push(None);
    }
    for c in input {
        let eol = c.is_none();
        let newline = matches!(c, Some('\n' | '\r'));
        match state {
            StartRecord | StartField => match c {
                None => {
                    if state == StartField {
                        record.push(std::mem::take(&mut field));
                    }
                    state = StartRecord;
                }
                _ if newline => {
                    if state == StartField {
                        record.push(std::mem::take(&mut field));
                    }
                    state = EatNewline;
                }
                Some('"') => state = InQuoted,
                Some(',') => record.push(std::mem::take(&mut field)),
                Some(c) => {
                    field.push(c);
                    state = InField;
                }
            },
            InField | QuoteInQuoted if eol || newline || c == Some(',') => {
                record.push(std::mem::take(&mut field));
                state = if eol {
                    StartRecord
                } else if newline {
                    EatNewline
                } else {
                    StartField
                };
            }
            InField => field.extend(c),
            InQuoted => match c {
                None => {}
                Some('"') => state = QuoteInQuoted,
                Some(c) => field.push(c),
            },
            QuoteInQuoted => {
                if let Some(c) = c {
                    field.push(c); // `""` is a quote; anything else after a closing quote is text
                }
                state = if c == Some('"') { InQuoted } else { InField };
            }
            EatNewline => match c {
                None => state = StartRecord,
                _ if newline => {}
                _ => return Err("new-line character seen in unquoted field"),
            },
        }
        if eol && state == StartRecord {
            records.push(std::mem::take(&mut record));
        }
    }
    if state == InQuoted {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}
