//! Country data: free-text names to ISO-2 (Python `_cc`), ISO-2 to English name and to continent.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(bound(deserialize = "'de: 'static"))]
struct Names {
    /// lower-case name -> ISO-2
    codes: HashMap<&'static str, &'static str>,
    /// ISO-2 -> English name
    names: HashMap<&'static str, &'static str>,
}

// The files are parsed once. They are plain ASCII/UTF-8 without escapes, so the strings are borrowed from the binary;
// a test pins the entry counts (276 names, 250 countries, 251 continents), so a broken file cannot pass unnoticed.
static NAMES: LazyLock<Names> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../data/country_names.json")).unwrap_or(Names {
        codes: HashMap::new(),
        names: HashMap::new(),
    })
});
static CONTINENTS: LazyLock<HashMap<&'static str, &'static str>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../data/continents.json")).unwrap_or_default());

/// English name of an ISO-2 code (upper case), as in Python's `COUNTRY_NAMES`.
pub fn country_name(cc: &str) -> Option<&'static str> {
    NAMES.names.get(cc).copied()
}

/// Continent (`EU`, `AS`, `NA`, `SA`, `AF`, `OC`, `AN`) of an ISO-2 code (upper case); empty if unknown.
pub fn continent(cc: &str) -> &'static str {
    CONTINENTS.get(cc).copied().unwrap_or("")
}

/// How many names and countries are known (for the tests that pin the data files).
pub fn counts() -> (usize, usize, usize) {
    (NAMES.codes.len(), NAMES.names.len(), CONTINENTS.len())
}

/// Python's `str.isspace` (and so `\s` and `str.split`): Unicode White_Space plus the separators `\x1c`-`\x1f`.
pub(crate) fn is_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

/// The text without the first `\s*\([^)]{0,40}\)` match and every later one (Python `re.sub(..., "", s)`).
fn strip_parentheses(chars: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        // A match starts at the first character of a whitespace run (the regex tries that position first) or at a "(".
        let mut j = i;
        while j < chars.len() && is_space(chars[j]) {
            j += 1;
        }
        if chars.get(j) == Some(&'(') {
            // up to 40 characters that are not ")", then ")"
            let close = chars[j + 1..].iter().take(41).position(|&c| c == ')');
            if let Some(n) = close {
                i = j + 1 + n + 1;
                continue;
            }
        }
        // No match here, and none from any later position of the same whitespace run (they would fail the same way).
        let end = if j > i { j } else { i + 1 };
        out.extend_from_slice(&chars[i..end]);
        i = end;
    }
    out
}

/// ISO-2 code for free-text country names such as `USA Austin`, `Korea (South)` or `Hong` + `Kong` (Python `_cc`).
///
/// For each name in turn: the first 80 characters, without parenthesised parts of at most 40 characters, lower-cased;
/// the first five words, longest word prefix first, looked up in the table of country names. The first hit wins; no
/// hit is the empty string. The work per name is bounded (80 characters), so hostile input is harmless.
pub fn country_code(names: &[&str]) -> String {
    for name in names {
        let chars: Vec<char> = name.chars().take(80).collect();
        let text: String = strip_parentheses(&chars).into_iter().collect();
        let lower = text.to_lowercase();
        let words: Vec<&str> = lower.split(is_space).filter(|w| !w.is_empty()).take(5).collect();
        for n in (1..=words.len()).rev() {
            if let Some(code) = NAMES.codes.get(words[..n].join(" ").as_str()) {
                return (*code).to_string();
            }
        }
    }
    String::new()
}
