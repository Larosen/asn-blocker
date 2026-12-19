//! The VPN providers: the registry, the parsers of their server lists and the country data.
//!
//! This is the pure part of Python's `Provider` classes (`app/sources.py`): [`parse`] is `fetch()` on a downloaded
//! body, [`normalise`] is the filtering and cleaning of `entries()`. Fetching and caching come later.

mod country;
mod parse;
mod registry;
mod resolve;

pub use country::{continent, country_code, country_name, counts as country_data_counts};
pub use parse::{Row, ipvanish_names, ipvanish_rows, parse, parse_gluetun};
pub use registry::{Format, PROVIDERS, Provider, provider};
pub use resolve::{Country, countries, ips};

use asnb_net::clean;

use crate::SourceError;

/// More entries than this is not a VPN server list (the largest real one, NordVPN, has about 14,500).
pub const MAX_ENTRIES: usize = 50_000;

/// One server of a provider's list, cleaned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnEntry {
    /// Two upper-case ASCII letters.
    pub cc: String,
    pub country: String,
    /// An IP address or a hostname.
    pub value: String,
}

/// Python's `Provider.entries` on the rows of `fetch()`: rows without a country code or value are dropped, the
/// country name is cleaned to 60 characters and the value to 255, and the code is upper-cased.
///
/// D-11.21: Python cut the code to two characters (`USA` became `US…`, a code that matches nothing); a code that is not
/// two ASCII letters (after trimming) is dropped here. No entries is an error, and so are more than [`MAX_ENTRIES`].
pub fn normalise(p: &Provider, rows: Vec<Row>) -> Result<Vec<VpnEntry>, SourceError> {
    let entries: Vec<VpnEntry> = rows
        .into_iter()
        .filter(|(cc, _, value)| !cc.is_empty() && !value.is_empty())
        .filter_map(|(cc, country, value)| {
            let cc = cc.trim();
            (cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic())).then(|| VpnEntry {
                cc: cc.to_ascii_uppercase(),
                country: clean(&country, 60),
                value: clean(&value, 255),
            })
        })
        .collect();
    if entries.is_empty() {
        return Err(SourceError::Invalid(format!("{}: empty server list", p.name)));
    }
    if entries.len() > MAX_ENTRIES {
        return Err(SourceError::Invalid(format!(
            "{}: implausible server list ({} entries)",
            p.name,
            entries.len()
        )));
    }
    Ok(entries)
}
