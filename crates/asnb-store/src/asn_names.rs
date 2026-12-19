//! The local list of AS names (bgp.tools `asns.csv`), used to label ASNs and to search them.

use std::collections::BTreeMap;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params_from_iter};

use crate::StoreError;

/// One AS. `class` is the bgp.tools type, `cc` the country code; both are empty when unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnName {
    pub asn: u32,
    pub name: String,
    pub class: String,
    pub cc: String,
}

const COLUMNS: &str = "asn, name, COALESCE(class,''), COALESCE(cc,'')";

fn read(r: &Row<'_>) -> rusqlite::Result<AsnName> {
    Ok(AsnName {
        asn: r.get(0)?,
        name: r.get(1)?,
        class: r.get(2)?,
        cc: r.get(3)?,
    })
}

/// Replaces the whole list.
pub fn replace_all(tx: &Transaction<'_>, rows: &[AsnName]) -> Result<(), StoreError> {
    tx.execute("DELETE FROM asn_names", [])?;
    let mut stmt = tx.prepare("INSERT OR REPLACE INTO asn_names(asn, name, class, cc) VALUES(?, ?, ?, ?)")?;
    for r in rows {
        stmt.execute((r.asn, &r.name, &r.class, &r.cc))?;
    }
    Ok(())
}

pub fn info(c: &Connection, asn: u32) -> Result<Option<AsnName>, StoreError> {
    Ok(
        c.query_row(&format!("SELECT {COLUMNS} FROM asn_names WHERE asn=?"), [asn], read)
            .optional()?,
    )
}

/// The known ones among `asns`.
pub fn infos(c: &Connection, asns: &[u32]) -> Result<BTreeMap<u32, AsnName>, StoreError> {
    let mut out = BTreeMap::new();
    for chunk in asns.chunks(500) {
        let marks = vec!["?"; chunk.len()].join(",");
        let mut stmt = c.prepare(&format!("SELECT {COLUMNS} FROM asn_names WHERE asn IN ({marks})"))?;
        for row in stmt.query_map(params_from_iter(chunk), read)? {
            let row = row?;
            out.insert(row.asn, row);
        }
    }
    Ok(out)
}

pub fn count(c: &Connection) -> Result<u64, StoreError> {
    let n: i64 = c.query_row("SELECT count(*) FROM asn_names", [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Searches the local list. Digits, with an optional `AS`, find numbers that start with them, the exact number first.
/// Any other text finds names that contain it (case-insensitive for ASCII), names that start with it first. `%` and
/// `_` in the text are ordinary characters. An empty list finds nothing; the caller decides whether to ask elsewhere.
pub fn search(c: &Connection, query: &str, limit: u32) -> Result<Vec<AsnName>, StoreError> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let upper = q.to_uppercase();
    let digits = upper.strip_prefix("AS").unwrap_or(&upper);
    let number = (digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse::<u32>().ok())
        .flatten();
    let (sql, args) = if let Some(n) = number {
        (
            format!(
                "SELECT {COLUMNS} FROM asn_names WHERE asn=?1 OR CAST(asn AS TEXT) LIKE ?2 \
                 ORDER BY asn=?1 DESC, asn LIMIT ?3"
            ),
            vec![
                Value::Integer(i64::from(n)),
                Value::Text(format!("{digits}%")),
                Value::Integer(i64::from(limit)),
            ],
        )
    } else {
        let escaped = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
        (
            format!(
                "SELECT {COLUMNS} FROM asn_names WHERE name LIKE ?1 ESCAPE '\\' \
                 ORDER BY name LIKE ?2 ESCAPE '\\' DESC, length(name), asn LIMIT ?3"
            ),
            vec![
                Value::Text(format!("%{escaped}%")),
                Value::Text(format!("{escaped}%")),
                Value::Integer(i64::from(limit)),
            ],
        )
    };
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), read)?;
    Ok(rows.collect::<Result<_, _>>()?)
}
