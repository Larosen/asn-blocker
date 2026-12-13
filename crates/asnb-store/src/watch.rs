//! Watched IPs: checked after every run, with a notification if one would be affected (`watch_ips`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use asnb_net::unmap;
use rusqlite::{Connection, Transaction};

use crate::StoreError;
use crate::policies::Block;

/// What the last applied run did to a watched address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchStatus {
    Ban,
    Captcha,
    Clear,
}

impl WatchStatus {
    /// `frei` (what releases before 0.5 stored) and any other text read as `Clear`.
    fn parse(s: &str) -> WatchStatus {
        match s {
            "ban" => WatchStatus::Ban,
            "captcha" => WatchStatus::Captcha,
            _ => WatchStatus::Clear,
        }
    }
}

/// A watched address as stored. `ip` is the text of the row (legacy rows can be `::ffff:1.2.3.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    pub ip: String,
    pub note: String,
    /// `None` until a run has set it.
    pub last_status: Option<WatchStatus>,
}

/// Every watched address, ordered by its text.
pub fn list(c: &Connection) -> Result<Vec<Watched>, StoreError> {
    let mut stmt = c.prepare("SELECT ip, note, last_status FROM watch_ips ORDER BY ip")?;
    let rows = stmt.query_map([], |r| {
        let status: Option<String> = r.get(2)?;
        Ok(Watched {
            ip: r.get(0)?,
            note: r.get(1)?,
            last_status: status.as_deref().map(WatchStatus::parse),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The watched addresses, unmapped and each once, in the order of [`list`] (a legacy `::ffff:1.2.3.4` row and a
/// `1.2.3.4` row are one address). A row that does not parse is skipped with a warning.
pub fn ips(c: &Connection) -> Result<Vec<IpAddr>, StoreError> {
    let mut stmt = c.prepare("SELECT ip FROM watch_ips ORDER BY ip")?;
    let texts = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out: Vec<IpAddr> = Vec::new();
    for text in texts {
        let text = text?;
        match text.parse::<IpAddr>() {
            Ok(ip) if out.contains(&unmap(ip)) => {}
            Ok(ip) => out.push(unmap(ip)),
            Err(_) => tracing::warn!(ip = text, "watched address does not parse; ignored"),
        }
    }
    Ok(out)
}

pub fn count(c: &Connection) -> Result<u64, StoreError> {
    let n: i64 = c.query_row("SELECT count(*) FROM watch_ips", [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Row texts that parse to `ip` once unmapped, in insertion order.
fn rows_of(tx: &Transaction<'_>, ip: IpAddr) -> Result<Vec<(String, Option<String>)>, StoreError> {
    let all: Vec<(String, Option<String>)> = tx
        .prepare("SELECT ip, last_status FROM watch_ips ORDER BY rowid")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(all
        .into_iter()
        .filter(|(t, _)| t.parse::<IpAddr>().is_ok_and(|p| unmap(p) == ip))
        .collect())
}

/// Watches the addresses. A watched address is one row, stored unmapped (`::ffff:1.2.3.4` is `1.2.3.4`); watching it
/// again only changes its note and keeps its `last_status`. Legacy rows of the same address are merged into that row
/// (the first stored status wins). Returns how many addresses were added or updated.
pub fn add(tx: &Transaction<'_>, rows: &[(IpAddr, String)]) -> Result<usize, StoreError> {
    let mut written = BTreeSet::new();
    for (ip, note) in rows {
        let ip = unmap(*ip);
        written.insert(ip);
        let old = rows_of(tx, ip)?;
        let status = old.iter().find_map(|(_, s)| s.clone());
        for (text, _) in &old {
            tx.execute("DELETE FROM watch_ips WHERE ip=?", [text])?;
        }
        tx.execute(
            "INSERT INTO watch_ips(ip, note, last_status) VALUES(?, ?, ?)",
            (ip.to_string(), note, status),
        )?;
    }
    Ok(written.len())
}

/// Stops watching `ip`, whichever way its row spells it (`1.2.3.4`, legacy `::ffff:1.2.3.4`). Returns how many rows
/// went.
pub fn delete(tx: &Transaction<'_>, ip: IpAddr) -> Result<usize, StoreError> {
    let want = unmap(ip);
    let texts: Vec<String> = tx
        .prepare("SELECT ip FROM watch_ips")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let mut n = 0;
    for text in texts
        .iter()
        .filter(|t| t.parse::<IpAddr>().is_ok_and(|p| unmap(p) == want))
    {
        n += tx.execute("DELETE FROM watch_ips WHERE ip=?", [text])?;
    }
    Ok(n)
}

/// Records what the last applied run does to each address (`None`: nothing, stored as `clear`). A key is an address in
/// any spelling; it updates every row of that address. A key that does not parse is skipped with a warning.
pub fn set_status(tx: &Transaction<'_>, status: &BTreeMap<String, Option<Block>>) -> Result<(), StoreError> {
    for (key, s) in status {
        let Ok(ip) = key.parse::<IpAddr>() else {
            tracing::warn!(ip = key.as_str(), "watched address does not parse; status ignored");
            continue;
        };
        for (text, _) in rows_of(tx, unmap(ip))? {
            tx.execute(
                "UPDATE watch_ips SET last_status=? WHERE ip=?",
                (s.map_or("clear", Block::as_str), text),
            )?;
        }
    }
    Ok(())
}
