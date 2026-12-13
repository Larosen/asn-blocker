//! Watched IPs: checked after every run, with a notification if one would be affected (`watch_ips`).

use std::collections::BTreeMap;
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

/// The watched addresses as parsed from their stored text (a legacy mapped address stays mapped). A row that does not
/// parse is skipped with a warning.
pub fn ips(c: &Connection) -> Result<Vec<IpAddr>, StoreError> {
    let mut stmt = c.prepare("SELECT ip FROM watch_ips ORDER BY ip")?;
    let texts = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for text in texts {
        let text = text?;
        match text.parse() {
            Ok(ip) => out.push(ip),
            Err(_) => tracing::warn!(ip = text, "watched address does not parse; ignored"),
        }
    }
    Ok(out)
}

pub fn count(c: &Connection) -> Result<u64, StoreError> {
    let n: i64 = c.query_row("SELECT count(*) FROM watch_ips", [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Watches the addresses (stored unmapped: `::ffff:1.2.3.4` is `1.2.3.4`). Watching one again only changes its note and
/// keeps its `last_status`. Returns how many rows were written.
pub fn add(tx: &Transaction<'_>, rows: &[(IpAddr, String)]) -> Result<usize, StoreError> {
    let mut stmt =
        tx.prepare("INSERT INTO watch_ips(ip, note) VALUES(?, ?) ON CONFLICT(ip) DO UPDATE SET note=excluded.note")?;
    let mut n = 0;
    for (ip, note) in rows {
        n += stmt.execute((unmap(*ip).to_string(), note))?;
    }
    Ok(n)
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

/// Records what the last applied run does to each address (`None`: nothing, stored as `clear`). The keys are the row
/// texts; a key without a row is ignored.
pub fn set_status(tx: &Transaction<'_>, status: &BTreeMap<String, Option<Block>>) -> Result<(), StoreError> {
    let mut stmt = tx.prepare("UPDATE watch_ips SET last_status=? WHERE ip=?")?;
    for (ip, s) in status {
        stmt.execute((s.map_or("clear", Block::as_str), ip))?;
    }
    Ok(())
}
