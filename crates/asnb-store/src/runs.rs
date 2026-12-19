//! Runs (history, phase and progress, an append-only log, changes), the last applied state (ranges and the origin of
//! every exemption) and the plan snapshot.

use std::collections::BTreeMap;

use rusqlite::{Connection, Row, Transaction, params};

use crate::StoreError;
use crate::policies::Block;

/// Runs kept in the history.
pub const KEEP: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunKind {
    Plan,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Running,
    Ok,
    Failed,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Sources,
    Plan,
    Push,
    Verify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub id: i64,
    pub kind: RunKind,
    pub status: RunStatus,
    pub triggered_by: String,
    pub started_at: f64,
    pub finished_at: Option<f64>,
    pub summary: Option<serde_json::Value>,
    pub phase: Option<Phase>,
    pub progress: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunDetail {
    pub run: Run,
    pub log: Vec<String>,
    pub changes: Vec<(Op, Block, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranges {
    pub ban: Vec<String>,
    pub captcha: Vec<String>,
}

impl RunKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RunKind::Plan => "plan",
            RunKind::Apply => "apply",
        }
    }
    fn parse(s: &str) -> RunKind {
        match s {
            "apply" => RunKind::Apply,
            "plan" => RunKind::Plan,
            other => {
                tracing::warn!("Unknown run kind {other:?} in the database, read as plan");
                RunKind::Plan
            }
        }
    }
}

impl RunStatus {
    fn as_str(self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Ok => "ok",
            RunStatus::Failed => "failed",
            RunStatus::Blocked => "blocked",
        }
    }
    /// Unknown text reads as `Failed`.
    fn parse(s: &str) -> RunStatus {
        match s {
            "running" => RunStatus::Running,
            "ok" => RunStatus::Ok,
            "blocked" => RunStatus::Blocked,
            _ => RunStatus::Failed,
        }
    }
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Sources => "sources",
            Phase::Plan => "plan",
            Phase::Push => "push",
            Phase::Verify => "verify",
        }
    }
    fn parse(s: &str) -> Option<Phase> {
        match s {
            "sources" => Some(Phase::Sources),
            "plan" => Some(Phase::Plan),
            "push" => Some(Phase::Push),
            "verify" => Some(Phase::Verify),
            _ => None,
        }
    }
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::Add => "+",
            Op::Remove => "-",
        }
    }
    fn parse(s: &str) -> Option<Op> {
        match s {
            "+" => Some(Op::Add),
            "-" => Some(Op::Remove),
            _ => None,
        }
    }
}

fn parse_block(s: &str) -> Option<Block> {
    match s {
        "ban" => Some(Block::Ban),
        "captcha" => Some(Block::Captcha),
        _ => None,
    }
}

const RUN_COLUMNS: &str = "id, kind, status, triggered_by, started_at, finished_at, summary, phase, progress";

fn run_of(r: &Row<'_>) -> rusqlite::Result<Run> {
    let id: i64 = r.get(0)?;
    let summary: Option<String> = r.get(6)?;
    let summary = match summary.as_deref() {
        None | Some("") => None,
        Some(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Null) => None,
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(run = id, error = %e, "run summary does not parse; ignored");
                None
            }
        },
    };
    let phase: Option<String> = r.get(7)?;
    Ok(Run {
        id,
        kind: RunKind::parse(&r.get::<_, String>(1)?),
        status: RunStatus::parse(&r.get::<_, String>(2)?),
        triggered_by: r.get(3)?,
        started_at: r.get(4)?,
        finished_at: r.get(5)?,
        summary,
        phase: phase.as_deref().and_then(Phase::parse),
        progress: r.get(8)?,
    })
}

/// Starts a run in phase `sources` with progress 0. Returns its id.
pub fn create(tx: &Transaction<'_>, kind: RunKind, user: &str, now: f64) -> Result<i64, StoreError> {
    tx.execute(
        "INSERT INTO runs(kind, status, triggered_by, started_at, phase, progress) VALUES(?, 'running', ?, ?, 'sources', 0.0)",
        (kind.as_str(), user, now),
    )?;
    Ok(tx.last_insert_rowid())
}

/// Appends a line (already formatted by the caller). Returns its `seq`, counted from 0.
pub fn append_log(tx: &Transaction<'_>, run_id: i64, line: &str) -> Result<i64, StoreError> {
    let seq: i64 = tx.query_row(
        "SELECT coalesce(max(seq), -1) + 1 FROM run_log WHERE run_id=?",
        [run_id],
        |r| r.get(0),
    )?;
    tx.execute("INSERT INTO run_log VALUES(?,?,?)", (run_id, seq, line))?;
    Ok(seq)
}

/// `progress` is 0..1 within the phase, if known.
pub fn set_phase(tx: &Transaction<'_>, run_id: i64, phase: Phase, progress: Option<f64>) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE runs SET phase=?, progress=? WHERE id=?",
        (phase.as_str(), progress, run_id),
    )?;
    Ok(())
}

pub fn add_changes(tx: &Transaction<'_>, run_id: i64, rows: &[(Op, Block, String)]) -> Result<(), StoreError> {
    let mut ins = tx.prepare_cached("INSERT INTO run_changes VALUES(?,?,?,?)")?;
    for (op, block, value) in rows {
        ins.execute(params![run_id, op.as_str(), block.as_str(), value])?;
    }
    Ok(())
}

/// Ends the run and drops what is beyond the newest [`KEEP`] runs: the runs, their log, changes and plan snapshot.
pub fn finish(
    tx: &Transaction<'_>,
    run_id: i64,
    status: RunStatus,
    summary: &serde_json::Value,
    now: f64,
) -> Result<(), StoreError> {
    let changed = tx.execute(
        "UPDATE runs SET status=?, finished_at=?, summary=?, phase=NULL, progress=NULL WHERE id=?",
        (status.as_str(), now, serde_json::to_string(summary)?, run_id),
    )?;
    if changed == 0 {
        return Err(StoreError::Invalid(format!("run {run_id} does not exist")));
    }
    let keep = i64::try_from(KEEP).unwrap_or(i64::MAX);
    // the id of the oldest run that stays; none while there are at most KEEP runs
    let oldest: Option<i64> = tx
        .query_row(
            "SELECT id FROM runs ORDER BY id DESC LIMIT 1 OFFSET ?",
            [keep - 1],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })?;
    if let Some(oldest) = oldest {
        // the newest apply run stays however many plan runs follow it: the scheduler's next run is anchored on it
        let anchor: i64 = tx.query_row("SELECT COALESCE(MAX(id), 0) FROM runs WHERE kind='apply'", [], |r| {
            r.get(0)
        })?;
        for table in ["run_changes", "run_log", "plan_snapshot", "runs"] {
            let column = if table == "runs" { "id" } else { "run_id" };
            tx.execute(
                &format!("DELETE FROM {table} WHERE {column} < ? AND {column} != ?"),
                [oldest, anchor],
            )?;
        }
    }
    Ok(())
}

/// After a restart: runs still marked as running did not finish. Each gets `line` as its last log line and ends as
/// failed. Returns their ids.
pub fn mark_interrupted(tx: &Transaction<'_>, now: f64, line: &str) -> Result<Vec<i64>, StoreError> {
    let ids: Vec<i64> = tx
        .prepare("SELECT id FROM runs WHERE status='running' ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in &ids {
        append_log(tx, *id, line)?;
    }
    tx.execute(
        "UPDATE runs SET status='failed', finished_at=?, phase=NULL, progress=NULL WHERE status='running'",
        [now],
    )?;
    Ok(ids)
}

/// The newest `limit` runs, newest first.
pub fn list(c: &Connection, limit: usize) -> Result<Vec<Run>, StoreError> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = c.prepare(&format!("SELECT {RUN_COLUMNS} FROM runs ORDER BY id DESC LIMIT ?"))?;
    let rows = stmt.query_map([limit], run_of)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The run with its log and (at most 500) changes in the order they were added. Changes that cannot be read (an
/// operation or type this release does not know) are skipped.
pub fn get(c: &Connection, id: i64) -> Result<Option<RunDetail>, StoreError> {
    let mut stmt = c.prepare(&format!("SELECT {RUN_COLUMNS} FROM runs WHERE id=?"))?;
    let Some(run) = stmt.query_map([id], run_of)?.next().transpose()? else {
        return Ok(None);
    };
    let log = c
        .prepare("SELECT line FROM run_log WHERE run_id=? ORDER BY seq")?
        .query_map([id], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let raw: Vec<(String, String, String)> = c
        .prepare("SELECT op, type, value FROM run_changes WHERE run_id=? ORDER BY rowid LIMIT 500")?
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    let changes = raw
        .into_iter()
        .filter_map(|(op, typ, value)| Some((Op::parse(&op)?, parse_block(&typ)?, value)))
        .collect();
    Ok(Some(RunDetail { run, log, changes }))
}

/// The latest apply run; `finished_only` skips one still in progress.
pub fn last_apply(c: &Connection, finished_only: bool) -> Result<Option<Run>, StoreError> {
    let mut stmt = c.prepare(&format!(
        "SELECT {RUN_COLUMNS} FROM runs WHERE kind='apply' AND (?1 = 0 OR status != 'running') ORDER BY id DESC LIMIT 1"
    ))?;
    Ok(stmt.query_map([i64::from(finished_only)], run_of)?.next().transpose()?)
}

// --- Applied state -----------------------------------------------------------------------------------------

fn ranges_of(c: &Connection, table: &str, key: &str, key_value: Option<i64>) -> Result<Ranges, StoreError> {
    let sql = match key_value {
        Some(_) => format!("SELECT type, value FROM {table} WHERE {key}=?1 ORDER BY type, value"),
        None => format!("SELECT type, value FROM {table} ORDER BY type, value"),
    };
    let mut stmt = c.prepare(&sql)?;
    let map = |r: &Row<'_>| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
    let rows = match key_value {
        Some(k) => stmt.query_map([k], map)?.collect::<Result<Vec<_>, _>>()?,
        None => stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?,
    };
    let mut out = Ranges::default();
    for (typ, value) in rows {
        match parse_block(&typ) {
            Some(Block::Ban) => out.ban.push(value),
            Some(Block::Captcha) => out.captcha.push(value),
            None => tracing::warn!(table, kind = typ.as_str(), "stored range type is unknown; ignored"),
        }
    }
    Ok(out)
}

/// The ranges as last pushed, each list sorted.
pub fn applied(c: &Connection) -> Result<Ranges, StoreError> {
    ranges_of(c, "applied", "", None)
}

/// How many ranges were applied as (ban, captcha).
pub fn applied_counts(c: &Connection) -> Result<(u64, u64), StoreError> {
    let n = |typ: &str| -> Result<u64, StoreError> {
        let n: i64 = c.query_row("SELECT count(*) FROM applied WHERE type=?", [typ], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    };
    Ok((n("ban")?, n("captcha")?))
}

/// `(cidr, label)`: what was exempted in the last applied run, and why.
pub fn exempt_index(c: &Connection) -> Result<Vec<(String, String)>, StoreError> {
    let mut stmt = c.prepare("SELECT cidr, label FROM exempt_index ORDER BY rowid")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn insert_ranges(tx: &Transaction<'_>, sql: &str, run_id: Option<i64>, r: &Ranges) -> Result<(), StoreError> {
    let mut ins = tx.prepare_cached(sql)?;
    for (block, list) in [(Block::Ban, &r.ban), (Block::Captcha, &r.captcha)] {
        for value in list {
            match run_id {
                Some(id) => ins.execute(params![id, block.as_str(), value])?,
                None => ins.execute(params![block.as_str(), value])?,
            };
        }
    }
    Ok(())
}

/// After a successful push, in the caller's transaction: replaces the applied ranges and the exemption index, records
/// what the run does to each watched address and stores `rev` as the applied rev.
pub fn commit_apply(
    tx: &Transaction<'_>,
    desired: &Ranges,
    exempt: &[(String, String)],
    watch: &BTreeMap<String, Option<Block>>,
    rev: i64,
) -> Result<(), StoreError> {
    tx.execute("DELETE FROM applied", [])?;
    // INSERT OR IGNORE: a range twice in a list is one row
    insert_ranges(tx, "INSERT OR IGNORE INTO applied VALUES(?,?)", None, desired)?;
    tx.execute("DELETE FROM exempt_index", [])?;
    let mut ins = tx.prepare_cached("INSERT INTO exempt_index VALUES(?,?)")?;
    for (cidr, label) in exempt {
        ins.execute((cidr, label))?;
    }
    drop(ins);
    crate::watch::set_status(tx, watch)?;
    crate::settings::put(tx, &crate::settings::keys::APPLIED_REV, &rev)?;
    Ok(())
}

/// Keeps the plan snapshot of this run only: every other row goes (spec §7.2, U-6.9). The run is recorded in the
/// `plan_run` setting, so an empty plan can be told from no plan.
pub fn save_plan(tx: &Transaction<'_>, run_id: i64, plan: &Ranges) -> Result<(), StoreError> {
    tx.execute("DELETE FROM plan_snapshot", [])?;
    insert_ranges(
        tx,
        "INSERT OR IGNORE INTO plan_snapshot VALUES(?,?,?)",
        Some(run_id),
        plan,
    )?;
    crate::settings::put(tx, &crate::settings::keys::PLAN_RUN, &Some(run_id))?;
    Ok(())
}

/// The snapshot of `run_id` (possibly empty), or `None` when it is not the stored one: a later run replaced it, or
/// retention removed the run.
pub fn load_plan(c: &Connection, run_id: i64) -> Result<Option<Ranges>, StoreError> {
    if crate::settings::get(c, &crate::settings::keys::PLAN_RUN)? != Some(run_id) {
        return Ok(None);
    }
    let exists: i64 = c.query_row("SELECT count(*) FROM runs WHERE id=?", [run_id], |r| r.get(0))?;
    if exists == 0 {
        return Ok(None);
    }
    Ok(Some(ranges_of(c, "plan_snapshot", "run_id", Some(run_id))?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::RunKind;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_unknown_run_kind_is_logged() {
        let out = Capture::default();
        let writer = out.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(RunKind::parse("apply"), RunKind::Apply);
            assert_eq!(RunKind::parse("plan"), RunKind::Plan);
            assert!(out.0.lock().unwrap().is_empty());
            assert_eq!(RunKind::parse("sync"), RunKind::Plan);
        });
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("Unknown run kind \"sync\""), "{text}");
    }
}
