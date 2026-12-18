//! The audit log. Rows are written in the transaction of the change they record.

use rusqlite::{Connection, Transaction, params_from_iter, types::Value};

use crate::StoreError;

/// A stored audit row. `detail` is the raw stored text: old rows have other shapes than the current code writes.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRow {
    pub id: i64,
    pub ts: f64,
    pub user: String,
    pub action: String,
    pub detail: Option<String>,
}

/// Appends a row; `detail` is stored as compact JSON with UTF-8 kept. Returns the new id.
pub fn record(
    tx: &Transaction<'_>,
    ts: f64,
    user: &str,
    action: &str,
    detail: Option<&serde_json::Value>,
) -> Result<i64, StoreError> {
    let detail = detail.map(serde_json::to_string).transpose()?;
    tx.execute(
        "INSERT INTO audit_log(ts,user,action,detail) VALUES(?,?,?,?)",
        (ts, user, action, detail),
    )?;
    Ok(tx.last_insert_rowid())
}

/// The newest `limit` rows, newest first; with `before_id`, only rows with a smaller id (the next page).
pub fn list(c: &Connection, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditRow>, StoreError> {
    let mut args = Vec::new();
    let mut sql = "SELECT id, ts, user, action, detail FROM audit_log".to_owned();
    if let Some(id) = before_id {
        sql.push_str(" WHERE id < ?");
        args.push(Value::Integer(id));
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(limit)));
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        Ok(AuditRow {
            id: r.get(0)?,
            ts: r.get(1)?,
            user: r.get(2)?,
            action: r.get(3)?,
            detail: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Like [`list`], with optional filters: the exact action and the exact user.
pub fn search(
    c: &Connection,
    limit: u32,
    before_id: Option<i64>,
    action: Option<&str>,
    user: Option<&str>,
) -> Result<Vec<AuditRow>, StoreError> {
    let mut args = Vec::new();
    let mut terms = Vec::new();
    if let Some(id) = before_id {
        terms.push("id < ?");
        args.push(Value::Integer(id));
    }
    if let Some(a) = action {
        terms.push("action = ?");
        args.push(Value::Text(a.to_owned()));
    }
    if let Some(u) = user {
        terms.push("user = ?");
        args.push(Value::Text(u.to_owned()));
    }
    let mut sql = "SELECT id, ts, user, action, detail FROM audit_log".to_owned();
    if !terms.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&terms.join(" AND "));
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(limit)));
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        Ok(AuditRow {
            id: r.get(0)?,
            ts: r.get(1)?,
            user: r.get(2)?,
            action: r.get(3)?,
            detail: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The distinct users in the log, sorted, at most `limit`.
pub fn users(c: &Connection, limit: u32) -> Result<Vec<String>, StoreError> {
    let mut stmt = c.prepare("SELECT DISTINCT user FROM audit_log ORDER BY user LIMIT ?")?;
    let rows = stmt.query_map([i64::from(limit)], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}
