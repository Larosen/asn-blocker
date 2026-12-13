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
