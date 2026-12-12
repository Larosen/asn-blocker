//! The canonical dump of a database: every table with its columns and sorted rows, the explicit indexes, the schema
//! version and the backup files next to it. Same structure as `canonical()` in
//! `scripts/rewrite/make_store_fixtures.py`, so a migrated database can be compared with what Python made of it.

use std::fs;
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde_json::{Map, Value, json};

/// `{"user_version": n, "tables": {name: {"columns": [...], "rows": [[...], ...]}}, "indexes": {name: sql},
/// "backups": [file names ending in .bak]}`. Rows are sorted by all columns, `sqlite_sequence` is included, index SQL
/// has its whitespace collapsed. INTEGER becomes a JSON integer, REAL a float, TEXT a string, NULL null.
///
/// A database this cannot represent (a BLOB or non-UTF-8 text, as in the Python original) or a failing query gives
/// `{"error": "..."}`, which equals no real dump.
pub fn canonical(conn: &Connection, data_dir: &Path) -> Value {
    match dump(conn, data_dir) {
        Ok(v) => v,
        Err(e) => json!({ "error": e }),
    }
}

fn dump(conn: &Connection, data_dir: &Path) -> Result<Value, String> {
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(|e| e.to_string())?;
    let mut tables = Map::new();
    for name in names {
        tables.insert(name.clone(), table(conn, &name)?);
    }

    let mut indexes = Map::new();
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .map_err(|e| e.to_string())?;
    for (name, sql) in rows {
        indexes.insert(name, Value::String(collapse_whitespace(&sql)));
    }

    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;

    let mut backups = Vec::new();
    for entry in fs::read_dir(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))? {
        let name = entry
            .map_err(|e| e.to_string())?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.ends_with(".bak") {
            backups.push(name);
        }
    }
    backups.sort();

    Ok(json!({ "user_version": user_version, "tables": tables, "indexes": indexes, "backups": backups }))
}

fn table(conn: &Connection, name: &str) -> Result<Value, String> {
    let quoted = format!("\"{}\"", name.replace('"', "\"\""));
    let columns: Vec<String> = conn
        .prepare(&format!("PRAGMA table_info({quoted})"))
        .and_then(|mut s| s.query_map([], |r| r.get(1))?.collect())
        .map_err(|e| e.to_string())?;
    let order: Vec<String> = (1..=columns.len()).map(|i| i.to_string()).collect();
    let sql = format!("SELECT * FROM {quoted} ORDER BY {}", order.join(", "));

    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let mut query = stmt.query([]).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    while let Some(row) = query.next().map_err(|e| e.to_string())? {
        let mut out = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            out.push(match row.get_ref(i).map_err(|e| e.to_string())? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(v) => Value::from(v),
                ValueRef::Real(v) => Value::from(v),
                ValueRef::Text(v) => Value::String(
                    String::from_utf8(v.to_vec()).map_err(|_| format!("table {name}: text that is not UTF-8"))?,
                ),
                ValueRef::Blob(_) => return Err(format!("table {name}: blob value")),
            });
        }
        rows.push(Value::Array(out));
    }
    Ok(json!({ "columns": columns, "rows": rows }))
}

/// Python's `re.sub(r"\s+", " ", sql)`.
fn collapse_whitespace(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut in_space = false;
    for c in sql.chars() {
        if c.is_whitespace() {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out
}
