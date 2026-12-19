//! The canonical dump of a database: every table with its SQL, columns and sorted rows, the explicit indexes, the
//! schema version and the backup files next to it. Same structure as `canonical()` in
//! `scripts/rewrite/make_store_fixtures.py` (removed in 0.8 with the Python code), so a migrated database can be compared with what Python made of it.

use std::fs;
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde_json::{Map, Value, json};

use crate::StoreError;

/// `{"user_version": n, "tables": {name: {"columns": [...], "rows": [[...], ...], "sql": sql}}, "indexes": {name: sql},
/// "backups": [file names ending in .bak]}`. Rows are sorted by all columns, `sqlite_sequence` is included, table and
/// index SQL (from `sqlite_master`) have runs of whitespace collapsed to one space. INTEGER becomes a JSON integer,
/// REAL a float, TEXT a string, NULL null. A BLOB or text that is not UTF-8 cannot be represented (the Python original
/// refused them too): [`StoreError::Invalid`].
pub fn canonical(conn: &Connection, data_dir: &Path) -> Result<Value, StoreError> {
    let names: Vec<(String, String)> = conn
        .prepare("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut tables = Map::new();
    for (name, sql) in names {
        let mut table = table(conn, &name)?;
        table["sql"] = Value::String(collapse_whitespace(&sql));
        tables.insert(name, table);
    }

    let mut indexes = Map::new();
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (name, sql) in rows {
        indexes.insert(name, Value::String(collapse_whitespace(&sql)));
    }

    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;

    let mut backups = Vec::new();
    for entry in fs::read_dir(data_dir).map_err(StoreError::io(data_dir))? {
        let name = entry
            .map_err(StoreError::io(data_dir))?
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

fn table(conn: &Connection, name: &str) -> Result<Value, StoreError> {
    let quoted = format!("\"{}\"", name.replace('"', "\"\""));
    let columns: Vec<String> = conn
        .prepare(&format!("PRAGMA table_info({quoted})"))?
        .query_map([], |r| r.get(1))?
        .collect::<Result<_, _>>()?;
    let order: Vec<String> = (1..=columns.len()).map(|i| i.to_string()).collect();
    let sql = format!("SELECT * FROM {quoted} ORDER BY {}", order.join(", "));

    let mut stmt = conn.prepare(&sql)?;
    let mut query = stmt.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = query.next()? {
        let mut out = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            out.push(match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(v) => Value::from(v),
                ValueRef::Real(v) => Value::from(v),
                ValueRef::Text(v) => Value::String(
                    String::from_utf8(v.to_vec())
                        .map_err(|_| StoreError::Invalid(format!("table {name}: text that is not UTF-8")))?,
                ),
                ValueRef::Blob(_) => return Err(StoreError::Invalid(format!("table {name}: blob value"))),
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
