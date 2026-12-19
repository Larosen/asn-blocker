//! Step 7: the request paths an attacking IP asked for (`attack_ips.paths`, a JSON list like `scenarios`).

use rusqlite::Transaction;

use crate::StoreError;

pub(super) fn attack_paths(tx: &Transaction<'_>, _notes: &mut Vec<String>) -> Result<(), StoreError> {
    let has: bool = tx
        .prepare("PRAGMA table_info(attack_ips)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .any(|n| n == "paths");
    if !has {
        tx.execute_batch("ALTER TABLE attack_ips ADD COLUMN paths TEXT NOT NULL DEFAULT '[]'")?;
    }
    Ok(())
}
