//! Sign-in sessions: the hash of the cookie token, the user and the time it expires.

use rusqlite::{Connection, OptionalExtension, Transaction};

use crate::StoreError;

/// Starts a session that ends `ttl` seconds after `now`. Expired sessions are deleted first.
pub fn create(tx: &Transaction<'_>, token_hash: &str, user: &str, now: f64, ttl: f64) -> Result<(), StoreError> {
    tx.execute("DELETE FROM sessions WHERE expires < ?", [now])?;
    tx.execute(
        "INSERT INTO sessions(token_hash, user, expires) VALUES(?, ?, ?)",
        (token_hash, user, now + ttl),
    )?;
    Ok(())
}

/// The user of an unexpired session.
pub fn user_for(c: &Connection, token_hash: &str, now: f64) -> Result<Option<String>, StoreError> {
    Ok(c.query_row(
        "SELECT user FROM sessions WHERE token_hash=? AND expires>?",
        (token_hash, now),
        |r| r.get(0),
    )
    .optional()?)
}

/// Ends one session; returns how many rows went (0 or 1).
pub fn delete(tx: &Transaction<'_>, token_hash: &str) -> Result<usize, StoreError> {
    Ok(tx.execute("DELETE FROM sessions WHERE token_hash=?", [token_hash])?)
}

/// Ends every session.
pub fn delete_all(tx: &Transaction<'_>) -> Result<usize, StoreError> {
    Ok(tx.execute("DELETE FROM sessions", [])?)
}
