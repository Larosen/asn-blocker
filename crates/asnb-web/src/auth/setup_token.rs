//! The setup token: 144 random bits, stored as a SHA-256 hash.

use asnb_store::settings::{self, keys};

use super::session::token_hash;
use crate::util::random_token;
use crate::{AppState, WebError};

/// A new setup token (24 characters). Its hash replaces the stored one; the token is returned once.
pub async fn new_setup_token(state: &AppState) -> Result<String, WebError> {
    let token = random_token(18)?;
    let hash = token_hash(&token);
    state
        .db()
        .write(move |tx| settings::put(tx, &keys::SETUP_TOKEN_HASH, &Some(hash)).map(|_| ()))
        .await?;
    Ok(token)
}

/// True when `given` matches the stored hash. Nothing stored never matches.
pub(crate) fn token_matches(stored: Option<&str>, given: &str) -> bool {
    stored.is_some_and(|s| super::password::constant_eq(token_hash(given).as_bytes(), s.as_bytes()))
}
