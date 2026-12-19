//! Maintained lists of networks as policies of source `list`; today Spamhaus ASN-DROP.

use rusqlite::{Connection, Transaction};

use super::{
    Block, Effect, Filter, NewPolicy, Order, Origin, Source, block_of, delete as delete_policies,
    list as list_policies, upsert as upsert_policies,
};
use crate::StoreError;

pub const SPAMHAUS: &str = "spamhaus-asndrop";

fn filter<'a>() -> Filter<'a> {
    Filter {
        source: Some(Source::List),
        value: Some(SPAMHAUS),
        ..Filter::default()
    }
}

/// How Spamhaus ASN-DROP is used; `None` when it is not.
pub fn spamhaus(c: &Connection) -> Result<Option<Block>, StoreError> {
    list_policies(c, &filter(), Order::Id)?
        .first()
        .map(block_of)
        .transpose()
}

/// Turns the list on (as ban or captcha) or off. Returns whether anything changed.
pub fn set_spamhaus(tx: &Transaction<'_>, effect: Option<Block>, now: f64) -> Result<bool, StoreError> {
    match effect {
        Some(b) => {
            let row = NewPolicy {
                source: Source::List,
                value: SPAMHAUS.to_owned(),
                effect: Effect::from(b),
                locked: false,
                name: "Spamhaus ASN-DROP".to_owned(),
                note: String::new(),
                origin: Origin::Manual,
                expires_at: None,
            };
            Ok(upsert_policies(tx, &[row], now)?.changed() > 0)
        }
        None => Ok(delete_policies(tx, &filter())? > 0),
    }
}
