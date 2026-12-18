//! The pages of the interface. Each module registers its own routes.

use axum::Router;

use crate::AppState;

mod attackers;
mod hxutil;
pub mod map;
mod networks;
mod overview;
pub(crate) mod runs;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .merge(overview::routes())
        .merge(networks::routes())
        .merge(attackers::routes())
        .merge(runs::routes())
}
