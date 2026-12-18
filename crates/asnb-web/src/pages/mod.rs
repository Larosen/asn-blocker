//! The pages of the interface. Each module registers its own routes.

use axum::Router;

use crate::AppState;

mod log;
pub mod map;
mod networks;
mod overview;
pub(crate) mod settings;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .merge(overview::routes())
        .merge(networks::routes())
        .merge(log::routes())
        .merge(settings::routes())
}
