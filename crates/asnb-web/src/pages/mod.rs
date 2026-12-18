//! The pages of the interface. Each module registers its own routes.

use axum::Router;

use crate::AppState;

mod allow;
pub mod map;
mod networks;
mod overview;
mod own;
mod ui;
mod vpn;
mod watched;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .merge(overview::routes())
        .merge(networks::routes())
        .merge(allow::routes())
        .merge(vpn::routes())
        .merge(watched::routes())
}
