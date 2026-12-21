//! The pages of the interface. Each module registers its own routes.

use axum::Router;

use crate::AppState;

pub(crate) mod allow;
mod attackers;
mod check;
mod hxutil;
mod log;
pub mod map;
mod networks;
mod overview;
mod own;
mod palette;
pub(crate) mod runs;
pub(crate) mod settings;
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
        .merge(log::routes())
        .merge(settings::routes())
        .merge(attackers::routes())
        .merge(runs::routes())
        .merge(check::routes())
        .merge(palette::routes())
}
