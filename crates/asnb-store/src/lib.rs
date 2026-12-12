//! The SQLite database: opening, migrations and settings.

mod db;
pub mod dump;
mod error;
pub mod migrate;
pub mod settings;

pub use db::Db;
pub use error::StoreError;
pub use migrate::MigrationReport;
