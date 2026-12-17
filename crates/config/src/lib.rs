//! OpenFirewall configuration: YAML model, loading with `${ENV:…}`/`${FILE:…}` expansion,
//! validation and JSON Schema.
//!
//! The only filesystem access is in [`load`].
#![warn(missing_docs)]

mod config;
mod error;
mod load;
pub mod model;
mod schema;
mod validate;
pub mod values;
mod violation;

pub use config::Config;
pub use error::{ConfigError, IncludeProblem};
pub use load::{ExpandError, load, load_with_env};
pub use schema::{global_file_schema, sites_file_schema};
pub use validate::validate;
pub use violation::Violation;
