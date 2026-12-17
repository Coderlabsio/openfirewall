//! Reads the main file and its includes into a [`Config`](crate::Config).

mod expand;
mod include;
mod loader;
mod reader;

pub use expand::ExpandError;
pub use loader::{load, load_with_env};
