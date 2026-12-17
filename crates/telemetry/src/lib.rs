//! Logging: subscriber setup and the per-request access log line.
//!
//! Access lines never contain bodies, query strings, cookies or credentials.
#![warn(missing_docs)]

mod access_log;
mod init;

pub use access_log::{ACCESS_TARGET, AccessLog};
pub use init::{LogOutput, TelemetryError, init};
