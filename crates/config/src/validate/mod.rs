//! Rules the serde types cannot express. Every violation is collected, not just the first.

mod config_rules;
mod gate_rules;
mod header_text;
mod limit_rules;
mod names;
mod policy_rules;
mod response_rules;
mod upstream_rules;

pub use config_rules::validate;
