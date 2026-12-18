use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::HumanDuration;

/// Site certificate checks. Certificate files are watched and reloaded on change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Certificates {
    /// Log a warning when a certificate expires within this window. Default: `14d`.
    pub expiry_warning: HumanDuration,
}

impl Default for Certificates {
    fn default() -> Self {
        Self {
            expiry_warning: HumanDuration::from_secs(14 * 86_400),
        }
    }
}
