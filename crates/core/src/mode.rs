use schemars::JsonSchema;
use serde::Deserialize;

/// Whether a site's policy blocks requests or only reports what it would block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Undeclared requests are denied.
    #[default]
    Enforce,
    /// Every request is forwarded; undeclared ones are logged as `would_deny`.
    Monitor,
}

impl Mode {
    /// Stable lowercase name used in logs and configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Monitor => "monitor",
        }
    }
}
