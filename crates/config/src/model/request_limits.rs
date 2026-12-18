use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{ByteSize, HumanDuration};

/// Limits a site, rule or operation sets for its requests. Unset fields fall back to the
/// next level: rule > operation > path > site > `defaults.limits`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestLimits {
    /// Largest request body.
    #[serde(default)]
    pub body_bytes: Option<ByteSize>,
    /// Time from receiving the request head until the upstream's response headers,
    /// upload included.
    #[serde(default)]
    pub request_timeout: Option<HumanDuration>,
}

impl RequestLimits {
    /// Fills unset fields from `fallback`.
    #[must_use]
    pub fn or(self, fallback: Self) -> Self {
        Self {
            body_bytes: self.body_bytes.or(fallback.body_bytes),
            request_timeout: self.request_timeout.or(fallback.request_timeout),
        }
    }
}
