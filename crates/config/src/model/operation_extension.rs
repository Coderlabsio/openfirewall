use schemars::JsonSchema;
use serde::Deserialize;

use openfirewall_core::Mode;

use super::{RateLimit, RequestLimits};

/// `x-openfirewall` on an OpenAPI path item or operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperationExtension {
    /// Limits for this operation.
    #[serde(default)]
    pub limits: RequestLimits,
    /// A rate limit for this operation.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// `enforce` or `monitor` for this operation (e.g. a new route during rollout).
    #[serde(default)]
    pub mode: Option<Mode>,
    /// `full` reads and checks the whole body before anything reaches the upstream, for
    /// backends that act on a body as it arrives. Up to `limits.body_bytes`.
    #[serde(default)]
    pub buffer: Buffer,
}

/// When the body is forwarded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Buffer {
    /// While it is read (JSON and form bodies are still read whole to be validated).
    #[default]
    Stream,
    /// After it was read and checked whole.
    Full,
}
