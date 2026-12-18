use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::ByteSize;

/// What an `api` site checks besides the path and method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools, reason = "one switch per YAML key")]
pub struct ApiValidation {
    /// Validate path parameters against their schemas.
    pub path_params: bool,
    /// Validate query parameters against their schemas.
    pub query_params: bool,
    /// Validate declared header parameters.
    pub headers: bool,
    /// Validate declared cookie parameters.
    pub cookies: bool,
    /// Request body checks.
    pub request_body: BodyValidation,
}

impl Default for ApiValidation {
    fn default() -> Self {
        Self {
            path_params: true,
            query_params: true,
            headers: true,
            cookies: true,
            request_body: BodyValidation::default(),
        }
    }
}

/// Request body checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BodyValidation {
    /// Validate JSON, form and multipart bodies against their schemas. The media type and
    /// size are always checked.
    pub schema: bool,
    /// Largest JSON or form body that is buffered and validated.
    pub json_max_bytes: ByteSize,
    /// What to do with a JSON or form body over `json_max_bytes` (but within
    /// `limits.body_bytes`).
    pub oversize: Oversize,
}

impl Default for BodyValidation {
    fn default() -> Self {
        Self {
            schema: true,
            json_max_bytes: ByteSize::new(2 * 1024 * 1024),
            oversize: Oversize::Reject,
        }
    }
}

/// What to do with a JSON or form body too large to validate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Oversize {
    /// Deny it (`body_too_large`).
    #[default]
    Reject,
    /// Forward it without validating it.
    PassUnvalidated,
}

/// What to do with query parameters the operation does not declare.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownQueryParams {
    /// Deny the request (`param_unknown`).
    #[default]
    Reject,
    /// Forward them.
    Allow,
    /// Remove them before forwarding.
    Strip,
}

/// How declared security requirements are checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecurityCheck {
    /// Not checked.
    Off,
    /// The credential must be present (bearer token, API key, cookie); its value is the
    /// backend's business.
    #[default]
    Presence,
}
