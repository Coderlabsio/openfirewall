use schemars::JsonSchema;
use serde::Deserialize;

use super::{RateLimit, RequestLimits};
use crate::values::{MethodName, UrlPath};

/// A site rule. With `action`, an explicit allow or deny checked before the site's type
/// profile, first match wins. With `limits` or `rate_limit`, settings for every request it
/// matches, whatever decides it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique name within the site, used in logs.
    pub name: String,
    /// Which requests the rule applies to.
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    /// Allow or deny. Rules without an action only set limits.
    #[serde(default)]
    pub action: Option<RuleAction>,
    /// Limits for matching requests; they win over the operation's and the site's.
    #[serde(default)]
    pub limits: Option<RequestLimits>,
    /// A rate limit for matching requests.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
}

/// Request conditions; all given conditions must hold. Rules with an action need exactly
/// one of `path` and `path_prefix`; other rules may match by `operation_id` instead.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    /// The decoded request path, exactly.
    #[serde(default)]
    pub path: Option<UrlPath>,
    /// A prefix of the decoded request path.
    #[serde(default)]
    pub path_prefix: Option<UrlPath>,
    /// Methods the rule applies to. Empty means every method.
    #[serde(default)]
    pub methods: Vec<MethodName>,
    /// OpenAPI `operationId`s the rule applies to (rules without an action only).
    #[serde(default)]
    pub operation_id: Vec<String>,
}

/// What a matching rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Forward the request.
    Allow,
    /// Deny it as undeclared (`path_not_declared`).
    Deny,
}
