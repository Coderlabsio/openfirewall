use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{MethodName, UrlPath};

/// An explicit allow or deny, checked before the site's type profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique name within the site, used in logs.
    pub name: String,
    /// Which requests the rule applies to.
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    /// What to do with them.
    pub action: RuleAction,
}

/// Request conditions; all given conditions must hold. Exactly one of `path` and
/// `path_prefix` is required.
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
