use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

/// Headers removed from and added to every response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseHeaders {
    /// Removed from upstream responses: by default, those that reveal the backend's
    /// technology.
    pub strip: Vec<String>,
    /// Set on every response, replacing the upstream's value (security headers).
    pub add: BTreeMap<String, String>,
}

/// Headers that reveal the backend's software and version.
pub const DEFAULT_STRIP_HEADERS: [&str; 6] = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Runtime",
];

impl Default for ResponseHeaders {
    fn default() -> Self {
        Self {
            strip: DEFAULT_STRIP_HEADERS.map(str::to_owned).to_vec(),
            add: BTreeMap::new(),
        }
    }
}

/// A site's additions to `defaults.response_headers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SiteResponseHeaders {
    /// Removed as well as the global list.
    pub strip: Vec<String>,
    /// Set as well as the global ones; a name given in both takes this value.
    pub add: BTreeMap<String, String>,
}
