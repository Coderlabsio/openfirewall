use ipnet::IpNet;
use schemars::JsonSchema;
use serde::Deserialize;

use super::RateLimit;
use crate::values::MethodName;

/// A CMS whose known attack surface the `cms` site type closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CmsPreset {
    /// WordPress: pages pass; xmlrpc.php, stray PHP files, author enumeration and anonymous
    /// REST writes do not.
    Wordpress,
}

/// Protection of the admin area. `admin-ajax.php` and `admin-post.php` are left out: the
/// public site calls them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CmsAdmin {
    /// Only these client ranges reach the admin area. Empty: everyone.
    #[schemars(with = "Vec<String>")]
    pub allow_ips: Vec<IpNet>,
    /// A rate limit on the admin area and the login page (password guessing).
    pub rate_limit: Option<RateLimit>,
}

/// What the REST API allows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CmsRestApi {
    /// Namespaces that pass (`wp/v2`, `oembed/1.0`, a plugin's `contact-form-7/v1`).
    pub allowed_namespaces: Vec<String>,
    /// Methods allowed without credentials (an `Authorization` header or a logged-in
    /// cookie). The user list (`/wp/v2/users`) always needs them.
    pub anonymous_methods: Vec<MethodName>,
}

impl Default for CmsRestApi {
    fn default() -> Self {
        Self {
            allowed_namespaces: vec!["wp/v2".to_owned(), "oembed/1.0".to_owned()],
            anonymous_methods: ["GET", "HEAD"]
                .iter()
                .filter_map(|m| MethodName::parse(m).ok())
                .collect(),
        }
    }
}
