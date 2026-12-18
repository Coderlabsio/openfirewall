use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{ByteSize, MethodName, UrlPath};

/// A page or form of a server-rendered app (`web` site). Routes are tried in order; the
/// first whose path and method match declares the request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebRoute {
    /// A path template, `/products/{slug}`: each `{name}` matches one segment.
    #[serde(default)]
    pub path: Option<String>,
    /// Or a prefix of the decoded path (`/assets/`).
    #[serde(default)]
    pub path_prefix: Option<UrlPath>,
    /// Allowed methods. Default: `GET`. `GET` also allows `HEAD`.
    #[serde(default)]
    pub methods: Vec<MethodName>,
    /// A regex each path parameter must match whole (`slug: "[a-z0-9-]{1,80}"`).
    /// Linear-time engine; no backreferences or lookaround.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// The request body this route accepts. Without it, a request with a body is refused.
    #[serde(default)]
    pub body: Option<WebBody>,
}

/// A form or upload a `web` route accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebBody {
    /// Media types (`application/x-www-form-urlencoded`, `multipart/form-data`).
    pub content_types: Vec<String>,
    /// Largest body. Default: the site's `limits.body_bytes`.
    #[serde(default)]
    pub max: Option<ByteSize>,
}
