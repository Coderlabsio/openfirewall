use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::UrlPath;

/// Which files a `static` or `spa` site serves. Paths with a segment starting with `.`
/// (`.env`, `.git/`) are always denied, except `/.well-known/`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StaticOptions {
    /// File extensions served, lower case without the dot.
    pub allowed_extensions: Vec<String>,
    /// Path prefixes under which files are served. Each ends with `/`.
    pub asset_prefixes: Vec<UrlPath>,
    /// Whether directory paths (ending in `/`) are served, for index pages.
    pub directory_index: bool,
    /// Query strings: `reject` or `allow`. Default: `reject` for `static`, `allow` for `spa`.
    pub query: Option<QueryPolicy>,
}

impl Default for StaticOptions {
    fn default() -> Self {
        Self {
            allowed_extensions: DEFAULT_EXTENSIONS.iter().map(|ext| (*ext).to_owned()).collect(),
            asset_prefixes: vec![UrlPath::root()],
            directory_index: true,
            query: None,
        }
    }
}

/// Extensions served when `allowed_extensions` is not set.
pub const DEFAULT_EXTENSIONS: &[&str] = &[
    "html",
    "htm",
    "js",
    "mjs",
    "css",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "webp",
    "avif",
    "ico",
    "woff",
    "woff2",
    "ttf",
    "json",
    "txt",
    "xml",
    "webmanifest",
    "map",
];

/// What to do with a query string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryPolicy {
    /// A request with a query string is not declared.
    Reject,
    /// Any query string is forwarded as is.
    Allow,
}
