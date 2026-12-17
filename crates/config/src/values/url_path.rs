use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// Longest path accepted in configuration.
const MAX_LEN: usize = 2048;

/// An absolute URL path written in configuration (`/health`, `/assets/`), compared with the
/// decoded request path.
///
/// It is already canonical: it starts with `/`, has no empty, `.` or `..` segment, and holds
/// no `%`, `?`, `#`, `\`, whitespace or control character, so it can never match a request
/// the normalizer refuses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct UrlPath(String);

/// Why a path is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "path {0:?} must start with `/`, have no empty, `.` or `..` segments, and no %, ?, #, \\, spaces or control characters"
)]
pub struct UrlPathError(String);

impl UrlPath {
    /// Parses a canonical absolute path.
    ///
    /// # Errors
    /// Returns [`UrlPathError`] if the path is not canonical.
    pub fn parse(text: &str) -> Result<Self, UrlPathError> {
        let error = || UrlPathError(text.to_owned());
        let rest = text.strip_prefix('/').ok_or_else(error)?;
        if text.len() > MAX_LEN || text.chars().any(forbidden) {
            return Err(error());
        }
        // A trailing `/` is allowed; inner segments must be real names.
        let inner = rest.strip_suffix('/').unwrap_or(rest);
        if !inner.is_empty() && inner.split('/').any(|s| s.is_empty() || s == "." || s == "..") {
            return Err(error());
        }
        if rest == "/" {
            return Err(error());
        }
        Ok(Self(text.to_owned()))
    }

    /// `/`, which matches every path as a prefix.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// The path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn forbidden(c: char) -> bool {
    matches!(c, '%' | '?' | '#' | '\\') || c.is_whitespace() || c.is_control()
}

impl TryFrom<String> for UrlPath {
    type Error = UrlPathError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for UrlPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for UrlPath {
    fn schema_name() -> Cow<'static, str> {
        "UrlPath".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Absolute, decoded URL path (`/health`, `/assets/`).",
            "type": "string",
            "pattern": "^/"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        for ok in ["/", "/health", "/assets/", "/a/b.c/d", "/ünï"] {
            assert_eq!(UrlPath::parse(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "", "health", "//", "/a//b", "/a/./b", "/a/../b", "/..", "/a/.", "/a%2Fb", "/a?b", "/a#b",
            "/a b", "/a\\b", "/a\u{0}",
        ] {
            assert!(UrlPath::parse(bad).is_err(), "{bad:?}");
        }
    }
}
