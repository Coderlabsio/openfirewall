use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// Longest method name accepted.
const MAX_LEN: usize = 32;

/// An HTTP method name in upper case (`GET`, `POST`, `PURGE`…). `CONNECT` is refused:
/// tunnels are never forwarded.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct MethodName(String);

/// Why a method name is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MethodNameError {
    /// Empty, too long, or not upper-case letters and `-`/`_`.
    #[error("method must be 1..={MAX_LEN} upper-case letters, got {0:?}")]
    Syntax(String),
    /// `CONNECT` opens a tunnel, which OpenFirewall never forwards.
    #[error("CONNECT cannot be allowed")]
    Connect,
}

impl MethodName {
    /// Parses a method name. Lower case is accepted and upper-cased.
    ///
    /// # Errors
    /// Returns [`MethodNameError`] for anything but a plain method token, or `CONNECT`.
    pub fn parse(text: &str) -> Result<Self, MethodNameError> {
        let upper = text.to_ascii_uppercase();
        let valid = !upper.is_empty()
            && upper.len() <= MAX_LEN
            && upper
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_');
        if !valid {
            return Err(MethodNameError::Syntax(text.to_owned()));
        }
        if upper == "CONNECT" {
            return Err(MethodNameError::Connect);
        }
        Ok(Self(upper))
    }

    /// The method name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for MethodName {
    type Error = MethodNameError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for MethodName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for MethodName {
    fn schema_name() -> Cow<'static, str> {
        "MethodName".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "HTTP method (GET, POST, …). CONNECT is not allowed.",
            "type": "string",
            "pattern": "^[A-Za-z_-]{1,32}$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        assert_eq!(MethodName::parse("get").unwrap().as_str(), "GET");
        assert_eq!(MethodName::parse("PURGE").unwrap().as_str(), "PURGE");
        assert_eq!(MethodName::parse("connect"), Err(MethodNameError::Connect));
        for bad in ["", "G T", "GET\n", "G1", &"A".repeat(33)] {
            assert!(MethodName::parse(bad).is_err(), "{bad:?}");
        }
    }
}
