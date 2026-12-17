use std::borrow::Cow;
use std::fmt;

use openfirewall_core::{HostName, HostNameError};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// A site host: an exact name, or a one-label wildcard (`*.example.com`) with optional
/// exclusions.
///
/// A wildcard matches exactly one extra label, like a TLS wildcard certificate:
/// `*.example.com` matches `a.example.com` but not `example.com` or `a.b.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Repr")]
pub struct HostPattern {
    kind: HostPatternKind,
    exclude: Vec<HostName>,
}

/// The matching part of a [`HostPattern`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPatternKind {
    /// Matches this name only.
    Exact(HostName),
    /// Matches any single label followed by this parent name.
    Wildcard(HostName),
}

/// Why a host pattern is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostPatternError {
    /// The name (or the wildcard's parent) is not a valid host name.
    #[error("invalid host {host:?}: {source}")]
    Host {
        /// The offending text.
        host: String,
        /// What is wrong with it.
        source: HostNameError,
    },
    /// `*` appears somewhere other than a leading `*.` label.
    #[error("wildcard must be a single leading `*.` label, got {0:?}")]
    Wildcard(String),
    /// `exclude` was given for an exact host.
    #[error("`exclude` is only allowed with a wildcard pattern")]
    ExcludeOnExact,
    /// An excluded host would never match the wildcard anyway.
    #[error("excluded host {excluded:?} is not covered by {pattern:?}")]
    ExcludeNotCovered {
        /// The wildcard pattern.
        pattern: String,
        /// The excluded host.
        excluded: String,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Repr {
    Text(String),
    Full(Full),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Full {
    pattern: String,
    #[serde(default)]
    exclude: Vec<String>,
}

impl HostPattern {
    /// Parses a pattern and its exclusions.
    ///
    /// # Errors
    /// Returns [`HostPatternError`] if a name is invalid or an exclusion does not fit.
    pub fn parse(pattern: &str, exclude: &[String]) -> Result<Self, HostPatternError> {
        let kind = parse_kind(pattern)?;
        let exclude = exclude
            .iter()
            .map(|host| parse_host(host))
            .collect::<Result<Vec<_>, _>>()?;
        match &kind {
            HostPatternKind::Exact(_) if !exclude.is_empty() => return Err(HostPatternError::ExcludeOnExact),
            HostPatternKind::Wildcard(parent) => {
                if let Some(bad) = exclude.iter().find(|host| host.parent() != Some(parent.as_str())) {
                    return Err(HostPatternError::ExcludeNotCovered {
                        pattern: pattern.to_owned(),
                        excluded: bad.to_string(),
                    });
                }
            }
            HostPatternKind::Exact(_) => {}
        }
        Ok(Self { kind, exclude })
    }

    /// The matching part.
    #[must_use]
    pub fn kind(&self) -> &HostPatternKind {
        &self.kind
    }

    /// Hosts the wildcard must not match.
    #[must_use]
    pub fn exclude(&self) -> &[HostName] {
        &self.exclude
    }
}

fn parse_kind(pattern: &str) -> Result<HostPatternKind, HostPatternError> {
    match pattern.strip_prefix("*.") {
        Some(parent) if !parent.contains('*') => Ok(HostPatternKind::Wildcard(parse_host(parent)?)),
        Some(_) => Err(HostPatternError::Wildcard(pattern.to_owned())),
        None if pattern.contains('*') => Err(HostPatternError::Wildcard(pattern.to_owned())),
        None => Ok(HostPatternKind::Exact(parse_host(pattern)?)),
    }
}

fn parse_host(host: &str) -> Result<HostName, HostPatternError> {
    HostName::parse(host).map_err(|source| HostPatternError::Host {
        host: host.to_owned(),
        source,
    })
}

impl TryFrom<Repr> for HostPattern {
    type Error = HostPatternError;

    fn try_from(repr: Repr) -> Result<Self, Self::Error> {
        match repr {
            Repr::Text(pattern) => Self::parse(&pattern, &[]),
            Repr::Full(full) => Self::parse(&full.pattern, &full.exclude),
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            HostPatternKind::Exact(host) => write!(f, "{host}"),
            HostPatternKind::Wildcard(parent) => write!(f, "*.{parent}"),
        }
    }
}

impl JsonSchema for HostPattern {
    fn schema_name() -> Cow<'static, str> {
        "HostPattern".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Exact host (`api.example.com`) or one-label wildcard (`*.example.com`), optionally with exclusions.",
            "oneOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["pattern"],
                    "properties": {
                        "pattern": { "type": "string" },
                        "exclude": { "type": "array", "items": { "type": "string" } }
                    }
                }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_table() {
        let exact = HostPattern::parse("API.example.com", &[]).unwrap();
        assert_eq!(exact.to_string(), "api.example.com");
        let wild = HostPattern::parse("*.example.com", &strings(&["www.example.com"])).unwrap();
        assert_eq!(wild.to_string(), "*.example.com");
        assert_eq!(wild.exclude().len(), 1);

        let bad: [(&str, &[&str]); 6] = [
            ("*", &[]),
            ("a.*.com", &[]),
            ("*.*.com", &[]),
            ("bad_host.com", &[]),
            ("api.example.com", &["x.example.com"]),
            ("*.example.com", &["a.b.example.com"]),
        ];
        for (pattern, exclude) in bad {
            assert!(
                HostPattern::parse(pattern, &strings(exclude)).is_err(),
                "{pattern}"
            );
        }
    }

    #[test]
    fn deserializes_both_forms() {
        let yaml = "- api.example.com\n- { pattern: '*.example.com', exclude: [www.example.com] }\n";
        let patterns: Vec<HostPattern> = serde_norway::from_str(yaml).unwrap();
        assert_eq!(patterns.len(), 2);
        assert!(serde_norway::from_str::<Vec<HostPattern>>("- { pattern: x.com, other: 1 }").is_err());
    }
}
