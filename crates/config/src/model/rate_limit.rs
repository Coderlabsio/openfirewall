use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

use crate::values::Rate;

/// A token bucket per key: `rate` requests per period, bursts up to `burst`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// What identifies a client: `client_ip`, `header:<Name>`, or a list of both.
    pub key: RateKey,
    /// Sustained rate.
    pub rate: Rate,
    /// Requests allowed at once after a quiet period. Default: the rate's count.
    #[serde(default)]
    pub burst: Option<u32>,
}

/// The parts of a rate limit key, combined.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "OneOrMany")]
pub struct RateKey(pub Vec<RateKeyPart>);

/// One part of a rate limit key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum RateKeyPart {
    /// The resolved client address.
    ClientIp,
    /// A request header's value, by lower-case name. Requests without it share one bucket.
    Header(String),
}

impl TryFrom<String> for RateKeyPart {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text == "client_ip" {
            return Ok(Self::ClientIp);
        }
        match text.strip_prefix("header:") {
            Some(name) if !name.is_empty() => Ok(Self::Header(name.to_ascii_lowercase())),
            _ => Err(format!(
                "rate limit key {text:?} must be client_ip or header:<Name>"
            )),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(RateKeyPart),
    Many(Vec<RateKeyPart>),
}

impl From<OneOrMany> for RateKey {
    fn from(value: OneOrMany) -> Self {
        match value {
            OneOrMany::One(part) => Self(vec![part]),
            OneOrMany::Many(parts) => Self(parts),
        }
    }
}

impl JsonSchema for RateKey {
    fn schema_name() -> Cow<'static, str> {
        "RateKey".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "client_ip, header:<Name>, or a list of them.",
            "anyOf": [
                { "type": "string", "pattern": "^(client_ip|header:.+)$" },
                { "type": "array", "items": { "type": "string", "pattern": "^(client_ip|header:.+)$" } }
            ]
        })
    }
}
