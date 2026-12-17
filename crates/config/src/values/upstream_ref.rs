use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

use super::{TargetUrl, TargetUrlError};

/// A site's upstream: the name of an entry in `upstreams`, or a direct target URL.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum UpstreamRef {
    /// Name of an entry in the global `upstreams` map.
    Named(String),
    /// A single target with default upstream settings.
    Url(TargetUrl),
}

impl TryFrom<String> for UpstreamRef {
    type Error = TargetUrlError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.contains("://") {
            TargetUrl::parse(&text).map(Self::Url)
        } else {
            Ok(Self::Named(text))
        }
    }
}

impl JsonSchema for UpstreamRef {
    fn schema_name() -> Cow<'static, str> {
        "UpstreamRef".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Name of an entry in `upstreams`, or a direct target URL (http://host:port or unix:///path).",
            "type": "string"
        })
    }
}
