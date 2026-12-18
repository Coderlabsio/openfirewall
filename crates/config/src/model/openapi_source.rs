use std::path::PathBuf;

use schemars::JsonSchema;
use serde::Deserialize;

use super::{ApiValidation, SecurityCheck, UnknownQueryParams};
use crate::values::UrlPath;

/// Where an API's OpenAPI document is and how to read it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenApiSource {
    /// OpenAPI 3.0 or 3.1 document (YAML or JSON), relative to the file declaring the site.
    pub spec: PathBuf,
    /// How `servers[].url` paths prefix the spec's paths.
    #[serde(default)]
    pub servers: ServersMode,
    /// Whether every `GET` operation also allows `HEAD`.
    #[serde(default = "yes")]
    pub implicit_head: bool,
    /// What is validated besides the path and method.
    #[serde(default)]
    pub validate: ApiValidation,
    /// Query parameters the operation does not declare.
    #[serde(default)]
    pub unknown_query_params: UnknownQueryParams,
    /// How declared `security` requirements are checked.
    #[serde(default)]
    pub security: SecurityCheck,
}

fn yes() -> bool {
    true
}

/// How the spec's `servers` affect the paths that are allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServersMode {
    /// Paths are used as written.
    #[default]
    Ignore,
    /// Paths are prefixed with the path part of every `servers[].url` (variables take their
    /// default value).
    Use,
    /// Paths are prefixed with this path instead (`{ override: /api }`).
    Override(UrlPath),
}
