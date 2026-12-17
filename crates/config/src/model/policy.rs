use schemars::JsonSchema;
use serde::Deserialize;

use super::{OpenApiSource, Rule, StaticOptions};

/// What a site lets through. Everything else is denied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Policy {
    /// An API described by an OpenAPI 3.0/3.1 document: only its operations pass.
    Api {
        /// The OpenAPI document.
        openapi: OpenApiSource,
        /// Rules checked before the spec, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// Files from a static server: `GET`/`HEAD` of allowed extensions, and directory indexes.
    Static {
        /// What files are allowed.
        #[serde(default)]
        options: StaticOptions,
        /// Rules checked before the static profile, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// A single-page app: like `static`, plus any extensionless path (the app's own routes).
    Spa {
        /// What files are allowed.
        #[serde(default)]
        options: StaticOptions,
        /// Rules checked before the SPA profile, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// Only the rules below.
    Rules {
        /// Rules in order, first match wins.
        rules: Vec<Rule>,
    },
}

impl Policy {
    /// The site's rules, whatever the type.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        match self {
            Self::Api { rules, .. }
            | Self::Static { rules, .. }
            | Self::Spa { rules, .. }
            | Self::Rules { rules } => rules,
        }
    }

    /// The policy type as written in configuration.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Api { .. } => "api",
            Self::Static { .. } => "static",
            Self::Spa { .. } => "spa",
            Self::Rules { .. } => "rules",
        }
    }
}
