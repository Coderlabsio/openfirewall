use schemars::JsonSchema;
use serde::Deserialize;

use super::{CmsAdmin, CmsPreset, CmsRestApi, OpenApiSource, PreRule, Rule, StaticOptions, WebRoute};

/// What a site lets through. Everything else is denied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Policy {
    /// An API described by an OpenAPI 3.0/3.1 document: only its operations pass.
    Api {
        /// The OpenAPI document.
        openapi: OpenApiSource,
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules checked before the spec, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// Files from a static server: `GET`/`HEAD` of allowed extensions, and directory indexes.
    Static {
        /// What files are allowed.
        #[serde(default)]
        options: StaticOptions,
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules checked before the static profile, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// A single-page app: like `static`, plus any extensionless path (the app's own routes).
    Spa {
        /// What files are allowed.
        #[serde(default)]
        options: StaticOptions,
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules checked before the SPA profile, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// Only the rules below.
    Rules {
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules in order, first match wins.
        rules: Vec<Rule>,
    },
    /// A server-rendered app: the pages and forms in `routes`, and optionally an API part
    /// described by OpenAPI (mount it under a prefix with `servers: { override: /api }`).
    Web {
        /// Pages and forms, first match wins.
        routes: Vec<WebRoute>,
        /// An OpenAPI document for the app's API, checked before `routes`.
        #[serde(default)]
        openapi: Option<OpenApiSource>,
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules checked before the routes, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// A known CMS: pages pass, its known attack surface does not.
    Cms {
        /// Which CMS.
        preset: CmsPreset,
        /// The admin area.
        #[serde(default)]
        admin: CmsAdmin,
        /// The REST API.
        #[serde(default)]
        rest_api: CmsRestApi,
        /// Gates checked before anything else.
        #[serde(default)]
        pre_rules: Vec<PreRule>,
        /// Rules checked before the CMS checks, first match wins.
        #[serde(default)]
        rules: Vec<Rule>,
    },
    /// Everything passes once the gates have (an internal tool behind an IP allowlist or a
    /// shared secret). At least one gate must cover every path.
    Passthrough {
        /// Gates checked before anything else.
        pre_rules: Vec<PreRule>,
        /// Rules checked first, first match wins (e.g. deny an admin path).
        #[serde(default)]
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
            | Self::Rules { rules, .. }
            | Self::Web { rules, .. }
            | Self::Cms { rules, .. }
            | Self::Passthrough { rules, .. } => rules,
        }
    }

    /// The site's gates, whatever the type.
    #[must_use]
    pub fn pre_rules(&self) -> &[PreRule] {
        match self {
            Self::Api { pre_rules, .. }
            | Self::Static { pre_rules, .. }
            | Self::Spa { pre_rules, .. }
            | Self::Rules { pre_rules, .. }
            | Self::Web { pre_rules, .. }
            | Self::Cms { pre_rules, .. }
            | Self::Passthrough { pre_rules, .. } => pre_rules,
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
            Self::Web { .. } => "web",
            Self::Cms { .. } => "cms",
            Self::Passthrough { .. } => "passthrough",
        }
    }
}
