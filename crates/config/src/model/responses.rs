use std::collections::BTreeMap;
use std::path::PathBuf;

use openfirewall_core::ReasonClass;
use schemars::JsonSchema;
use serde::Deserialize;

/// Global deny responses and the templates sites can use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Responses {
    /// Named body templates. Paths are relative to the main file.
    pub templates: BTreeMap<String, TemplateFile>,
    /// Response for every deny without a more specific one. Default: `404`, empty body.
    pub deny: Option<DenyResponse>,
    /// Responses per reason class.
    pub by_class: BTreeMap<ReasonClass, DenyResponse>,
}

/// A site's deny responses. Precedence: site `by_class`, global `by_class`, site `deny`,
/// global `deny`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SiteResponses {
    /// Response for every deny on this site without a more specific one.
    pub deny: Option<DenyResponse>,
    /// Responses per reason class.
    pub by_class: BTreeMap<ReasonClass, DenyResponse>,
}

/// A body template file. `{{status}}`, `{{status_text}}`, `{{request_id}}`, `{{host}}`,
/// `{{timestamp}}`, `{{reason}}` and `{{reason_class}}` are replaced, escaped for the
/// content type. No other syntax exists.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateFile {
    /// The template file.
    pub file: PathBuf,
    /// `Content-Type` of the rendered body.
    pub content_type: String,
}

/// How OpenFirewall answers a denied request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyResponse {
    /// Status code, 400–599.
    #[serde(default = "not_found")]
    pub status: u16,
    /// Name of a template in `responses.templates`. Without one, the body is empty.
    #[serde(default)]
    pub template: Option<String>,
    /// Extra response headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Whether `{{reason}}` and `{{reason_class}}` render. Otherwise they are empty, so the
    /// response never tells a client why it was denied.
    #[serde(default)]
    pub expose_reason: bool,
}

impl Default for DenyResponse {
    fn default() -> Self {
        Self {
            status: not_found(),
            template: None,
            headers: BTreeMap::new(),
            expose_reason: false,
        }
    }
}

fn not_found() -> u16 {
    404
}
