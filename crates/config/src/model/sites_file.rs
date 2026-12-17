use schemars::JsonSchema;
use serde::Deserialize;

use super::Site;

/// An included site file (`sites/*.yml`).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SitesFile {
    /// Format version. Must be `1`.
    pub version: u32,
    /// Sites declared in this file.
    #[serde(default)]
    pub sites: Vec<Site>,
}
