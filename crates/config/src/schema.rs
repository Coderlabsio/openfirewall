use crate::model::{GlobalFile, SitesFile};

/// JSON Schema of the main file (`openfirewall.yml`).
#[must_use]
pub fn global_file_schema() -> serde_json::Value {
    serde_json::Value::from(schemars::schema_for!(GlobalFile))
}

/// JSON Schema of an included site file (`sites/*.yml`).
#[must_use]
pub fn sites_file_schema() -> serde_json::Value {
    serde_json::Value::from(schemars::schema_for!(SitesFile))
}
