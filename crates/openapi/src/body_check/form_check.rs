use openfirewall_core::Reason;
use openfirewall_http::{parse_query, php_var_name};
use serde_json::{Map, Value as Json};

use crate::strict_json::parse_strict;
use crate::{MediaEntry, Shape};

impl MediaEntry {
    /// Validates a whole JSON body.
    ///
    /// # Errors
    /// `body_schema_invalid` if it does not parse (or repeats a key) or does not match.
    pub fn check_json(&self, bytes: &[u8]) -> Result<(), Reason> {
        let value = parse_strict(bytes).ok_or(Reason::BodySchemaInvalid)?;
        self.check_value(&value)
    }

    /// Validates a whole `application/x-www-form-urlencoded` body. A key PHP registers as
    /// one in `forbidden` (`.method` is `_method`) is refused unless the schema declares
    /// the key as sent.
    ///
    /// # Errors
    /// `param_unknown` for a forbidden key, `body_schema_invalid` otherwise.
    pub fn check_form(&self, bytes: &[u8], forbidden: &[&str]) -> Result<(), Reason> {
        let text = std::str::from_utf8(bytes).map_err(|_| Reason::BodySchemaInvalid)?;
        let pairs = parse_query(text).map_err(|_| Reason::BodySchemaInvalid)?;
        let shape = self.shape();
        let mut fields = Fields::default();
        for pair in &pairs {
            let php_forbidden = php_var_name(pair.key.as_bytes()).is_some_and(|var| var.is_one_of(forbidden));
            if php_forbidden && !shape.properties.contains_key(&pair.key) {
                return Err(Reason::ParamUnknown);
            }
            fields.add(&shape, &pair.key, shape.property(&pair.key).coerce(&pair.value))?;
        }
        self.check_value(&Json::Object(fields.0))
    }

    pub(super) fn check_value(&self, value: &Json) -> Result<(), Reason> {
        match &self.schema {
            Some(schema) if !schema.is_valid(value) => Err(Reason::BodySchemaInvalid),
            _ => Ok(()),
        }
    }

    pub(super) fn shape(&self) -> Shape {
        self.schema
            .as_ref()
            .map_or_else(Shape::default, |s| s.shape().clone())
    }
}

/// Form fields gathered into an object; a repeated name is allowed for array properties.
#[derive(Default)]
pub(super) struct Fields(pub(super) Map<String, Json>);

impl Fields {
    pub(super) fn add(&mut self, shape: &Shape, name: &str, value: Json) -> Result<(), Reason> {
        let property = shape.property(name);
        if property.is_array() {
            let item = match value {
                Json::String(text) => property.item().coerce(&text),
                other => other,
            };
            let entry = self
                .0
                .entry(name.to_owned())
                .or_insert_with(|| Json::Array(Vec::new()));
            if let Json::Array(items) = entry {
                items.push(item);
            }
            return Ok(());
        }
        if self.0.insert(name.to_owned(), value).is_some() {
            return Err(Reason::BodySchemaInvalid);
        }
        Ok(())
    }
}
