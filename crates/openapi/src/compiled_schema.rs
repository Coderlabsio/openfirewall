use std::collections::HashMap;
use std::fmt;

use jsonschema::{Draft, PatternOptions, Validator};
use serde_json::Value as Json;

/// How deep [`Shape::of`] follows `$ref`s and combinators.
const MAX_SHAPE_DEPTH: usize = 8;

/// A JSON Schema compiled for validation, with the type information needed to turn
/// parameter strings into JSON values.
pub struct CompiledSchema {
    validator: Validator,
    shape: Shape,
}

impl fmt::Debug for CompiledSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSchema")
            .field("shape", &self.shape)
            .finish_non_exhaustive()
    }
}

impl CompiledSchema {
    /// Compiles a bundled schema. Patterns use the linear-time `regex` engine; known
    /// formats are checked.
    pub(crate) fn compile(schema: &Json) -> Result<Self, String> {
        let validator = jsonschema::options()
            .with_draft(Draft::Draft202012)
            .with_pattern_options(PatternOptions::regex())
            .should_validate_formats(true)
            .build(schema)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            validator,
            shape: Shape::of(schema, schema, 0),
        })
    }

    /// Whether `value` matches the schema.
    #[must_use]
    pub fn is_valid(&self, value: &Json) -> bool {
        self.validator.is_valid(value)
    }

    /// The schema's type information.
    #[must_use]
    pub fn shape(&self) -> &Shape {
        &self.shape
    }
}

/// The types a schema accepts, as far as needed to read parameters and forms.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Shape {
    /// Accepted `type`s (`string`, `integer`…). Empty when the schema does not say.
    pub types: Vec<String>,
    /// Shape of array items.
    pub items: Option<Box<Shape>>,
    /// Shapes of object properties.
    pub properties: HashMap<String, Shape>,
    /// Whether the object accepts properties other than `properties`.
    pub additional: bool,
}

impl Shape {
    fn of(schema: &Json, root: &Json, depth: usize) -> Self {
        let mut shape = Self {
            additional: true,
            ..Self::default()
        };
        if depth > MAX_SHAPE_DEPTH {
            return shape;
        }
        let Some(map) = schema.as_object() else {
            return shape;
        };
        if let Some(target) = map
            .get("$ref")
            .and_then(Json::as_str)
            .and_then(|r| follow(root, r))
        {
            shape.merge(Self::of(target, root, depth + 1));
        }
        match map.get("type") {
            Some(Json::String(kind)) => shape.types.push(kind.clone()),
            Some(Json::Array(kinds)) => shape
                .types
                .extend(kinds.iter().filter_map(Json::as_str).map(str::to_owned)),
            _ => {}
        }
        if let Some(items) = map.get("items") {
            shape.items = Some(Box::new(Self::of(items, root, depth + 1)));
        }
        if let Some(Json::Object(properties)) = map.get("properties") {
            for (name, property) in properties {
                shape
                    .properties
                    .insert(name.clone(), Self::of(property, root, depth + 1));
            }
        }
        if map.get("additionalProperties") == Some(&Json::Bool(false))
            || map.get("unevaluatedProperties") == Some(&Json::Bool(false))
        {
            shape.additional = false;
        }
        for combinator in ["allOf", "oneOf", "anyOf"] {
            if let Some(Json::Array(members)) = map.get(combinator) {
                for member in members {
                    shape.merge(Self::of(member, root, depth + 1));
                }
            }
        }
        shape
    }

    fn merge(&mut self, other: Self) {
        for kind in other.types {
            if !self.types.contains(&kind) {
                self.types.push(kind);
            }
        }
        if self.items.is_none() {
            self.items = other.items;
        }
        for (name, property) in other.properties {
            self.properties.entry(name).or_insert(property);
        }
        self.additional &= other.additional;
    }

    /// Whether the schema accepts `kind` (`array`, `object`…).
    #[must_use]
    pub fn accepts(&self, kind: &str) -> bool {
        self.types.iter().any(|t| t == kind)
    }

    /// Whether the value is an array, as far as the schema says.
    #[must_use]
    pub fn is_array(&self) -> bool {
        self.accepts("array")
    }

    /// Whether the value is an object, as far as the schema says.
    #[must_use]
    pub fn is_object(&self) -> bool {
        self.accepts("object") || (self.types.is_empty() && !self.properties.is_empty())
    }

    /// Reads one parameter string as the JSON value the schema most likely means.
    #[must_use]
    pub fn coerce(&self, text: &str) -> Json {
        if self.accepts("integer")
            && let Ok(int) = text.parse::<i64>()
        {
            return Json::from(int);
        }
        if self.accepts("number")
            && let Some(number) = text.parse::<f64>().ok().and_then(serde_json::Number::from_f64)
        {
            return Json::Number(number);
        }
        if self.accepts("boolean") && matches!(text, "true" | "false") {
            return Json::Bool(text == "true");
        }
        if self.accepts("null") && text == "null" && !self.accepts("string") {
            return Json::Null;
        }
        Json::String(text.to_owned())
    }

    /// Shape of a property, or an unconstrained one.
    #[must_use]
    pub fn property(&self, name: &str) -> Shape {
        self.properties.get(name).cloned().unwrap_or_default()
    }

    /// Shape of array items, or an unconstrained one.
    #[must_use]
    pub fn item(&self) -> Shape {
        self.items.as_deref().cloned().unwrap_or_default()
    }
}

/// Follows a `#/$defs/<key>` reference inside a bundle.
fn follow<'a>(root: &'a Json, reference: &str) -> Option<&'a Json> {
    let pointer = reference.strip_prefix('#')?;
    root.pointer(pointer)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn shapes_and_coercion() {
        let schema = json!({
            "$defs": {"id": {"type": "integer"}},
            "type": "object",
            "properties": {"id": {"$ref": "#/$defs/id"}, "tags": {"type": "array", "items": {"type": "string"}}},
            "additionalProperties": false
        });
        let compiled = CompiledSchema::compile(&schema).unwrap();
        let shape = compiled.shape();
        assert!(shape.is_object() && !shape.additional);
        assert_eq!(shape.property("id").coerce("7"), json!(7));
        assert_eq!(shape.property("id").coerce("x"), json!("x"));
        assert!(shape.property("tags").is_array());
        assert!(compiled.is_valid(&json!({"id": 1, "tags": ["a"]})));
        assert!(!compiled.is_valid(&json!({"id": "1"})));
        assert!(!compiled.is_valid(&json!({"other": 1})));
        let flags = Shape {
            types: vec!["boolean".into(), "number".into()],
            ..Shape::default()
        };
        assert_eq!(flags.coerce("true"), json!(true));
        assert_eq!(flags.coerce("1.5"), json!(1.5));
    }

    #[test]
    fn patterns_are_linear_and_formats_checked() {
        let compiled = CompiledSchema::compile(&json!({"type": "string", "pattern": "^(a+)+$"})).unwrap();
        assert!(compiled.is_valid(&json!("aaaa")));
        assert!(!compiled.is_valid(&json!(format!("{}!", "a".repeat(5000)))));
        assert!(CompiledSchema::compile(&json!({"pattern": "(?=x)"})).is_err());
        let uuid = CompiledSchema::compile(&json!({"type": "string", "format": "uuid"})).unwrap();
        assert!(!uuid.is_valid(&json!("nope")));
        assert!(CompiledSchema::compile(&json!({"$ref": "https://example.com/x.json"})).is_err());
    }
}
