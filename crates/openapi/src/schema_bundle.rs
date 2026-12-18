use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{Map, Number, Value as Json};
use serde_norway::Value;

use crate::SpecError;
use crate::documents::{Documents, Located};
use crate::json_pointer::key_text;

/// Deepest nesting converted in one schema.
const MAX_DEPTH: usize = 64;
/// Most schemas one bundle may pull in through `$ref`.
const MAX_DEFS: usize = 1_000;
/// Most values in one bundle.
const MAX_NODES: usize = 200_000;
/// Keywords whose values are data, not schemas: never searched for `$ref`.
const DATA_KEYWORDS: [&str; 5] = ["example", "examples", "enum", "const", "default"];

/// OpenAPI schema dialect of the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// OpenAPI 3.0: `nullable`, boolean `exclusiveMinimum`, `$ref` hides its siblings.
    Oas30,
    /// OpenAPI 3.1: JSON Schema 2020-12.
    Oas31,
}

/// Turns the schema at `start` into one self-contained JSON Schema 2020-12 document: every
/// `$ref` (local or to another file) points into its `$defs`, and 3.0 keywords are
/// rewritten.
pub(crate) fn bundle(
    documents: &mut Documents<'_>,
    start: &Located,
    dialect: Dialect,
) -> Result<Json, SpecError> {
    let mut bundler = Bundler {
        documents,
        dialect,
        keys: HashMap::new(),
        queue: Vec::new(),
        nodes: 0,
    };
    let value = start.value().cloned().unwrap_or(Value::Null);
    let root = bundler.convert(&value, start, 0)?;
    let mut defs = Map::new();
    while let Some((key, located)) = bundler.queue.pop() {
        let value = located.value().cloned().unwrap_or(Value::Null);
        let converted = bundler.convert(&value, &located, 0)?;
        defs.insert(key, converted);
    }
    if defs.is_empty() {
        return Ok(root);
    }
    defs.insert("root".to_owned(), root);
    let mut wrapper = Map::new();
    wrapper.insert("$defs".to_owned(), Json::Object(defs));
    wrapper.insert("$ref".to_owned(), Json::String("#/$defs/root".to_owned()));
    Ok(Json::Object(wrapper))
}

struct Bundler<'d, 'r> {
    documents: &'d mut Documents<'r>,
    dialect: Dialect,
    keys: HashMap<(PathBuf, String), String>,
    queue: Vec<(String, Located)>,
    nodes: usize,
}

impl Bundler<'_, '_> {
    fn convert(&mut self, value: &Value, at: &Located, depth: usize) -> Result<Json, SpecError> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(SpecError::invalid(
                &at.file,
                &at.pointer,
                "schema is too deep or too large",
            ));
        }
        match value {
            Value::Mapping(map) => self.convert_schema(map, at, depth),
            Value::Sequence(items) => items
                .iter()
                .map(|item| self.convert(item, at, depth + 1))
                .collect::<Result<_, _>>()
                .map(Json::Array),
            other => data(other, at),
        }
    }

    fn convert_schema(
        &mut self,
        map: &serde_norway::Mapping,
        at: &Located,
        depth: usize,
    ) -> Result<Json, SpecError> {
        let mut out = Map::new();
        for (key, value) in map {
            let key = key_text(key)
                .ok_or_else(|| SpecError::invalid(&at.file, &at.pointer, "schema keys must be text"))?;
            let converted = if key == "$ref" {
                let reference = value
                    .as_str()
                    .ok_or_else(|| SpecError::invalid(&at.file, &at.pointer, "$ref must be a string"))?;
                Json::String(self.def_for(at, reference)?)
            } else if DATA_KEYWORDS.contains(&key.as_str()) {
                data(value, at)?
            } else {
                self.convert(value, at, depth + 1)?
            };
            out.insert(key, converted);
        }
        if self.dialect == Dialect::Oas30 {
            rewrite_30(&mut out);
        }
        Ok(Json::Object(out))
    }

    /// The `#/$defs/<key>` a reference becomes, queuing its target the first time.
    fn def_for(&mut self, from: &Located, reference: &str) -> Result<String, SpecError> {
        let target = self.documents.resolve(from, reference)?;
        let id = (target.file.clone(), target.pointer.clone());
        if let Some(key) = self.keys.get(&id) {
            return Ok(format!("#/$defs/{key}"));
        }
        if self.keys.len() >= MAX_DEFS {
            return Err(SpecError::invalid(
                &from.file,
                &from.pointer,
                "schema references too many schemas",
            ));
        }
        let key = format!("d{}", self.keys.len());
        self.keys.insert(id, key.clone());
        self.queue.push((key.clone(), target));
        Ok(format!("#/$defs/{key}"))
    }
}

/// OpenAPI 3.0 schema keywords in JSON Schema 2020-12 terms.
fn rewrite_30(schema: &mut Map<String, Json>) {
    if schema.contains_key("$ref") {
        // OpenAPI 3.0 ignores the siblings of `$ref`.
        schema.retain(|key, _| key == "$ref");
        return;
    }
    if schema.remove("nullable") == Some(Json::Bool(true)) {
        if let Some(Json::String(kind)) = schema.get("type").cloned() {
            schema.insert(
                "type".to_owned(),
                Json::Array(vec![Json::String(kind), Json::from("null")]),
            );
        }
        if let Some(Json::Array(values)) = schema.get_mut("enum")
            && !values.contains(&Json::Null)
        {
            values.push(Json::Null);
        }
    }
    for (exclusive, bound) in [("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")] {
        match schema.get(exclusive) {
            Some(Json::Bool(true)) => {
                if let Some(value) = schema.remove(bound) {
                    schema.insert(exclusive.to_owned(), value);
                } else {
                    schema.remove(exclusive);
                }
            }
            Some(Json::Bool(false)) => {
                schema.remove(exclusive);
            }
            _ => {}
        }
    }
}

/// Converts a YAML value that is data (examples, enums) to JSON as is.
pub(crate) fn data(value: &Value, at: &Located) -> Result<Json, SpecError> {
    let invalid = |problem: &str| SpecError::invalid(&at.file, &at.pointer, problem);
    Ok(match value {
        Value::Null => Json::Null,
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Json::from(int)
            } else if let Some(uint) = number.as_u64() {
                Json::from(uint)
            } else {
                let float = number.as_f64().and_then(Number::from_f64);
                Json::Number(float.ok_or_else(|| invalid("numbers must be finite"))?)
            }
        }
        Value::String(text) => Json::String(text.clone()),
        Value::Sequence(items) => Json::Array(
            items
                .iter()
                .map(|item| data(item, at))
                .collect::<Result<_, _>>()?,
        ),
        Value::Mapping(map) => {
            let mut out = Map::new();
            for (key, value) in map {
                let key = key_text(key).ok_or_else(|| invalid("keys must be text"))?;
                out.insert(key, data(value, at)?);
            }
            Json::Object(out)
        }
        Value::Tagged(tagged) => data(&tagged.value, at)?,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn rewrites_30_keywords() {
        let mut schema = json!({"type": "string", "nullable": true, "enum": ["a"]});
        rewrite_30(schema.as_object_mut().unwrap());
        assert_eq!(schema, json!({"type": ["string", "null"], "enum": ["a", null]}));
        let mut schema = json!({"minimum": 1, "exclusiveMinimum": true, "exclusiveMaximum": false});
        rewrite_30(schema.as_object_mut().unwrap());
        assert_eq!(schema, json!({"exclusiveMinimum": 1}));
        let mut schema = json!({"$ref": "#/x", "description": "ignored"});
        rewrite_30(schema.as_object_mut().unwrap());
        assert_eq!(schema, json!({"$ref": "#/x"}));
    }
}
