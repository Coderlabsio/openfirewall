use std::collections::HashMap;
use std::sync::Arc;

use serde_norway::Value;

use crate::documents::{Documents, Located};
use crate::json_pointer::{escape_token, key_text};
use crate::parameter::compile_at;
use crate::schema_bundle::Dialect;
use crate::{CompiledSchema, SpecError};

/// An operation's declared request body.
#[derive(Debug, Clone)]
pub struct RequestBody {
    /// Whether a body must be sent.
    pub required: bool,
    /// Accepted media types, in document order.
    pub media: Vec<MediaEntry>,
}

/// One accepted media type of a request body.
#[derive(Debug, Clone)]
pub struct MediaEntry {
    /// Lower-case media range: `application/json`, `image/*`, `*/*`.
    pub range: String,
    /// The body's schema, if declared.
    pub schema: Option<Arc<CompiledSchema>>,
    /// Media type each multipart field must have (`encoding.<field>.contentType`).
    pub part_types: HashMap<String, String>,
}

impl RequestBody {
    /// Reads a resolved request body object.
    pub(crate) fn parse(
        documents: &mut Documents<'_>,
        at: &Located,
        dialect: Dialect,
    ) -> Result<Self, SpecError> {
        let invalid = |problem: &str| SpecError::invalid(&at.file, &at.pointer, problem);
        let value = at
            .value()
            .cloned()
            .ok_or_else(|| invalid("request body is missing"))?;
        let Some(Value::Mapping(content)) = value.get("content") else {
            return Err(invalid("request body needs `content`"));
        };
        let mut media = Vec::new();
        for (key, entry) in content {
            let key = key_text(key).ok_or_else(|| invalid("media types must be text"))?;
            let range = key
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if !range.contains('/') {
                return Err(invalid("media type must be type/subtype"));
            }
            let schema_at = Located {
                file: at.file.clone(),
                root: at.root.clone(),
                pointer: format!("{}/content/{}/schema", at.pointer, escape_token(&key)),
            };
            let schema = match schema_at.value() {
                Some(_) => Some(compile_at(documents, &schema_at, dialect)?),
                None => None,
            };
            media.push(MediaEntry {
                range,
                schema,
                part_types: part_types(entry),
            });
        }
        Ok(Self {
            required: value.get("required").and_then(Value::as_bool) == Some(true),
            media,
        })
    }

    /// The entry for a request's lower-case media type: exact match first, then
    /// `type/*`, then `*/*`.
    #[must_use]
    pub fn select(&self, essence: &str) -> Option<&MediaEntry> {
        let kind = essence.split('/').next().unwrap_or_default();
        let wildcard = format!("{kind}/*");
        self.media
            .iter()
            .find(|entry| entry.range == essence)
            .or_else(|| self.media.iter().find(|entry| entry.range == wildcard))
            .or_else(|| self.media.iter().find(|entry| entry.range == "*/*"))
    }
}

fn part_types(entry: &Value) -> HashMap<String, String> {
    let Some(Value::Mapping(encoding)) = entry.get("encoding") else {
        return HashMap::new();
    };
    encoding
        .iter()
        .filter_map(|(field, value)| {
            let field = key_text(field)?;
            let content_type = value.get("contentType")?.as_str()?;
            Some((field, content_type.to_ascii_lowercase()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(range: &str) -> MediaEntry {
        MediaEntry {
            range: range.into(),
            schema: None,
            part_types: HashMap::new(),
        }
    }

    #[test]
    fn selection_order() {
        let body = RequestBody {
            required: true,
            media: vec![entry("*/*"), entry("image/*"), entry("image/png")],
        };
        assert_eq!(body.select("image/png").unwrap().range, "image/png");
        assert_eq!(body.select("image/gif").unwrap().range, "image/*");
        assert_eq!(body.select("text/plain").unwrap().range, "*/*");
        let json_only = RequestBody {
            required: false,
            media: vec![entry("application/json")],
        };
        assert!(json_only.select("text/plain").is_none());
    }
}
