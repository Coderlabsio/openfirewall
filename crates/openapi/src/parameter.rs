use std::sync::Arc;

use serde_norway::Value;

use crate::documents::{Documents, Located};
use crate::schema_bundle::{Dialect, bundle};
use crate::{CompiledSchema, SpecError};

/// Header parameters OpenAPI says to ignore (3.1 §4.8.12.1).
const IGNORED_HEADERS: [&str; 3] = ["accept", "content-type", "authorization"];

/// Where a parameter is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// A path template variable.
    Path,
    /// A query string key.
    Query,
    /// A request header.
    Header,
    /// A cookie.
    Cookie,
}

/// How a parameter's value is serialized (OpenAPI `style`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// `a,b` (path, header).
    Simple,
    /// `.a.b` (path).
    Label,
    /// `;name=a` (path).
    Matrix,
    /// `name=a&name=b` (query, cookie).
    Form,
    /// `name=a%20b` (query arrays).
    SpaceDelimited,
    /// `name=a|b` (query arrays).
    PipeDelimited,
    /// `name[key]=value` (query objects).
    DeepObject,
}

/// A declared parameter of an operation.
#[derive(Debug, Clone)]
pub struct Parameter {
    /// Name; lower-case for headers.
    pub name: String,
    /// Where it is sent.
    pub location: Location,
    /// Whether it must be present (always for path parameters).
    pub required: bool,
    /// Serialization style.
    pub style: Style,
    /// Whether arrays and objects are exploded.
    pub explode: bool,
    /// The schema, if any.
    pub schema: Option<Arc<CompiledSchema>>,
    /// Whether the value is a JSON document (`content: application/json`).
    pub json: bool,
}

impl Parameter {
    /// Reads a resolved parameter object. Returns `None` for headers OpenAPI ignores.
    pub(crate) fn parse(
        documents: &mut Documents<'_>,
        at: &Located,
        dialect: Dialect,
    ) -> Result<Option<Self>, SpecError> {
        let invalid = |problem: &str| SpecError::invalid(&at.file, &at.pointer, problem);
        let value = at.value().ok_or_else(|| invalid("parameter is missing"))?;
        let text = |key: &str| value.get(key).and_then(Value::as_str);
        let location = match text("in") {
            Some("path") => Location::Path,
            Some("query") => Location::Query,
            Some("header") => Location::Header,
            Some("cookie") => Location::Cookie,
            _ => return Err(invalid("parameter `in` must be path, query, header or cookie")),
        };
        let mut name = text("name")
            .ok_or_else(|| invalid("parameter needs a `name`"))?
            .to_owned();
        if location == Location::Header {
            name.make_ascii_lowercase();
            if IGNORED_HEADERS.contains(&name.as_str()) {
                return Ok(None);
            }
        }
        let style =
            parse_style(text("style"), location).ok_or_else(|| invalid("unsupported parameter style"))?;
        let explode = value
            .get("explode")
            .and_then(Value::as_bool)
            .unwrap_or(style == Style::Form);
        let required =
            location == Location::Path || value.get("required").and_then(Value::as_bool) == Some(true);
        let (schema, json) = parameter_schema(documents, at, dialect)?;
        Ok(Some(Self {
            name,
            location,
            required,
            style,
            explode,
            schema,
            json,
        }))
    }
}

fn parse_style(style: Option<&str>, location: Location) -> Option<Style> {
    let style = match style {
        None => match location {
            Location::Path | Location::Header => Style::Simple,
            Location::Query | Location::Cookie => Style::Form,
        },
        Some("simple") => Style::Simple,
        Some("label") => Style::Label,
        Some("matrix") => Style::Matrix,
        Some("form") => Style::Form,
        Some("spaceDelimited") => Style::SpaceDelimited,
        Some("pipeDelimited") => Style::PipeDelimited,
        Some("deepObject") => Style::DeepObject,
        Some(_) => return None,
    };
    let allowed = match location {
        Location::Path => matches!(style, Style::Simple | Style::Label | Style::Matrix),
        Location::Query => matches!(
            style,
            Style::Form | Style::SpaceDelimited | Style::PipeDelimited | Style::DeepObject
        ),
        Location::Header => style == Style::Simple,
        Location::Cookie => style == Style::Form,
    };
    allowed.then_some(style)
}

/// The parameter's compiled schema, from `schema` or from its single `content` entry.
fn parameter_schema(
    documents: &mut Documents<'_>,
    at: &Located,
    dialect: Dialect,
) -> Result<(Option<Arc<CompiledSchema>>, bool), SpecError> {
    let value = at.value().cloned().unwrap_or(Value::Null);
    let (pointer, json) = if value.get("schema").is_some() {
        (format!("{}/schema", at.pointer), false)
    } else if let Some(Value::Mapping(content)) = value.get("content") {
        let Some((media, _)) = content.iter().next() else {
            return Ok((None, false));
        };
        let media = media.as_str().unwrap_or_default();
        let json = media.contains("json");
        let token = crate::json_pointer::escape_token(media);
        (format!("{}/content/{token}/schema", at.pointer), json)
    } else {
        return Ok((None, false));
    };
    let located = Located {
        file: at.file.clone(),
        root: at.root.clone(),
        pointer,
    };
    if located.value().is_none() {
        return Ok((None, json));
    }
    compile_at(documents, &located, dialect).map(|schema| (Some(schema), json))
}

/// Bundles and compiles the schema at `at`.
pub(crate) fn compile_at(
    documents: &mut Documents<'_>,
    at: &Located,
    dialect: Dialect,
) -> Result<Arc<CompiledSchema>, SpecError> {
    let bundled = bundle(documents, at, dialect)?;
    CompiledSchema::compile(&bundled)
        .map(Arc::new)
        .map_err(|problem| SpecError::invalid(&at.file, &at.pointer, format!("schema: {problem}")))
}
