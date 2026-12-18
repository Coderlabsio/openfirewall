use openfirewall_core::Reason;
use openfirewall_http::{MediaType, MultipartError, MultipartEvent, MultipartScanner, parse_query};
use serde_json::{Map, Value as Json};

use crate::strict_json::parse_strict;
use crate::{MediaEntry, Operation, Shape};

/// Largest simple (non-file) multipart field buffered for validation.
const MAX_FIELD_BYTES: usize = 64 * 1024;

/// How a body is checked once its media type is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyKind {
    /// Read whole, parsed and validated.
    Json,
    /// Read whole, decoded and validated.
    Form,
    /// Parsed while it streams; simple fields validated at the end.
    Multipart {
        /// The boundary from `Content-Type`.
        boundary: String,
    },
    /// Only its size is checked.
    Opaque,
}

/// What the body of a request to an operation must look like.
#[derive(Debug, Clone)]
pub struct BodyPlan<'s> {
    /// How it is checked.
    pub kind: BodyKind,
    /// The declared media type it matched.
    pub entry: &'s MediaEntry,
}

impl Operation {
    /// Matches the request's `Content-Type` with the declared request body (PLAN §9
    /// step 9, before any byte is read). `Ok(None)`: no body is sent and none is required.
    ///
    /// # Errors
    /// `content_type_not_allowed` for an undeclared body or media type,
    /// `body_schema_invalid` for a missing required body.
    pub fn plan_body(
        &self,
        has_body: bool,
        content_type: Option<&str>,
    ) -> Result<Option<BodyPlan<'_>>, Reason> {
        let declared = self.details.body.as_ref();
        if !has_body {
            return match declared {
                Some(body) if body.required => Err(Reason::BodySchemaInvalid),
                _ => Ok(None),
            };
        }
        let body = declared.ok_or(Reason::ContentTypeNotAllowed)?;
        let media = content_type
            .and_then(MediaType::parse)
            .ok_or(Reason::ContentTypeNotAllowed)?;
        let entry = body
            .select(media.essence())
            .ok_or(Reason::ContentTypeNotAllowed)?;
        let kind = if media.is_json() {
            BodyKind::Json
        } else if media.is_form() {
            BodyKind::Form
        } else if media.is_multipart_form() {
            let boundary = media.param("boundary").ok_or(Reason::ContentTypeNotAllowed)?;
            BodyKind::Multipart {
                boundary: boundary.to_owned(),
            }
        } else {
            BodyKind::Opaque
        };
        Ok(Some(BodyPlan { kind, entry }))
    }
}

impl MediaEntry {
    /// Validates a whole JSON body.
    ///
    /// # Errors
    /// `body_schema_invalid` if it does not parse (or repeats a key) or does not match.
    pub fn check_json(&self, bytes: &[u8]) -> Result<(), Reason> {
        let value = parse_strict(bytes).ok_or(Reason::BodySchemaInvalid)?;
        self.check_value(&value)
    }

    /// Validates a whole `application/x-www-form-urlencoded` body. Keys in `forbidden`
    /// are refused unless the schema declares them.
    ///
    /// # Errors
    /// `param_unknown` for a forbidden key, `body_schema_invalid` otherwise.
    pub fn check_form(&self, bytes: &[u8], forbidden: &[&str]) -> Result<(), Reason> {
        let text = std::str::from_utf8(bytes).map_err(|_| Reason::BodySchemaInvalid)?;
        let pairs = parse_query(text).map_err(|_| Reason::BodySchemaInvalid)?;
        let shape = self.shape();
        let mut fields = Fields::default();
        for pair in &pairs {
            if forbidden.contains(&pair.key.as_str()) && !shape.properties.contains_key(&pair.key) {
                return Err(Reason::ParamUnknown);
            }
            fields.add(&shape, &pair.key, shape.property(&pair.key).coerce(&pair.value))?;
        }
        self.check_value(&Json::Object(fields.0))
    }

    fn check_value(&self, value: &Json) -> Result<(), Reason> {
        match &self.schema {
            Some(schema) if !schema.is_valid(value) => Err(Reason::BodySchemaInvalid),
            _ => Ok(()),
        }
    }

    fn shape(&self) -> Shape {
        self.schema
            .as_ref()
            .map_or_else(Shape::default, |s| s.shape().clone())
    }
}

/// Form fields gathered into an object; a repeated name is allowed for array properties.
#[derive(Default)]
struct Fields(Map<String, Json>);

impl Fields {
    fn add(&mut self, shape: &Shape, name: &str, value: Json) -> Result<(), Reason> {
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

/// Checks a `multipart/form-data` body as its events arrive.
pub struct MultipartCheck<'s> {
    entry: &'s MediaEntry,
    shape: Shape,
    forbidden: Vec<String>,
    fields: Fields,
    current: Option<Part>,
}

struct Part {
    name: String,
    file: bool,
    data: Vec<u8>,
}

impl<'s> MultipartCheck<'s> {
    /// A check against `entry`, refusing undeclared `forbidden` field names.
    #[must_use]
    pub fn new(entry: &'s MediaEntry, forbidden: &[&str]) -> Self {
        Self {
            entry,
            shape: entry.shape(),
            forbidden: forbidden.iter().map(|f| (*f).to_owned()).collect(),
            fields: Fields::default(),
            current: None,
        }
    }

    /// Takes one parser event.
    ///
    /// # Errors
    /// The reason to deny the request.
    pub fn on_event(&mut self, event: MultipartEvent<'_>) -> Result<(), Reason> {
        match event {
            MultipartEvent::PartStart(headers) => {
                let declared = self.shape.properties.contains_key(&headers.name);
                if !declared && (!self.shape.additional || self.forbidden.contains(&headers.name)) {
                    return Err(Reason::ParamUnknown);
                }
                if let Some(expected) = self.entry.part_types.get(&headers.name) {
                    let given = headers.content_type.as_deref().unwrap_or("text/plain");
                    let given = given.split(';').next().unwrap_or_default().trim();
                    if !media_matches(expected, given) {
                        return Err(Reason::ContentTypeNotAllowed);
                    }
                }
                if headers
                    .filename
                    .as_deref()
                    .is_some_and(|name| name.contains(['/', '\\', '\0']))
                {
                    return Err(Reason::BodySchemaInvalid);
                }
                self.current = Some(Part {
                    name: headers.name,
                    file: headers.filename.is_some(),
                    data: Vec::new(),
                });
            }
            MultipartEvent::Data(bytes) => {
                if let Some(part) = self.current.as_mut().filter(|part| !part.file) {
                    if part.data.len() + bytes.len() > MAX_FIELD_BYTES {
                        return Err(Reason::BodyTooLarge);
                    }
                    part.data.extend_from_slice(bytes);
                }
            }
            MultipartEvent::PartEnd => {
                let part = self.current.take().ok_or(Reason::BodySchemaInvalid)?;
                let value = if part.file {
                    // Files are not read: they stand in as empty strings (format: binary).
                    Json::String(String::new())
                } else {
                    let text = String::from_utf8(part.data).map_err(|_| Reason::BodySchemaInvalid)?;
                    self.shape.property(&part.name).coerce(&text)
                };
                self.fields.add(&self.shape, &part.name, value)?;
            }
        }
        Ok(())
    }

    /// Parses `chunk` with `scanner` and checks each event.
    ///
    /// # Errors
    /// The reason to deny the request.
    pub fn feed(&mut self, scanner: &mut MultipartScanner, chunk: &[u8]) -> Result<(), Reason> {
        scanner
            .feed(chunk, &mut |event| self.on_event(event).map_err(Refusal))
            .map_err(|refusal: Refusal| refusal.0)
    }

    /// Validates the simple fields gathered once the body has ended.
    ///
    /// # Errors
    /// `body_schema_invalid` if they do not match the schema.
    pub fn finish(self) -> Result<(), Reason> {
        self.entry.check_value(&Json::Object(self.fields.0))
    }
}

/// A deny reason passed through the multipart parser.
struct Refusal(Reason);

impl From<MultipartError> for Refusal {
    fn from(error: MultipartError) -> Self {
        Self(multipart_reason(error))
    }
}

/// Maps parser errors to deny reasons.
#[must_use]
pub fn multipart_reason(error: MultipartError) -> Reason {
    match error {
        MultipartError::TooManyParts => Reason::BodyTooLarge,
        MultipartError::Malformed | MultipartError::Truncated => Reason::BodySchemaInvalid,
    }
}

fn media_matches(expected: &str, given: &str) -> bool {
    expected.split(',').map(str::trim).any(|range| {
        range == "*/*"
            || range == given
            || range
                .strip_suffix("/*")
                .is_some_and(|kind| given.split('/').next() == Some(kind))
    })
}
