use openfirewall_core::Reason;
use openfirewall_http::{MultipartError, MultipartEvent, MultipartScanner, PartHeaders, php_var_name};
use serde_json::Value as Json;

use super::form_check::Fields;
use crate::{MediaEntry, Shape};

/// Largest simple (non-file) multipart field buffered for validation.
const MAX_FIELD_BYTES: usize = 64 * 1024;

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
            MultipartEvent::PartStart(headers) => self.start_part(headers)?,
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

    fn start_part(&mut self, headers: PartHeaders) -> Result<(), Reason> {
        let declared = self.shape.properties.contains_key(&headers.name);
        if !self.forbidden.is_empty() && !php_agrees(&headers) {
            return Err(Reason::ParamUnknown);
        }
        if !declared && (!self.shape.additional || self.php_forbidden(&headers.name)) {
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
        Ok(())
    }

    /// Whether PHP registers `name` as a forbidden field (`.method` is `_method`).
    fn php_forbidden(&self, name: &str) -> bool {
        php_var_name(name.as_bytes())
            .is_some_and(|var| self.forbidden.iter().any(|f| f.as_bytes() == var.name.as_slice()))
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

/// Whether PHP reads the same field name as the strict parser (php-src PHP-8.3
/// `main/rfc1867.c`). Where they differ (`name='_method'`), the name checked is not the one
/// the application sees.
fn php_agrees(headers: &PartHeaders) -> bool {
    headers.php_name.as_deref() == Some(headers.name.as_bytes())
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
