use openfirewall_core::Reason;
use openfirewall_http::MediaType;

use crate::{MediaEntry, Operation};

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
