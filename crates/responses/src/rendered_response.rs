use bytes::Bytes;
use http::{HeaderMap, StatusCode};

/// A complete deny response, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedResponse {
    /// Status code.
    pub status: StatusCode,
    /// Headers, including `Content-Type` when there is a body.
    pub headers: HeaderMap,
    /// Body; empty without a template.
    pub body: Bytes,
}
