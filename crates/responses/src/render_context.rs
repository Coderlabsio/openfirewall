use http::StatusCode;
use openfirewall_core::Reason;

/// The facts a deny response may show.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    /// Why the request was denied. Rendered only with `expose_reason: true`.
    pub reason: Reason,
    /// The request id, also sent as `X-Request-Id`.
    pub request_id: &'a str,
    /// The host the client asked for.
    pub host: &'a str,
    /// When the request was denied, as the caller formats it.
    pub timestamp: &'a str,
    /// Seconds until a rate-limited client may retry.
    pub retry_after: Option<u64>,
}

/// [`RenderContext`] plus what the chosen response adds.
pub(crate) struct Values<'a> {
    pub(crate) context: &'a RenderContext<'a>,
    pub(crate) status: StatusCode,
    pub(crate) expose_reason: bool,
}
