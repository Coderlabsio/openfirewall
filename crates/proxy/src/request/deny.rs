use std::time::SystemTime;

use http::Response;
use openfirewall_core::Reason;
use openfirewall_policy::Snapshot;
use openfirewall_responses::RenderContext;

use super::body::{ProxyBody, full};

/// What a deny response may show about the request.
pub(crate) struct DenyContext<'a> {
    pub(crate) site: Option<usize>,
    pub(crate) request_id: &'a str,
    pub(crate) host: &'a str,
    /// Seconds until a rate-limited client may retry.
    pub(crate) retry_after: Option<u64>,
}

/// The response OpenFirewall sends for `reason`, built from the snapshot's deny policies.
pub(crate) fn deny_response(
    snapshot: &Snapshot,
    reason: Reason,
    ctx: &DenyContext<'_>,
) -> Response<ProxyBody> {
    let timestamp = httpdate::fmt_http_date(SystemTime::now());
    let rendered = snapshot.respond(
        ctx.site,
        &RenderContext {
            reason,
            request_id: ctx.request_id,
            host: ctx.host,
            timestamp: &timestamp,
            retry_after: ctx.retry_after,
        },
    );
    let mut response = Response::new(full(rendered.body));
    *response.status_mut() = rendered.status;
    *response.headers_mut() = rendered.headers;
    response
}
