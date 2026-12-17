use http::{Response, StatusCode};
use openfirewall_core::Reason;

use super::body::{ProxyBody, empty};

/// Status for a request OpenFirewall answers itself. The body is always empty, so the
/// response reveals nothing beyond the status (PLAN §8; configurable pages come later).
pub(crate) fn status_for(reason: Reason) -> StatusCode {
    match reason {
        // PLAN §9 step 4: an unknown host gets 421 Misdirected Request (RFC 9110 §15.5.20).
        Reason::HostUnknown => StatusCode::MISDIRECTED_REQUEST,
        Reason::UpgradeNotAllowed => StatusCode::NOT_FOUND,
        Reason::IpDenied => StatusCode::FORBIDDEN,
        Reason::UpstreamUnavailable => StatusCode::BAD_GATEWAY,
        Reason::UpstreamTimeout => StatusCode::GATEWAY_TIMEOUT,
    }
}

pub(crate) fn deny_response(reason: Reason) -> Response<ProxyBody> {
    let mut response = Response::new(empty());
    *response.status_mut() = status_for(reason);
    response
}
