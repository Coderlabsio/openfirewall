use std::time::Duration;

use http::Response;
use openfirewall_config::values::TargetUrl;
use openfirewall_core::{Decision, Reason};

use super::body::ProxyBody;
use super::deny::deny_response;

/// What happened to a request, for the response and the access log.
pub(crate) struct Outcome<'a> {
    pub(crate) response: Response<ProxyBody>,
    pub(crate) decision: Decision,
    /// Deny reason, or the upstream failure on an allowed request.
    pub(crate) reason: Option<Reason>,
    pub(crate) upstream: Option<UpstreamTrace<'a>>,
}

/// Which upstream target was tried and how long it took to answer.
pub(crate) struct UpstreamTrace<'a> {
    pub(crate) name: &'a str,
    pub(crate) target: &'a TargetUrl,
    pub(crate) elapsed: Duration,
}

impl<'a> Outcome<'a> {
    pub(crate) fn denied(reason: Reason) -> Self {
        Self {
            response: deny_response(reason),
            decision: Decision::Deny(reason),
            reason: Some(reason),
            upstream: None,
        }
    }

    pub(crate) fn forwarded(response: Response<ProxyBody>, trace: UpstreamTrace<'a>) -> Self {
        Self {
            response,
            decision: Decision::Allow,
            reason: None,
            upstream: Some(trace),
        }
    }

    /// Allowed, but the upstream could not answer.
    pub(crate) fn upstream_failed(reason: Reason, trace: Option<UpstreamTrace<'a>>) -> Self {
        Self {
            response: deny_response(reason),
            decision: Decision::Allow,
            reason: Some(reason),
            upstream: trace,
        }
    }
}
