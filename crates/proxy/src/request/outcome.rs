use std::time::Duration;

use http::Response;
use openfirewall_config::values::TargetUrl;
use openfirewall_core::{Decision, Reason};

use super::body::ProxyBody;

/// What happened to a request, for the response and the access log.
pub(crate) struct Outcome<'a> {
    pub(crate) response: Response<ProxyBody>,
    pub(crate) decision: Decision,
    /// Deny or would-deny reason, or the upstream failure on a forwarded request.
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
    pub(crate) fn denied(reason: Reason, response: Response<ProxyBody>) -> Self {
        Self {
            response,
            decision: Decision::Deny(reason),
            reason: Some(reason),
            upstream: None,
        }
    }

    /// Answered by the upstream; `decision` is allow or would-deny.
    pub(crate) fn forwarded(
        response: Response<ProxyBody>,
        decision: Decision,
        trace: UpstreamTrace<'a>,
    ) -> Self {
        Self {
            response,
            decision,
            reason: decision.reason(),
            upstream: Some(trace),
        }
    }

    /// Forwarded, but the upstream could not answer.
    pub(crate) fn upstream_failed(
        reason: Reason,
        decision: Decision,
        response: Response<ProxyBody>,
        trace: Option<UpstreamTrace<'a>>,
    ) -> Self {
        Self {
            response,
            decision,
            reason: Some(reason),
            upstream: trace,
        }
    }
}
