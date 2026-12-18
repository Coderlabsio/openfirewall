use std::net::IpAddr;
use std::time::Duration;

use openfirewall_core::{Decision, Mode};

use crate::{BodyRules, Route};

/// The client as OpenFirewall sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientOrigin {
    /// The real client address.
    pub ip: IpAddr,
    /// Whether the TCP peer is a trusted proxy.
    pub via_trusted_proxy: bool,
}

/// The result of evaluating one request head.
#[derive(Debug, Clone)]
pub struct Verdict<'s> {
    /// The resolved client.
    pub client: ClientOrigin,
    /// Index into [`Snapshot::sites`](crate::Snapshot::sites), if the host matched.
    pub site: Option<usize>,
    /// Allow, would deny (monitor) or deny, with the reason.
    pub decision: Decision,
    /// The site's mode, if the host matched.
    pub mode: Option<Mode>,
    /// What declared the request, or the rule that denied it.
    pub route: Option<Route<'s>>,
    /// The query string to forward instead of the original (undeclared parameters
    /// stripped).
    pub query: Option<String>,
    /// What the body must respect while it is read.
    pub body: BodyRules<'s>,
    /// Deadline from the request head until the upstream's response headers. `None`: the
    /// upstream's `timeouts.response_headers`.
    pub request_timeout: Option<Duration>,
    /// Seconds until a rate-limited client may retry.
    pub retry_after: Option<u64>,
    /// Request headers removed before forwarding (gate secrets with `strip_after_check`).
    pub strip_headers: &'s [http::HeaderName],
}
