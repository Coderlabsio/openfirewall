use std::net::IpAddr;

use openfirewall_core::{Decision, Mode};

use crate::Route;

/// The client as OpenFirewall sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientOrigin {
    /// The real client address.
    pub ip: IpAddr,
    /// Whether the TCP peer is a trusted proxy.
    pub via_trusted_proxy: bool,
}

/// The result of evaluating one request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}
