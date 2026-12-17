use std::net::IpAddr;

use openfirewall_core::Decision;

/// The client as OpenFirewall sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientOrigin {
    /// The real client address.
    pub ip: IpAddr,
    /// Whether the TCP peer is a trusted proxy.
    pub via_trusted_proxy: bool,
}

/// Result of the connection-level checks for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    /// The resolved client.
    pub client: ClientOrigin,
    /// Index into [`Snapshot::sites`](crate::Snapshot::sites), if the host matched.
    pub site: Option<usize>,
    /// Allow, or deny with a reason.
    pub decision: Decision,
}
