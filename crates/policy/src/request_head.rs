use std::net::IpAddr;

use http::{HeaderMap, Method, Uri, Version};

/// The parts of a request the policy looks at. The body is never needed.
#[derive(Debug, Clone, Copy)]
pub struct RequestHead<'a> {
    /// TCP peer address.
    pub peer: IpAddr,
    /// Request method.
    pub method: &'a Method,
    /// Request target, as received.
    pub uri: &'a Uri,
    /// HTTP version.
    pub version: Version,
    /// Request headers.
    pub headers: &'a HeaderMap,
    /// TLS server name the client sent, for TLS connections.
    pub sni: Option<&'a str>,
}
