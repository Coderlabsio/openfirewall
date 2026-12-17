use std::net::IpAddr;

use http::{HeaderMap, Method};

/// The parts of a request the connection-level checks look at.
#[derive(Debug, Clone, Copy)]
pub struct RequestHead<'a> {
    /// TCP peer address.
    pub peer: IpAddr,
    /// Request method.
    pub method: &'a Method,
    /// `Host` (HTTP/1.1) or `:authority` (HTTP/2), if present and unambiguous.
    pub authority: Option<&'a str>,
    /// Request headers.
    pub headers: &'a HeaderMap,
}
