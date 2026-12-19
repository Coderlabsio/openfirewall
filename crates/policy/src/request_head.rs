use std::net::IpAddr;
use std::time::Instant;

use http::{HeaderMap, Method, Uri, Version};

use crate::ProxyOrigin;

/// The parts of a request the policy looks at before reading its body.
#[derive(Debug, Clone, Copy)]
pub struct RequestHead<'a> {
    /// TCP peer address.
    pub peer: IpAddr,
    /// What a trusted load balancer's PROXY protocol header said. On such a connection
    /// forwarding headers (`X-Forwarded-*`, `CF-Connecting-IP`…) come from the client and
    /// are neither read nor trusted.
    pub proxy: ProxyOrigin,
    /// The connection presented a client certificate the listener verified.
    pub client_cert: bool,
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
    /// What is known of the body before reading it.
    pub body: BodyHint,
    /// When the request arrived, for rate limits.
    pub now: Instant,
}

/// What is known of a request body from its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyHint {
    /// The request has no body at all.
    pub empty: bool,
    /// Its exact length, when `Content-Length` (or the HTTP/2 stream) says.
    pub length: Option<u64>,
}

impl Default for BodyHint {
    /// No body.
    fn default() -> Self {
        Self {
            empty: true,
            length: Some(0),
        }
    }
}

impl BodyHint {
    /// Whether there may be body bytes.
    #[must_use]
    pub fn present(self) -> bool {
        !self.empty && self.length != Some(0)
    }
}
