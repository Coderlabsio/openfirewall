use schemars::JsonSchema;
use serde::Deserialize;

use openfirewall_core::Mode;

use super::ResponseHeaders;
use crate::values::{ByteSize, HumanDuration};

/// Defaults applied to every site.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// `enforce` or `monitor`, for sites that do not set `mode`.
    #[serde(default)]
    pub mode: Mode,
    /// Resource limits.
    #[serde(default)]
    pub limits: Limits,
    /// Headers removed from and added to every response.
    #[serde(default)]
    pub response_headers: ResponseHeaders,
}

/// Resource limits for connections and request heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Maximum size of the request line plus headers (HTTP/1.1) or header list (HTTP/2).
    pub header_bytes: ByteSize,
    /// Maximum number of request headers (HTTP/1.1).
    pub headers_count: u32,
    /// Maximum size of the request target (path and query).
    pub uri_bytes: ByteSize,
    /// Largest request body. Sites, operations and rules may change it.
    pub body_bytes: ByteSize,
    /// Time from receiving the request head until the upstream's response headers, upload
    /// included. Default: the upstream's `timeouts.response_headers`.
    pub request_timeout: Option<HumanDuration>,
    /// How long a connection may wait for the next request's headers.
    pub idle_timeout: HumanDuration,
    /// How long a TLS handshake may take.
    pub handshake_timeout: HumanDuration,
    /// Maximum simultaneous client connections for the whole process.
    pub max_connections: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header_bytes: ByteSize::new(16 * 1024),
            headers_count: 100,
            uri_bytes: ByteSize::new(8 * 1024),
            body_bytes: ByteSize::new(10 * 1024 * 1024),
            request_timeout: None,
            idle_timeout: HumanDuration::from_secs(75),
            handshake_timeout: HumanDuration::from_secs(10),
            max_connections: 10_000,
        }
    }
}
