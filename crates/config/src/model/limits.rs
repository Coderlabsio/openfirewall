use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{ByteSize, HumanDuration};

/// Defaults applied to every site.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// Resource limits.
    #[serde(default)]
    pub limits: Limits,
}

/// Resource limits for connections and request heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Maximum size of the request line plus headers (HTTP/1.1) or header list (HTTP/2).
    pub header_bytes: ByteSize,
    /// Maximum number of request headers (HTTP/1.1).
    pub headers_count: u32,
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
            idle_timeout: HumanDuration::from_secs(75),
            handshake_timeout: HumanDuration::from_secs(10),
            max_connections: 10_000,
        }
    }
}
