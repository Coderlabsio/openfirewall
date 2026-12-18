use std::net::SocketAddr;

use schemars::JsonSchema;
use serde::Deserialize;

/// The admin endpoint: `/metrics` (Prometheus), `/health` and `/ready`. Bind it to a
/// loopback or internal address; it has no authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    /// Address to listen on (`127.0.0.1:9900`). Read at startup.
    pub bind: SocketAddr,
}
