use std::net::SocketAddr;
use std::sync::Arc;

use openfirewall_policy::ProxyOrigin;

/// Facts about the client connection a request arrived on.
#[derive(Debug)]
pub(crate) struct ConnInfo {
    pub(crate) listener: Arc<str>,
    pub(crate) peer: SocketAddr,
    /// What the PROXY protocol header said, when the listener takes one.
    pub(crate) proxy: ProxyOrigin,
    /// The TLS client presented a certificate that verified (`client_auth`).
    pub(crate) client_cert: bool,
    pub(crate) tls: bool,
    /// The TLS server name (SNI) the client asked for.
    pub(crate) sni: Option<String>,
}
