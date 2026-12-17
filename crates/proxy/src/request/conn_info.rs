use std::net::SocketAddr;
use std::sync::Arc;

/// Facts about the client connection a request arrived on.
#[derive(Debug)]
pub(crate) struct ConnInfo {
    pub(crate) listener: Arc<str>,
    pub(crate) peer: SocketAddr,
    pub(crate) tls: bool,
    /// The TLS server name (SNI) the client asked for.
    pub(crate) sni: Option<String>,
}
