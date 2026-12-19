use std::net::IpAddr;

/// What a PROXY protocol header said about the connection a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyOrigin {
    /// The listener takes no PROXY header: the client is found from the peer and its
    /// forwarding headers.
    #[default]
    None,
    /// A trusted load balancer named this client.
    Client(IpAddr),
    /// The balancer's own connection (v2 `LOCAL`, health checks): the peer is the client.
    Balancer,
}
