use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use std::sync::atomic::Ordering;

use openfirewall_config::model::AlpnProtocol;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::connection::serve_connection;
use super::proxy_protocol::read_proxy_header;
use crate::metrics::METRICS;
use crate::request::ConnInfo;
use crate::runtime::SharedRuntime;

/// Pause after a failed `accept` (e.g. out of file descriptors) before trying again.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// One bound socket and how to serve it.
pub(crate) struct BoundSocket {
    pub(crate) name: Arc<str>,
    pub(crate) tcp: TcpListener,
    pub(crate) tls: Option<TlsAcceptor>,
    pub(crate) protocols: Arc<[AlpnProtocol]>,
    pub(crate) proxy_protocol: bool,
}

/// What every connection task shares.
#[derive(Clone)]
pub(crate) struct AcceptContext {
    pub(crate) shared: SharedRuntime,
    pub(crate) permits: Arc<Semaphore>,
    pub(crate) tracker: TaskTracker,
    pub(crate) shutdown: CancellationToken,
}

impl BoundSocket {
    /// Accepts connections until shutdown, one task per connection.
    pub(crate) async fn accept_loop(self, ctx: AcceptContext) {
        loop {
            let accepted = tokio::select! {
                () = ctx.shutdown.cancelled() => return,
                accepted = self.tcp.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(listener = %self.name, error = %error, "accept failed");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let Ok(permit) = ctx.permits.clone().try_acquire_owned() else {
                tracing::warn!(listener = %self.name, %peer, "max_connections reached; connection dropped");
                continue;
            };
            let task = ConnectionTask {
                stream,
                peer,
                permit,
                name: self.name.clone(),
                tls: self.tls.clone(),
                protocols: self.protocols.clone(),
                proxy_protocol: self.proxy_protocol,
            };
            ctx.tracker.spawn(task.run(ctx.clone()));
        }
    }
}

struct ConnectionTask {
    stream: TcpStream,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
    name: Arc<str>,
    tls: Option<TlsAcceptor>,
    protocols: Arc<[AlpnProtocol]>,
    proxy_protocol: bool,
}

impl ConnectionTask {
    async fn run(mut self, ctx: AcceptContext) {
        // Released when the connection ends.
        let _permit = self.permit;
        let _open = OpenConnection::count();
        if let Err(error) = self.stream.set_nodelay(true) {
            tracing::debug!(error = %error, "set_nodelay failed");
        }
        let handshake_timeout = ctx.shared.load().snapshot.limits.handshake_timeout.get();
        let mut proxied_client = None;
        if self.proxy_protocol {
            if !ctx.shared.load().snapshot.client_ip.is_trusted(self.peer.ip()) {
                tracing::warn!(listener = %self.name, peer = %self.peer, "PROXY protocol peer not in trusted_proxies; connection closed");
                return;
            }
            match tokio::time::timeout(handshake_timeout, read_proxy_header(&mut self.stream)).await {
                Ok(Ok(client)) => proxied_client = client,
                Ok(Err(error)) => {
                    tracing::debug!(peer = %self.peer, error = %error, "bad PROXY protocol header");
                    return;
                }
                Err(_) => {
                    tracing::debug!(peer = %self.peer, "PROXY protocol header timed out");
                    return;
                }
            }
        }
        let conn = |sni: Option<&str>, client_cert: bool| {
            Arc::new(ConnInfo {
                listener: self.name.clone(),
                peer: self.peer,
                proxied_client,
                client_cert,
                tls: sni.is_some(),
                sni: sni.map(str::to_owned),
            })
        };
        let Some(acceptor) = self.tls else {
            serve_connection(
                self.stream,
                conn(None, false),
                ctx.shared,
                &self.protocols,
                ctx.shutdown,
            )
            .await;
            return;
        };
        match tokio::time::timeout(handshake_timeout, acceptor.accept(self.stream)).await {
            Ok(Ok(stream)) => {
                // The SNI resolver refuses handshakes without a server name, so it is set.
                let session = stream.get_ref().1;
                // rustls only keeps peer certificates that passed the client verifier.
                let client_cert = session.peer_certificates().is_some_and(|certs| !certs.is_empty());
                let conn = conn(Some(session.server_name().unwrap_or_default()), client_cert);
                serve_connection(stream, conn, ctx.shared, &self.protocols, ctx.shutdown).await;
            }
            Ok(Err(error)) => tracing::debug!(peer = %self.peer, error = %error, "TLS handshake failed"),
            Err(_) => tracing::debug!(peer = %self.peer, "TLS handshake timed out"),
        }
    }
}

/// Counts a connection in `openfirewall_connections_open` while it lives.
struct OpenConnection;

impl OpenConnection {
    fn count() -> Self {
        METRICS.connections_open.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        METRICS.connections_open.fetch_sub(1, Ordering::Relaxed);
    }
}
