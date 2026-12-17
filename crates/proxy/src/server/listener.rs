use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use openfirewall_config::model::AlpnProtocol;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::connection::serve_connection;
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
}

impl ConnectionTask {
    async fn run(self, ctx: AcceptContext) {
        // Released when the connection ends.
        let _permit = self.permit;
        if let Err(error) = self.stream.set_nodelay(true) {
            tracing::debug!(error = %error, "set_nodelay failed");
        }
        let conn = |sni: Option<&str>| {
            Arc::new(ConnInfo {
                listener: self.name.clone(),
                peer: self.peer,
                tls: sni.is_some(),
                sni: sni.map(str::to_owned),
            })
        };
        let Some(acceptor) = self.tls else {
            serve_connection(self.stream, conn(None), ctx.shared, &self.protocols, ctx.shutdown).await;
            return;
        };
        let handshake_timeout = ctx.shared.load().snapshot.limits.handshake_timeout.get();
        match tokio::time::timeout(handshake_timeout, acceptor.accept(self.stream)).await {
            Ok(Ok(stream)) => {
                // The SNI resolver refuses handshakes without a server name, so it is set.
                let conn = conn(Some(stream.get_ref().1.server_name().unwrap_or_default()));
                serve_connection(stream, conn, ctx.shared, &self.protocols, ctx.shutdown).await;
            }
            Ok(Err(error)) => tracing::debug!(peer = %self.peer, error = %error, "TLS handshake failed"),
            Err(_) => tracing::debug!(peer = %self.peer, "TLS handshake timed out"),
        }
    }
}
