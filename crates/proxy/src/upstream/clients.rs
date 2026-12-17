use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use openfirewall_policy::Snapshot;

use super::connector::TargetConnector;

/// An HTTP/1.1 client with its own connection pool for one target.
pub(crate) type HttpClient = Client<TargetConnector, Incoming>;

/// Clients indexed by `[upstream][target]`, mirroring [`Snapshot::upstreams`].
#[derive(Debug)]
pub(crate) struct UpstreamClients {
    clients: Vec<Vec<HttpClient>>,
}

impl UpstreamClients {
    pub(crate) fn new(snapshot: &Snapshot) -> Self {
        let clients = snapshot
            .upstreams
            .iter()
            .map(|upstream| {
                upstream
                    .targets
                    .iter()
                    .map(|target| {
                        let connector = TargetConnector {
                            target: target.clone(),
                            connect_timeout: upstream.timeouts.connect.get(),
                        };
                        Client::builder(TokioExecutor::new())
                            .pool_idle_timeout(upstream.timeouts.idle.get())
                            .pool_timer(TokioTimer::new())
                            .build(connector)
                    })
                    .collect()
            })
            .collect();
        Self { clients }
    }

    pub(crate) fn get(&self, upstream: usize, target: usize) -> Option<&HttpClient> {
        self.clients.get(upstream)?.get(target)
    }
}
