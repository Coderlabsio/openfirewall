use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use openfirewall_config::model::UpstreamProtocol;
use openfirewall_config::values::TargetUrl;
use openfirewall_policy::{CompiledUpstream, Snapshot};

use super::connector::TargetConnector;
use super::tls_client::{client_config, server_name};
use crate::ProxyError;
use crate::request::UpstreamBody;

/// An HTTP client with its own connection pool for one target.
pub(crate) type HttpClient = Client<TargetConnector, UpstreamBody>;

/// Clients indexed by `[upstream][target]`, mirroring [`Snapshot::upstreams`].
#[derive(Debug)]
pub(crate) struct UpstreamClients {
    clients: Vec<Vec<HttpClient>>,
}

impl UpstreamClients {
    /// Builds every client. Reads CA files: blocking.
    pub(crate) fn new(snapshot: &Snapshot) -> Result<Self, ProxyError> {
        let clients = snapshot
            .upstreams
            .iter()
            .map(clients_for)
            .collect::<Result<_, _>>()?;
        Ok(Self { clients })
    }

    pub(crate) fn get(&self, upstream: usize, target: usize) -> Option<&HttpClient> {
        self.clients.get(upstream)?.get(target)
    }
}

fn clients_for(upstream: &CompiledUpstream) -> Result<Vec<HttpClient>, ProxyError> {
    let config = if upstream.targets.iter().any(TargetUrl::is_tls) {
        Some(client_config(upstream)?)
    } else {
        None
    };
    upstream
        .targets
        .iter()
        .map(|target| {
            let tls = match (&config, target.host()) {
                (Some(config), Some(host)) if target.is_tls() => {
                    let name = server_name(upstream, host).ok_or_else(|| ProxyError::UpstreamTls {
                        upstream: upstream.name.clone(),
                        problem: format!("{host:?} is not a valid TLS server name"),
                    })?;
                    Some((config.clone(), name))
                }
                _ => None,
            };
            let connector = TargetConnector {
                target: target.clone(),
                connect_timeout: upstream.timeouts.connect.get(),
                tls,
            };
            let mut builder = Client::builder(TokioExecutor::new());
            builder
                .pool_idle_timeout(upstream.timeouts.idle.get())
                .pool_timer(TokioTimer::new())
                .timer(TokioTimer::new());
            if upstream.protocol == UpstreamProtocol::Http2 {
                builder.http2_only(true);
            }
            Ok(builder.build(connector))
        })
        .collect()
}
