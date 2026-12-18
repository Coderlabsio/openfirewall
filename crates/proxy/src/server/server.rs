use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use openfirewall_config::Config;
use openfirewall_config::model::Listener;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::listener::{AcceptContext, BoundSocket};
use super::reloader::{Reloader, StartupSettings, load};
use super::watcher::spawn_watcher;
use crate::ProxyError;
use crate::runtime::SharedRuntime;
use crate::tls::server_config;

/// A running proxy: listeners bound, connections being served.
pub struct Server {
    reloader: Reloader,
    local_addrs: Vec<(String, SocketAddr)>,
    watched_files: Vec<PathBuf>,
    tracker: TaskTracker,
    shutdown: CancellationToken,
}

impl Server {
    /// Loads the configuration, binds every listener and starts accepting connections.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if the configuration is invalid or an address cannot be bound.
    /// Nothing keeps running on error.
    pub async fn start(config_path: &Path) -> Result<Self, ProxyError> {
        let (config, runtime) = load(config_path.to_owned()).await?;
        let runtime = Arc::new(runtime);
        crate::upstream::start_health_checks(&runtime);
        let shared: SharedRuntime = Arc::new(ArcSwap::new(runtime));
        let sockets = bind_all(&config.listeners, &shared).await?;

        let ctx = AcceptContext {
            shared: shared.clone(),
            permits: Arc::new(Semaphore::new(
                usize::try_from(config.defaults.limits.max_connections).unwrap_or(1),
            )),
            tracker: TaskTracker::new(),
            shutdown: CancellationToken::new(),
        };
        let mut local_addrs = Vec::with_capacity(sockets.len());
        for socket in sockets {
            let addr = socket.tcp.local_addr().map_err(|source| ProxyError::Bind {
                listener: socket.name.to_string(),
                addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                source,
            })?;
            local_addrs.push((socket.name.to_string(), addr));
            ctx.tracker.spawn(socket.accept_loop(ctx.clone()));
        }

        let watched_files = watched_files(&config, &shared.load().snapshot.files);
        Ok(Self {
            reloader: Reloader::new(config_path.to_owned(), shared, StartupSettings::of(&config)),
            local_addrs,
            watched_files,
            tracker: ctx.tracker,
            shutdown: ctx.shutdown,
        })
    }

    /// The bound addresses, by listener name (useful when binding port 0).
    #[must_use]
    pub fn local_addrs(&self) -> &[(String, SocketAddr)] {
        &self.local_addrs
    }

    /// Loads, compiles and swaps in the configuration. On error the running one stays.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if the new configuration cannot be loaded or compiled.
    pub async fn reload(&self) -> Result<(), ProxyError> {
        self.reloader.reload().await
    }

    /// Reloads automatically when configuration or certificate files change.
    ///
    /// # Errors
    /// Returns [`ProxyError::Watch`] if the files cannot be watched.
    pub fn watch_files(&self) -> Result<(), ProxyError> {
        spawn_watcher(
            &self.watched_files,
            self.reloader.clone(),
            &self.tracker,
            self.shutdown.clone(),
        )
    }

    /// Stops accepting, lets in-flight requests finish for up to `grace`, then returns.
    pub async fn shutdown(self, grace: Duration) {
        self.shutdown.cancel();
        self.tracker.close();
        if tokio::time::timeout(grace, self.tracker.wait()).await.is_err() {
            tracing::warn!(
                ?grace,
                "connections still open after the grace period; closing them"
            );
        }
    }
}

/// Binds every address first, so a failure leaves nothing running.
async fn bind_all(listeners: &[Listener], shared: &SharedRuntime) -> Result<Vec<BoundSocket>, ProxyError> {
    let mut sockets = Vec::new();
    for listener in listeners {
        let tls = match listener.tls.settings() {
            Some(settings) => Some(TlsAcceptor::from(
                server_config(settings, &listener.protocols, shared.clone()).map_err(|source| {
                    ProxyError::Tls {
                        listener: listener.name.clone(),
                        source,
                    }
                })?,
            )),
            None => None,
        };
        let name: Arc<str> = Arc::from(listener.name.as_str());
        let protocols: Arc<[_]> = Arc::from(listener.protocols.as_slice());
        for addr in &listener.bind {
            let tcp = TcpListener::bind(addr).await.map_err(|source| ProxyError::Bind {
                listener: listener.name.clone(),
                addr: *addr,
                source,
            })?;
            sockets.push(BoundSocket {
                name: name.clone(),
                tcp,
                tls: tls.clone(),
                protocols: protocols.clone(),
            });
        }
    }
    Ok(sockets)
}

/// Config files, certificates, and the specs and templates the snapshot was built from.
fn watched_files(config: &Config, snapshot_files: &[PathBuf]) -> Vec<PathBuf> {
    let certs = config
        .sites
        .iter()
        .filter_map(|site| site.tls.as_ref())
        .flat_map(|tls| [tls.cert_file.clone(), tls.key_file.clone()]);
    config
        .files
        .iter()
        .cloned()
        .chain(certs)
        .chain(snapshot_files.iter().cloned())
        .collect()
}
