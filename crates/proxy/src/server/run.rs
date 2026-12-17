use std::path::Path;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};

use super::server::Server;
use crate::ProxyError;

/// How long in-flight requests get to finish after SIGTERM/SIGINT.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Runs the proxy until SIGTERM or SIGINT. SIGHUP and file changes reload the configuration.
///
/// # Errors
/// Returns [`ProxyError`] if startup fails. Reload failures are logged, never fatal.
pub async fn run(config_path: &Path) -> Result<(), ProxyError> {
    let mut hangup = signal(SignalKind::hangup()).map_err(ProxyError::Signal)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(ProxyError::Signal)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(ProxyError::Signal)?;

    let server = Server::start(config_path).await?;
    server.watch_files()?;
    for (listener, addr) in server.local_addrs() {
        tracing::info!(listener, %addr, "listening");
    }

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                if let Err(error) = server.reload().await {
                    tracing::error!(error = %error, "reload failed; keeping the running configuration");
                }
            }
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    tracing::info!("shutting down");
    server.shutdown(SHUTDOWN_GRACE).await;
    Ok(())
}
