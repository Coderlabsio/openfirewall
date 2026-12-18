use std::path::PathBuf;
use std::sync::Arc;

use openfirewall_config::Config;
use openfirewall_config::model::{Limits, Listener, Logging};
use tokio::sync::Mutex;

use crate::runtime::SharedRuntime;
use crate::{ProxyError, Runtime};

/// Loads and compiles the configuration off the async threads.
pub(crate) async fn load(path: PathBuf) -> Result<(Config, Runtime), ProxyError> {
    tokio::task::spawn_blocking(move || {
        let config = openfirewall_config::load(&path)?;
        let runtime = Runtime::build(&config)?;
        Ok((config, runtime))
    })
    .await?
}

/// Settings read once at startup; a reload that changes them only logs a warning.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StartupSettings {
    pub(crate) listeners: Vec<Listener>,
    pub(crate) logging: Logging,
    pub(crate) max_connections: u32,
}

impl StartupSettings {
    pub(crate) fn of(config: &Config) -> Self {
        let Limits { max_connections, .. } = config.defaults.limits;
        Self {
            listeners: config.listeners.clone(),
            logging: config.logging,
            max_connections,
        }
    }
}

/// Swaps in a freshly compiled runtime. On any error the running one stays.
#[derive(Clone)]
pub(crate) struct Reloader {
    inner: Arc<Inner>,
}

struct Inner {
    config_path: PathBuf,
    shared: SharedRuntime,
    startup: StartupSettings,
    /// Serialises reloads so a slow, older load never overwrites a newer one.
    lock: Mutex<()>,
}

impl Reloader {
    pub(crate) fn new(config_path: PathBuf, shared: SharedRuntime, startup: StartupSettings) -> Self {
        Self {
            inner: Arc::new(Inner {
                config_path,
                shared,
                startup,
                lock: Mutex::new(()),
            }),
        }
    }

    pub(crate) async fn reload(&self) -> Result<(), ProxyError> {
        let _guard = self.inner.lock.lock().await;
        let (config, runtime) = load(self.inner.config_path.clone()).await?;
        if StartupSettings::of(&config) != self.inner.startup {
            tracing::warn!("listeners, logging and max_connections changes take effect after a restart");
        }
        let sites = runtime.snapshot.sites.len();
        let runtime = Arc::new(runtime);
        crate::upstream::start_health_checks(&runtime);
        self.inner.shared.store(runtime);
        tracing::info!(sites, "configuration reloaded");
        Ok(())
    }
}
