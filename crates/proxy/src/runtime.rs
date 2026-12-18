use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use openfirewall_config::Config;
use openfirewall_policy::{Snapshot, compile};

use crate::ProxyError;
use crate::metrics::{METRICS, RuntimeMetrics};
use crate::tls::CertStore;
use crate::upstream::UpstreamClients;

/// A compiled snapshot plus everything built from it: certificates and upstream clients.
///
/// Replaced as a whole on reload. Requests keep the `Arc` they started with, so in-flight
/// requests finish on the configuration they were admitted under.
#[derive(Debug)]
pub struct Runtime {
    pub(crate) snapshot: Snapshot,
    pub(crate) certs: CertStore,
    pub(crate) clients: UpstreamClients,
    /// `certificates.expiry_warning`.
    pub(crate) expiry_warning: Duration,
    /// Counters this runtime records into.
    pub(crate) metrics: RuntimeMetrics,
}

/// The live runtime, swapped atomically on reload. Readers never lock.
pub(crate) type SharedRuntime = Arc<ArcSwap<Runtime>>;

impl Runtime {
    /// Compiles the configuration and loads certificates. Reads files: call it from a
    /// blocking context.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if the configuration does not compile or a certificate is bad.
    pub fn build(config: &Config) -> Result<Self, ProxyError> {
        let snapshot = compile(config)?;
        let certs = CertStore::load(&snapshot)?;
        let expiry_warning = config.certificates.expiry_warning.get();
        certs.warn_expiring(expiry_warning, SystemTime::now());
        let clients = UpstreamClients::new(&snapshot)?;
        let metrics = METRICS.resolve(
            snapshot.sites.iter().map(|site| site.id.as_str()),
            snapshot.upstreams.iter().map(|upstream| upstream.name.as_str()),
        );
        Ok(Self {
            snapshot,
            certs,
            clients,
            expiry_warning,
            metrics,
        })
    }

    /// The compiled snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
}
