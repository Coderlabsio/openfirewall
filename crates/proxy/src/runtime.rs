use std::sync::Arc;

use arc_swap::ArcSwap;
use openfirewall_config::Config;
use openfirewall_policy::{Snapshot, compile};

use crate::ProxyError;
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
        let clients = UpstreamClients::new(&snapshot)?;
        Ok(Self {
            snapshot,
            certs,
            clients,
        })
    }

    /// The compiled snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
}
