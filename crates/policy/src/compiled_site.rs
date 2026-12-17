use openfirewall_config::model::SiteTls;
use openfirewall_core::SiteId;

/// A site ready to serve requests.
#[derive(Debug)]
pub struct CompiledSite {
    /// The site name.
    pub id: SiteId,
    /// Index into [`Snapshot::upstreams`](crate::Snapshot::upstreams).
    pub upstream: usize,
    /// Certificate files for TLS listeners.
    pub tls: Option<SiteTls>,
}
