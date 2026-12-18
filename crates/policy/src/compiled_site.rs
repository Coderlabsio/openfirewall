use openfirewall_config::model::{Maintenance, SiteTls};
use openfirewall_core::{Mode, SiteId};
use openfirewall_responses::DenyPolicy;

use crate::{ResponseHeaderRules, SitePolicy};

/// A site ready to serve requests.
#[derive(Debug)]
pub struct CompiledSite {
    /// The site name.
    pub id: SiteId,
    /// Index into [`Snapshot::upstreams`](crate::Snapshot::upstreams).
    pub upstream: usize,
    /// Certificate files for TLS listeners.
    pub tls: Option<SiteTls>,
    /// `enforce` or `monitor`.
    pub mode: Mode,
    /// `api`, `static`, `spa` or `rules`.
    pub policy_type: &'static str,
    /// What the site lets through.
    pub policy: SitePolicy,
    /// How the site answers denied requests.
    pub deny: DenyPolicy,
    /// Headers removed from and set on every response.
    pub response_headers: ResponseHeaderRules,
    /// Maintenance mode, when enabled.
    pub maintenance: Option<Maintenance>,
}
