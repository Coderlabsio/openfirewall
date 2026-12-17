use std::collections::HashMap;

use openfirewall_config::Config;
use openfirewall_config::model::{HostHeader, Site, UpstreamTimeouts};
use openfirewall_config::values::UpstreamRef;
use openfirewall_core::SiteId;

use crate::{ClientIpResolver, CompiledSite, CompiledUpstream, HostRouter, PolicyError, Snapshot};

/// Compiles a validated configuration into a snapshot.
///
/// # Errors
/// Returns [`PolicyError`] when sites conflict or reference a missing upstream.
pub fn compile(config: &Config) -> Result<Snapshot, PolicyError> {
    let mut upstreams: Vec<CompiledUpstream> = config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            let targets = upstream.targets.iter().map(|target| target.url.clone()).collect();
            CompiledUpstream::new(
                name.clone(),
                targets,
                upstream.timeouts,
                upstream.host_header.clone(),
            )
        })
        .collect();
    let by_name: HashMap<String, usize> = upstreams
        .iter()
        .enumerate()
        .map(|(index, upstream)| (upstream.name.clone(), index))
        .collect();
    let site_names: Vec<&str> = config.sites.iter().map(|site| site.name.as_str()).collect();

    let mut router = HostRouter::default();
    let mut sites = Vec::with_capacity(config.sites.len());
    for (index, site) in config.sites.iter().enumerate() {
        router.add(index, &site.hosts, &site_names)?;
        let upstream = upstream_index(site, &by_name, &mut upstreams)?;
        sites.push(CompiledSite {
            id: SiteId::new(&site.name),
            upstream,
            tls: site.tls.clone(),
        });
    }

    Ok(Snapshot {
        sites,
        upstreams,
        router,
        client_ip: ClientIpResolver::new(&config.client_ip),
        limits: config.defaults.limits,
        log_decisions: config.logging.decisions,
    })
}

/// Resolves a site's upstream, creating an anonymous one for a direct URL.
fn upstream_index(
    site: &Site,
    by_name: &HashMap<String, usize>,
    upstreams: &mut Vec<CompiledUpstream>,
) -> Result<usize, PolicyError> {
    match &site.upstream {
        UpstreamRef::Named(name) => by_name
            .get(name)
            .copied()
            .ok_or_else(|| PolicyError::UnknownUpstream {
                site: site.name.clone(),
                upstream: name.clone(),
            }),
        UpstreamRef::Url(url) => {
            upstreams.push(CompiledUpstream::new(
                format!("site:{}", site.name),
                vec![url.clone()],
                UpstreamTimeouts::default(),
                HostHeader::default(),
            ));
            Ok(upstreams.len() - 1)
        }
    }
}
