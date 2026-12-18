use std::collections::HashMap;

use openfirewall_config::Config;
use openfirewall_config::model::{Site, SiteResponseHeaders, SiteResponses};
use openfirewall_config::values::UpstreamRef;
use openfirewall_core::SiteId;
use openfirewall_responses::{DenyPolicy, Templates, load_templates};

use crate::{
    ClientIpResolver, CompiledSite, CompiledUpstream, HostRouter, PolicyError, ResponseHeaderRules,
    SitePolicy, Snapshot,
};

/// Compiles a validated configuration into a snapshot. Reads the OpenAPI documents and
/// response templates it names: call it from a blocking context.
///
/// # Errors
/// Returns [`PolicyError`] when sites conflict, a spec or template does not compile, or a
/// site references a missing upstream.
pub fn compile(config: &Config) -> Result<Snapshot, PolicyError> {
    let mut upstreams: Vec<CompiledUpstream> = config
        .upstreams
        .iter()
        .map(|(name, upstream)| CompiledUpstream::new(name.clone(), upstream))
        .collect();
    let by_name: HashMap<String, usize> = upstreams
        .iter()
        .enumerate()
        .map(|(index, upstream)| (upstream.name.clone(), index))
        .collect();
    let site_names: Vec<&str> = config.sites.iter().map(|site| site.name.as_str()).collect();
    let templates = load_templates(&config.responses.templates)?;
    let mut files = templates.files().to_vec();

    let mut router = HostRouter::default();
    let mut sites = Vec::with_capacity(config.sites.len());
    for (index, site) in config.sites.iter().enumerate() {
        router.add(index, &site.hosts, &site_names)?;
        let upstream = upstream_index(site, &by_name, &mut upstreams)?;
        let compiled = compile_site(site, upstream, config, &templates)?;
        files.extend(compiled.policy.files());
        sites.push(compiled);
    }

    Ok(Snapshot {
        sites,
        upstreams,
        router,
        client_ip: ClientIpResolver::new(&config.client_ip),
        limits: config.defaults.limits,
        log_decisions: config.logging.decisions,
        response_headers: ResponseHeaderRules::new(
            &config.defaults.response_headers,
            &SiteResponseHeaders::default(),
        ),
        global_deny: DenyPolicy::compile(&config.responses, &SiteResponses::default(), &templates, "")?,
        files,
    })
}

fn compile_site(
    site: &Site,
    upstream: usize,
    config: &Config,
    templates: &Templates,
) -> Result<CompiledSite, PolicyError> {
    Ok(CompiledSite {
        id: SiteId::new(&site.name),
        upstream,
        tls: site.tls.clone(),
        mode: site.mode.unwrap_or(config.defaults.mode),
        policy_type: site.policy.type_name(),
        policy: SitePolicy::compile(site)?,
        deny: DenyPolicy::compile(&config.responses, &site.responses, templates, &site.name)?,
        response_headers: ResponseHeaderRules::new(&config.defaults.response_headers, &site.response_headers),
        maintenance: site.maintenance.enabled.then(|| site.maintenance.clone()),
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
            upstreams.push(CompiledUpstream::direct(
                format!("site:{}", site.name),
                url.clone(),
            ));
            Ok(upstreams.len() - 1)
        }
    }
}
