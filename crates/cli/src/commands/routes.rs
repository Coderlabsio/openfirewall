use std::path::Path;

use anyhow::bail;
use openfirewall_policy::compile;

pub(crate) fn routes(config_path: &Path, only: Option<&str>) -> anyhow::Result<()> {
    let config = openfirewall_config::load(config_path)?;
    let snapshot = compile(&config)?;
    if let Some(name) = only
        && snapshot.site_by_name(name).is_none()
    {
        bail!("no site named {name:?}");
    }
    for (site, declared) in snapshot.sites.iter().zip(&config.sites) {
        if only.is_some_and(|name| name != site.id.as_str()) {
            continue;
        }
        let upstream = snapshot
            .upstreams
            .get(site.upstream)
            .map_or("?", |u| u.name.as_str());
        println!(
            "site {}  type: {}  mode: {}  upstream: {upstream}",
            site.id,
            site.policy_type,
            site.mode.as_str()
        );
        let hosts: Vec<String> = declared.hosts.iter().map(ToString::to_string).collect();
        println!("  hosts: {}", hosts.join(", "));
        for line in site.policy.describe() {
            println!("  {line}");
        }
        println!("  deny  *            everything else");
        println!();
    }
    Ok(())
}
