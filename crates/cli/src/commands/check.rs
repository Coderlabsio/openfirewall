use std::path::Path;

use openfirewall_config::Config;
use openfirewall_proxy::Runtime;

pub(crate) fn check(config_path: &Path) -> anyhow::Result<()> {
    let config = openfirewall_config::load(config_path)?;
    let runtime = Runtime::build(&config)?;
    for warning in warnings(&config) {
        println!("warning: {warning}");
    }
    let snapshot = runtime.snapshot();
    println!(
        "configuration OK: {} listener(s), {} site(s), {} upstream(s), {} file(s)",
        config.listeners.len(),
        snapshot.sites.len(),
        snapshot.upstreams.len(),
        config.files.len(),
    );
    Ok(())
}

/// Valid but probably unintended setups.
fn warnings(config: &Config) -> Vec<String> {
    let mut warnings = Vec::new();
    if config.sites.is_empty() {
        warnings.push("no sites are declared; every request will be denied".to_owned());
    }
    let has_tls_listener = config
        .listeners
        .iter()
        .any(|listener| listener.tls.settings().is_some());
    if has_tls_listener {
        for site in config.sites.iter().filter(|site| site.tls.is_none()) {
            warnings.push(format!(
                "site {:?} has no certificate; TLS clients cannot reach it",
                site.name
            ));
        }
    }
    warnings
}
