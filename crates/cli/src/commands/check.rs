use std::path::Path;

use openfirewall_config::Config;
use openfirewall_config::model::{Oversize, Policy, SecurityCheck};
use openfirewall_core::Mode;
use openfirewall_proxy::Runtime;

pub(crate) fn check(config_path: &Path) -> anyhow::Result<()> {
    let config = openfirewall_config::load(config_path)?;
    let runtime = Runtime::build(&config)?;
    let snapshot = runtime.snapshot();
    for site in &snapshot.sites {
        let operations = site
            .policy
            .spec()
            .map(|spec| format!(", {} operation(s)", spec.operations().len()));
        println!(
            "site {}: {}, {}{}",
            site.id,
            site.policy_type,
            site.mode.as_str(),
            operations.unwrap_or_default()
        );
    }
    for warning in warnings(&config) {
        println!("warning: {warning}");
    }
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
    for site in &config.sites {
        if site.mode.unwrap_or(config.defaults.mode) == Mode::Monitor {
            warnings.push(format!(
                "site {:?} is in monitor mode: undeclared requests are logged as would_deny but not blocked",
                site.name
            ));
        }
    }
    let exposes = config
        .responses
        .deny
        .iter()
        .chain(config.responses.by_class.values())
        .chain(
            config
                .sites
                .iter()
                .flat_map(|site| site.responses.deny.iter().chain(site.responses.by_class.values())),
        );
    if exposes.into_iter().any(|deny| deny.expose_reason) {
        warnings
            .push("a deny response sets expose_reason: clients can learn why they were denied".to_owned());
    }
    warnings.extend(phase2_warnings(config));
    warnings.extend(edge_warnings(config));
    warnings
}

/// Upstream TLS and body checking switched off.
fn phase2_warnings(config: &Config) -> Vec<String> {
    let mut warnings = Vec::new();
    for (name, upstream) in &config.upstreams {
        if !upstream.tls.verify {
            warnings.push(format!(
                "upstream {name:?} sets tls.verify: false: its certificate is not checked"
            ));
        }
    }
    for site in &config.sites {
        let Policy::Api { openapi: api, .. } = &site.policy else {
            continue;
        };
        if api.validate.request_body.oversize == Oversize::PassUnvalidated {
            warnings.push(format!(
                "site {:?} sets oversize: pass_unvalidated: JSON bodies over json_max_bytes reach the upstream unchecked",
                site.name
            ));
        }
        if api.security == SecurityCheck::Off {
            warnings.push(format!(
                "site {:?} does not check that credentials are present",
                site.name
            ));
        }
    }
    warnings
}

/// Admin port exposure and client certificate gates that can never pass.
fn edge_warnings(config: &Config) -> Vec<String> {
    use openfirewall_config::model::ClientAuthMode;
    let mut warnings = Vec::new();
    if let Some(admin) = config.admin {
        let ip = admin.bind.ip();
        let internal = ip.is_loopback()
            || match ip {
                std::net::IpAddr::V4(v4) => v4.is_private(),
                std::net::IpAddr::V6(v6) => v6.is_unique_local(),
            };
        if !internal {
            warnings.push(format!(
                "admin binds {}: /metrics has no authentication, bind it to a loopback or internal address",
                admin.bind
            ));
        }
    }
    let asks_certs = config.listeners.iter().any(|listener| {
        listener
            .tls
            .settings()
            .is_some_and(|tls| tls.client_auth.mode != ClientAuthMode::Off)
    });
    for site in &config.sites {
        let gated = site
            .policy
            .pre_rules()
            .iter()
            .any(|gate| gate.require_client_cert);
        if gated && !asks_certs {
            warnings.push(format!(
                "site {:?} has a require_client_cert gate, but no listener sets tls.client_auth: it denies every request",
                site.name
            ));
        }
    }
    warnings
}
