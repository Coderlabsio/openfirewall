use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use super::limit_rules::{check_response_headers, check_site_response_headers, limit_problems};
use super::names::{name_problems, valid_name};
use super::policy_rules::check_policy;
use super::response_rules::{check_global_responses, check_site_responses};
use super::upstream_rules::check_upstream;
use crate::model::ClientAuthMode;
use crate::model::{Limits, OnUntrusted, RequestLimits};
use crate::values::UpstreamRef;
use crate::{Config, Violation};

/// Checks the rules serde types cannot express. Returns every violation found.
#[must_use]
pub fn validate(config: &Config) -> Vec<Violation> {
    let mut violations = Vec::new();
    check_listeners(config, &mut violations);
    check_client_ip(config, &mut violations);
    check_upstreams(config, &mut violations);
    check_sites(config, &mut violations);
    check_limits(&config.defaults.limits, &mut violations);
    check_response_headers(&config.defaults.response_headers, &mut violations);
    check_global_responses(&config.responses, &mut violations);
    violations
}

fn check_listeners(config: &Config, out: &mut Vec<Violation>) {
    if config.listeners.is_empty() {
        out.push(Violation::NoListeners);
    }
    check_names("listener", config.listeners.iter().map(|l| l.name.as_str()), out);
    let has_trusted_proxies = !config.client_ip.trusted_proxies.is_empty();
    let mut bound = HashSet::new();
    if config.listeners.iter().any(|l| l.proxy_protocol) && config.client_ip.trusted_proxies.is_empty() {
        out.push(Violation::Invalid {
            scope: "listeners".to_owned(),
            problem: "`proxy_protocol: true` needs the load balancer in `client_ip.trusted_proxies`"
                .to_owned(),
        });
    }
    for listener in &config.listeners {
        let Some(settings) = listener.tls.settings() else {
            continue;
        };
        let auth = &settings.client_auth;
        if auth.mode != ClientAuthMode::Off && auth.ca_file.is_none() {
            out.push(Violation::Invalid {
                scope: format!("listener {:?}", listener.name),
                problem: "`client_auth` needs `ca_file` unless `mode: off`".to_owned(),
            });
        }
    }
    for listener in &config.listeners {
        let name = || listener.name.clone();
        if listener.bind.is_empty() {
            out.push(Violation::EmptyBind { listener: name() });
        }
        if listener.protocols.is_empty() {
            out.push(Violation::NoProtocols { listener: name() });
        }
        for addr in &listener.bind {
            if !bound.insert(*addr) {
                out.push(Violation::DuplicateBind { addr: *addr });
            }
            let plain = listener.tls.settings().is_none();
            if plain && !has_trusted_proxies && !is_internal(addr) {
                out.push(Violation::PlainHttpOnPublicBind {
                    listener: name(),
                    addr: *addr,
                });
            }
        }
    }
}

fn check_client_ip(config: &Config, out: &mut Vec<Violation>) {
    let client_ip = &config.client_ip;
    if client_ip.trusted_proxies.is_empty() && client_ip.on_untrusted == OnUntrusted::Reject {
        out.push(Violation::RejectWithoutTrustedProxies);
    }
    if !client_ip.trusted_proxies.is_empty() && client_ip.sources.is_empty() {
        out.push(Violation::NoIpSources);
    }
}

fn check_upstreams(config: &Config, out: &mut Vec<Violation>) {
    for (name, upstream) in &config.upstreams {
        if !valid_name(name) {
            out.push(Violation::InvalidName {
                kind: "upstream",
                name: name.clone(),
            });
        }
        if upstream.targets.is_empty() {
            out.push(Violation::UpstreamWithoutTargets {
                upstream: name.clone(),
            });
        }
        check_upstream(name, upstream, out);
    }
}

fn check_sites(config: &Config, out: &mut Vec<Violation>) {
    check_names("site", config.sites.iter().map(|s| s.name.as_str()), out);
    for site in &config.sites {
        if site.hosts.is_empty() {
            out.push(Violation::SiteWithoutHosts {
                site: site.name.clone(),
            });
        }
        if let UpstreamRef::Named(upstream) = &site.upstream
            && !config.upstreams.contains_key(upstream)
        {
            out.push(Violation::UnknownUpstream {
                site: site.name.clone(),
                upstream: upstream.clone(),
            });
        }
        check_policy(site, out);
        check_site_responses(site, &config.responses.templates, out);
        check_site_response_headers(&site.name, &site.response_headers, out);
        for problem in limit_problems(&site.limits) {
            out.push(Violation::Invalid {
                scope: format!("site {:?} limits", site.name),
                problem,
            });
        }
    }
}

fn check_limits(limits: &Limits, out: &mut Vec<Violation>) {
    // hyper refuses HTTP/1.1 read buffers under 8 KiB.
    let ranges = [
        (
            "defaults.limits.header_bytes",
            limits.header_bytes.bytes(),
            8 * 1024,
            1024 * 1024,
        ),
        (
            "defaults.limits.headers_count",
            u64::from(limits.headers_count),
            1,
            1000,
        ),
        (
            "defaults.limits.uri_bytes",
            limits.uri_bytes.bytes(),
            256,
            64 * 1024,
        ),
        (
            "defaults.limits.max_connections",
            u64::from(limits.max_connections),
            1,
            1_000_000,
        ),
        (
            "defaults.limits.idle_timeout_ms",
            millis(limits.idle_timeout),
            1,
            3_600_000,
        ),
        (
            "defaults.limits.handshake_timeout_ms",
            millis(limits.handshake_timeout),
            1,
            600_000,
        ),
    ];
    let request = RequestLimits {
        body_bytes: Some(limits.body_bytes),
        request_timeout: limits.request_timeout,
    };
    for problem in limit_problems(&request) {
        out.push(Violation::Invalid {
            scope: "defaults.limits".to_owned(),
            problem,
        });
    }
    for (field, value, min, max) in ranges {
        if !(min..=max).contains(&value) {
            out.push(Violation::OutOfRange {
                field,
                value,
                min,
                max,
            });
        }
    }
}

fn millis(duration: crate::values::HumanDuration) -> u64 {
    u64::try_from(duration.get().as_millis()).unwrap_or(u64::MAX)
}

fn check_names<'a>(kind: &'static str, names: impl Iterator<Item = &'a str>, out: &mut Vec<Violation>) {
    let (invalid, repeated) = name_problems(names);
    for name in invalid {
        out.push(Violation::InvalidName {
            kind,
            name: name.to_owned(),
        });
    }
    for name in repeated {
        out.push(Violation::DuplicateName {
            kind,
            name: name.to_owned(),
        });
    }
}

/// Loopback, private (RFC 1918), link-local or unique-local (RFC 4193) addresses.
fn is_internal(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}
