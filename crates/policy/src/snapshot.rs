use openfirewall_config::model::{Limits, LogDecisions};
use openfirewall_core::{Decision, HostName, Reason};
use openfirewall_http::is_upgrade_request;

use crate::{
    Admission, ClientIpResolver, ClientOrigin, CompiledSite, CompiledUpstream, HostRouter, RequestHead,
};

/// Everything needed to serve requests, compiled once per (re)load and never mutated
/// afterwards (except upstream round-robin cursors).
#[derive(Debug)]
pub struct Snapshot {
    /// Sites in configuration order.
    pub sites: Vec<CompiledSite>,
    /// Named upstreams, then one per site with a direct URL.
    pub upstreams: Vec<CompiledUpstream>,
    /// Host → site.
    pub router: HostRouter,
    /// Client address resolution.
    pub client_ip: ClientIpResolver,
    /// Connection and header limits.
    pub limits: Limits,
    /// Which requests get an access log line.
    pub log_decisions: LogDecisions,
}

impl Snapshot {
    /// Runs the request-head checks in pipeline order (PLAN §9): upgrade refusal (step 2),
    /// host routing (step 4), then client address (step 5). The first failure decides.
    #[must_use]
    pub fn admit(&self, head: &RequestHead<'_>) -> Admission {
        let site = head
            .authority
            .and_then(|authority| HostName::parse_authority(authority).ok())
            .and_then(|host| self.router.route(&host));
        let (client, ip_denied) = match self.client_ip.resolve(head.peer, head.headers) {
            Ok(client) => (client, None),
            Err(reason) => (
                ClientOrigin {
                    ip: head.peer.to_canonical(),
                    via_trusted_proxy: false,
                },
                Some(reason),
            ),
        };
        let decision = if is_upgrade_request(head.method, head.headers) {
            Decision::Deny(Reason::UpgradeNotAllowed)
        } else if site.is_none() {
            Decision::Deny(Reason::HostUnknown)
        } else if let Some(reason) = ip_denied {
            Decision::Deny(reason)
        } else {
            Decision::Allow
        };
        Admission {
            client,
            site,
            decision,
        }
    }

    /// The index of the site serving a TLS server name, for certificate selection.
    #[must_use]
    pub fn route_server_name(&self, server_name: &str) -> Option<usize> {
        self.router.route(&HostName::parse(server_name).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use openfirewall_config::Config;
    use openfirewall_config::model::{ClientIp, Defaults, Logging, OnUntrusted, Site, TrustedProxy};
    use openfirewall_config::values::{HostPattern, TargetUrl, UpstreamRef};

    use http::{HeaderMap, Method};

    use super::*;
    use crate::compile;

    fn config(on_untrusted: OnUntrusted) -> Config {
        let site = |name: &str, host: &str| Site {
            name: name.into(),
            hosts: vec![HostPattern::parse(host, &[]).unwrap()],
            tls: None,
            upstream: UpstreamRef::Url(TargetUrl::parse("http://app:8080").unwrap()),
        };
        Config {
            listeners: vec![],
            client_ip: ClientIp {
                trusted_proxies: vec![TrustedProxy::Cidr {
                    cidr: "10.0.0.0/8".parse().unwrap(),
                }],
                on_untrusted,
                ..ClientIp::default()
            },
            upstreams: BTreeMap::new(),
            defaults: Defaults::default(),
            logging: Logging::default(),
            sites: vec![site("api", "api.example.com"), site("web", "*.example.com")],
            files: vec![],
        }
    }

    #[test]
    fn admit_table() {
        let snapshot = compile(&config(OnUntrusted::Reject)).unwrap();
        let allow = Decision::Allow;
        let deny = Decision::Deny;
        let cases = [
            (
                "CONNECT",
                "10.0.0.1",
                Some("api.example.com"),
                Some(0),
                deny(Reason::UpgradeNotAllowed),
            ),
            ("GET", "10.0.0.1", Some("api.example.com:443"), Some(0), allow),
            ("GET", "10.0.0.1", Some("x.example.com"), Some(1), allow),
            (
                "GET",
                "10.0.0.1",
                Some("example.org"),
                None,
                deny(Reason::HostUnknown),
            ),
            ("GET", "10.0.0.1", None, None, deny(Reason::HostUnknown)),
            (
                "GET",
                "10.0.0.1",
                Some("bad host"),
                None,
                deny(Reason::HostUnknown),
            ),
            (
                "GET",
                "8.8.8.8",
                Some("api.example.com"),
                Some(0),
                deny(Reason::IpDenied),
            ),
            (
                "GET",
                "8.8.8.8",
                Some("example.org"),
                None,
                deny(Reason::HostUnknown),
            ),
        ];
        let headers = HeaderMap::new();
        for (method, peer, authority, site, decision) in cases {
            let method: Method = method.parse().unwrap();
            let head = RequestHead {
                peer: peer.parse().unwrap(),
                method: &method,
                authority,
                headers: &headers,
            };
            let admission = snapshot.admit(&head);
            assert_eq!(
                (admission.site, admission.decision),
                (site, decision),
                "{method} {peer} {authority:?}"
            );
        }
    }

    #[test]
    fn direct_urls_become_upstreams() {
        let snapshot = compile(&config(OnUntrusted::UsePeerAddr)).unwrap();
        let names: Vec<_> = snapshot.upstreams.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["site:api", "site:web"]);
        assert_eq!(snapshot.route_server_name("a.example.com"), Some(1));
        assert_eq!(snapshot.route_server_name("example.org"), None);
    }
}
