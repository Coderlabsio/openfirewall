use std::path::PathBuf;

use bytes::Bytes;
use http::header::{CONNECTION, HeaderValue};
use http::{HeaderMap, StatusCode};
use openfirewall_config::model::{Limits, LogDecisions};
use openfirewall_core::{HostName, Reason};
use openfirewall_responses::{DenyPolicy, RenderContext, RenderedResponse};

use crate::{ClientIpResolver, CompiledSite, CompiledUpstream, HostRouter, ResponseHeaderRules};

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
    /// Deny responses for requests without a site (e.g. an upgrade to an unknown host).
    pub global_deny: DenyPolicy,
    /// Response header rules for responses outside any site.
    pub response_headers: ResponseHeaderRules,
    /// Spec and template files read to build this snapshot, for change watching.
    pub files: Vec<PathBuf>,
}

impl Snapshot {
    /// The response for a request OpenFirewall answers itself.
    ///
    /// Protocol-level refusals are fixed and empty (PLAN §8): an unknown host gets `421`,
    /// suspected smuggling `400` and the connection is closed, upstream failures `502`/`504`.
    /// Every other reason uses the site's (or the global) deny responses.
    #[must_use]
    pub fn respond(&self, site: Option<usize>, context: &RenderContext<'_>) -> RenderedResponse {
        let fixed = |status: StatusCode| RenderedResponse {
            status,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        match context.reason {
            // RFC 9110 §15.5.20.
            Reason::HostUnknown => fixed(StatusCode::MISDIRECTED_REQUEST),
            Reason::SmugglingSuspected => {
                let mut response = fixed(StatusCode::BAD_REQUEST);
                response
                    .headers
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                response
            }
            Reason::UpstreamUnavailable => fixed(StatusCode::BAD_GATEWAY),
            Reason::UpstreamTimeout => fixed(StatusCode::GATEWAY_TIMEOUT),
            _ => {
                let policy = site
                    .and_then(|index| self.sites.get(index))
                    .map_or(&self.global_deny, |site| &site.deny);
                policy.render(context)
            }
        }
    }

    /// The index of the site serving a TLS server name, for certificate selection.
    #[must_use]
    pub fn route_server_name(&self, server_name: &str) -> Option<usize> {
        self.router.route(&HostName::parse(server_name).ok()?)
    }

    /// The response header rules of a site, or the global ones.
    #[must_use]
    pub fn response_headers(&self, site: Option<usize>) -> &ResponseHeaderRules {
        site.and_then(|index| self.sites.get(index))
            .map_or(&self.response_headers, |site| &site.response_headers)
    }

    /// The index of the site with this name.
    #[must_use]
    pub fn site_by_name(&self, name: &str) -> Option<usize> {
        self.sites.iter().position(|site| site.id.as_str() == name)
    }
}
