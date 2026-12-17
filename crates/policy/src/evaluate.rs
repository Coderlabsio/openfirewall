use openfirewall_core::{Decision, HostName, Mode, Reason};
use openfirewall_http::{NormalizedPath, check_framing, is_upgrade_request, request_authority};

use crate::{ClientOrigin, RequestHead, Route, Snapshot, Verdict};

impl Snapshot {
    /// Runs a request head through the pipeline (PLAN §9) and returns the first refusal,
    /// or allow.
    ///
    /// Protocol checks always deny, whatever the mode: ambiguous framing or authority
    /// (step 2), protocol upgrades, an unknown host (step 4), a refused client (step 5).
    /// The site's own checks then follow its mode: request target length, path
    /// normalization (step 3) and the allowlist match (step 7). In `monitor` their
    /// refusals become `would_deny` and the request is forwarded.
    #[must_use]
    pub fn evaluate(&self, head: &RequestHead<'_>) -> Verdict<'_> {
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
        let mut verdict = Verdict {
            client,
            site: None,
            decision: Decision::Allow,
            mode: None,
            route: None,
        };
        let site = match self.protocol_checks(head, &mut verdict) {
            Ok(site) => site,
            Err(reason) => return deny(verdict, reason),
        };
        if let Some(reason) = ip_denied {
            return deny(verdict, reason);
        }
        let mode = self.sites.get(site).map_or(Mode::Enforce, |site| site.mode);
        let (outcome, route) = self.site_outcome(site, head);
        verdict.mode = Some(mode);
        verdict.route = route;
        verdict.decision = match (outcome, mode) {
            (None, _) => Decision::Allow,
            (Some(reason), Mode::Monitor) => Decision::WouldDeny(reason),
            (Some(reason), Mode::Enforce) => Decision::Deny(reason),
        };
        verdict
    }

    /// Framing, authority, upgrade and host checks. Sets `verdict.site` when the host
    /// matches, and returns the site index.
    fn protocol_checks(&self, head: &RequestHead<'_>, verdict: &mut Verdict<'_>) -> Result<usize, Reason> {
        let authority = match request_authority(head.uri, head.headers) {
            Ok(authority) if check_framing(head.version, head.headers).is_ok() => authority,
            _ => return Err(Reason::SmugglingSuspected),
        };
        verdict.site = authority
            .and_then(|authority| HostName::parse_authority(authority).ok())
            .and_then(|host| self.router.route(&host));
        if is_upgrade_request(head.method, head.headers) {
            return Err(Reason::UpgradeNotAllowed);
        }
        let site = verdict.site.ok_or(Reason::HostUnknown)?;
        if head
            .sni
            .is_some_and(|sni| self.route_server_name(sni) != Some(site))
        {
            // The TLS connection was set up for another site (connection reuse or
            // domain fronting); RFC 9110 §15.5.20 asks the client to retry.
            verdict.site = None;
            return Err(Reason::HostUnknown);
        }
        Ok(site)
    }

    /// The site's own checks: the refusal reason (if any) and the matching route.
    fn site_outcome(&self, site: usize, head: &RequestHead<'_>) -> (Option<Reason>, Option<Route<'_>>) {
        let Some(site) = self.sites.get(site) else {
            return (Some(Reason::HostUnknown), None);
        };
        let target_len = head.uri.path_and_query().map_or(0, |pq| pq.as_str().len());
        if target_len as u64 > self.limits.uri_bytes.bytes() {
            return (Some(Reason::UriTooLong), None);
        }
        let Ok(path) = NormalizedPath::parse(head.uri.path()) else {
            return (Some(Reason::NormalizationFailed), None);
        };
        match site.policy.evaluate(head.method, &path, head.uri.query()) {
            Ok(route) => (None, Some(route)),
            Err((reason, route)) => (Some(reason), route),
        }
    }
}

fn deny(mut verdict: Verdict<'_>, reason: Reason) -> Verdict<'_> {
    verdict.decision = Decision::Deny(reason);
    verdict
}
