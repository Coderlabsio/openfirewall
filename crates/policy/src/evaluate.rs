use openfirewall_config::values::HumanDuration;
use openfirewall_core::{Decision, HostName, Mode, Reason};
use openfirewall_http::{NormalizedPath, check_framing, is_upgrade_request, request_authority};

use crate::site_check::SiteOutcome;
use crate::{BodyRules, ClientOrigin, ProxyOrigin, RequestHead, Snapshot, Verdict};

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
        // Behind a PROXY protocol balancer (layer 4), the client's own headers reach us
        // as sent: `via_trusted_proxy` stays false so none of them is believed.
        let resolved = match head.proxy {
            ProxyOrigin::Client(ip) => Ok(ClientOrigin {
                ip: ip.to_canonical(),
                via_trusted_proxy: false,
            }),
            ProxyOrigin::Balancer => Ok(ClientOrigin {
                ip: head.peer.to_canonical(),
                via_trusted_proxy: false,
            }),
            ProxyOrigin::None => self.client_ip.resolve(head.peer, head.headers),
        };
        let (client, ip_denied) = match resolved {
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
            query: None,
            body: BodyRules::size_only(self.limits.body_bytes.bytes()),
            request_timeout: self.limits.request_timeout.map(HumanDuration::get),
            retry_after: None,
            strip_headers: &[],
        };
        let site = match self.protocol_checks(head, &mut verdict) {
            Ok(site) => site,
            Err(reason) => return deny(verdict, reason),
        };
        if let Some(reason) = ip_denied {
            return deny(verdict, reason);
        }
        // Gates enforce in every mode, like the client address check above.
        if let Some(compiled) = self.sites.get(site) {
            let path = NormalizedPath::parse(head.uri.path()).ok();
            let gates = &compiled.policy.gates;
            let decoded = path.as_ref().map(NormalizedPath::decoded);
            if let Err(gate) = gates.check(head.method, decoded, client.ip, head.headers, head.client_cert) {
                verdict.route = Some(crate::Route::Gate(gate));
                return deny(verdict, Reason::GateDenied);
            }
            verdict.strip_headers = gates.strip();
            // Maintenance is operational, not a security check: it applies in every mode.
            if let Some(maintenance) = &compiled.maintenance
                && !maintenance.allow_ips.iter().any(|net| net.contains(&client.ip))
            {
                verdict.retry_after = maintenance.retry_after.map(|wait| wait.get().as_secs());
                return deny(verdict, Reason::Maintenance);
            }
        }
        let site_mode = self.sites.get(site).map_or(Mode::Enforce, |site| site.mode);
        let outcome = self.site_outcome(site, head, client.ip);
        let mode = outcome.as_ref().ok().and_then(|o| o.mode).unwrap_or(site_mode);
        verdict.mode = Some(mode);
        let refusal = match outcome {
            Ok(outcome) => {
                verdict.route = outcome.route;
                verdict.query = outcome.query;
                verdict.body = outcome.body;
                verdict.request_timeout = outcome.request_timeout;
                verdict.retry_after = outcome.retry_after;
                outcome.refusal
            }
            Err(reason) => Some(reason),
        };
        verdict.decision = match (refusal, mode) {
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

    /// The site's own checks: request target length, normalization, then the site
    /// policy. `Err` when the request never reached the policy.
    fn site_outcome(
        &self,
        site: usize,
        head: &RequestHead<'_>,
        client: std::net::IpAddr,
    ) -> Result<SiteOutcome<'_>, Reason> {
        let site = self.sites.get(site).ok_or(Reason::HostUnknown)?;
        let target_len = head.uri.path_and_query().map_or(0, |pq| pq.as_str().len());
        if target_len as u64 > self.limits.uri_bytes.bytes() {
            return Err(Reason::UriTooLong);
        }
        let path = NormalizedPath::parse(head.uri.path()).map_err(|_| Reason::NormalizationFailed)?;
        Ok(site.policy.check(head, &path, &self.limits, client))
    }
}

fn deny(mut verdict: Verdict<'_>, reason: Reason) -> Verdict<'_> {
    verdict.decision = Decision::Deny(reason);
    verdict
}
