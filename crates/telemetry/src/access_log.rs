use std::net::IpAddr;

use openfirewall_core::{Decision, Mode, Reason};

/// `target` of access log events, so pipelines can split them from operational events.
pub const ACCESS_TARGET: &str = "access";

/// Longest path written to the log; longer paths are cut at a character boundary.
const MAX_PATH_CHARS: usize = 512;
/// Longest `User-Agent` written to the log.
const MAX_UA_CHARS: usize = 256;

/// One line per request (PLAN §15).
#[derive(Debug, Clone)]
pub struct AccessLog<'a> {
    /// Request id, also sent upstream and to the client as `X-Request-Id`.
    pub request_id: &'a str,
    /// Listener name.
    pub listener: &'a str,
    /// TCP peer address.
    pub peer_ip: IpAddr,
    /// Resolved client address.
    pub client_ip: IpAddr,
    /// Site name, if the host matched.
    pub site: Option<&'a str>,
    /// Host the client asked for.
    pub host: Option<&'a str>,
    /// Request method.
    pub method: &'a str,
    /// Request path without the query string.
    pub path: &'a str,
    /// `HTTP/1.1` or `HTTP/2.0`.
    pub http_version: &'a str,
    /// Whether the client connection uses TLS.
    pub tls: bool,
    /// Allow, would deny (monitor) or deny.
    pub decision: Decision,
    /// The site's mode (`enforce` or `monitor`), if the host matched.
    pub mode: Option<Mode>,
    /// `operationId` of the matched OpenAPI operation.
    pub operation_id: Option<&'a str>,
    /// Path template of the matched OpenAPI operation.
    pub path_template: Option<&'a str>,
    /// Name of the rule that allowed or denied the request.
    pub rule: Option<&'a str>,
    /// Why the upstream did not answer the request: the deny reason, or an upstream failure
    /// on an allowed request.
    pub reason: Option<Reason>,
    /// Status sent to the client.
    pub status: u16,
    /// Time spent in OpenFirewall, excluding the upstream, in microseconds.
    pub fw_us: u64,
    /// Time until upstream response headers, in milliseconds.
    pub upstream_ms: Option<u64>,
    /// Upstream name.
    pub upstream: Option<&'a str>,
    /// Target URL chosen.
    pub upstream_target: Option<&'a str>,
    /// `User-Agent`.
    pub user_agent: Option<&'a str>,
}

impl AccessLog<'_> {
    /// Writes the line at `info` level under [`ACCESS_TARGET`].
    pub fn emit(&self) {
        tracing::info!(
            target: ACCESS_TARGET,
            request_id = self.request_id,
            listener = self.listener,
            peer_ip = %self.peer_ip,
            client_ip = %self.client_ip,
            site = self.site,
            host = self.host,
            method = self.method,
            path = truncate(self.path, MAX_PATH_CHARS),
            http_version = self.http_version,
            tls = self.tls,
            decision = self.decision.as_str(),
            mode = self.mode.map(Mode::as_str),
            operation_id = self.operation_id,
            path_template = self.path_template,
            rule = self.rule,
            reason = self.reason.map(Reason::as_str),
            reason_class = self.reason.map(|r| r.class().as_str()),
            status = self.status,
            fw_us = self.fw_us,
            upstream_ms = self.upstream_ms,
            upstream = self.upstream,
            upstream_target = self.upstream_target,
            ua = self.user_agent.map(|ua| truncate(ua, MAX_UA_CHARS)),
            "request"
        );
    }
}

fn truncate(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((cut, _)) => &text[..cut],
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc");
        assert_eq!(truncate("ééé", 2), "éé");
    }
}
