use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{CONNECTION, HeaderName, HeaderValue};
use http::{Request, Response};
use hyper::body::{Body, Incoming};
use openfirewall_config::model::LogDecisions;
use openfirewall_core::{Decision, Reason};
use openfirewall_http::closes_connection;
use openfirewall_policy::{BodyHint, RequestHead, Verdict};
use openfirewall_telemetry::AccessLog;

use super::ConnInfo;
use super::body::ProxyBody;
use super::deny::{DenyContext, deny_response};
use super::forward::{ForwardContext, forward};
use super::outcome::Outcome;
use super::request_id::new_request_id;
use super::summary::RequestSummary;
use crate::Runtime;
use crate::runtime::SharedRuntime;

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Serves one request: evaluate, forward or deny, log.
pub(crate) async fn handle(
    request: Request<Incoming>,
    shared: SharedRuntime,
    conn: Arc<ConnInfo>,
) -> Result<Response<ProxyBody>, Infallible> {
    let started = Instant::now();
    // Held for the whole request, so a reload never changes the rules mid-request.
    let runtime = shared.load_full();
    let request_id = new_request_id();
    let summary = RequestSummary::of(&request);
    let verdict = runtime.snapshot.evaluate(&RequestHead {
        peer: conn.peer.ip(),
        proxied_client: conn.proxied_client.map(|addr| addr.ip()),
        client_cert: conn.client_cert,
        method: request.method(),
        uri: request.uri(),
        version: request.version(),
        headers: request.headers(),
        sni: conn.sni.as_deref(),
        body: BodyHint {
            empty: request.body().is_end_stream(),
            length: request.body().size_hint().exact(),
        },
        now: started,
    });
    let close = closes_connection(request.version(), request.headers());
    let host = summary.authority.as_deref().unwrap_or_default();
    let outcome = match (verdict.decision, verdict.site) {
        (decision, Some(site)) if decision.forwards() => {
            let ctx = ForwardContext {
                runtime: &runtime,
                site,
                verdict: &verdict,
                conn: &conn,
                request_id: &request_id,
                authority: host,
            };
            forward(request, &ctx).await
        }
        (decision, site) => denied(&runtime, decision, site, &request_id, host, verdict.retry_after),
    };

    let log = LogContext {
        conn: &conn,
        request_id: &request_id,
        summary: &summary,
        verdict: &verdict,
    };
    Ok(finish(outcome, &log, &runtime, started, close))
}

/// Logs the request and adds `X-Request-Id` (and `Connection: close` if needed).
fn finish(
    outcome: Outcome<'_>,
    log: &LogContext<'_>,
    runtime: &Runtime,
    started: Instant,
    close: bool,
) -> Response<ProxyBody> {
    let took = started.elapsed();
    if should_log(runtime.snapshot.log_decisions, &outcome) {
        log.emit(&outcome, runtime, took);
    }
    let site = log.verdict.site;
    runtime
        .metrics
        .request(site, outcome.decision, outcome.reason, took);
    if outcome.upstream.is_some()
        && let Some(compiled) = site.and_then(|index| runtime.snapshot.sites.get(index))
    {
        let failed = outcome
            .reason
            .filter(|r| matches!(r, Reason::UpstreamUnavailable | Reason::UpstreamTimeout));
        let status = failed.is_none().then(|| outcome.response.status().as_u16());
        runtime.metrics.upstream(compiled.upstream, status, failed);
    }
    let mut response = outcome.response;
    runtime
        .snapshot
        .response_headers(log.verdict.site)
        .apply(response.headers_mut());
    if let Ok(value) = HeaderValue::from_str(log.request_id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), value);
    }
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn denied<'a>(
    runtime: &Runtime,
    decision: Decision,
    site: Option<usize>,
    request_id: &str,
    host: &str,
    retry_after: Option<u64>,
) -> Outcome<'a> {
    let reason = decision.reason().unwrap_or(Reason::HostUnknown);
    let ctx = DenyContext {
        site,
        request_id,
        host,
        retry_after,
    };
    Outcome::denied(reason, deny_response(&runtime.snapshot, reason, &ctx))
}

fn should_log(filter: LogDecisions, outcome: &Outcome<'_>) -> bool {
    match filter {
        LogDecisions::All => true,
        LogDecisions::DenyOnly => outcome.reason.is_some() || outcome.decision != Decision::Allow,
    }
}

struct LogContext<'a> {
    conn: &'a ConnInfo,
    request_id: &'a str,
    summary: &'a RequestSummary,
    verdict: &'a Verdict<'a>,
}

impl LogContext<'_> {
    fn emit(&self, outcome: &Outcome<'_>, runtime: &Runtime, total: Duration) {
        let upstream_elapsed = outcome
            .upstream
            .as_ref()
            .map_or(Duration::ZERO, |trace| trace.elapsed);
        let target = outcome.upstream.as_ref().map(|trace| trace.target.to_string());
        let site = self
            .verdict
            .site
            .and_then(|index| runtime.snapshot.sites.get(index));
        let route = self.verdict.route.as_ref();
        AccessLog {
            request_id: self.request_id,
            listener: &self.conn.listener,
            peer_ip: self.conn.peer.ip(),
            client_ip: self.verdict.client.ip,
            site: site.map(|site| site.id.as_str()),
            host: self.summary.authority.as_deref(),
            method: self.summary.method.as_str(),
            path: &self.summary.path,
            http_version: version_str(self.summary.version),
            tls: self.conn.tls,
            decision: outcome.decision,
            mode: self.verdict.mode,
            operation_id: route.and_then(|route| route.operation_id()),
            path_template: route.and_then(|route| route.path_template()),
            rule: route.and_then(|route| route.rule()),
            reason: outcome.reason,
            status: outcome.response.status().as_u16(),
            fw_us: micros(total.saturating_sub(upstream_elapsed)),
            upstream_ms: outcome.upstream.as_ref().map(|trace| millis(trace.elapsed)),
            upstream: outcome.upstream.as_ref().map(|trace| trace.name),
            upstream_target: target.as_deref(),
            user_agent: self.summary.user_agent.as_deref(),
        }
        .emit();
    }
}

fn version_str(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
