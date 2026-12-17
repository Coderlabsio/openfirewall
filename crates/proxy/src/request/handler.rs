use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{HeaderName, HeaderValue};
use http::{Request, Response};
use hyper::body::Incoming;
use openfirewall_config::model::LogDecisions;
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{Admission, RequestHead};
use openfirewall_telemetry::AccessLog;

use super::ConnInfo;
use super::body::ProxyBody;
use super::forward::{ForwardContext, forward};
use super::outcome::Outcome;
use super::request_id::new_request_id;
use super::summary::RequestSummary;
use crate::runtime::SharedRuntime;

static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Serves one request: admit, forward or deny, log.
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
    let admission = runtime.snapshot.admit(&RequestHead {
        peer: conn.peer.ip(),
        method: request.method(),
        authority: summary.authority.as_deref(),
        headers: request.headers(),
    });

    let outcome = match (admission.decision, admission.site) {
        (Decision::Allow, Some(site)) => {
            let ctx = ForwardContext {
                runtime: &runtime,
                site,
                client: admission.client,
                conn: &conn,
                request_id: &request_id,
                authority: summary.authority.as_deref().unwrap_or_default(),
            };
            forward(request, &ctx).await
        }
        (decision, _) => Outcome::denied(decision.reason().unwrap_or(Reason::HostUnknown)),
    };

    let log = LogContext {
        conn: &conn,
        request_id: &request_id,
        summary: &summary,
        admission: &admission,
    };
    if should_log(runtime.snapshot.log_decisions, &outcome) {
        log.emit(&outcome, &runtime, started.elapsed());
    }
    let mut response = outcome.response;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), value);
    }
    Ok(response)
}

fn should_log(filter: LogDecisions, outcome: &Outcome<'_>) -> bool {
    match filter {
        LogDecisions::All => true,
        LogDecisions::DenyOnly => outcome.reason.is_some(),
    }
}

struct LogContext<'a> {
    conn: &'a ConnInfo,
    request_id: &'a str,
    summary: &'a RequestSummary,
    admission: &'a Admission,
}

impl LogContext<'_> {
    fn emit(&self, outcome: &Outcome<'_>, runtime: &crate::Runtime, total: Duration) {
        let upstream_elapsed = outcome
            .upstream
            .as_ref()
            .map_or(Duration::ZERO, |trace| trace.elapsed);
        let target = outcome.upstream.as_ref().map(|trace| trace.target.to_string());
        let site = self
            .admission
            .site
            .and_then(|index| runtime.snapshot.sites.get(index));
        AccessLog {
            request_id: self.request_id,
            listener: &self.conn.listener,
            peer_ip: self.conn.peer.ip(),
            client_ip: self.admission.client.ip,
            site: site.map(|site| site.id.as_str()),
            host: self.summary.authority.as_deref(),
            method: self.summary.method.as_str(),
            path: &self.summary.path,
            http_version: version_str(self.summary.version),
            tls: self.conn.tls,
            decision: outcome.decision,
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
