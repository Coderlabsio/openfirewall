use std::time::{Duration, Instant};

use http::header::{HOST, HeaderValue};
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{Request, Response, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use openfirewall_config::model::{HostHeader, UpstreamProtocol};
use openfirewall_config::values::TargetUrl;
use openfirewall_core::{Decision, Mode, Reason};
use openfirewall_http::{ForwardingHeaders, MediaType, Proto, remove_hop_by_hop};
use openfirewall_policy::{BodyInspector, CompiledUpstream, Verdict};
use tokio::sync::{mpsc, oneshot};

use super::ConnInfo;
use super::body::{ChannelBody, IdleBody, upstream_full};
use super::body_flow::{FlowEnd, collect, join_data, pump};
use super::deny::{DenyContext, deny_response};
use super::outcome::{Outcome, UpstreamTrace};
use crate::Runtime;
use crate::upstream::HttpClient;

/// Authority sent to unix socket targets, which have no host of their own.
const UNIX_AUTHORITY: &str = "localhost";
/// Frames in flight between the client body and the upstream request.
const CHANNEL_FRAMES: usize = 8;

/// Everything known about a request that goes upstream.
pub(crate) struct ForwardContext<'a> {
    pub(crate) runtime: &'a Runtime,
    pub(crate) site: usize,
    /// The verdict: allow, or would-deny in monitor mode, with the body rules.
    pub(crate) verdict: &'a Verdict<'a>,
    pub(crate) conn: &'a ConnInfo,
    pub(crate) request_id: &'a str,
    pub(crate) authority: &'a str,
}

enum Sent {
    Response(Response<Incoming>, Option<Reason>),
    Refused(Reason),
    Failed,
    TimedOut,
}

/// Sends a request to the site's upstream, checking its body on the way, and streams the
/// response back.
pub(crate) async fn forward<'a>(request: Request<Incoming>, ctx: &ForwardContext<'a>) -> Outcome<'a> {
    let Some((upstream, target, client)) = select_target(ctx) else {
        return failed(ctx, Reason::UpstreamUnavailable, None);
    };
    let proto = proto(&request, ctx);
    let (parts, body) = request.into_parts();
    let length = body.size_hint().exact();
    let Some(parts) = upstream_parts(parts, ctx, upstream, target, proto) else {
        return failed(ctx, Reason::UpstreamUnavailable, None);
    };
    // `request_timeout` bounds the whole exchange, body included. Without it, the response
    // deadline starts once the body is sent, and the body may pause that long between reads.
    let wait = upstream.timeouts.response_headers.get();
    let started = Instant::now();
    let mut inspector = ctx.verdict.body.inspector();
    let exchange = send(parts, body, length, &mut inspector, client, ctx, wait);
    let sent = match ctx.verdict.request_timeout {
        Some(limit) => tokio::time::timeout(limit, exchange)
            .await
            .unwrap_or(Sent::TimedOut),
        None => exchange.await,
    };
    let trace = UpstreamTrace {
        name: &upstream.name,
        target,
        elapsed: started.elapsed(),
    };
    match sent {
        Sent::Response(response, violation) => {
            let (mut parts, body) = response.into_parts();
            remove_hop_by_hop(&mut parts.headers);
            // The client's connection decides the version; hyper would echo an upstream's
            // HTTP/1.0 status line to an HTTP/1.1 client.
            parts.version = Version::default();
            let idle = if is_event_stream(&parts.headers) {
                upstream.timeouts.event_stream_idle.get()
            } else {
                upstream.timeouts.response_idle.get()
            };
            let decision = match (ctx.verdict.decision, violation) {
                (Decision::Allow, Some(reason)) => Decision::WouldDeny(reason),
                (decision, _) => decision,
            };
            let body = IdleBody::new(body, idle).boxed();
            Outcome::forwarded(Response::from_parts(parts, body), decision, trace)
        }
        Sent::Refused(reason) => {
            let deny = deny_context(ctx);
            Outcome::denied(reason, deny_response(&ctx.runtime.snapshot, reason, &deny))
        }
        Sent::Failed => failed(ctx, Reason::UpstreamUnavailable, Some(trace)),
        Sent::TimedOut => failed(ctx, Reason::UpstreamTimeout, Some(trace)),
    }
}

/// Reads and checks the body as its rules say, and sends the request. `wait` bounds each
/// pause in the client's body and the wait for response headers once the body is sent.
async fn send(
    parts: Parts,
    body: Incoming,
    length: Option<u64>,
    inspector: &mut BodyInspector<'_>,
    client: &HttpClient,
    ctx: &ForwardContext<'_>,
    wait: Duration,
) -> Sent {
    let enforce = ctx.verdict.mode != Some(Mode::Monitor);
    let (prefix, rest, violation) = if ctx.verdict.body.buffers() {
        match collect(body, inspector, enforce, wait).await {
            Ok(collected) => (collected.frames, collected.rest, collected.violation),
            Err(FlowEnd::Refused(reason)) => return Sent::Refused(reason),
            Err(_) => return Sent::Failed,
        }
    } else {
        (Vec::new(), Some(body), None)
    };
    let Some(rest) = rest else {
        let request = Request::from_parts(parts, upstream_full(join_data(prefix)));
        return match tokio::time::timeout(wait, client.request(request)).await {
            Ok(Ok(response)) => Sent::Response(response, violation),
            Ok(Err(error)) => upstream_error(ctx, &error),
            Err(_) => Sent::TimedOut,
        };
    };
    let (tx, rx) = mpsc::channel(CHANNEL_FRAMES);
    let request = Request::from_parts(parts, ChannelBody::new(rx, length).boxed());
    let (body_sent, sent_signal) = oneshot::channel::<()>();
    let streaming = async {
        let end = pump(prefix, Some(rest), inspector, tx, enforce, violation, wait).await;
        let _ = body_sent.send(());
        end
    };
    let (end, response) = tokio::join!(
        streaming,
        response_after_body(client.request(request), sent_signal, wait)
    );
    match (end, response) {
        (FlowEnd::Refused(reason), _) => Sent::Refused(reason),
        (FlowEnd::Done(violation), Some(Ok(response))) => Sent::Response(response, violation),
        // The upstream answered before reading the whole body.
        (FlowEnd::Broken, Some(Ok(response))) => Sent::Response(response, None),
        (_, Some(Err(error))) => upstream_error(ctx, &error),
        (_, None) => Sent::TimedOut,
    }
}

/// The response, with `wait` counted from the end of the body (or at once if it never
/// ends normally). `None` when that runs out.
async fn response_after_body<F, T>(response: F, body_sent: oneshot::Receiver<()>, wait: Duration) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::pin!(response);
    tokio::select! {
        answer = &mut response => return Some(answer),
        _ = body_sent => {}
    }
    tokio::time::timeout(wait, response).await.ok()
}

fn upstream_error(ctx: &ForwardContext<'_>, error: &hyper_util::client::legacy::Error) -> Sent {
    tracing::debug!(request_id = ctx.request_id, error = %error, "upstream request failed");
    Sent::Failed
}

fn deny_context<'a>(ctx: &ForwardContext<'a>) -> DenyContext<'a> {
    DenyContext {
        site: Some(ctx.site),
        request_id: ctx.request_id,
        host: ctx.authority,
        retry_after: None,
    }
}

fn failed<'a>(ctx: &ForwardContext<'a>, reason: Reason, trace: Option<UpstreamTrace<'a>>) -> Outcome<'a> {
    let response = deny_response(&ctx.runtime.snapshot, reason, &deny_context(ctx));
    Outcome::upstream_failed(reason, ctx.verdict.decision, response, trace)
}

fn select_target<'a>(
    ctx: &ForwardContext<'a>,
) -> Option<(&'a CompiledUpstream, &'a TargetUrl, &'a HttpClient)> {
    let snapshot = &ctx.runtime.snapshot;
    let upstream_index = snapshot.sites.get(ctx.site)?.upstream;
    let upstream = snapshot.upstreams.get(upstream_index)?;
    let (target_index, target) = upstream.pick()?;
    let client = ctx.runtime.clients.get(upstream_index, target_index)?;
    Some((upstream, target, client))
}

/// The scheme the client used: a trusted proxy's `X-Forwarded-Proto`, else this listener's.
fn proto(request: &Request<Incoming>, ctx: &ForwardContext<'_>) -> Proto {
    let listener_proto = if ctx.conn.tls { Proto::Https } else { Proto::Http };
    if ctx.verdict.client.via_trusted_proxy {
        Proto::from_x_forwarded_proto(request.headers()).unwrap_or(listener_proto)
    } else {
        listener_proto
    }
}

/// Rewrites the request head for the upstream. The path is forwarded byte for byte; the
/// query too, unless undeclared parameters were stripped.
fn upstream_parts(
    mut parts: Parts,
    ctx: &ForwardContext<'_>,
    upstream: &CompiledUpstream,
    target: &TargetUrl,
    proto: Proto,
) -> Option<Parts> {
    let target_authority = target.authority().unwrap_or(UNIX_AUTHORITY);
    let path_and_query = match &ctx.verdict.query {
        Some(query) if query.is_empty() => parts.uri.path().to_owned(),
        Some(query) => format!("{}?{query}", parts.uri.path()),
        None => parts
            .uri
            .path_and_query()
            .map_or("/", PathAndQuery::as_str)
            .to_owned(),
    };
    let host = match &upstream.host_header {
        HostHeader::Preserve => ctx.authority,
        HostHeader::Upstream => target_authority,
        HostHeader::Fixed(value) => value.as_str(),
    };
    // HTTP/2 carries the host in `:authority`, taken from the URI; the connector dials the
    // target whatever the URI says.
    let (uri_authority, version) = match upstream.protocol {
        UpstreamProtocol::Http1 => (target_authority, Version::HTTP_11),
        UpstreamProtocol::Http2 => (host, Version::HTTP_2),
    };
    let scheme = if target.is_tls() { "https" } else { "http" };
    parts.uri = Uri::builder()
        .scheme(scheme)
        .authority(uri_authority)
        .path_and_query(path_and_query)
        .build()
        .ok()?;
    parts.version = version;
    remove_hop_by_hop(&mut parts.headers);
    // The client's `100-continue` was answered here when the body was first read; the
    // upstream gets the body at once.
    parts.headers.remove(http::header::EXPECT);
    for name in ctx.verdict.strip_headers {
        parts.headers.remove(name);
    }
    ForwardingHeaders {
        client_ip: ctx.verdict.client.ip,
        proto,
        host: ctx.authority,
        request_id: ctx.request_id,
        via_trusted_proxy: ctx.verdict.client.via_trusted_proxy,
    }
    .apply(&mut parts.headers);
    if version == Version::HTTP_2 {
        parts.headers.remove(HOST);
    } else {
        parts.headers.insert(HOST, HeaderValue::from_str(host).ok()?);
    }
    Some(parts)
}

/// Whether a response is a server-sent event stream.
fn is_event_stream(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(MediaType::parse)
        .is_some_and(|media| media.essence() == "text/event-stream")
}
