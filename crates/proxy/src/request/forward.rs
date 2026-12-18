use std::time::Instant;

use http::header::{HOST, HeaderValue};
use http::request::Parts;
use http::uri::PathAndQuery;
use http::{Request, Response, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use openfirewall_config::model::{HostHeader, UpstreamProtocol};
use openfirewall_config::values::TargetUrl;
use openfirewall_core::{Decision, Mode, Reason};
use openfirewall_http::{ForwardingHeaders, Proto, remove_hop_by_hop};
use openfirewall_policy::{BodyInspector, CompiledUpstream, Verdict};
use tokio::sync::mpsc;

use super::ConnInfo;
use super::body::{ChannelBody, upstream_full};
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
    let deadline = ctx
        .verdict
        .request_timeout
        .unwrap_or_else(|| upstream.timeouts.response_headers.get());
    let started = Instant::now();
    let mut inspector = ctx.verdict.body.inspector();
    let sent = tokio::time::timeout(deadline, send(parts, body, length, &mut inspector, client, ctx)).await;
    let trace = UpstreamTrace {
        name: &upstream.name,
        target,
        elapsed: started.elapsed(),
    };
    match sent {
        Ok(Sent::Response(response, violation)) => {
            let (mut parts, body) = response.into_parts();
            remove_hop_by_hop(&mut parts.headers);
            // The client's connection decides the version; hyper would echo an upstream's
            // HTTP/1.0 status line to an HTTP/1.1 client.
            parts.version = Version::default();
            let decision = match (ctx.verdict.decision, violation) {
                (Decision::Allow, Some(reason)) => Decision::WouldDeny(reason),
                (decision, _) => decision,
            };
            Outcome::forwarded(Response::from_parts(parts, body.boxed()), decision, trace)
        }
        Ok(Sent::Refused(reason)) => {
            let deny = deny_context(ctx);
            Outcome::denied(reason, deny_response(&ctx.runtime.snapshot, reason, &deny))
        }
        Ok(Sent::Failed) => failed(ctx, Reason::UpstreamUnavailable, Some(trace)),
        Err(_) => failed(ctx, Reason::UpstreamTimeout, Some(trace)),
    }
}

/// Reads and checks the body as its rules say, and sends the request.
async fn send(
    parts: Parts,
    body: Incoming,
    length: Option<u64>,
    inspector: &mut BodyInspector<'_>,
    client: &HttpClient,
    ctx: &ForwardContext<'_>,
) -> Sent {
    let enforce = ctx.verdict.mode != Some(Mode::Monitor);
    let (prefix, rest, violation) = if ctx.verdict.body.buffers() {
        match collect(body, inspector, enforce).await {
            Ok(collected) => (collected.frames, collected.rest, collected.violation),
            Err(FlowEnd::Refused(reason)) => return Sent::Refused(reason),
            Err(_) => return Sent::Failed,
        }
    } else {
        (Vec::new(), Some(body), None)
    };
    let Some(rest) = rest else {
        let request = Request::from_parts(parts, upstream_full(join_data(prefix)));
        return match client.request(request).await {
            Ok(response) => Sent::Response(response, violation),
            Err(error) => {
                tracing::debug!(request_id = ctx.request_id, error = %error, "upstream request failed");
                Sent::Failed
            }
        };
    };
    let (tx, rx) = mpsc::channel(CHANNEL_FRAMES);
    let request = Request::from_parts(parts, ChannelBody::new(rx, length).boxed());
    let (end, response) = tokio::join!(
        pump(prefix, Some(rest), inspector, tx, enforce, violation),
        client.request(request)
    );
    match (end, response) {
        (FlowEnd::Refused(reason), _) => Sent::Refused(reason),
        (FlowEnd::Done(violation), Ok(response)) => Sent::Response(response, violation),
        // The upstream answered before reading the whole body.
        (FlowEnd::Broken, Ok(response)) => Sent::Response(response, None),
        (_, Err(error)) => {
            tracing::debug!(request_id = ctx.request_id, error = %error, "upstream request failed");
            Sent::Failed
        }
    }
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
