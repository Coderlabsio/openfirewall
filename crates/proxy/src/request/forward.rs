use std::time::Instant;

use http::header::{HOST, HeaderValue};
use http::uri::PathAndQuery;
use http::{Request, Response, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use openfirewall_config::model::HostHeader;
use openfirewall_config::values::TargetUrl;
use openfirewall_core::{Decision, Reason};
use openfirewall_http::{ForwardingHeaders, Proto, remove_hop_by_hop};
use openfirewall_policy::{ClientOrigin, CompiledUpstream};

use super::ConnInfo;
use super::deny::{DenyContext, deny_response};
use super::outcome::{Outcome, UpstreamTrace};
use crate::Runtime;
use crate::upstream::HttpClient;

/// Authority sent to unix socket targets, which have no host of their own.
const UNIX_AUTHORITY: &str = "localhost";

/// Everything known about a request that goes upstream.
pub(crate) struct ForwardContext<'a> {
    pub(crate) runtime: &'a Runtime,
    pub(crate) site: usize,
    /// Allow, or would-deny in monitor mode.
    pub(crate) decision: Decision,
    pub(crate) client: ClientOrigin,
    pub(crate) conn: &'a ConnInfo,
    pub(crate) request_id: &'a str,
    pub(crate) authority: &'a str,
}

/// Sends a request to the site's upstream and streams the response back.
pub(crate) async fn forward<'a>(request: Request<Incoming>, ctx: &ForwardContext<'a>) -> Outcome<'a> {
    let Some((upstream, target, client)) = select_target(ctx) else {
        return failed(ctx, Reason::UpstreamUnavailable, None);
    };
    let proto = proto(&request, ctx);
    let Some(request) = upstream_request(request, ctx, upstream, target, proto) else {
        return failed(ctx, Reason::UpstreamUnavailable, None);
    };
    let started = Instant::now();
    let result =
        tokio::time::timeout(upstream.timeouts.response_headers.get(), client.request(request)).await;
    let trace = UpstreamTrace {
        name: &upstream.name,
        target,
        elapsed: started.elapsed(),
    };
    match result {
        Ok(Ok(response)) => {
            let (mut parts, body) = response.into_parts();
            remove_hop_by_hop(&mut parts.headers);
            Outcome::forwarded(Response::from_parts(parts, body.boxed()), ctx.decision, trace)
        }
        Ok(Err(error)) => {
            tracing::debug!(request_id = ctx.request_id, error = %error, "upstream request failed");
            failed(ctx, Reason::UpstreamUnavailable, Some(trace))
        }
        Err(_) => failed(ctx, Reason::UpstreamTimeout, Some(trace)),
    }
}

fn failed<'a>(ctx: &ForwardContext<'a>, reason: Reason, trace: Option<UpstreamTrace<'a>>) -> Outcome<'a> {
    let deny = DenyContext {
        site: Some(ctx.site),
        request_id: ctx.request_id,
        host: ctx.authority,
    };
    let response = deny_response(&ctx.runtime.snapshot, reason, &deny);
    Outcome::upstream_failed(reason, ctx.decision, response, trace)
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
    if ctx.client.via_trusted_proxy {
        Proto::from_x_forwarded_proto(request.headers()).unwrap_or(listener_proto)
    } else {
        listener_proto
    }
}

/// Rewrites the request for the upstream. The path and query are forwarded byte for byte.
fn upstream_request(
    request: Request<Incoming>,
    ctx: &ForwardContext<'_>,
    upstream: &CompiledUpstream,
    target: &TargetUrl,
    proto: Proto,
) -> Option<Request<Incoming>> {
    let (mut parts, body) = request.into_parts();
    let target_authority = match target {
        TargetUrl::Http { authority } => authority.as_str(),
        TargetUrl::Unix { .. } => UNIX_AUTHORITY,
    };
    let path_and_query = parts.uri.path_and_query().map_or("/", PathAndQuery::as_str);
    parts.uri = Uri::builder()
        .scheme("http")
        .authority(target_authority)
        .path_and_query(path_and_query)
        .build()
        .ok()?;
    // Upstream connections are HTTP/1.1, whatever version the client used.
    parts.version = Version::HTTP_11;

    remove_hop_by_hop(&mut parts.headers);
    ForwardingHeaders {
        client_ip: ctx.client.ip,
        proto,
        host: ctx.authority,
        request_id: ctx.request_id,
        via_trusted_proxy: ctx.client.via_trusted_proxy,
    }
    .apply(&mut parts.headers);
    let host = match &upstream.host_header {
        HostHeader::Preserve => ctx.authority,
        HostHeader::Upstream => target_authority,
        HostHeader::Fixed(value) => value.as_str(),
    };
    parts.headers.insert(HOST, HeaderValue::from_str(host).ok()?);
    Some(Request::from_parts(parts, body))
}
