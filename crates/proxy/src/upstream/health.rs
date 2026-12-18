use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Uri, Version};
use openfirewall_config::model::UpstreamProtocol;

use crate::Runtime;
use crate::request::upstream_full_body;

/// Starts one health check task per target of every upstream with `health_check`.
///
/// Each task holds only a weak reference: it ends at its next tick once a reload has
/// replaced the runtime and the last in-flight request has let go of it.
pub(crate) fn start_health_checks(runtime: &Arc<Runtime>) {
    for (upstream_index, upstream) in runtime.snapshot.upstreams.iter().enumerate() {
        if upstream.health_check.is_none() {
            continue;
        }
        for target_index in 0..upstream.targets.len() {
            let weak = Arc::downgrade(runtime);
            tokio::spawn(check_loop(weak, upstream_index, target_index));
        }
    }
}

async fn check_loop(runtime: Weak<Runtime>, upstream: usize, target: usize) {
    let mut failures = 0u32;
    let mut successes = 0u32;
    loop {
        let Some(interval) = probe(&runtime, upstream, target, &mut failures, &mut successes).await else {
            return;
        };
        tokio::time::sleep(interval).await;
    }
}

/// Runs one check and records the result. `None` once the runtime is gone.
async fn probe(
    runtime: &Weak<Runtime>,
    upstream_index: usize,
    target_index: usize,
    failures: &mut u32,
    successes: &mut u32,
) -> Option<Duration> {
    let runtime = runtime.upgrade()?;
    let upstream = runtime.snapshot.upstreams.get(upstream_index)?;
    let check = upstream.health_check.as_ref()?;
    let client = runtime.clients.get(upstream_index, target_index)?;
    let target = upstream.targets.get(target_index)?;
    let scheme = if target.is_tls() { "https" } else { "http" };
    let authority = target.authority().unwrap_or("localhost");
    let uri: Uri = format!("{scheme}://{authority}{}", check.path.as_str())
        .parse()
        .ok()?;
    let version = match upstream.protocol {
        UpstreamProtocol::Http1 => Version::HTTP_11,
        UpstreamProtocol::Http2 => Version::HTTP_2,
    };
    let request = Request::get(uri)
        .version(version)
        .header(http::header::USER_AGENT, "openfirewall-health-check")
        .body(upstream_full_body(Bytes::new()))
        .ok()?;
    let passed = match tokio::time::timeout(check.timeout.get(), client.request(request)).await {
        Ok(Ok(response)) => response.status().is_success() || response.status().is_redirection(),
        _ => false,
    };
    let was_healthy = upstream.is_healthy(target_index);
    if passed {
        *successes += 1;
        *failures = 0;
        if !was_healthy && *successes >= check.healthy_after {
            upstream.set_healthy(target_index, true);
            tracing::info!(upstream = upstream.name, target = %target, "upstream target is healthy again");
        }
    } else {
        *failures += 1;
        *successes = 0;
        if was_healthy && *failures >= check.unhealthy_after {
            upstream.set_healthy(target_index, false);
            tracing::warn!(upstream = upstream.name, target = %target, "upstream target failed its health check");
        }
    }
    Some(check.interval.get())
}
