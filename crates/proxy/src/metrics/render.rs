use std::fmt::Write as _;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use openfirewall_core::Reason;

use super::{BUCKETS, DECISIONS, METRICS, REASON_SLOTS};
use crate::Runtime;

/// The metrics page, in the Prometheus text format.
pub(crate) fn render(runtime: &Runtime) -> String {
    let mut out = String::new();
    let registry = &*METRICS;
    let line = |out: &mut String, text: std::fmt::Arguments<'_>| {
        let _ = out.write_fmt(text);
        out.push('\n');
    };
    line(
        &mut out,
        format_args!("# HELP openfirewall_requests_total Requests by site, decision and reason."),
    );
    line(
        &mut out,
        format_args!("# TYPE openfirewall_requests_total counter"),
    );
    let sites = registry
        .sites
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for (site, metrics) in &sites {
        for (d, decision) in DECISIONS.iter().enumerate() {
            for slot in 0..REASON_SLOTS {
                let value = metrics.requests[d * REASON_SLOTS + slot].load(Ordering::Relaxed);
                if value == 0 {
                    continue;
                }
                let reason = slot.checked_sub(1).map_or("", |i| Reason::ALL[i].as_str());
                line(
                    &mut out,
                    format_args!(
                        "openfirewall_requests_total{{site=\"{site}\",decision=\"{decision}\",reason=\"{reason}\"}} {value}"
                    ),
                );
            }
        }
    }
    line(
        &mut out,
        format_args!("# HELP openfirewall_request_duration_seconds Time from request head to response head."),
    );
    line(
        &mut out,
        format_args!("# TYPE openfirewall_request_duration_seconds histogram"),
    );
    for (site, metrics) in &sites {
        let count = metrics.count.load(Ordering::Relaxed);
        for (bucket, bound) in metrics.buckets.iter().zip(BUCKETS) {
            let value = bucket.load(Ordering::Relaxed);
            line(
                &mut out,
                format_args!(
                    "openfirewall_request_duration_seconds_bucket{{site=\"{site}\",le=\"{bound}\"}} {value}"
                ),
            );
        }
        line(
            &mut out,
            format_args!(
                "openfirewall_request_duration_seconds_bucket{{site=\"{site}\",le=\"+Inf\"}} {count}"
            ),
        );
        #[allow(clippy::cast_precision_loss, reason = "a metric, not an amount")]
        let sum = metrics.duration_us.load(Ordering::Relaxed) as f64 / 1e6;
        line(
            &mut out,
            format_args!("openfirewall_request_duration_seconds_sum{{site=\"{site}\"}} {sum}"),
        );
        line(
            &mut out,
            format_args!("openfirewall_request_duration_seconds_count{{site=\"{site}\"}} {count}"),
        );
    }
    render_upstreams(&mut out, runtime, &line);
    render_process(&mut out, runtime, &line);
    out
}

type Line = dyn Fn(&mut String, std::fmt::Arguments<'_>);

fn render_upstreams(out: &mut String, runtime: &Runtime, line: &Line) {
    let upstreams = METRICS
        .upstreams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    line(
        out,
        format_args!("# HELP openfirewall_upstream_responses_total Upstream answers by status class."),
    );
    line(
        out,
        format_args!("# TYPE openfirewall_upstream_responses_total counter"),
    );
    for (name, metrics) in &upstreams {
        for (i, counter) in metrics.responses.iter().enumerate() {
            let value = counter.load(Ordering::Relaxed);
            line(
                out,
                format_args!(
                    "openfirewall_upstream_responses_total{{upstream=\"{name}\",class=\"{}xx\"}} {value}",
                    i + 1
                ),
            );
        }
    }
    line(
        out,
        format_args!("# HELP openfirewall_upstream_errors_total Upstream failures."),
    );
    line(
        out,
        format_args!("# TYPE openfirewall_upstream_errors_total counter"),
    );
    for (name, metrics) in &upstreams {
        for (reason, counter) in [
            ("unavailable", &metrics.unavailable),
            ("timeout", &metrics.timeouts),
        ] {
            let value = counter.load(Ordering::Relaxed);
            line(
                out,
                format_args!(
                    "openfirewall_upstream_errors_total{{upstream=\"{name}\",reason=\"{reason}\"}} {value}"
                ),
            );
        }
    }
    line(
        out,
        format_args!("# HELP openfirewall_upstream_target_healthy 1 if the target passes its health checks."),
    );
    line(
        out,
        format_args!("# TYPE openfirewall_upstream_target_healthy gauge"),
    );
    for upstream in &runtime.snapshot.upstreams {
        for (i, target) in upstream.targets.iter().enumerate() {
            let healthy = u8::from(upstream.is_healthy(i));
            line(
                out,
                format_args!(
                    "openfirewall_upstream_target_healthy{{upstream=\"{}\",target=\"{}\"}} {healthy}",
                    upstream.name,
                    label(&target.to_string())
                ),
            );
        }
    }
}

fn render_process(out: &mut String, runtime: &Runtime, line: &Line) {
    line(
        out,
        format_args!(
            "# HELP openfirewall_certificate_expiry_seconds Seconds until the site certificate expires."
        ),
    );
    line(
        out,
        format_args!("# TYPE openfirewall_certificate_expiry_seconds gauge"),
    );
    let now = SystemTime::now();
    for (site, end) in runtime.certs.expiry() {
        let secs = match end.duration_since(now) {
            Ok(left) => i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            Err(past) => -i64::try_from(past.duration().as_secs()).unwrap_or(i64::MAX),
        };
        line(
            out,
            format_args!("openfirewall_certificate_expiry_seconds{{site=\"{site}\"}} {secs}"),
        );
    }
    let registry = &*METRICS;
    line(
        out,
        format_args!("# HELP openfirewall_connections_open Client connections open."),
    );
    line(out, format_args!("# TYPE openfirewall_connections_open gauge"));
    line(
        out,
        format_args!(
            "openfirewall_connections_open {}",
            registry.connections_open.load(Ordering::Relaxed)
        ),
    );
    line(
        out,
        format_args!("# HELP openfirewall_config_reloads_total Configuration reloads by result."),
    );
    line(
        out,
        format_args!("# TYPE openfirewall_config_reloads_total counter"),
    );
    line(
        out,
        format_args!(
            "openfirewall_config_reloads_total{{result=\"ok\"}} {}",
            registry.reloads_ok.load(Ordering::Relaxed)
        ),
    );
    line(
        out,
        format_args!(
            "openfirewall_config_reloads_total{{result=\"failed\"}} {}",
            registry.reloads_failed.load(Ordering::Relaxed)
        ),
    );
    line(
        out,
        format_args!("# HELP openfirewall_build_info Version of the running binary."),
    );
    line(out, format_args!("# TYPE openfirewall_build_info gauge"));
    line(
        out,
        format_args!(
            "openfirewall_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        ),
    );
}

/// Escapes a label value (backslash, quote, newline), per the text format.
fn label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
