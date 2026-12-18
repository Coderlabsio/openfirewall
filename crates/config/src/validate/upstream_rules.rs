use std::time::Duration;

use openfirewall_core::HostName;

use crate::Violation;
use crate::model::Upstream;

/// Most consecutive results a health check may wait for.
const MAX_THRESHOLD: u32 = 100;

/// Checks an upstream's TLS settings and health check.
pub(crate) fn check_upstream(name: &str, upstream: &Upstream, out: &mut Vec<Violation>) {
    let mut problem = |text: &str| {
        out.push(Violation::Invalid {
            scope: format!("upstream {name:?}"),
            problem: text.to_owned(),
        });
    };
    let any_tls = upstream.targets.iter().any(|target| target.url.is_tls());
    let tls = &upstream.tls;
    if !any_tls && (tls.ca_file.is_some() || tls.server_name.is_some() || !tls.verify) {
        problem("tls settings need an https:// target");
    }
    if let Some(server_name) = &tls.server_name
        && HostName::parse(server_name).is_err()
        && server_name.parse::<std::net::IpAddr>().is_err()
    {
        problem("tls.server_name must be a host name or IP address");
    }
    if let Some(check) = &upstream.health_check {
        let interval = check.interval.get();
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&interval) {
            problem("health_check.interval must be between 1s and 1h");
        }
        if check.timeout.get().is_zero() || check.timeout.get() > interval {
            problem("health_check.timeout must be positive and at most the interval");
        }
        for (field, value) in [
            ("unhealthy_after", check.unhealthy_after),
            ("healthy_after", check.healthy_after),
        ] {
            if !(1..=MAX_THRESHOLD).contains(&value) {
                problem(&format!(
                    "health_check.{field} must be between 1 and {MAX_THRESHOLD}"
                ));
            }
        }
    }
}
