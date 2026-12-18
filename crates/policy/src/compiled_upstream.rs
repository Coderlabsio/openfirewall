use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use openfirewall_config::model::{
    Balance, HealthCheck, HostHeader, Upstream, UpstreamProtocol, UpstreamTimeouts, UpstreamTls,
};
use openfirewall_config::values::TargetUrl;

/// An upstream with its round-robin cursor and the health of each target.
#[derive(Debug)]
pub struct CompiledUpstream {
    /// `upstreams` key, or `site:<name>` for a site's direct URL.
    pub name: String,
    /// Where requests go. Never empty after validation.
    pub targets: Vec<TargetUrl>,
    /// Timeouts.
    pub timeouts: UpstreamTimeouts,
    /// `Host` header policy.
    pub host_header: HostHeader,
    /// HTTP version spoken to the targets.
    pub protocol: UpstreamProtocol,
    /// TLS settings for `https://` targets.
    pub tls: UpstreamTls,
    /// Active health check, if configured.
    pub health_check: Option<HealthCheck>,
    balance: Balance,
    /// Set by the health checker; every target starts healthy.
    healthy: Vec<AtomicBool>,
    next: AtomicUsize,
}

impl CompiledUpstream {
    /// Builds a named upstream.
    #[must_use]
    pub fn new(name: String, upstream: &Upstream) -> Self {
        let targets: Vec<TargetUrl> = upstream.targets.iter().map(|t| t.url.clone()).collect();
        Self {
            name,
            healthy: targets.iter().map(|_| AtomicBool::new(true)).collect(),
            targets,
            timeouts: upstream.timeouts,
            host_header: upstream.host_header.clone(),
            protocol: upstream.protocol,
            tls: upstream.tls.clone(),
            health_check: upstream.health_check.clone(),
            balance: upstream.balance,
            next: AtomicUsize::new(0),
        }
    }

    /// The upstream of a site that names a URL directly: one target, default settings.
    #[must_use]
    pub fn direct(name: String, url: TargetUrl) -> Self {
        let upstream = Upstream {
            targets: vec![openfirewall_config::model::Target { url }],
            ..Upstream::default()
        };
        Self::new(name, &upstream)
    }

    /// Picks a target: the next healthy one (round robin) or the first healthy one
    /// (`first_healthy`). When none is healthy, every target is tried as if healthy, so a
    /// wrong health check never takes a site down by itself. Returns its index and URL.
    #[must_use]
    pub fn pick(&self) -> Option<(usize, &TargetUrl)> {
        let len = self.targets.len();
        if len == 0 {
            return None;
        }
        let index = match self.balance {
            Balance::FirstHealthy => (0..len).find(|i| self.is_healthy(*i)).unwrap_or(0),
            Balance::RoundRobin => {
                // Relaxed is enough: the cursor only spreads load, it guards no other memory.
                let start = self.next.fetch_add(1, Ordering::Relaxed);
                (0..len)
                    .map(|offset| (start + offset) % len)
                    .find(|i| self.is_healthy(*i))
                    .unwrap_or(start % len)
            }
        };
        self.targets.get(index).map(|target| (index, target))
    }

    /// Whether a target passes its health check (always, without one).
    #[must_use]
    pub fn is_healthy(&self, index: usize) -> bool {
        self.healthy
            .get(index)
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    /// Records a target's health.
    pub fn set_healthy(&self, index: usize, healthy: bool) {
        if let Some(flag) = self.healthy.get(index) {
            flag.store(healthy, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use openfirewall_config::model::Target;

    use super::*;

    fn upstream(balance: Balance) -> CompiledUpstream {
        let targets = ["http://a", "http://b", "http://c"]
            .map(|url| Target {
                url: TargetUrl::parse(url).unwrap(),
            })
            .to_vec();
        CompiledUpstream::new(
            "x".into(),
            &Upstream {
                targets,
                balance,
                ..Upstream::default()
            },
        )
    }

    #[test]
    fn round_robin_skips_unhealthy() {
        let upstream = upstream(Balance::RoundRobin);
        let picks: Vec<usize> = (0..4).map(|_| upstream.pick().unwrap().0).collect();
        assert_eq!(picks, [0, 1, 2, 0]);
        upstream.set_healthy(1, false);
        let picks: Vec<usize> = (0..3).map(|_| upstream.pick().unwrap().0).collect();
        assert_eq!(picks, [2, 2, 0]);
        for index in 0..3 {
            upstream.set_healthy(index, false);
        }
        assert!(upstream.pick().is_some());
    }

    #[test]
    fn first_healthy() {
        let upstream = upstream(Balance::FirstHealthy);
        assert_eq!(upstream.pick().unwrap().0, 0);
        upstream.set_healthy(0, false);
        assert_eq!(upstream.pick().unwrap().0, 1);
        let empty = CompiledUpstream::new("y".into(), &Upstream::default());
        assert!(empty.pick().is_none());
    }
}
