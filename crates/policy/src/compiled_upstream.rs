use std::sync::atomic::{AtomicUsize, Ordering};

use openfirewall_config::model::{HostHeader, UpstreamTimeouts};
use openfirewall_config::values::TargetUrl;

/// An upstream with its round-robin cursor.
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
    next: AtomicUsize,
}

impl CompiledUpstream {
    /// Builds an upstream starting at its first target.
    #[must_use]
    pub fn new(
        name: String,
        targets: Vec<TargetUrl>,
        timeouts: UpstreamTimeouts,
        host_header: HostHeader,
    ) -> Self {
        Self {
            name,
            targets,
            timeouts,
            host_header,
            next: AtomicUsize::new(0),
        }
    }

    /// Picks the next target, round robin. Returns its index and URL.
    #[must_use]
    pub fn pick(&self) -> Option<(usize, &TargetUrl)> {
        let len = self.targets.len();
        if len == 0 {
            return None;
        }
        // Relaxed is enough: the cursor only spreads load, it guards no other memory.
        let index = self.next.fetch_add(1, Ordering::Relaxed) % len;
        self.targets.get(index).map(|target| (index, target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_wraps() {
        let targets = ["http://a", "http://b"]
            .map(|url| TargetUrl::parse(url).unwrap())
            .to_vec();
        let upstream = CompiledUpstream::new(
            "x".into(),
            targets,
            UpstreamTimeouts::default(),
            HostHeader::Preserve,
        );
        let picks: Vec<usize> = (0..5).map(|_| upstream.pick().unwrap().0).collect();
        assert_eq!(picks, [0, 1, 0, 1, 0]);
        let empty = CompiledUpstream::new(
            "y".into(),
            vec![],
            UpstreamTimeouts::default(),
            HostHeader::Preserve,
        );
        assert!(empty.pick().is_none());
    }
}
