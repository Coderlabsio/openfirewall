//! Prometheus metrics. Counters are atomics resolved once per runtime, so the request path
//! takes no lock; the registry (by site and upstream name) keeps them across reloads.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use openfirewall_core::{Decision, Reason};

mod render;

pub(crate) use render::render;

/// Request duration buckets, in seconds.
const BUCKETS: [f64; 10] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];
/// Decisions, as labelled.
const DECISIONS: [&str; 3] = ["allow", "deny", "would_deny"];
/// Reason slots: "none" plus every reason.
const REASON_SLOTS: usize = Reason::ALL.len() + 1;
/// Label for requests that matched no site.
const NO_SITE: &str = "-";

/// The process-wide registry.
pub(crate) static METRICS: LazyLock<Registry> = LazyLock::new(Registry::default);

#[derive(Default)]
pub(crate) struct Registry {
    sites: Mutex<BTreeMap<String, Arc<SiteMetrics>>>,
    upstreams: Mutex<BTreeMap<String, Arc<UpstreamMetrics>>>,
    pub(crate) connections_open: AtomicI64,
    pub(crate) reloads_ok: AtomicU64,
    pub(crate) reloads_failed: AtomicU64,
}

/// Per-site request counters and durations.
pub(crate) struct SiteMetrics {
    /// `[decision][reason slot]`, flattened.
    requests: Vec<AtomicU64>,
    buckets: [AtomicU64; BUCKETS.len()],
    duration_us: AtomicU64,
    count: AtomicU64,
}

/// Per-upstream answers by status class, and failures.
#[derive(Default)]
pub(crate) struct UpstreamMetrics {
    /// 1xx … 5xx.
    responses: [AtomicU64; 5],
    unavailable: AtomicU64,
    timeouts: AtomicU64,
}

/// The counters a runtime records into, indexed like its snapshot.
#[derive(Debug)]
pub(crate) struct RuntimeMetrics {
    sites: Vec<Arc<SiteMetrics>>,
    no_site: Arc<SiteMetrics>,
    upstreams: Vec<Arc<UpstreamMetrics>>,
}

impl std::fmt::Debug for SiteMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SiteMetrics")
    }
}

impl std::fmt::Debug for UpstreamMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UpstreamMetrics")
    }
}

impl Default for SiteMetrics {
    fn default() -> Self {
        Self {
            requests: (0..DECISIONS.len() * REASON_SLOTS)
                .map(|_| AtomicU64::new(0))
                .collect(),
            buckets: Default::default(),
            duration_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }
}

impl Registry {
    /// Counters for these sites and upstreams, created on first use.
    pub(crate) fn resolve<'a>(
        &self,
        sites: impl Iterator<Item = &'a str>,
        upstreams: impl Iterator<Item = &'a str>,
    ) -> RuntimeMetrics {
        let mut by_site = self.sites.lock().unwrap_or_else(PoisonError::into_inner);
        let mut get_site = |name: &str| by_site.entry(name.to_owned()).or_default().clone();
        let sites = sites.map(&mut get_site).collect();
        let no_site = get_site(NO_SITE);
        let mut by_upstream = self.upstreams.lock().unwrap_or_else(PoisonError::into_inner);
        let upstreams = upstreams
            .map(|name| by_upstream.entry(name.to_owned()).or_default().clone())
            .collect();
        RuntimeMetrics {
            sites,
            no_site,
            upstreams,
        }
    }
}

impl RuntimeMetrics {
    /// Counts a finished request.
    pub(crate) fn request(
        &self,
        site: Option<usize>,
        decision: Decision,
        reason: Option<Reason>,
        took: Duration,
    ) {
        let metrics = site.and_then(|i| self.sites.get(i)).unwrap_or(&self.no_site);
        let decision_index = match decision {
            Decision::Allow => 0,
            Decision::Deny(_) => 1,
            Decision::WouldDeny(_) => 2,
        };
        let slot = reason.map_or(0, |reason| reason.index() + 1);
        if let Some(counter) = metrics.requests.get(decision_index * REASON_SLOTS + slot) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let secs = took.as_secs_f64();
        for (bucket, bound) in metrics.buckets.iter().zip(BUCKETS) {
            if secs <= bound {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        metrics.duration_us.fetch_add(micros, Ordering::Relaxed);
        metrics.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts an upstream answer (`status`) or failure (`reason`).
    pub(crate) fn upstream(&self, upstream: usize, status: Option<u16>, reason: Option<Reason>) {
        let Some(metrics) = self.upstreams.get(upstream) else {
            return;
        };
        let counter = match (status, reason) {
            (_, Some(Reason::UpstreamTimeout)) => &metrics.timeouts,
            (_, Some(Reason::UpstreamUnavailable)) => &metrics.unavailable,
            (Some(status), _) => match metrics.responses.get(usize::from(status / 100).saturating_sub(1)) {
                Some(counter) => counter,
                None => return,
            },
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}
