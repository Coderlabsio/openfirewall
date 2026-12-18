use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http::HeaderMap;
use openfirewall_config::model::{RateKeyPart, RateLimit};

/// Shards of the key table, so concurrent requests rarely wait on one lock.
const SHARDS: usize = 16;
/// Most keys kept per shard; past that, idle keys are dropped, then the whole shard.
const MAX_KEYS_PER_SHARD: usize = 8_192;

/// A token bucket per key (GCRA: one "theoretical arrival time" per key). Counters live as
/// long as the snapshot: a reload starts them again.
#[derive(Debug)]
pub struct RateLimiter {
    key: Vec<RateKeyPart>,
    interval: Duration,
    /// How far ahead of now a key's arrival time may run: `interval * burst`.
    capacity: Duration,
    hasher: RandomState,
    shards: Vec<Mutex<HashMap<u64, Instant>>>,
}

impl RateLimiter {
    /// A limiter for one `rate_limit` setting.
    #[must_use]
    pub fn new(limit: &RateLimit) -> Self {
        let interval = limit.rate.interval();
        let burst = limit.burst.unwrap_or_else(|| limit.rate.count()).max(1);
        Self {
            key: limit.key.0.clone(),
            interval,
            capacity: interval.saturating_mul(burst),
            hasher: RandomState::new(),
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }

    /// Counts one request. Returns how long to wait when the bucket is empty.
    ///
    /// # Errors
    /// The time until a request with this key would be allowed.
    pub fn check(&self, client: IpAddr, headers: &HeaderMap, now: Instant) -> Result<(), Duration> {
        let key = self.key_hash(client, headers);
        let shard = self.shards.get(usize::try_from(key % SHARDS as u64).unwrap_or(0));
        let Some(Ok(mut table)) = shard.map(Mutex::lock) else {
            // A poisoned lock means a panic elsewhere; fail open rather than deny everyone.
            return Ok(());
        };
        let arrival = table.get(&key).copied().unwrap_or(now).max(now);
        let next = arrival + self.interval;
        let ahead = next.saturating_duration_since(now);
        if ahead > self.capacity {
            return Err(ahead.saturating_sub(self.capacity));
        }
        if table.len() >= MAX_KEYS_PER_SHARD && !table.contains_key(&key) {
            table.retain(|_, arrival| *arrival > now);
            if table.len() >= MAX_KEYS_PER_SHARD {
                table.clear();
            }
        }
        table.insert(key, next);
        Ok(())
    }

    fn key_hash(&self, client: IpAddr, headers: &HeaderMap) -> u64 {
        let mut hasher = self.hasher.build_hasher();
        for part in &self.key {
            match part {
                RateKeyPart::ClientIp => client.hash(&mut hasher),
                RateKeyPart::Header(name) => {
                    for value in headers.get_all(name.as_str()) {
                        value.as_bytes().hash(&mut hasher);
                    }
                    0xffu8.hash(&mut hasher);
                }
            }
        }
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use openfirewall_config::model::RateKey;
    use openfirewall_config::values::Rate;

    use super::*;

    fn limiter(rate: &str, burst: Option<u32>, key: Vec<RateKeyPart>) -> RateLimiter {
        RateLimiter::new(&RateLimit {
            key: RateKey(key),
            rate: Rate::parse(rate).unwrap(),
            burst,
        })
    }

    #[test]
    fn bursts_then_refills() {
        let limiter = limiter("2/s", Some(3), vec![RateKeyPart::ClientIp]);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let headers = HeaderMap::new();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(limiter.check(a, &headers, t0).is_ok());
        }
        let wait = limiter.check(a, &headers, t0).unwrap_err();
        assert_eq!(wait, Duration::from_millis(500));
        assert!(limiter.check(b, &headers, t0).is_ok());
        assert!(
            limiter
                .check(a, &headers, t0 + Duration::from_millis(500))
                .is_ok()
        );
        assert!(
            limiter
                .check(a, &headers, t0 + Duration::from_millis(500))
                .is_err()
        );
    }

    #[test]
    fn header_keys() {
        let limiter = limiter("1/min", None, vec![RateKeyPart::Header("authorization".into())]);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut alice = HeaderMap::new();
        alice.insert("authorization", "Bearer a".parse().unwrap());
        let mut bob = HeaderMap::new();
        bob.insert("authorization", "Bearer b".parse().unwrap());
        let now = Instant::now();
        assert!(limiter.check(ip, &alice, now).is_ok());
        assert!(limiter.check(ip, &alice, now).is_err());
        assert!(limiter.check(ip, &bob, now).is_ok());
    }
}
