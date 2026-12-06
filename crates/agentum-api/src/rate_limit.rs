use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

/// Latency threshold below which backpressure is inactive (ms).
const LOW_WATER_MS: f64 = 150.0;
/// Latency threshold at which backpressure reaches 100% shedding (ms).
const HIGH_WATER_MS: f64 = 800.0;

/// Exponential moving average smoothing factor for latency.
/// Alpha = 0.05 → ~20-sample effective window (~5-10 s at 2 rps per agent).
const EMA_ALPHA: f64 = 0.05;

/// Per-agent rate limiter with adaptive latency-based backpressure.
///
/// # Two-layer design
///
/// 1. **Governor quota** (`base_rpm`): hard ceiling via a keyed token-bucket.
///    All requests must first pass the governor check.
///
/// 2. **Adaptive shedding**: when EMA latency exceeds [`LOW_WATER_MS`], an
///    additional fraction of requests is shed using a deterministic hash of
///    `(agent_id, 5-second time bucket)`.  Shedding rises linearly from 0 % at
///    [`LOW_WATER_MS`] to 50 % at [`HIGH_WATER_MS`], capped at 50 % to prevent
///    a latency spike from fully blocking a legitimate agent.
///
///    Hash-based (not random) shedding ensures the same agent consistently
///    hits the same outcome within a 5-second window — agents get a stable
///    partial service rather than random failures.
pub struct AgentRateLimiter {
    limiter: DefaultKeyedRateLimiter<String>,
    /// EMA of recently-recorded latency in ms, stored as `f64` bits in an `AtomicU64`.
    ema_latency_ms: AtomicU64,
}

impl AgentRateLimiter {
    /// Create with `requests_per_minute` quota (default: 1000).
    pub fn new(requests_per_minute: u32) -> Self {
        let rpm = NonZeroU32::new(requests_per_minute).unwrap_or(NonZeroU32::new(1000).unwrap());
        let quota = Quota::per_minute(rpm);
        Self {
            limiter: RateLimiter::keyed(quota),
            ema_latency_ms: AtomicU64::new(0),
        }
    }

    /// Record an observed enforce latency sample and update the EMA.
    ///
    /// Call this from the enforcer pipeline after each request completes with
    /// the end-to-end enforce latency (e.g. `agentum_gateway_enforce_duration_ms`).
    /// Thread-safe but non-atomic with respect to the EMA update — occasional
    /// torn reads are acceptable given the smoothing factor.
    pub fn record_latency(&self, latency_ms: f64) {
        // Load current EMA, update, store back.  Torn read/write is acceptable:
        // EMA is purely advisory and a single stale sample has negligible impact.
        let current = f64::from_bits(self.ema_latency_ms.load(Ordering::Relaxed));
        let updated = if current == 0.0 {
            latency_ms // first sample: seed EMA directly
        } else {
            EMA_ALPHA * latency_ms + (1.0 - EMA_ALPHA) * current
        };
        self.ema_latency_ms
            .store(updated.to_bits(), Ordering::Relaxed);
    }

    /// Current EMA latency in milliseconds (for metrics / tests).
    pub fn ema_latency_ms(&self) -> f64 {
        f64::from_bits(self.ema_latency_ms.load(Ordering::Relaxed))
    }

    /// Backpressure factor in [0.0, 0.5].
    ///
    /// 0.0 → no extra shedding; 0.5 → 50 % of requests are additionally shed.
    /// Rises linearly from [`LOW_WATER_MS`] to [`HIGH_WATER_MS`].
    pub fn backpressure_factor(&self) -> f64 {
        let ema = self.ema_latency_ms();
        if ema <= LOW_WATER_MS {
            return 0.0;
        }
        let ratio = (ema - LOW_WATER_MS) / (HIGH_WATER_MS - LOW_WATER_MS);
        // Cap at 0.5 — never fully block a legitimate agent on latency alone.
        (ratio * 0.5).min(0.5)
    }

    /// Check whether `agent_id` is within quota. Returns `Ok(())` if allowed,
    /// `Err(())` if rate-limited (either by governor or adaptive backpressure).
    #[allow(clippy::result_unit_err)]
    pub fn check(&self, agent_id: &str) -> Result<(), ()> {
        // Layer 1: hard token-bucket quota.
        self.limiter
            .check_key(&agent_id.to_string())
            .map_err(|_| ())?;

        // Layer 2: adaptive shedding.
        let pressure = self.backpressure_factor();
        if pressure > 0.0 && self.should_shed(agent_id, pressure) {
            return Err(());
        }

        Ok(())
    }

    /// Deterministic shed decision using a hash of `(agent_id, 5-second time bucket)`.
    ///
    /// Returns `true` if this request should be shed given `pressure ∈ [0.0, 0.5]`.
    /// Hash-based (not random) shedding ensures stability: the same agent hits the
    /// same outcome for the full 5-second bucket, avoiding random oscillation.
    fn should_shed(&self, agent_id: &str, pressure: f64) -> bool {
        use std::hash::{Hash, Hasher};
        // 5-second time buckets: agents experience consistent pressure within a window.
        let bucket = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() / 5)
            .unwrap_or(0);

        let mut hasher = ahash::AHasher::default();
        agent_id.hash(&mut hasher);
        bucket.hash(&mut hasher);
        let hash_val = hasher.finish();

        // Map hash to [0, 100) and compare against shed threshold.
        let slot = (hash_val % 100) as f64;
        slot < pressure * 100.0
    }
}

/// Per-IP rate limiter for the public `POST /signup` endpoint.
///
/// Quota: 5 requests per hour per source IP.  The key is the IP-as-string
/// (extracted from `X-Forwarded-For` / `X-Real-IP`); IPs we can't parse all
/// collapse onto the sentinel `"unknown"` bucket so abuse from a broken proxy
/// still rate-limits instead of failing open.
///
/// Kept separate from [`AgentRateLimiter`] because the quota, key domain, and
/// adaptive-shedding behaviour are all different — sharing the struct would
/// just bolt on dead parameters.
pub struct SignupRateLimiter {
    limiter: DefaultKeyedRateLimiter<String>,
}

impl SignupRateLimiter {
    /// Create a rate limiter with the plan's 5-requests-per-hour quota.
    pub fn new() -> Self {
        Self::with_quota(5)
    }

    /// Internal constructor used by tests to exercise deterministic quotas.
    pub fn with_quota(per_hour: u32) -> Self {
        let n = NonZeroU32::new(per_hour).unwrap_or(NonZeroU32::new(5).unwrap());
        Self {
            limiter: RateLimiter::keyed(Quota::per_hour(n)),
        }
    }

    /// Check whether `ip` is within quota.  Returns `Ok(())` if allowed,
    /// `Err(())` if the caller should be served a 429.
    #[allow(clippy::result_unit_err)]
    pub fn check(&self, ip: &str) -> Result<(), ()> {
        self.limiter.check_key(&ip.to_string()).map_err(|_| ())
    }
}

impl Default for SignupRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_backpressure_below_low_water() {
        let rl = AgentRateLimiter::new(1000);
        rl.record_latency(50.0);
        rl.record_latency(100.0);
        assert_eq!(rl.backpressure_factor(), 0.0);
    }

    #[test]
    fn backpressure_rises_above_low_water() {
        let rl = AgentRateLimiter::new(1000);
        // Seed EMA at midpoint between LOW_WATER and HIGH_WATER.
        // EMA with alpha=0.05 converges slowly — inject many samples.
        for _ in 0..200 {
            rl.record_latency(475.0); // midpoint: 150 + (800-150)/2
        }
        let factor = rl.backpressure_factor();
        // Should be close to 0.25 (50% of the way through → 0.25 of 0.5 max).
        assert!(
            factor > 0.0,
            "expected backpressure above 0 at midpoint latency"
        );
        assert!(factor <= 0.5, "backpressure must not exceed 0.5");
    }

    #[test]
    fn backpressure_capped_at_half() {
        let rl = AgentRateLimiter::new(1000);
        // Far above HIGH_WATER.
        for _ in 0..200 {
            rl.record_latency(2000.0);
        }
        assert!(
            rl.backpressure_factor() <= 0.5,
            "backpressure must be capped at 0.5"
        );
    }

    #[test]
    fn ema_seeded_by_first_sample() {
        let rl = AgentRateLimiter::new(1000);
        rl.record_latency(300.0);
        assert!((rl.ema_latency_ms() - 300.0).abs() < 1.0);
    }

    #[test]
    fn governor_check_passes_under_quota() {
        let rl = AgentRateLimiter::new(1000);
        assert!(rl.check("agent-a").is_ok());
    }

    #[test]
    fn signup_limiter_allows_up_to_quota_then_rejects() {
        // Use a 3/hour quota so the test is deterministic (governor seeds the
        // bucket full, so the first 3 calls always pass).
        let rl = SignupRateLimiter::with_quota(3);
        assert!(rl.check("1.2.3.4").is_ok());
        assert!(rl.check("1.2.3.4").is_ok());
        assert!(rl.check("1.2.3.4").is_ok());
        assert!(
            rl.check("1.2.3.4").is_err(),
            "4th call in a 3/hour window must be rate-limited"
        );
    }

    #[test]
    fn signup_limiter_is_keyed_per_ip() {
        let rl = SignupRateLimiter::with_quota(1);
        assert!(rl.check("1.1.1.1").is_ok());
        assert!(rl.check("1.1.1.1").is_err(), "same IP hits quota");
        assert!(
            rl.check("2.2.2.2").is_ok(),
            "different IP gets a fresh bucket"
        );
    }
}
