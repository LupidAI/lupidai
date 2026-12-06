//! Single source of truth for AGENTUM_DEMO_MODE.
//!
//! When enabled, the api crate registers demo-only routes (admin_demo)
//! and the risk_band_snapshot job runs at a faster cadence. Read once,
//! cached for the process lifetime so a runtime env change cannot half-
//! enable the feature.

use std::sync::OnceLock;
use std::time::Duration;

static ENABLED: OnceLock<bool> = OnceLock::new();

/// Reads `AGENTUM_DEMO_MODE` once and caches the value. Default `false`.
/// Accepts `true`, `1`, `yes`, `on` (case-insensitive) as truthy.
pub fn enabled() -> bool {
    *ENABLED.get_or_init(|| {
        std::env::var("AGENTUM_DEMO_MODE")
            .map(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes" | "on"))
            .unwrap_or(false)
    })
}

/// Snapshot interval: 5 min in normal builds, 30 s in demo mode.
pub fn snapshot_period() -> Duration {
    if enabled() {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(300)
    }
}

/// Risk endpoint in-process cache TTL: 15 s normal, 5 s demo.
pub fn risk_cache_ttl() -> Duration {
    if enabled() {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(15)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_06_06_spec() {
        // In the test process AGENTUM_DEMO_MODE is unset by default.
        // The first call to enabled() in this process binds OnceLock.
        // If a sibling test sets the env var first this assertion races —
        // keep this test the only one that reads enabled() in the module.
        std::env::remove_var("AGENTUM_DEMO_MODE");
        assert!(!enabled(), "demo mode must default to off");
        assert_eq!(snapshot_period(), Duration::from_secs(300));
        assert_eq!(risk_cache_ttl(), Duration::from_secs(15));
    }
}
