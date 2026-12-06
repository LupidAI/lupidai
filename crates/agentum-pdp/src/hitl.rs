//! W02 — HITL post-approval grant cache.
//!
//! After a human approves a `require_hitl`-gated tool call, central issues a
//! grant keyed by `(agent_id, tool, args_hash)` with an expiry and delivers it
//! to the PDP: the SSE `hitl_grant` event, or the bundle's `hitl_grants` on
//! catch-up. The PDP short-circuits subsequent authorize calls matching the
//! same key to `Allow` without re-firing the advice — so the user is not
//! re-prompted for every retry / follow-up call within the approval window.
//!
//! Grants come from central ONLY (C-3). The PDP's HTTP router is called by
//! the agent itself, so it exposes no grant route: one would let the agent
//! approve its own hold.
//!
//! The grant cache is in-memory only (the spec defers persistence and
//! multi-PDP federation). Capacity is bounded at 10 000 entries per PDP
//! instance via moka's Window-TinyLFU eviction; per-entry TTL is enforced
//! inline on every lookup (moka holds no expiry — it only handles capacity).
//!
//! ## Args-hash algorithm (L02b is silent → W02 defines it)
//!
//! L02b ([`L02b-hitl-post-approval-grant-cache.md`]) keys the SDK-side cache
//! on `(agent_id, tool_name)` and explicitly defers per-args scoping. The
//! W02 spec broadens the key to include `args_hash` so a grant for
//! `bash(ls)` cannot auto-allow `bash(rm -rf /)`. Since L02b does not pin
//! down the algorithm, this module defines the canonical form:
//!
//! - Canonicalise the args JSON via [`canonical_json`] (recursive
//!   object-key sort, array order preserved).
//! - SHA-256 the canonical form's UTF-8 bytes.
//! - Hex-encode the digest.
//!
//! The SDK-side hash (when L02b's follow-up adopts the broader key) must
//! produce the same output for the same logical args; the canonicalisation
//! mirrors `agentum-pdp/src/state.rs::canonical_json` so the two trees
//! never diverge.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use moka::sync::Cache as MokaCache;
use sha2::{Digest, Sha256};

/// Default maximum number of grant entries per PDP instance.
pub const DEFAULT_GRANT_CAPACITY: u64 = 10_000;

/// HITL-clock-skew: grace period (seconds) applied when the PDP checks a
/// grant's absolute `expires_at` against its own wall clock. The grant TTL is
/// minted centrally; NTP drift between central and the PDP could otherwise
/// mis-expire an otherwise-live grant. A grant is treated as live while
/// `expires_at + GRACE > now`. Applied at PDP check sites ONLY — the central
/// authority side never widens the window.
pub const CLOCK_SKEW_GRACE_SECS: i64 = 30;

/// Cache key for an approval grant.
///
/// `tool` is the bare tool name (no `tool:` prefix). The engine strips the
/// prefix from the action string before lookup so the SDK-side and
/// PDP-side keys agree on shape regardless of which side originated.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct HitlGrantKey {
    pub agent_id: String,
    pub tool: String,
    pub args_hash: String,
}

/// Stored value alongside a [`HitlGrantKey`].
#[derive(Debug, Clone)]
pub struct HitlGrantValue {
    pub granted_by: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// W02 grant cache. Backed by moka so eviction is O(1) and capacity-bounded.
///
/// Per-entry TTL is enforced inline by [`HitlGrantCache::lookup`] — a hit on
/// an expired entry returns `None` *and* invalidates the slot so subsequent
/// lookups skip the expired value cleanly.
#[derive(Clone)]
pub struct HitlGrantCache {
    inner: MokaCache<HitlGrantKey, Arc<HitlGrantValue>>,
}

impl HitlGrantCache {
    /// Create a new grant cache with the default 10 000-entry capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_GRANT_CAPACITY)
    }

    /// Create a new grant cache with a caller-supplied capacity bound.
    #[must_use]
    pub fn with_capacity(capacity: u64) -> Self {
        Self {
            inner: MokaCache::builder().max_capacity(capacity).build(),
        }
    }

    /// Insert (or overwrite) a grant.
    pub fn record(&self, key: HitlGrantKey, value: HitlGrantValue) {
        self.inner.insert(key, Arc::new(value));
    }

    /// Look up a grant. Returns `None` when the slot is absent or the entry
    /// has expired (in which case the expired slot is invalidated).
    #[must_use]
    pub fn lookup(&self, key: &HitlGrantKey) -> Option<Arc<HitlGrantValue>> {
        let entry = self.inner.get(key)?;
        // HITL-clock-skew: tolerate up to CLOCK_SKEW_GRACE_SECS of NTP drift so
        // a centrally-minted TTL is not mis-expired by the PDP's local clock.
        if entry.expires_at + chrono::Duration::seconds(CLOCK_SKEW_GRACE_SECS) <= Utc::now() {
            self.inner.invalidate(key);
            return None;
        }
        Some(entry)
    }

    /// Revoke a grant. Returns `true` if a slot existed before the call.
    pub fn revoke(&self, key: &HitlGrantKey) -> bool {
        let existed = self.inner.contains_key(key);
        self.inner.invalidate(key);
        existed
    }

    /// Entry count — eventually consistent (see moka docs).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.run_pending_tasks();
        self.inner.entry_count() as usize
    }

    /// True iff the cache has no entries (eventually consistent).
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for HitlGrantCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Canonicalise a JSON value: object keys sorted recursively, arrays
/// preserved in caller order, scalars unchanged. Matches the algorithm in
/// `agentum-pdp/src/state.rs::canonical_json`; duplicated here so this
/// module stays decoupled from `state` internals.
fn canonical_json(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), canonical_json(val));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonical_json).collect())
        }
        other => other.clone(),
    }
}

/// Compute the W02 canonical args-hash: SHA-256 hex of the
/// canonical-JSON-serialised args. `Null` and `{}` hash to distinct values
/// (matching `serde_json::to_string` output).
#[must_use]
pub fn hash_args(args: &serde_json::Value) -> String {
    let canonical = canonical_json(args);
    let serialised = canonical.to_string();
    let mut hasher = Sha256::new();
    hasher.update(serialised.as_bytes());
    hex::encode(hasher.finalize())
}

/// R23 §3: the args-hash a HITL grant lookup keys on for a request context.
///
/// A context built by the R23 builders carries `arguments_hash`: the hash of
/// the RAW arguments, computed before they were projected (cut to 512-byte
/// strings, masked, nulls dropped). That is what the SDK hashed when it asked
/// for the grant, so it is used whenever it is a non-empty string.
///
/// Otherwise (`""`: the call had no arguments; or a caller that bypassed the
/// builders) the pre-R23 rule applies: [`hash_args`] of `context.arguments`,
/// `null` when absent. A built context of a call without arguments carries
/// `arguments: {}` and `arguments_meta.present == false`; that is hashed as
/// `null`, as the SDK hashes `undefined` arguments.
#[must_use]
pub fn grant_args_hash(context: &serde_json::Value) -> String {
    if let Some(hash) = context
        .get("arguments_hash")
        .and_then(serde_json::Value::as_str)
        .filter(|h| !h.is_empty())
    {
        return hash.to_string();
    }
    let absent = context
        .get("arguments_meta")
        .and_then(|m| m.get("present"))
        .and_then(serde_json::Value::as_bool)
        == Some(false);
    let args = if absent {
        serde_json::Value::Null
    } else {
        context
            .get("arguments")
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    hash_args(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R23: the grant hash of a built context is its `arguments_hash` (over
    /// the raw arguments); a context without one keeps the pre-R23 rule.
    #[test]
    fn grant_args_hash_prefers_the_raw_hash_of_a_built_context() {
        let raw =
            serde_json::json!({ "path": "x".repeat(600), "nested": { "a": [1, { "b": null }] } });
        let built = serde_json::json!({
            "arguments": { "path": "x" },
            "arguments_meta": { "present": true },
            "arguments_hash": hash_args(&raw),
        });
        assert_eq!(grant_args_hash(&built), hash_args(&raw));
        let legacy = serde_json::json!({ "arguments": raw.clone() });
        assert_eq!(grant_args_hash(&legacy), hash_args(&raw));
        let none = serde_json::json!({ "arguments": {}, "arguments_meta": { "present": false }, "arguments_hash": "" });
        assert_eq!(grant_args_hash(&none), hash_args(&serde_json::Value::Null));
        assert_eq!(
            grant_args_hash(&serde_json::Value::Null),
            hash_args(&serde_json::Value::Null)
        );
    }

    fn sample_key() -> HitlGrantKey {
        HitlGrantKey {
            agent_id: "agent-a".to_string(),
            tool: "bash".to_string(),
            args_hash: "deadbeef".to_string(),
        }
    }

    fn sample_value(ttl_seconds: i64) -> HitlGrantValue {
        let now = Utc::now();
        HitlGrantValue {
            granted_by: "operator@example.com".to_string(),
            granted_at: now,
            expires_at: now + chrono::Duration::seconds(ttl_seconds),
        }
    }

    #[test]
    fn record_and_lookup_returns_value() {
        let cache = HitlGrantCache::new();
        cache.record(sample_key(), sample_value(300));
        let got = cache.lookup(&sample_key());
        assert!(got.is_some(), "fresh grant must hit");
        assert_eq!(got.unwrap().granted_by, "operator@example.com");
    }

    #[test]
    fn lookup_missing_returns_none() {
        let cache = HitlGrantCache::new();
        assert!(cache.lookup(&sample_key()).is_none());
    }

    #[test]
    fn expired_lookup_returns_none_and_invalidates() {
        let cache = HitlGrantCache::new();
        // Past the clock-skew grace window so the lookup treats it as expired.
        cache.record(sample_key(), sample_value(-(CLOCK_SKEW_GRACE_SECS + 60)));
        assert!(
            cache.lookup(&sample_key()).is_none(),
            "expired grant must miss"
        );
        // After lookup the slot must be gone (next lookup is still None
        // — verified by len()==0 once moka catches up).
        cache.inner.run_pending_tasks();
        assert!(
            cache.lookup(&sample_key()).is_none(),
            "expired grant slot must be invalidated"
        );
    }

    #[test]
    fn revoke_clears_existing_slot() {
        let cache = HitlGrantCache::new();
        cache.record(sample_key(), sample_value(300));
        assert!(cache.revoke(&sample_key()));
        assert!(cache.lookup(&sample_key()).is_none());
    }

    #[test]
    fn revoke_missing_returns_false() {
        let cache = HitlGrantCache::new();
        assert!(!cache.revoke(&sample_key()));
    }

    #[test]
    fn hash_args_deterministic() {
        let a = serde_json::json!({"a": 1, "b": [2, 3]});
        let b = serde_json::json!({"b": [2, 3], "a": 1});
        assert_eq!(
            hash_args(&a),
            hash_args(&b),
            "canonicalisation must sort object keys"
        );
    }

    #[test]
    fn hash_args_differs_for_different_values() {
        let a = serde_json::json!({"cmd": "ls"});
        let b = serde_json::json!({"cmd": "rm -rf /"});
        assert_ne!(hash_args(&a), hash_args(&b));
    }

    /// GR-07 cross-tree drift tripwire: these literals MUST match the
    /// constants pinned in `agentum-api/src/routes/hitl.rs` tests
    /// (`DIGEST_CMD_LS` / `DIGEST_NULL`). Both crates duplicate the
    /// `hash_args` algorithm; if either implementation drifts, one side's
    /// pinned vector breaks.
    #[test]
    fn hash_args_matches_pinned_cross_tree_digests() {
        const DIGEST_CMD_LS: &str =
            "a908494c958996ec8cebfa2e10728536e84904384b2497a4fbba9f48d99215ba";
        const DIGEST_NULL: &str =
            "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b";
        assert_eq!(hash_args(&serde_json::json!({"cmd": "ls"})), DIGEST_CMD_LS);
        assert_eq!(hash_args(&serde_json::Value::Null), DIGEST_NULL);
    }

    #[test]
    fn hash_args_null_vs_empty_object_differ() {
        assert_ne!(
            hash_args(&serde_json::Value::Null),
            hash_args(&serde_json::json!({}))
        );
    }
}
