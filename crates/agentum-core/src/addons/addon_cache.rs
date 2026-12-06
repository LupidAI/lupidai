//! Process-local add-on enable/disable cache (R38).
//!
//! Until R38, `project_addon_state` (and its workspace/tenant siblings) was
//! read only by the addon HTTP routes — no enforcement crate consulted it, so
//! toggling an add-on changed nothing at runtime except which tabs the console
//! rendered. `AddonStateCache` is the runtime view of effective add-on state
//! that enforcement consumers (the alert rule engine, the SIEM dispatcher, the
//! enforcement-bundle builder) read on their hot paths.
//!
//! ## Keying
//!
//! Entries are keyed by `(scope_id, addon_id)` where `scope_id` is the string
//! form of whichever scope the toggle applies to — a project UUID, a workspace
//! UUID, or a tenant id. Consumers look up by the most specific scope they
//! have (project for per-event rule eval; tenant for the SIEM dispatcher,
//! which is tenant-scoped). The cache does NOT walk the scope hierarchy — that
//! resolution happens centrally (in the resolver) and the *effective* result
//! is written here under the scope the consumer queries.
//!
//! ## Fail-OPEN on unknown
//!
//! [`AddonStateCache::is_enabled`] returns `Option<bool>`. `None` means "the
//! cache has no opinion" (cold start, scope never warmed) and callers MUST
//! treat that as *enabled* — never false-gate enforcement because the cache
//! has not warmed yet. Only an explicit `Some(false)` gates a consumer off.
//! This is deliberate: a missing cache entry must never silently disable a
//! protection an operator believes is active.
//!
//! ## Neutrality
//!
//! This type lives in `agentum-core` and depends only on `dashmap` + `sqlx` +
//! `tracing`. No axum, no lifecycle, no api deps — both the cloud API and any
//! future consumer can hold an `Arc<AddonStateCache>`.

use std::sync::Arc;

use dashmap::DashMap;
use sqlx::PgPool;
use uuid::Uuid;

use super::resolver;
use crate::models::{Archetype, ProjectKind};

/// Concurrent, process-local map of effective add-on enable state.
///
/// Cheap to clone (`Arc` inside). Reads are lock-free per DashMap shard and
/// never hold a guard across `.await`.
#[derive(Clone, Default)]
pub struct AddonStateCache {
    /// `(scope_id, addon_id) -> enabled`. `scope_id` is the string form of a
    /// project / workspace / tenant identifier (see module docs).
    inner: Arc<DashMap<(String, String), bool>>,
}

impl AddonStateCache {
    /// Construct an empty cache. Entries are populated lazily by the
    /// PgListener bridge and/or [`populate_from_pg`](Self::populate_from_pg).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(DashMap::new()),
        }
    }

    /// Record the effective enable state for one `(scope_id, addon_id)` pair.
    pub fn set(&self, scope_id: impl Into<String>, addon_id: impl Into<String>, enabled: bool) {
        self.inner
            .insert((scope_id.into(), addon_id.into()), enabled);
    }

    /// Effective enable state for `(scope_id, addon_id)`.
    ///
    /// `None` = unknown (cold cache / scope never warmed). **Callers must
    /// treat `None` as enabled** — see the module-level fail-OPEN note. Only
    /// `Some(false)` gates a consumer off.
    pub fn is_enabled(&self, scope_id: &str, addon_id: &str) -> Option<bool> {
        self.inner
            .get(&(scope_id.to_string(), addon_id.to_string()))
            .map(|v| *v)
    }

    /// Drop the cached entry for `(scope_id, addon_id)` so the next read
    /// falls open (returns `None`). Used when a scope's `enabled` reverts to
    /// NULL ("inherit") or its row is deleted — caching a stale value there
    /// would misrepresent the effective state.
    pub fn remove(&self, scope_id: &str, addon_id: &str) {
        self.inner
            .remove(&(scope_id.to_string(), addon_id.to_string()));
    }

    /// Number of cached entries (testing / observability).
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// `true` when no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Warm the cache for every catalog add-on of one project by resolving
    /// effective state centrally and writing the result under the project's
    /// `scope_id`.
    ///
    /// Best-effort: a resolver error is logged and swallowed so a cold cache
    /// (fail-OPEN) is the worst outcome — never a panic on the boot path.
    pub async fn populate_from_pg(
        &self,
        pool: &PgPool,
        project_id: Uuid,
        workspace_id: Uuid,
        tenant_id: &str,
        archetype: Archetype,
        kind: ProjectKind,
    ) {
        match resolver::effective_all_for_project(
            pool,
            project_id,
            workspace_id,
            tenant_id,
            archetype,
            kind,
        )
        .await
        {
            Ok(states) => {
                let scope_id = project_id.to_string();
                for s in states {
                    self.set(scope_id.clone(), s.addon_id, s.enabled);
                }
            }
            Err(e) => {
                tracing::warn!(
                    project_id = %project_id,
                    error = %e,
                    "AddonStateCache::populate_from_pg failed — leaving cache cold (fail-OPEN)"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_is_none() {
        let c = AddonStateCache::new();
        assert_eq!(c.is_enabled("proj-1", "addon.detection.alerts"), None);
        assert!(c.is_empty());
    }

    #[test]
    fn set_then_get_roundtrips() {
        let c = AddonStateCache::new();
        c.set("proj-1", "addon.detection.alerts", true);
        c.set("proj-1", "addon.sink.slack", false);
        assert_eq!(c.is_enabled("proj-1", "addon.detection.alerts"), Some(true));
        assert_eq!(c.is_enabled("proj-1", "addon.sink.slack"), Some(false));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn explicit_false_gates_only_that_scope() {
        let c = AddonStateCache::new();
        c.set("proj-1", "addon.detection.alerts", false);
        // Same addon, different scope — still unknown (no cross-scope leak).
        assert_eq!(
            c.is_enabled("proj-1", "addon.detection.alerts"),
            Some(false)
        );
        assert_eq!(c.is_enabled("proj-2", "addon.detection.alerts"), None);
    }

    #[test]
    fn set_overwrites_previous() {
        let c = AddonStateCache::new();
        c.set("proj-1", "addon.sink.core", true);
        c.set("proj-1", "addon.sink.core", false);
        assert_eq!(c.is_enabled("proj-1", "addon.sink.core"), Some(false));
        assert_eq!(c.len(), 1);
    }

    /// The fail-OPEN contract callers rely on: `unwrap_or(true)` on `None`
    /// yields enabled, while `Some(false)` gates off.
    #[test]
    fn fail_open_unwrap_semantics() {
        let c = AddonStateCache::new();
        // Unknown → enabled.
        assert!(c.is_enabled("p", "a").unwrap_or(true));
        c.set("p", "a", false);
        assert!(!c.is_enabled("p", "a").unwrap_or(true));
        c.set("p", "a", true);
        assert!(c.is_enabled("p", "a").unwrap_or(true));
    }
}
