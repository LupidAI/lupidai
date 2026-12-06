//! Async populator for `scope_index`.
//!
//! Runs as a fire-and-forget `tokio::spawn`ed task off the API server's
//! `spawn_background_tasks` hook. Every 60 s it walks every live tenant
//! schema with a configured `scoping_dimension` and refreshes the
//! per-tenant `scope_index` table from ClickHouse so embed UI scope
//! dropdowns can read from Postgres on the hot path.
//!
//! ## Consistency semantics (FIX-6 / P4-C1 — assessed, by design)
//!
//! `scope_index` is an **eventually-consistent rolling-delta projection**, not
//! an exact mirror of ClickHouse. Each tick scans only the last
//! [`SCAN_WINDOW`] (60 s) of `audit_events` and ADDS the per-value
//! `event_count` as an `event_count_delta` into the accumulated counter
//! (`upsert_batch` sums deltas). Consequences the campaign observed as an
//! "undercount" (`cust-acme-001` ev=47 in the list vs 55 rows in ClickHouse; a
//! `lupid.ai` customer present in CH but missing from the list) are inherent to
//! this model, NOT an off-by-one or filter bug:
//!
//! * Events that occurred BEFORE the populator first ran for a tenant are
//!   never back-scanned — there is no historical backfill, only forward deltas.
//! * A tick that fails ([`Self::tick_once`] logs and continues) or a process
//!   restart drops that window's events permanently — the window is a flat 60 s
//!   with no overlap and no catch-up (overlap would instead double-count).
//! * A scope gated off by `audit_thread_on` (R51a) stops accumulating, so its
//!   count freezes below the true ClickHouse total.
//!
//! This is acceptable because the counter is a UI affordance for scope
//! dropdowns, and the customer **drilldown reads audit (ClickHouse) directly
//! and is exact** — the authoritative count is always one query away. Making
//! `scope_index` exact would require replacing the delta model with a
//! recompute-from-audit pass (a design change, out of scope for FIX-6).
//!
//! ## Why not in `agentum-api`?
//!
//! `agentum-api` already depends on `agentum-identity`. Putting the
//! populator struct in `agentum-api` and reaching back into
//! `agentum-identity` for the DAO is fine, but the inverse — letting the
//! populator import `AppState` — would create a `agentum-identity →
//! agentum-api` dep cycle. The struct here takes the three `Arc<>`
//! handles directly; the `AppState → Arc<>` translation lives in the
//! API-side spawn helper at
//! `crates/agentum-api/src/scope_index_populator.rs`.

use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

use crate::scope_index::audit_reader::ScopeAuditQuery;
use crate::scope_index::identity_model_query::IdentityModelQuery;
use crate::scope_index::store::{PgScopeIndexStore, ScopeIndexStoreError, UpsertScope};
use crate::tenant_schema::store::PgAgentSchemaStore;

/// How far back the populator scans `audit_events` per tick. Matches
/// the 60 s wall-clock tick interval — overlapping the window slightly
/// would make `event_count_delta` double-count, so this is a flat 60 s.
const SCAN_WINDOW: Duration = Duration::from_secs(60);

/// Tick cadence. 60 s matches the audit-side scan window.
const TICK_INTERVAL: Duration = Duration::from_secs(60);

/// Background task that refreshes `scope_index` from ClickHouse.
///
/// Takes three `Arc<>` handles directly (not `AppState`) to keep
/// `agentum-identity` cycle-free; see module docs.
pub struct ScopeIndexPopulator {
    schema_store: Arc<PgAgentSchemaStore>,
    scope_store: Arc<PgScopeIndexStore>,
    audit_query: Arc<dyn ScopeAuditQuery>,
    identity_model_query: Arc<dyn IdentityModelQuery>,
}

impl ScopeIndexPopulator {
    pub fn new(
        schema_store: Arc<PgAgentSchemaStore>,
        scope_store: Arc<PgScopeIndexStore>,
        audit_query: Arc<dyn ScopeAuditQuery>,
        identity_model_query: Arc<dyn IdentityModelQuery>,
    ) -> Self {
        Self {
            schema_store,
            scope_store,
            audit_query,
            identity_model_query,
        }
    }

    /// Run forever. Logs and continues on each tick error — the populator
    /// is best-effort and must not crash the API process. Fire-and-forget
    /// shutdown semantics match the workspace background-task pattern;
    /// `upsert_batch` is transactional so a mid-loop process death cannot
    /// leave a partial batch.
    pub async fn run(self) {
        let mut tick = tokio::time::interval(TICK_INTERVAL);
        // First tick fires immediately per tokio default; that's fine —
        // the body is a cheap ClickHouse range scan.
        loop {
            tick.tick().await;
            if let Err(e) = self.tick_once().await {
                warn!(error = %e, "scope_index populator tick failed");
            }
        }
    }

    /// One iteration of the populator loop. For every live tenant schema
    /// with a configured `scoping_dimension`, scan the audit store for
    /// the distinct `dim_<scoping>` values seen in the last
    /// [`SCAN_WINDOW`] and upsert them into `scope_index`.
    ///
    /// **`pub(crate)`.** Production code only calls this
    /// through [`Self::run`]'s 60 s loop. Cross-crate callers (the
    /// `agentum-integration-tests` crate) reach it via
    /// [`Self::tick_once_for_test`], gated on the `test-utils`
    /// feature. Concurrent invocation against the same store and audit
    /// query is safe but pointless: `upsert_batch` is transactional and
    /// idempotent on `(tenant_id, scope_dimension, scope_value)`. Do
    /// not call this from a second long-running task.
    pub(crate) async fn tick_once(&self) -> Result<(), ScopeIndexStoreError> {
        let schemas = self.schema_store.list_all_live().await?;
        let mut batch: Vec<UpsertScope> = Vec::new();
        for stored in schemas {
            let Some(scoping) = stored.scoping_dimension.as_deref() else {
                continue;
            };
            // R51a: the identity-model `audit` thread gates whether this
            // agent's dims continue to be surfaced into the scope index.
            // Defaults to `true` when no identity-model row exists, so agents
            // that never configured one are unaffected (non-breaking).
            if !self
                .identity_model_query
                .audit_thread_on(stored.tenant_id, stored.agent_id)
                .await
            {
                continue;
            }
            let column = format!("dim_{}", scoping);
            let rows = self
                .audit_query
                .distinct_scope_values(stored.tenant_id, &column, SCAN_WINDOW)
                .await
                .map_err(|e| ScopeIndexStoreError::Audit(e.to_string()))?;
            for (value, last_seen, event_count) in rows {
                batch.push(UpsertScope {
                    tenant_id: stored.tenant_id,
                    // Every schema row is per-agent, so the
                    // scope-index row inherits the agent_id from the
                    // stored schema being populated. The ClickHouse
                    // audit_events table is still one-per-tenant (union
                    // columns) at MVP-1 — per-agent partitioning is a
                    // post-64-col evolution.
                    agent_id: stored.agent_id,
                    scope_dimension: scoping.to_string(),
                    scope_value: value,
                    last_seen_at: last_seen,
                    // The audit query returns the per-value event count
                    // inside the same GROUP BY (one round-trip, not an N+1
                    // a separate probe would have been).
                    event_count_delta: event_count,
                });
            }
        }
        if !batch.is_empty() {
            self.scope_store.upsert_batch(batch).await?;
        }
        Ok(())
    }

    /// Cross-crate test entry. Drives one populator
    /// tick from `agentum-integration-tests` without
    /// waiting for the 60 s loop, while keeping the in-crate
    /// [`Self::tick_once`] surface `pub(crate)` so production callers
    /// remain the `Self::run` loop only.
    ///
    /// Gated on the `test-utils` Cargo feature; the workspace's
    /// `agentum-integration-tests` enables it via `dev-dependencies`.
    #[cfg(feature = "test-utils")]
    pub async fn tick_once_for_test(&self) -> Result<(), ScopeIndexStoreError> {
        self.tick_once().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope_index::audit_reader::ScopeAuditQueryError;
    use async_trait::async_trait;
    use chrono::{DateTime, TimeZone, Utc};
    use std::sync::Mutex;
    use uuid::Uuid;

    /// `(value, last_seen_at, event_count)` triple — same shape
    /// `ScopeAuditQuery` returns for one bucket.
    type ScopeBucket = (String, DateTime<Utc>, i64);
    /// `(tenant, column, buckets)` row in the mock backend's table.
    type MockRow = (Uuid, String, Vec<ScopeBucket>);

    /// In-memory `ScopeAuditQuery` for unit tests — no ClickHouse.
    struct MockScopeAuditQuery {
        rows: Mutex<Vec<MockRow>>,
    }

    #[async_trait]
    impl ScopeAuditQuery for MockScopeAuditQuery {
        async fn distinct_scope_values(
            &self,
            tenant_id: Uuid,
            column: &str,
            _within: Duration,
        ) -> Result<Vec<(String, DateTime<Utc>, i64)>, ScopeAuditQueryError> {
            let guard = self.rows.lock().expect("mock mutex poisoned");
            for (t, c, vals) in guard.iter() {
                if *t == tenant_id && c == column {
                    return Ok(vals.clone());
                }
            }
            Ok(Vec::new())
        }
    }

    /// In-memory `IdentityModelQuery` for unit tests. Returns the configured
    /// `audit_thread_on` for known `(tenant, agent)` pairs; unknown pairs
    /// default to `true` (the absent-row, non-breaking semantics R51a requires).
    struct MockIdentityModelQuery {
        /// `(tenant, agent) -> audit_thread_on`.
        entries: Mutex<Vec<(Uuid, Uuid, bool)>>,
    }

    #[async_trait]
    impl IdentityModelQuery for MockIdentityModelQuery {
        async fn audit_thread_on(&self, tenant_id: Uuid, agent_id: Uuid) -> bool {
            let guard = self.entries.lock().expect("mock mutex poisoned");
            for (t, a, on) in guard.iter() {
                if *t == tenant_id && *a == agent_id {
                    return *on;
                }
            }
            // Absent row defaults to on (non-breaking).
            true
        }
    }

    #[tokio::test]
    async fn identity_model_query_gate_semantics() {
        let tenant = Uuid::nil();
        let agent_on = Uuid::from_u128(1);
        let agent_off = Uuid::from_u128(2);
        let agent_absent = Uuid::from_u128(3);
        let q = MockIdentityModelQuery {
            entries: Mutex::new(vec![(tenant, agent_on, true), (tenant, agent_off, false)]),
        };
        // Audit thread on → populator must process the agent.
        assert!(q.audit_thread_on(tenant, agent_on).await);
        // Audit thread off → populator must skip the agent.
        assert!(!q.audit_thread_on(tenant, agent_off).await);
        // No identity-model row → default on (non-breaking).
        assert!(q.audit_thread_on(tenant, agent_absent).await);
    }

    #[test]
    fn scan_window_matches_tick_interval() {
        // Drift between scan window and tick interval would create
        // either gap-coverage holes (window < interval) or
        // double-counting (window > interval); guard at compile time.
        assert_eq!(SCAN_WINDOW, TICK_INTERVAL);
    }

    #[tokio::test]
    async fn mock_query_returns_expected_rows() {
        let tenant = Uuid::nil();
        let ts = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap();
        let mock = MockScopeAuditQuery {
            rows: Mutex::new(vec![(
                tenant,
                "dim_account_id".to_string(),
                vec![("acme".to_string(), ts, 7i64)],
            )]),
        };
        let out = mock
            .distinct_scope_values(tenant, "dim_account_id", Duration::from_secs(60))
            .await
            .expect("mock must not error");
        assert_eq!(out, vec![("acme".to_string(), ts, 7i64)]);
    }
}
