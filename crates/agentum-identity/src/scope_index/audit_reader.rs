//! Narrow read-side trait the scope-index populator needs from the audit
//! store.
//!
//! Lives in `agentum-identity` — lower in the dep DAG — so `agentum-audit`
//! (which already depends on `agentum-identity`) can `impl ScopeAuditQuery
//! for ClickHouseAuditStore` without forming a `agentum-identity ->
//! agentum-audit` cycle.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Read-side queries the scope populator needs from the audit store.
#[async_trait]
pub trait ScopeAuditQuery: Send + Sync {
    /// Distinct values of `column` (e.g. `"dim_account_id"`) seen in
    /// `audit_events` for `tenant_id` within the last `within` interval,
    /// paired with (a) the latest timestamp each value was seen at and (b)
    /// the number of events that carried that value in the window.
    ///
    /// `column` MUST match the `^dim_[a-z][a-z0-9_]{0,31}$` allow-list
    /// (the implementation should reject anything else with
    /// [`ScopeAuditQueryError::InvalidColumn`]).
    ///
    /// Extended from `(value, last_seen)` to `(value, last_seen,
    /// event_count)` so the populator can write a real `event_count_delta`
    /// instead of the v1 placeholder `0`. Folding the count into the same
    /// GROUP BY is one round-trip and avoids the N+1 pattern a separate
    /// count probe would have introduced.
    async fn distinct_scope_values(
        &self,
        tenant_id: Uuid,
        column: &str,
        within: Duration,
    ) -> Result<Vec<(String, DateTime<Utc>, i64)>, ScopeAuditQueryError>;
}

#[derive(Debug, thiserror::Error)]
pub enum ScopeAuditQueryError {
    #[error("invalid column name '{0}': must match ^dim_[a-z][a-z0-9_]{{0,31}}$")]
    InvalidColumn(String),
    /// Opaque backend error string — kept opaque so we don't leak the
    /// `clickhouse` crate's error type into `agentum-identity`'s public
    /// surface.
    #[error("backend: {0}")]
    Backend(String),
}
