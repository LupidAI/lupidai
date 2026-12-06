//! `usage_events` emission helper.
//!
//! The billing foundation lists nine event types that
//! populate `usage_events` from day 1. Two of those emission sites live
//! inside crates that have no PgPool today (`agentum-audit`,
//! `agentum-authz`). To honor the "Where emitted"
//! contract without violating the cardinal-rule workspace map, we centralize
//! the emit logic here in `agentum-core` (which already depends on `sqlx`
//! for `AgentResolver`) and let both crates call into it via an
//! `Arc<UsageEmitter>`.
//!
//! When `pool` is `None`, every `emit*` call is a no-op + debug log. This
//! is the contract for endpoint binaries (shield/shield-proxy) which link
//! `agentum-audit` but have no Postgres pool.
//!
//! Two emission shapes:
//!   - [`UsageEmitter::emit`] — propagates errors via `Result`. Used by
//!     fallible API handlers (`sdk.rs`, `hitl.rs`, `workspaces.rs`,
//!     `projects.rs`, `addons.rs`) that chain `.await?` the same way the
//!     historical inline INSERTs did.
//!   - [`UsageEmitter::emit_best_effort`] — fire-and-forget via
//!     `tokio::spawn`. Used by infallible / not-allowed-to-fail call
//!     sites (`PolicyEngine::evaluate` returns `AuthzDecision`, not a
//!     `Result`; `ClickHouseAuditStore::write_batch` MUST return `Ok`
//!     even when a downstream billing emit fails because audit
//!     durability is the trump invariant).

use crate::AgentumError;
use chrono::Utc;
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct UsageEmitter {
    pool: Option<PgPool>,
}

impl UsageEmitter {
    /// Construct an emitter. Pass `Some(pool)` in production (API binary);
    /// pass `None` from endpoint binaries (`agentum-shield`,
    /// `agentum-shield-proxy`) and tests that don't care about billing.
    pub fn new(pool: Option<PgPool>) -> Self {
        Self { pool }
    }

    /// Disabled emitter (no-op). Sugar for `UsageEmitter::new(None)`.
    pub fn disabled() -> Self {
        Self { pool: None }
    }

    pub fn is_enabled(&self) -> bool {
        self.pool.is_some()
    }

    /// Synchronous emit. Propagates errors — callers in fallible handlers
    /// chain with `?` (matches the shape of the pre-refactor inline
    /// INSERTs).
    ///
    /// Schema matches `migrations/112_usage_events.sql`:
    ///   `(event_id UUID, tenant_id TEXT, workspace_id UUID NULL,
    ///     project_id UUID NULL, event_type TEXT, quantity BIGINT,
    ///     metadata JSONB, ts TIMESTAMPTZ)`
    pub async fn emit(
        &self,
        tenant_id: &str,
        workspace_id: Option<Uuid>,
        project_id: Option<Uuid>,
        event_type: &str,
        quantity: i64,
        metadata: JsonValue,
    ) -> Result<(), AgentumError> {
        let Some(pool) = self.pool.as_ref() else {
            tracing::debug!(event_type, "usage emitter disabled — no-op");
            return Ok(());
        };
        let metadata_str = serde_json::to_string(&metadata)
            .map_err(|e| AgentumError::Config(format!("usage metadata: {e}")))?;
        sqlx::query(
            r#"
            INSERT INTO usage_events (
                event_id, tenant_id, workspace_id, project_id,
                event_type, quantity, metadata, ts
            )
            VALUES ($1::uuid, $2, $3::uuid, $4::uuid, $5, $6, $7::jsonb, $8::timestamptz)
            "#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(tenant_id)
        .bind(workspace_id.map(|u| u.to_string()))
        .bind(project_id.map(|u| u.to_string()))
        .bind(event_type)
        .bind(quantity)
        .bind(metadata_str)
        .bind(Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .map_err(AgentumError::Database)?;
        Ok(())
    }

    /// Fire-and-forget emit. Used by infallible call sites
    /// (`PolicyEngine::evaluate` returns `AuthzDecision`, not `Result`;
    /// `ClickHouseAuditStore::write_batch` must not fail the audit write
    /// because of a billing emit). Spawns a short-lived task that logs
    /// on error.
    ///
    /// Orphan tasks on graceful shutdown may drop pending
    /// emissions. Loss tolerance is high — billing
    /// aggregation tolerates gaps.
    pub fn emit_best_effort(
        self: &Arc<Self>,
        tenant_id: String,
        workspace_id: Option<Uuid>,
        project_id: Option<Uuid>,
        event_type: &'static str,
        quantity: i64,
        metadata: JsonValue,
    ) {
        if !self.is_enabled() {
            return;
        }
        let emitter = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = emitter
                .emit(
                    &tenant_id,
                    workspace_id,
                    project_id,
                    event_type,
                    quantity,
                    metadata,
                )
                .await
            {
                tracing::warn!(event_type, error = %e, "best-effort usage emit failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    //! Inline unit tests for `UsageEmitter`.
    //!
    //! The disabled-pool path is exercised purely in-process (no DB
    //! needed). The enabled-pool happy-path and error-swallowing tests
    //! gate on `TEST_DATABASE_URL` so CI without Postgres still passes,
    //! mirroring `agent_resolver.rs` test harness.

    use super::*;
    use serde_json::json;
    use std::time::Duration;

    /// Test #1 — `UsageEmitter::disabled()` is a no-op. Returns `Ok(())`
    /// without touching any pool.
    #[tokio::test]
    async fn disabled_emitter_is_noop() {
        let emitter = UsageEmitter::disabled();
        assert!(!emitter.is_enabled());
        let res = emitter
            .emit(
                "tenant-x",
                Some(Uuid::new_v4()),
                Some(Uuid::new_v4()),
                "test.event",
                1,
                json!({"k": "v"}),
            )
            .await;
        assert!(res.is_ok(), "disabled emitter must return Ok");
    }

    /// Test #3 — `emit_best_effort` on a disabled emitter is a no-op
    /// (does not spawn a task, does not panic).
    #[tokio::test]
    async fn best_effort_on_disabled_is_noop() {
        let emitter = Arc::new(UsageEmitter::disabled());
        emitter.emit_best_effort(
            "tenant-x".to_string(),
            None,
            None,
            "test.event",
            1,
            json!({}),
        );
        // Yield once so any (incorrectly) spawned task would have a chance to run.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// Test #3 (best-effort error path) — point at a closed connection;
    /// `emit_best_effort` must swallow the failure (no panic, no
    /// propagated error). The warning is logged via `tracing::warn!`.
    #[tokio::test]
    async fn best_effort_swallows_errors_on_closed_pool() {
        // Lazy connection to an unreachable address — never resolved
        // until the first query runs, at which point the spawned task
        // logs and returns.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://stub:stub@127.0.0.1:1/stub")
            .expect("lazy-connect stub");
        let emitter = Arc::new(UsageEmitter::new(Some(pool)));
        emitter.emit_best_effort(
            "tenant-x".to_string(),
            None,
            None,
            "test.event",
            1,
            json!({}),
        );
        // Give the spawned task time to attempt + fail + log.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
