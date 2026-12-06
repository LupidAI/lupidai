//! 5-minute device-state transition detector.
//!
//! ## Why this exists
//!
//! Three of the four `DeviceStateChip` states (`silent`, `policy_stale`,
//! `version_drift`) live as **state** in Postgres `devices`
//! (`last_heartbeat_at`, `policy_applied_at`, launcher version) — not as
//! audit events. The existing alert-rule evaluators
//! (`agentum-lifecycle::rule_engine` / `scheduled_rules`) read only
//! `audit_events`. This task closes the gap: it watches
//! the Postgres state and emits **one** audit event per device-state
//! crossing so the existing rule plumbing fires unchanged.
//!
//! ## Cadence + idempotency
//!
//! 5-minute `tokio::interval` loop (see `SWEEP_PERIOD`). Each tick:
//!
//! 1. Acquires a Postgres advisory lock (`pg_try_advisory_xact_lock`) so
//!    only one replica runs at a time. PG-only — dev/SQLite skips the
//!    lock branch (single-process race-free by construction).
//! 2. Selects every device row whose `last_heartbeat_at` is more than
//!    30 minutes stale **AND** `silent_emitted_at IS NULL` (the
//!    one-column idempotency marker added by migration 142).
//! 3. For each row: emits a `DeviceSilent` audit event via
//!    `FlightRecorder`, then `UPDATE devices SET silent_emitted_at = $now`
//!    so the next tick skips the row until a heartbeat clears the
//!    marker (cf. `routes/launcher.rs` heartbeat handler, which also
//!    emits `DeviceRecovered` on the `silent → fresh` edge).
//!
//! ## What this task does NOT do
//!
//! - **Policy-stale + version-drift detection** are intentionally left
//!   for a follow-up. The synthetic rules' `dedup_key_template` already
//!   collapses repeat fires per (tenant, device), so emitting these
//!   from a future tick won't double-page. Threaded through the same
//!   PG advisory lock when added.
//! - **Multi-tenant fan-out** is the alert engine's job. The sweep emits
//!   one audit event per device; the alert engine evaluates rules
//!   tenant-by-tenant and routes to per-tenant sinks.
//!
//! ## Multi-replica safety
//!
//! `pg_try_advisory_xact_lock` returns immediately (no block) so a
//! replica that loses the race just yields its tick — no busy spin.
//! Lock auto-frees on the txn's COMMIT/ROLLBACK or on connection drop,
//! so a crashing replica does not stall the sweep permanently.
//!
//! ## Steady-state cost
//!
//! Steady-state silent devices produce **zero** audit writes per tick
//! because `silent_emitted_at IS NOT NULL` excludes them from the
//! WHERE clause. The query is indexed on `last_heartbeat_at` (mig 142).

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::models::audit::{AuditEvent, AuditEventType};

use crate::state::AppState;

/// Sweep cadence — once per 5 minutes. Combined with the synthetic
/// rule's 30-minute silence threshold (`SILENT_DEVICE_THRESHOLD_SECS`
/// in `system_rules.rs`), worst-case detection lag is 35 minutes.
const SWEEP_PERIOD: Duration = Duration::from_secs(300);

/// First-tick delay so boot doesn't race the rest of
/// `spawn_background_tasks`. Five seconds is enough for the recorder,
/// resolvers, and PG pool to be live.
const FIRST_TICK_DELAY: Duration = Duration::from_secs(5);

/// Stable bigint key for the sweep's advisory lock. Distinct from any
/// per-rule key issued by the scheduled-rule runner (which uses a
/// FNV-1a hash of the rule_id). Hand-picked constant — collision with
/// a future `advisory_key("device_state_sweep")` is the only failure
/// mode and is observable in PG's `pg_locks` view.
const SWEEP_ADVISORY_KEY: i64 = 0x4556_4244_5353_5750_u64 as i64;

/// Spawn entry point. Hand-rolled `tokio::interval` shape matching the
/// other background tasks in `agentum-api` (`prompt_dedup`,
/// `scope_index_populator`). Never returns; errors are logged and the
/// next tick proceeds.
pub async fn run_device_state_sweep(state: Arc<AppState>) {
    tokio::time::sleep(FIRST_TICK_DELAY).await;
    let mut ticker = tokio::time::interval(SWEEP_PERIOD);
    // Skip ticks if the sweep ever runs longer than the period (a
    // tenant with millions of devices on a slow PG might) so we don't
    // queue up backlogged ticks.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        if let Err(e) = run_sweep_tick(&state).await {
            tracing::warn!(
                error = %e,
                "device_state_sweep: tick failed; will retry on next interval"
            );
        }
    }
}

/// One pass of the sweep. Public-in-crate so unit tests can drive a
/// single tick deterministically without waiting for the interval.
pub(crate) async fn run_sweep_tick(state: &AppState) -> Result<SweepStats, sqlx::Error> {
    let pg = is_pg_pool(&state.pool).await;
    if pg {
        run_sweep_tick_pg(state).await
    } else {
        // Dev/test single-process — no lock dance needed. The SELECT
        // uses Postgres-only `now() - interval '30 minutes'` casting,
        // so on SQLite this query no-ops (zero candidates).
        run_sweep_tick_no_lock(state).await
    }
}

/// Per-tick counters surfaced to tests + logs. Doubles as the return
/// value of `run_sweep_tick` so a test can assert "this tick emitted N
/// events".
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SweepStats {
    pub silent_emitted: usize,
}

/// PG variant: open a transaction, take the advisory lock for the
/// duration of the SELECT + per-row UPDATE, then commit (releases lock).
/// All SQL runs against the **same** connection (the txn's), which is
/// the only way to keep the xact-scoped advisory lock coherent — an
/// `AnyPool` hands out a fresh connection per bare query.
async fn run_sweep_tick_pg(state: &AppState) -> Result<SweepStats, sqlx::Error> {
    let mut txn = state.pool.begin().await?;
    let got: i32 = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)::int")
        .bind(SWEEP_ADVISORY_KEY)
        .fetch_one(&mut *txn)
        .await?;
    if got == 0 {
        tracing::debug!("device_state_sweep: tick skipped (lock held by peer)");
        return Ok(SweepStats::default());
    }

    let rows = sqlx::query(SELECT_SILENT_CANDIDATES_SQL)
        .fetch_all(&mut *txn)
        .await?;
    let candidates = rows_to_candidates(rows);

    let mut stats = SweepStats::default();
    let now_str = Utc::now().to_rfc3339();
    for c in &candidates {
        let affected = sqlx::query(UPDATE_SILENT_MARKER_SQL)
            .bind(&now_str)
            .bind(&c.device_id)
            .execute(&mut *txn)
            .await?
            .rows_affected();
        if affected == 0 {
            continue;
        }
        emit_device_silent(state, c).await;
        stats.silent_emitted += 1;
    }

    txn.commit().await?;
    Ok(stats)
}

/// Dev/SQLite variant — same shape minus the txn + lock. Used in unit
/// tests and single-process dev where the multi-replica race is
/// impossible.
async fn run_sweep_tick_no_lock(state: &AppState) -> Result<SweepStats, sqlx::Error> {
    let rows = sqlx::query(SELECT_SILENT_CANDIDATES_SQL)
        .fetch_all(&state.pool)
        .await?;
    let candidates = rows_to_candidates(rows);

    let mut stats = SweepStats::default();
    let now_str = Utc::now().to_rfc3339();
    for c in &candidates {
        let affected = sqlx::query(UPDATE_SILENT_MARKER_SQL)
            .bind(&now_str)
            .bind(&c.device_id)
            .execute(&state.pool)
            .await?
            .rows_affected();
        if affected == 0 {
            continue;
        }
        emit_device_silent(state, c).await;
        stats.silent_emitted += 1;
    }
    Ok(stats)
}

/// SELECT every device whose `last_heartbeat_at` is older than 30
/// minutes (or NULL — never heartbeated) and whose `silent_emitted_at`
/// marker is still unset. Indexed by `idx_devices_last_heartbeat_at`
/// (mig 142) so a 50k-device tenant doesn't full-scan. `last_heartbeat_at`
/// is TEXT (mig 034 convention); the cast to `timestamptz` is what
/// lets PG compare against `now() - interval`.
// `devices` is tenant + fleet scoped — workspace_id / project_id live on
// `projects` (joined through `fleets.project_id`). Devices without a
// fleet (`fleet_id IS NULL`) still appear in the result; their
// workspace/project columns come back NULL, which the audit event then
// emits as `None` so the alert engine treats them as tenant-scoped.
const SELECT_SILENT_CANDIDATES_SQL: &str = "SELECT d.device_id, d.tenant_id, \
                                                    p.workspace_id::text AS workspace_id, \
                                                    f.project_id::text   AS project_id \
                                              FROM devices d \
                                              LEFT JOIN fleets   f ON f.id = d.fleet_id \
                                              LEFT JOIN projects p ON p.project_id = f.project_id \
                                             WHERE (d.last_heartbeat_at IS NULL \
                                                    OR d.last_heartbeat_at::timestamptz < now() - interval '30 minutes') \
                                               AND d.silent_emitted_at IS NULL";

/// UPDATE the idempotency marker. The `AND silent_emitted_at IS NULL`
/// guard is what gives "at most one event per device per state
/// crossing": a racing tick (or a manual operator) that already wrote
/// the marker no-ops here and the caller skips the emit.
const UPDATE_SILENT_MARKER_SQL: &str = "UPDATE devices SET silent_emitted_at = $1 \
                                          WHERE device_id = $2 AND silent_emitted_at IS NULL";

/// One device row crossing the silence threshold. Carries the scoping
/// fields the audit event needs so the alert engine can route by
/// tenant + workspace + project without a second lookup.
#[derive(Debug, Clone)]
struct SilentCandidate {
    device_id: String,
    tenant_id: String,
    workspace_id: Option<String>,
    project_id: Option<String>,
}

/// Decode SELECT rows into `SilentCandidate`. Defensive: a missing
/// `device_id` is dropped silently (the WHERE clause guarantees one
/// exists, but the column is theoretically nullable on legacy rows).
fn rows_to_candidates(rows: Vec<sqlx::any::AnyRow>) -> Vec<SilentCandidate> {
    rows.into_iter()
        .map(|r| SilentCandidate {
            device_id: r.try_get("device_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            workspace_id: r.try_get("workspace_id").ok().flatten(),
            project_id: r.try_get("project_id").ok().flatten(),
        })
        .filter(|c| !c.device_id.is_empty())
        .collect()
}

/// Emit one `DeviceSilent` audit event through the recorder. Best-effort
/// — the recorder swallows broadcast lag; the sweep proceeds even when
/// fan-out drops.
async fn emit_device_silent(state: &AppState, c: &SilentCandidate) {
    state
        .recorder
        .emit(AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::DeviceSilent,
            ts: Utc::now(),
            tenant_id: c.tenant_id.clone(),
            agent_id: String::new(),
            session_id: String::new(),
            actor: "system".to_string(),
            tool: "device_state_transition".to_string(),
            resource: format!("device://{}", c.device_id),
            outcome: "success".to_string(),
            rule_id: None,
            risk_score: 0.0,
            detail: serde_json::json!({
                "device_id": c.device_id,
                "transition": "fresh_to_silent",
                "threshold_secs": 1_800,
            }),
            user_id: None,
            user_email: None,
            resource_id: Some(c.device_id.clone()),
            workspace_id: c.workspace_id.clone(),
            project_id: c.project_id.clone(),
            ..AuditEvent::default()
        })
        .await;
}

/// Pool-kind probe matching `rule_registry::is_pg_pool` — `SELECT
/// version()` returns a string containing "PostgreSQL" on PG and the
/// SQLite banner on SQLite. Cheap (single round-trip) and called once
/// per tick rather than at boot to avoid a startup ordering dependency.
async fn is_pg_pool(pool: &sqlx::AnyPool) -> bool {
    sqlx::query("SELECT version()")
        .fetch_optional(pool)
        .await
        .map(|opt| {
            opt.and_then(|row| row.try_get::<String, _>(0).ok())
                .map(|v| v.to_lowercase().contains("postgresql"))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SELECT must filter on **both** "silence-threshold crossed" and
    /// "marker still unset" — losing either half breaks the
    /// at-most-one-event-per-crossing invariant. The UPDATE must keep
    /// the same `silent_emitted_at IS NULL` guard so a racing tick can't
    /// double-emit.
    #[test]
    fn sql_constants_keep_the_idempotency_guard() {
        assert!(
            SELECT_SILENT_CANDIDATES_SQL.contains("silent_emitted_at IS NULL"),
            "SELECT must scope to rows whose silence marker is still unset; \
             without this guard a silent row produces one DeviceSilent per tick"
        );
        assert!(
            SELECT_SILENT_CANDIDATES_SQL.contains("interval '30 minutes'"),
            "SELECT must use the 30-minute threshold \
             seeded by system_rules::SILENT_DEVICE_THRESHOLD_SECS = 1_800"
        );
        assert!(
            SELECT_SILENT_CANDIDATES_SQL.contains("last_heartbeat_at IS NULL"),
            "SELECT must match never-heartbeated devices (NULL) and stale ones"
        );
        assert!(
            UPDATE_SILENT_MARKER_SQL.contains("silent_emitted_at IS NULL"),
            "UPDATE must keep the NULL guard so a racing tick that already wrote \
             the marker does not double-emit"
        );
    }

    /// The advisory key must be deterministic and non-zero. A zero key
    /// would let `pg_try_advisory_xact_lock(0)` collide with the
    /// implementation-defined zero-key behaviour on some PG versions.
    #[test]
    fn sweep_advisory_key_is_stable_and_nonzero() {
        assert_ne!(SWEEP_ADVISORY_KEY, 0);
        // Stability: changing the constant means a running cluster could
        // briefly run two sweeps in parallel (each replica holds a
        // different lock). The test pins the current value so accidental
        // edits show up in the diff.
        assert_eq!(SWEEP_ADVISORY_KEY, 0x4556_4244_5353_5750_u64 as i64);
    }

    /// Default `SweepStats` matches "tick happened, nothing emitted",
    /// which is what every steady-state silent tick returns (the rows
    /// already have `silent_emitted_at` set, so the SELECT yields zero
    /// candidates).
    #[test]
    fn sweep_stats_default_means_no_emit() {
        let s = SweepStats::default();
        assert_eq!(s.silent_emitted, 0);
    }
}
