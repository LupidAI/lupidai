//! 5-minute advisory-locked singleton that snapshots per-(tenant, scope, entity)
//! risk bands into `risk_band_history`.  Sparkline reads the last 24 rows;
//! retention prune drops rows older than 7 days.
//!
//! Mirrors the `device_state_sweep` pattern at
//! `background/device_state_sweep.rs`:
//!
//! 1. `tokio::interval` loop, `Skip` on missed ticks.
//! 2. `pg_try_advisory_xact_lock` so only one replica runs at a time.
//! 3. Enumerate every `(tenant_id, scope, entity_id)` from Postgres.
//! 4. Call `audit_store.query_risk_aggregates` for each over the last 24h.
//! 5. INSERT one row per entity into `risk_band_history`.
//! 6. After commit, prune rows older than 7 days.
//!
//! ## Multi-replica safety
//!
//! `pg_try_advisory_xact_lock` is non-blocking.  A replica that loses the
//! race yields immediately — no busy spin.  The lock auto-frees on
//! COMMIT/ROLLBACK, so a crashed replica never stalls the job permanently.
//!
//! ## Pool choice
//!
//! `AppState::pool` is an `AnyPool` (SQLite-compatible) but advisory locks
//! and the `risk_band_history` INSERT require Postgres syntax.
//! `state.workspaces_pg_pool` is used throughout — it is a `PgPool` wired
//! to the same database URL and exists for exactly this use-case (PG-only
//! queries that `AnyPool` cannot encode).

use std::sync::Arc;
use std::time::Duration;

use agentum_audit::{AuditStore, RiskAggregateFilter, RiskBand, RiskScope, RiskSignalCounts};
use agentum_core::models::project::ProjectKind;
use chrono::Utc;
use uuid::Uuid;

use crate::state::AppState;

// SNAPSHOT_PERIOD const removed; cadence is now read at spawn time from
// crate::demo_mode::snapshot_period() so AGENTUM_DEMO_MODE can flip it
// to 30s for demos without a rebuild.

/// Short boot delay so the pool and audit store are fully ready.
const FIRST_TICK_DELAY: Duration = Duration::from_secs(10);

/// Stable advisory-lock key for multi-replica dedup.
/// ASCII bytes "RISKSAMP" → `0x5249534B53414D50`.
const SNAPSHOT_ADVISORY_KEY: i64 = 0x5249_534B_5341_4D50_u64 as i64;

/// Rows older than this are pruned after each successful tick.
const PRUNE_AGE_DAYS: i64 = 7;

// ──────────────────────────────────────────────────────────────────────────────
// Public entry point
// ──────────────────────────────────────────────────────────────────────────────

/// Spawn entry point.  Never returns; errors are logged and the next tick
/// proceeds unchanged.
pub async fn run_risk_band_snapshot(state: Arc<AppState>) {
    tokio::time::sleep(FIRST_TICK_DELAY).await;
    let period = crate::demo_mode::snapshot_period();
    tracing::info!(
        period_secs = period.as_secs(),
        "risk_band_snapshot: starting"
    );
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        if let Err(e) =
            run_snapshot_tick_inner(&state.workspaces_pg_pool, state.audit_store.as_ref()).await
        {
            tracing::warn!(
                error = %e,
                "risk_band_snapshot: tick failed; will retry on next interval"
            );
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Testable inner tick
// ──────────────────────────────────────────────────────────────────────────────

/// One pass of the snapshot job.  Takes `PgPool` + `dyn AuditStore`
/// separately so tests can pass a live pool from `sqlx::test` plus a
/// lightweight fake audit store without constructing a full `AppState`.
pub(crate) async fn run_snapshot_tick_inner(
    pool: &sqlx::PgPool,
    audit_store: &dyn AuditStore,
) -> Result<SnapshotStats, sqlx::Error> {
    let mut txn = pool.begin().await?;

    // Advisory lock — non-blocking.  If another replica holds it, skip.
    let got: i32 = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)::int")
        .bind(SNAPSHOT_ADVISORY_KEY)
        .fetch_one(&mut *txn)
        .await?;
    if got == 0 {
        tracing::debug!("risk_band_snapshot: tick skipped (lock held by peer)");
        return Ok(SnapshotStats::default());
    }

    let scope_rows = enumerate_scope_entities(pool).await?;
    let now = Utc::now();
    let since = now - chrono::Duration::hours(24);

    let mut stats = SnapshotStats::default();

    for ScopeRow {
        tenant_id,
        scope,
        entity_id,
        parent_id,
        project_kind,
    } in &scope_rows
    {
        // Per-scope failures must not abort the whole tick — one bad scope
        // (e.g. a transient ClickHouse error) would otherwise leave zero
        // snapshots written for every other scope. Log at WARN and continue.
        let agg = match audit_store
            .query_risk_aggregates(RiskAggregateFilter {
                tenant_id: *tenant_id,
                scope: *scope,
                parent_id: *parent_id,
                since,
                until: now,
                project_kind: *project_kind,
            })
            .await
        {
            Ok(agg) => agg,
            Err(e) => {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    scope = scope_str(*scope),
                    entity_id = %entity_id,
                    error = %e,
                    "risk_band_snapshot: roll-up failed for scope, skipping"
                );
                continue;
            }
        };

        let breakdown = compute_breakdown_bands(&agg.overall_counts);

        sqlx::query(
            "INSERT INTO risk_band_history \
             (tenant_id, scope, entity_id, snapshot_at, band, \
              shield_band, alerts_band, anomaly_band, hitl_band) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT DO NOTHING",
        )
        .bind(*tenant_id)
        .bind(scope_str(*scope))
        .bind(*entity_id)
        .bind(now)
        .bind(band_str(agg.overall_band))
        .bind(band_str(breakdown.shield))
        .bind(band_str(breakdown.alerts))
        .bind(band_str(breakdown.anomaly))
        .bind(band_str(breakdown.hitl))
        .execute(&mut *txn)
        .await?;

        stats.rows_written += 1;
    }

    txn.commit().await?;
    prune_old_rows(pool).await?;
    Ok(stats)
}

/// DELETE history rows older than `PRUNE_AGE_DAYS`.
pub(crate) async fn prune_old_rows(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM risk_band_history \
         WHERE snapshot_at < now() - ($1 * interval '1 day')",
    )
    .bind(PRUNE_AGE_DAYS)
    .execute(pool)
    .await?;
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────────────
// Counters (test surface + log)
// ──────────────────────────────────────────────────────────────────────────────

/// Per-tick counters returned from `run_snapshot_tick_inner`.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotStats {
    /// Rows written to `risk_band_history` this tick.
    pub rows_written: usize,
}

// ──────────────────────────────────────────────────────────────────────────────
// Scope enumeration
// ──────────────────────────────────────────────────────────────────────────────

/// One enumerated scope entity to snapshot.
struct ScopeRow {
    tenant_id: Uuid,
    scope: RiskScope,
    /// Entity being snapshotted (tenant → tenant_id, workspace → workspace_id,
    /// project → project_id, fleet → fleet.id).
    entity_id: Uuid,
    /// Parent entity for `RiskAggregateFilter::parent_id`:
    /// - Tenant: None
    /// - Workspace: Some(tenant_id)
    /// - Project: Some(workspace_id)
    /// - Fleet: Some(project_id)
    parent_id: Option<Uuid>,
    /// Project kind for `RiskScope::Project` rows — routes the rollup to
    /// `audit_events` (`Agent`) or `endpoint_audit_events` (`Endpoint`).
    /// `None` for Tenant/Workspace/Fleet rows (kind is irrelevant there;
    /// Fleet is always endpoint-plane regardless of project kind).
    project_kind: Option<ProjectKind>,
}

/// Enumerate every `(tenant, workspace, project, fleet)` row from Postgres
/// and map each to a `ScopeRow` for the snapshot loop.
///
/// ## Column notes
/// - `tenants.tenant_id` is `TEXT` in the schema (`migrations/020_multi_tenant.sql`);
///   decoded as `String` then parsed to `Uuid`.
/// - `workspaces.tenant_id` is also `TEXT`.
/// - `projects.tenant_id` is `TEXT`; `workspace_id` is `UUID`.
/// - `fleets` uses `id` (not `fleet_id`) as the primary key (`migrations/144_fleets.sql`).
/// - `fleets` has no `deleted_at` column.
/// - `tenants` has no `deleted_at` column.
async fn enumerate_scope_entities(pool: &sqlx::PgPool) -> Result<Vec<ScopeRow>, sqlx::Error> {
    let mut out: Vec<ScopeRow> = Vec::new();

    // ── Tenants ──────────────────────────────────────────────────────────────
    // `tenant_id` is TEXT in the DB; read as String and parse to Uuid.
    // Rows with non-UUID tenant_id (e.g. the "system" tenant) are skipped.
    let tenant_rows: Vec<(String,)> = sqlx::query_as("SELECT tenant_id FROM tenants")
        .fetch_all(pool)
        .await?;
    for (tid_str,) in &tenant_rows {
        if let Ok(tid) = Uuid::parse_str(tid_str) {
            out.push(ScopeRow {
                tenant_id: tid,
                scope: RiskScope::Tenant,
                entity_id: tid,
                parent_id: None,
                project_kind: None,
            });
        }
    }

    // ── Workspaces ───────────────────────────────────────────────────────────
    // `tenant_id` is TEXT; `workspace_id` is UUID.
    let ws_rows: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT tenant_id, workspace_id FROM workspaces WHERE deleted_at IS NULL")
            .fetch_all(pool)
            .await?;
    for (tid_str, ws_id) in &ws_rows {
        if let Ok(tid) = Uuid::parse_str(tid_str) {
            out.push(ScopeRow {
                tenant_id: tid,
                scope: RiskScope::Workspace,
                entity_id: *ws_id,
                parent_id: Some(tid),
                project_kind: None,
            });
        }
    }

    // ── Projects ─────────────────────────────────────────────────────────────
    // `tenant_id` is TEXT; `project_id` and `workspace_id` are UUID.
    // `parent_id` = Some(workspace_id).
    // `kind` is TEXT (`ProjectKind` decodes via its `sqlx::Type` impl).
    // Pre-WS-MC-01 rows have NULL kind → decoded as None → default Agent.
    let proj_rows: Vec<(String, Uuid, Uuid, Option<ProjectKind>)> = sqlx::query_as(
        "SELECT tenant_id, project_id, workspace_id, kind FROM projects WHERE deleted_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for (tid_str, proj_id, ws_id, kind) in &proj_rows {
        if let Ok(tid) = Uuid::parse_str(tid_str) {
            out.push(ScopeRow {
                tenant_id: tid,
                scope: RiskScope::Project,
                entity_id: *proj_id,
                parent_id: Some(*ws_id),
                project_kind: Some(kind.unwrap_or(ProjectKind::Agent)),
            });
        }
    }

    // ── Fleets ───────────────────────────────────────────────────────────────
    // PK column is `id`, NOT `fleet_id` (`migrations/144_fleets.sql:3`).
    // `tenant_id` is TEXT; `project_id` is UUID.
    // No `deleted_at` column on `fleets`.
    // `parent_id` = Some(fleet_id): Fleet-scope rollup
    // (`query_risk_endpoint_fleet`) filters `WHERE fleet_id = parent_id`, so the
    // filter's `parent_id` must be the fleet's own id — matching the on-demand
    // `get_fleet_risk` route. (Was erroneously `project_id`, which never matched
    // a `fleet_id` and left every fleet band stuck at Ok once R51 was removed.)
    let fleet_rows: Vec<(String, Uuid)> = sqlx::query_as("SELECT tenant_id, id FROM fleets")
        .fetch_all(pool)
        .await?;
    for (tid_str, fleet_id) in &fleet_rows {
        if let Ok(tid) = Uuid::parse_str(tid_str) {
            out.push(ScopeRow {
                tenant_id: tid,
                scope: RiskScope::Fleet,
                entity_id: *fleet_id,
                parent_id: Some(*fleet_id),
                project_kind: None,
            });
        }
    }

    Ok(out)
}

// ──────────────────────────────────────────────────────────────────────────────
// Band helpers
// ──────────────────────────────────────────────────────────────────────────────

struct Breakdown {
    shield: RiskBand,
    alerts: RiskBand,
    anomaly: RiskBand,
    hitl: RiskBand,
}

/// Map per-signal counts to four breakdown bands.
///
/// Uses the adapted field names from Task 1.2 (`RiskSignalCounts` at
/// `crates/agentum-audit/src/store.rs:597-604`).
fn compute_breakdown_bands(c: &RiskSignalCounts) -> Breakdown {
    use RiskBand::*;
    Breakdown {
        shield: if c.shield_broken > 0 {
            Critical
        } else if c.shield_quiet > 0 {
            Medium
        } else {
            Ok
        },
        alerts: if c.alerts_critical > 0 {
            Critical
        } else if c.alerts_high > 0 {
            High
        } else {
            Ok
        },
        anomaly: if c.anomaly_new_capability > 0 {
            High
        } else {
            Ok
        },
        hitl: if c.hitl_waiting_long > 0 { High } else { Ok },
    }
}

/// Lowercase DB string for a `RiskBand`.  Must match the `CHECK` constraint
/// in `migrations/154_risk_band_history.sql`.
fn band_str(b: RiskBand) -> &'static str {
    match b {
        RiskBand::Critical => "critical",
        RiskBand::High => "high",
        RiskBand::Medium => "medium",
        RiskBand::Ok => "ok",
    }
}

/// Lowercase DB string for a `RiskScope`.  Must match the `CHECK` constraint
/// in `migrations/154_risk_band_history.sql`.
fn scope_str(s: RiskScope) -> &'static str {
    match s {
        RiskScope::Tenant => "tenant",
        RiskScope::Workspace => "workspace",
        RiskScope::Project => "project",
        RiskScope::Fleet => "fleet",
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Unit tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── band_str coverage ────────────────────────────────────────────────────

    #[test]
    fn band_str_matches_migration_check_constraint() {
        assert_eq!(band_str(RiskBand::Critical), "critical");
        assert_eq!(band_str(RiskBand::High), "high");
        assert_eq!(band_str(RiskBand::Medium), "medium");
        assert_eq!(band_str(RiskBand::Ok), "ok");
    }

    // ── scope_str coverage ───────────────────────────────────────────────────

    #[test]
    fn scope_str_matches_migration_check_constraint() {
        assert_eq!(scope_str(RiskScope::Tenant), "tenant");
        assert_eq!(scope_str(RiskScope::Workspace), "workspace");
        assert_eq!(scope_str(RiskScope::Project), "project");
        assert_eq!(scope_str(RiskScope::Fleet), "fleet");
    }

    // ── advisory key ─────────────────────────────────────────────────────────

    #[test]
    fn snapshot_advisory_key_is_stable_and_nonzero() {
        assert_ne!(SNAPSHOT_ADVISORY_KEY, 0);
        // Pinned so accidental changes surface in the diff.
        assert_eq!(SNAPSHOT_ADVISORY_KEY, 0x5249_534B_5341_4D50_u64 as i64);
    }

    // ── compute_breakdown_bands ───────────────────────────────────────────────

    #[test]
    fn breakdown_shield_broken_is_critical() {
        let c = RiskSignalCounts {
            shield_broken: 1,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).shield), "critical");
    }

    #[test]
    fn breakdown_shield_quiet_is_medium() {
        let c = RiskSignalCounts {
            shield_quiet: 1,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).shield), "medium");
    }

    #[test]
    fn breakdown_alerts_critical_is_critical() {
        let c = RiskSignalCounts {
            alerts_critical: 2,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).alerts), "critical");
    }

    #[test]
    fn breakdown_alerts_high_is_high() {
        let c = RiskSignalCounts {
            alerts_high: 1,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).alerts), "high");
    }

    #[test]
    fn breakdown_anomaly_new_capability_is_high() {
        let c = RiskSignalCounts {
            anomaly_new_capability: 1,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).anomaly), "high");
    }

    #[test]
    fn breakdown_hitl_waiting_long_is_high() {
        let c = RiskSignalCounts {
            hitl_waiting_long: 3,
            ..Default::default()
        };
        assert_eq!(band_str(compute_breakdown_bands(&c).hitl), "high");
    }

    #[test]
    fn breakdown_all_zero_is_ok() {
        let c = RiskSignalCounts::default();
        let b = compute_breakdown_bands(&c);
        assert_eq!(band_str(b.shield), "ok");
        assert_eq!(band_str(b.alerts), "ok");
        assert_eq!(band_str(b.anomaly), "ok");
        assert_eq!(band_str(b.hitl), "ok");
    }

    // ── SnapshotStats default ────────────────────────────────────────────────

    #[test]
    fn snapshot_stats_default_means_no_rows_written() {
        let s = SnapshotStats::default();
        assert_eq!(s.rows_written, 0);
    }

    #[test]
    fn snapshot_period_reads_demo_mode_module() {
        // Production: SNAPSHOT_PERIOD is no longer a const; the spawn
        // function reads crate::demo_mode::snapshot_period() each boot.
        // This test pins the contract: the function delegates to the
        // shared module rather than carrying its own knob.
        let p = crate::demo_mode::snapshot_period();
        // In test env (AGENTUM_DEMO_MODE unset), expect 300s default.
        assert_eq!(p.as_secs(), 300, "default snapshot cadence is 5 min");
    }
}
