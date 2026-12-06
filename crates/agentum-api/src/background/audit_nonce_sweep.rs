//! P0-S5: retention sweep for `audit_ingest_nonces` (migration 208).
//!
//! The persistent nonce-dedup table only needs to hold nonces within the 24h
//! late-accept window — anything older can never be replay-accepted anyway (the
//! freshness timestamp check rejects it first). This task prunes expired rows so
//! the table stays bounded. `DELETE` is idempotent, so — unlike
//! `device_state_sweep` — no cross-replica advisory lock is needed; every
//! replica running the same prune converges on the same result.

use std::sync::Arc;
use std::time::Duration;

use crate::state::AppState;

/// Sweep cadence — hourly is ample for a 24h window.
const SWEEP_PERIOD: Duration = Duration::from_secs(3600);

/// First-tick delay so boot doesn't race the rest of `spawn_background_tasks`.
const FIRST_TICK_DELAY: Duration = Duration::from_secs(30);

/// Spawn entry point. Matches the `tokio::interval` shape of the other
/// `agentum-api` background tasks. Never returns; errors are logged and the next
/// tick proceeds.
pub async fn run_audit_nonce_sweep(state: Arc<AppState>) {
    tokio::time::sleep(FIRST_TICK_DELAY).await;
    let mut ticker = tokio::time::interval(SWEEP_PERIOD);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        match run_nonce_sweep_tick(&state).await {
            Ok(deleted) if deleted > 0 => {
                metrics::counter!("agentum_audit_ingest_nonce_pruned_total").increment(deleted);
                tracing::debug!(deleted, "audit_nonce_sweep: pruned expired nonces");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "audit_nonce_sweep: tick failed; will retry on next interval"
            ),
        }
    }
}

/// One prune pass — deletes nonces older than the 24h late-accept window.
/// `pub(crate)` so a test can drive a single tick. Runs against the Postgres
/// audit pool (`now() - interval` is Postgres syntax); the persistent dedup is a
/// production concern, so a dev/test process without this pool simply logs and
/// retries.
pub(crate) async fn run_nonce_sweep_tick(state: &AppState) -> Result<u64, sqlx::Error> {
    let res =
        sqlx::query("DELETE FROM audit_ingest_nonces WHERE seen_at < now() - interval '24 hours'")
            .execute(&state.audit_pg_pool)
            .await?;
    Ok(res.rows_affected())
}
