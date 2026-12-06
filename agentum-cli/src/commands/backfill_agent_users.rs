//! `agentum backfill agent-users` one-shot.
//!
//! Walks the existing `sessions` table and populates `agent_users` from
//! every user-bound row, then back-fills `sessions.agent_user_id` to
//! point at the deterministic UUIDv5 PK. Idempotent: `ON CONFLICT DO
//! NOTHING` on the registry insert, and the sessions update is bounded
//! by `s.agent_user_id IS NULL`.
//!
//! Postgres-only: skipped (returns `Ok(0)`) on SQLite / Any drivers that
//! don't carry the `agent_users` table.

use anyhow::Result;
use clap::Subcommand;
use sqlx::any::AnyPoolOptions;

use crate::pool_env;

#[derive(Debug, Subcommand)]
pub enum BackfillCmd {
    /// Populate `agent_users` from existing identified sessions and
    /// back-fill `sessions.agent_user_id`.
    AgentUsers {
        /// Postgres DSN. Defaults to `$DATABASE_URL`.
        #[arg(long, env = "DATABASE_URL")]
        db_url: Option<String>,
    },
}

pub async fn run(cmd: BackfillCmd) -> Result<()> {
    match cmd {
        BackfillCmd::AgentUsers { db_url } => {
            let url = db_url
                .or_else(|| std::env::var("DATABASE_URL").ok())
                .unwrap_or_default();
            if url.is_empty() {
                anyhow::bail!("DATABASE_URL is required for backfill");
            }
            if !url.starts_with("postgres") && !url.starts_with("postgresql") {
                tracing::info!(
                    "backfill_agent_users: non-Postgres URL ({}) — skipping. \
                     U01a's analytics rely on Postgres-specific features.",
                    url.split('@').next_back().unwrap_or("<masked>")
                );
                println!("skipped: non-Postgres DATABASE_URL");
                return Ok(());
            }
            agentum_core::install_db_drivers();
            let pool = AnyPoolOptions::new()
                .max_connections(pool_env::max_connections())
                .min_connections(pool_env::min_connections())
                .acquire_timeout(pool_env::acquire_timeout())
                .connect(&url)
                .await?;
            let inserted = backfill_agent_users(&pool).await?;
            let linked = backfill_session_links(&pool).await?;
            println!(
                "backfill complete: {inserted} agent_users inserted, {linked} sessions linked"
            );
            Ok(())
        }
    }
}

/// Insert one `agent_users` row per `(tenant, agent, user_id)` triple
/// found in `sessions`. Deterministic UUIDv5 PK keeps re-runs no-op.
async fn backfill_agent_users(pool: &sqlx::AnyPool) -> Result<u64> {
    #[derive(sqlx::FromRow)]
    struct Row {
        tenant_id: String,
        agent_id: String,
        user_id: String,
        user_email: String,
        user_trust: String,
        first_seen_at: String,
        last_seen_at: String,
        total_sessions: i64,
    }

    // `DISTINCT ON` (Postgres-only) picks the most-recent row's
    // user_email/user_trust without folding sessions whose IPs changed.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT DISTINCT ON (tenant_id, agent_id, user_id) \
                tenant_id, agent_id, user_id, \
                COALESCE(user_email,'') AS user_email, \
                COALESCE(user_trust,'') AS user_trust, \
                CAST(MIN(started_at) OVER (PARTITION BY tenant_id, agent_id, user_id) AS TEXT) AS first_seen_at, \
                CAST(MAX(started_at) OVER (PARTITION BY tenant_id, agent_id, user_id) AS TEXT) AS last_seen_at, \
                CAST(COUNT(*) OVER (PARTITION BY tenant_id, agent_id, user_id) AS BIGINT) AS total_sessions \
         FROM sessions \
         WHERE user_id IS NOT NULL AND user_id != '' \
         ORDER BY tenant_id, agent_id, user_id, started_at DESC",
    )
    .fetch_all(pool)
    .await?;

    let mut inserted: u64 = 0;
    for row in rows {
        let agent_user_id = uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_OID,
            format!("{}:{}:{}", row.tenant_id, row.agent_id, row.user_id).as_bytes(),
        );
        let trust = if row.user_trust.is_empty() {
            "trusted".to_string()
        } else {
            row.user_trust
        };
        let display_name = if row.user_email.is_empty() {
            None
        } else {
            Some(row.user_email)
        };
        let result = sqlx::query(
            "INSERT INTO agent_users \
             (agent_user_id, tenant_id, agent_id, canonical_user_id, display_name, \
              user_trust, is_anonymous, first_seen_at, last_seen_at, total_sessions) \
             VALUES (CAST($1 AS UUID), $2, $3, $4, NULLIF($5, ''), $6, FALSE, \
                     CAST($7 AS TIMESTAMPTZ), CAST($8 AS TIMESTAMPTZ), $9) \
             ON CONFLICT (tenant_id, agent_id, canonical_user_id) DO NOTHING",
        )
        .bind(agent_user_id.to_string())
        .bind(&row.tenant_id)
        .bind(&row.agent_id)
        .bind(&row.user_id)
        .bind(display_name.unwrap_or_default())
        .bind(&trust)
        .bind(&row.first_seen_at)
        .bind(&row.last_seen_at)
        .bind(row.total_sessions)
        .execute(pool)
        .await?;
        inserted += result.rows_affected();
    }
    Ok(inserted)
}

/// Second pass: point existing `sessions.agent_user_id` at the registry
/// row we just inserted. Idempotent via the `s.agent_user_id IS NULL`
/// guard.
async fn backfill_session_links(pool: &sqlx::AnyPool) -> Result<u64> {
    let result = sqlx::query(
        "UPDATE sessions s SET agent_user_id = ( \
            SELECT au.agent_user_id FROM agent_users au \
            WHERE au.tenant_id = s.tenant_id \
              AND au.agent_id = s.agent_id \
              AND au.canonical_user_id = s.user_id \
            LIMIT 1 \
         ) \
         WHERE s.user_id IS NOT NULL AND s.user_id != '' AND s.agent_user_id IS NULL",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
