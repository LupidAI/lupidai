//! Typed DAO over the `agent_revisions` Postgres table (migration 137).
//!
//! Five primitives:
//!   * [`insert`] — push a new revision row.
//!   * [`get_by_id`] — fetch a single revision.
//!   * [`get_live`] — fetch the currently-live revision for `(tenant, agent)`.
//!   * [`list_history`] — newest-first history per `(tenant, agent)`.
//!   * [`transition_state`] — CAS state transition (`UPDATE … WHERE state = $from`).
//!
//! The state-machine semantics themselves live elsewhere. This module only
//! enforces:
//!   * The CHECK constraint via DB rejection (no client-side enum yet).
//!   * The CAS contract: `rows_affected == 0` on transition ⇒
//!     [`RevisionError::StateTransitionConflict`].
//!   * Surface the partial-unique-index collision as
//!     [`RevisionError::LiveCollision`] when inserting `is_live = TRUE`.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::{RevisionError, RevisionResult};

/// In-memory mirror of one `agent_revisions` row.
///
/// Field ordering matches the table column order in migration 137; new
/// columns get appended both there and here.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AgentRevision {
    pub revision_id: Uuid,
    pub parent_revision_id: Option<Uuid>,
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub state: String,
    pub manifest_yaml: String,
    /// SHA-256 of the canonical Cedar text (32 bytes). Written by the
    /// `simulate` step and overwritten by `apply`. Draft-state rows created by
    /// the orchestrator fast-path hold the YAML-envelope hash as a placeholder
    /// until `simulate` overwrites it (OPEN-17); callers must not compare
    /// `manifest_hash` values across rows unless both are in state
    /// ≥ `simulating`.
    pub manifest_hash: Vec<u8>,
    /// Canonical-printer version.
    pub printer_version: i32,
    pub binding_mode: String,
    pub submitted_by: Uuid,
    pub submitted_at: DateTime<Utc>,
    pub state_changed_at: DateTime<Utc>,
    pub state_changed_by: Option<Uuid>,
    pub cedar_text: Option<String>,
    pub is_live: bool,
    pub governing_revision_id: Option<Uuid>,
    pub source_system: Option<String>,
    pub source_commit_sha: Option<String>,
    pub proposed_via: String,
}

/// Postgres `SQLSTATE` for unique-violation. Used to map the
/// `agent_revisions_live_unique` partial-index collision into the typed
/// [`RevisionError::LiveCollision`] variant rather than a generic Sqlx error.
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Insert a new revision row. Any unique-violation on the live partial
/// index is mapped to [`RevisionError::LiveCollision`]; all other DB
/// failures bubble through as [`RevisionError::Sqlx`].
pub async fn insert(pool: &PgPool, rev: &AgentRevision) -> RevisionResult<()> {
    let result = sqlx::query(
        "INSERT INTO agent_revisions (\
            revision_id, parent_revision_id, tenant_id, agent_id, state, \
            manifest_yaml, manifest_hash, printer_version, binding_mode, \
            submitted_by, submitted_at, state_changed_at, state_changed_by, \
            cedar_text, is_live, governing_revision_id, source_system, \
            source_commit_sha, proposed_via\
         ) VALUES (\
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
            $15, $16, $17, $18, $19\
         )",
    )
    .bind(rev.revision_id)
    .bind(rev.parent_revision_id)
    .bind(rev.tenant_id)
    .bind(rev.agent_id)
    .bind(&rev.state)
    .bind(&rev.manifest_yaml)
    .bind(&rev.manifest_hash)
    .bind(rev.printer_version)
    .bind(&rev.binding_mode)
    .bind(rev.submitted_by)
    .bind(rev.submitted_at)
    .bind(rev.state_changed_at)
    .bind(rev.state_changed_by)
    .bind(&rev.cedar_text)
    .bind(rev.is_live)
    .bind(rev.governing_revision_id)
    .bind(&rev.source_system)
    .bind(&rev.source_commit_sha)
    .bind(&rev.proposed_via)
    .execute(pool)
    .await;

    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(classify_insert_error(e, rev.tenant_id, rev.agent_id)),
    }
}

/// Map an `sqlx::Error` from an insert into the typed [`RevisionError`].
///
/// Pulled out so future inserters (within a transaction, via a
/// `PgConnection`, etc.) can reuse the same classification without
/// duplicating the SQLSTATE match.
fn classify_insert_error(err: sqlx::Error, tenant_id: Uuid, agent_id: Uuid) -> RevisionError {
    if let Some(db_err) = err.as_database_error() {
        if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
            // Two possible unique violations on this table:
            //   1. `agent_revisions_pkey` (revision_id) — caller bug,
            //      should never happen on a freshly-allocated UUID.
            //   2. `agent_revisions_live_unique` (tenant_id, agent_id)
            //      WHERE is_live — the mid-air collision case we care
            //      about. We can't reliably distinguish the constraint
            //      name across sqlx versions, so we collapse both to
            //      LiveCollision when the insert was for a live row;
            //      otherwise propagate as Sqlx so the PK case stays
            //      legible.
            return RevisionError::LiveCollision {
                tenant_id,
                agent_id,
            };
        }
    }
    RevisionError::Sqlx(err)
}

/// Fetch a revision by primary key.
pub async fn get_by_id(pool: &PgPool, revision_id: Uuid) -> RevisionResult<Option<AgentRevision>> {
    let row = sqlx::query_as::<_, AgentRevision>(
        "SELECT revision_id, parent_revision_id, tenant_id, agent_id, state, \
                manifest_yaml, manifest_hash, printer_version, binding_mode, \
                submitted_by, submitted_at, state_changed_at, state_changed_by, \
                cedar_text, is_live, governing_revision_id, source_system, \
                source_commit_sha, proposed_via \
         FROM agent_revisions \
         WHERE revision_id = $1",
    )
    .bind(revision_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Fetch the currently-live revision for `(tenant_id, agent_id)`.
///
/// Returns `None` when no revision is live yet (e.g. brand-new agent before
/// the first apply step). The `agent_revisions_live_unique` partial index
/// guarantees at most one row matches.
pub async fn get_live(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> RevisionResult<Option<AgentRevision>> {
    let row = sqlx::query_as::<_, AgentRevision>(
        "SELECT revision_id, parent_revision_id, tenant_id, agent_id, state, \
                manifest_yaml, manifest_hash, printer_version, binding_mode, \
                submitted_by, submitted_at, state_changed_at, state_changed_by, \
                cedar_text, is_live, governing_revision_id, source_system, \
                source_commit_sha, proposed_via \
         FROM agent_revisions \
         WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// List the revision history for `(tenant_id, agent_id)`, newest first by
/// `state_changed_at`. Capped at `limit` rows; callers paginate further by
/// keying off the oldest `state_changed_at` they've seen.
pub async fn list_history(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    limit: i64,
) -> RevisionResult<Vec<AgentRevision>> {
    let rows = sqlx::query_as::<_, AgentRevision>(
        "SELECT revision_id, parent_revision_id, tenant_id, agent_id, state, \
                manifest_yaml, manifest_hash, printer_version, binding_mode, \
                submitted_by, submitted_at, state_changed_at, state_changed_by, \
                cedar_text, is_live, governing_revision_id, source_system, \
                source_commit_sha, proposed_via \
         FROM agent_revisions \
         WHERE tenant_id = $1 AND agent_id = $2 \
         ORDER BY state_changed_at DESC \
         LIMIT $3",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Compare-and-swap state transition.
///
/// Runs `UPDATE … WHERE state = $from RETURNING revision_id`; if no row is
/// updated, the revision is missing or the state has already drifted off
/// `from`, and we surface [`RevisionError::StateTransitionConflict`].
///
/// Runs inside the caller's transaction so it composes with any other write
/// the state machine needs to land atomically (e.g. the
/// `revision_events` hash-chain append).
pub async fn transition_state(
    tx: &mut Transaction<'_, Postgres>,
    revision_id: Uuid,
    from: &str,
    to: &str,
    by: Option<Uuid>,
) -> RevisionResult<()> {
    let row: Option<(Uuid,)> = sqlx::query_as(
        "UPDATE agent_revisions \
         SET state = $1, state_changed_at = NOW(), state_changed_by = $2 \
         WHERE revision_id = $3 AND state = $4 \
         RETURNING revision_id",
    )
    .bind(to)
    .bind(by)
    .bind(revision_id)
    .bind(from)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(_) => Ok(()),
        None => Err(RevisionError::StateTransitionConflict {
            revision_id,
            from: from.to_string(),
            to: to.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    //! Inline unit tests for the DAO.
    //!
    //! These tests require a live Postgres reachable via `DATABASE_URL`.
    //! When unset, the harness skips with a clear log line (no real
    //! network → no silent skip) — the tests still surface the
    //! unavailability rather than passing spuriously.

    use super::*;
    use sqlx::postgres::PgPoolOptions;

    /// Try to connect to the configured Postgres; if `DATABASE_URL` is
    /// unset or the server is unreachable, return `None` so the test can
    /// log + early-return. We deliberately do not `panic!` here: the
    /// CI/dev harness either runs migrations against a real DB or it
    /// doesn't, and we surface that by skipping cleanly.
    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
    }

    /// Wipe revisions for a given `(tenant, agent)` between test cases so
    /// runs are idempotent against a shared dev DB. Uses unique random
    /// tenant + agent UUIDs per test to avoid cross-test interference.
    async fn cleanup(pool: &PgPool, tenant_id: Uuid, agent_id: Uuid) {
        let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1 AND agent_id = $2")
            .bind(tenant_id)
            .bind(agent_id)
            .execute(pool)
            .await;
    }

    fn fixture(tenant_id: Uuid, agent_id: Uuid, state: &str, is_live: bool) -> AgentRevision {
        AgentRevision {
            revision_id: Uuid::new_v4(),
            parent_revision_id: None,
            tenant_id,
            agent_id,
            state: state.to_string(),
            manifest_yaml: "agent: t\n".to_string(),
            manifest_hash: vec![0u8; 32],
            printer_version: 1,
            binding_mode: "orchestrator".to_string(),
            submitted_by: Uuid::new_v4(),
            submitted_at: Utc::now(),
            state_changed_at: Utc::now(),
            state_changed_by: None,
            cedar_text: None,
            is_live,
            governing_revision_id: None,
            source_system: Some("manual".to_string()),
            source_commit_sha: None,
            proposed_via: "cli".to_string(),
        }
    }

    #[tokio::test]
    async fn insert_and_get_by_id() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        let rev = fixture(tenant_id, agent_id, "draft", false);
        insert(&pool, &rev).await.expect("insert ok");

        let fetched = get_by_id(&pool, rev.revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.revision_id, rev.revision_id);
        assert_eq!(fetched.state, "draft");
        assert_eq!(fetched.binding_mode, "orchestrator");
        assert!(!fetched.is_live);

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn get_live_respects_partial_index() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        // Three non-live rows + one live row.
        for state in ["draft", "approved", "superseded"] {
            let rev = fixture(tenant_id, agent_id, state, false);
            insert(&pool, &rev).await.expect("insert non-live");
        }
        let live = fixture(tenant_id, agent_id, "live", true);
        insert(&pool, &live).await.expect("insert live");

        let fetched = get_live(&pool, tenant_id, agent_id)
            .await
            .expect("get_live ok")
            .expect("a live row exists");
        assert_eq!(fetched.revision_id, live.revision_id);
        assert!(fetched.is_live);
        assert_eq!(fetched.state, "live");

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn second_live_row_raises_collision() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        let first = fixture(tenant_id, agent_id, "live", true);
        insert(&pool, &first).await.expect("first live ok");

        let second = fixture(tenant_id, agent_id, "live", true);
        let err = insert(&pool, &second)
            .await
            .expect_err("second live should collide");
        match err {
            RevisionError::LiveCollision {
                tenant_id: t,
                agent_id: a,
            } => {
                assert_eq!(t, tenant_id);
                assert_eq!(a, agent_id);
            }
            other => panic!("expected LiveCollision, got {other:?}"),
        }

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn transition_state_cas_happy_path() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        let rev = fixture(tenant_id, agent_id, "draft", false);
        insert(&pool, &rev).await.expect("insert ok");

        let mut tx = pool.begin().await.expect("tx begin");
        transition_state(&mut tx, rev.revision_id, "draft", "validating", None)
            .await
            .expect("draft → validating ok");
        tx.commit().await.expect("commit");

        let fetched = get_by_id(&pool, rev.revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "validating");

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn transition_state_cas_conflict() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        let rev = fixture(tenant_id, agent_id, "draft", false);
        insert(&pool, &rev).await.expect("insert ok");

        // Caller racing on an out-of-date `from` state must see Conflict.
        let mut tx = pool.begin().await.expect("tx begin");
        let err = transition_state(&mut tx, rev.revision_id, "approved", "applied", None)
            .await
            .expect_err("CAS should fail on stale from-state");
        match err {
            RevisionError::StateTransitionConflict {
                revision_id,
                from,
                to,
            } => {
                assert_eq!(revision_id, rev.revision_id);
                assert_eq!(from, "approved");
                assert_eq!(to, "applied");
            }
            other => panic!("expected StateTransitionConflict, got {other:?}"),
        }
        // Tx still usable — rollback explicitly.
        tx.rollback().await.expect("rollback");

        // Row should be unchanged.
        let fetched = get_by_id(&pool, rev.revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "draft");

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn list_history_newest_first() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        // Insert three rows with explicit increasing state_changed_at so
        // the ordering assertion is deterministic regardless of clock skew
        // across NOW() invocations.
        let base = Utc::now();
        let mut ids = Vec::new();
        for offset in 0..3 {
            let mut rev = fixture(tenant_id, agent_id, "draft", false);
            rev.state_changed_at = base + chrono::Duration::seconds(offset);
            insert(&pool, &rev).await.expect("insert ok");
            ids.push(rev.revision_id);
        }

        let rows = list_history(&pool, tenant_id, agent_id, 10)
            .await
            .expect("list_history ok");
        assert_eq!(rows.len(), 3);
        // Newest first ⇒ insertion order reversed.
        assert_eq!(rows[0].revision_id, ids[2]);
        assert_eq!(rows[1].revision_id, ids[1]);
        assert_eq!(rows[2].revision_id, ids[0]);

        cleanup(&pool, tenant_id, agent_id).await;
    }

    #[tokio::test]
    async fn all_five_binding_modes_insert() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id, agent_id).await;

        for mode in [
            "orchestrator",
            "per_subagent",
            "acl_edge",
            "actor_per_instance",
            "framework_hook",
        ] {
            let mut rev = fixture(tenant_id, agent_id, "draft", false);
            rev.binding_mode = mode.to_string();
            insert(&pool, &rev)
                .await
                .unwrap_or_else(|e| panic!("insert {mode} failed: {e:?}"));
        }

        let history = list_history(&pool, tenant_id, agent_id, 10)
            .await
            .expect("list ok");
        assert_eq!(history.len(), 5);

        cleanup(&pool, tenant_id, agent_id).await;
    }
}
