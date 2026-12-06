//! Typed DAO over the `revision_events` Postgres table (migration 138).
//!
//! INSERT-only. The table is append-only at the DB layer (REVOKE +
//! trigger raising `SQLSTATE P0001` on any row-level UPDATE / DELETE);
//! the absence of `update` / `delete` / `truncate` methods here is
//! defence in depth at the source-code level.
//!
//! Five primitives:
//!   * [`insert`] — append a single event row.
//!   * [`get_by_id`] — fetch by `event_id`.
//!   * [`list_by_revision`] — chronological history for a revision.
//!   * [`list_chain_for_tenant`] — chain walk, optionally bounded by
//!     `since_seq`. Used by the reconciliation sweeper and by
//!     `lupid revision verify`.
//!   * [`last_event_for_tenant`] — read the most-recent row for a
//!     tenant so callers can pick the next `prev_hash` + `seq`.
//!
//! The commit-intent protocol lands later; this DAO just stores the
//! `commit_intent_id` FK column. Best-effort at MVP-1.

use chrono::{DateTime, Utc};
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::RevisionResult;

/// In-memory mirror of one `revision_events` row.
///
/// Field ordering matches the table column order in migration 138; new
/// columns get appended both there and here.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RevisionEvent {
    pub event_id: Uuid,
    pub tenant_id: Uuid,
    pub revision_id: Uuid,
    pub event_type: String,
    pub seq: i64,
    /// 32 bytes — SHA-256 of the prior row's `row_hash` (or
    /// `hash_chain::GENESIS_HASH` for the first event in a chain).
    pub prev_hash: Vec<u8>,
    /// 32 bytes — `SHA-256(prev_hash || canonical_event_bytes)`.
    pub row_hash: Vec<u8>,
    pub occurred_at: DateTime<Utc>,
    pub actor: Option<Uuid>,
    pub detail: JsonValue,
    /// 64 bytes when present (Ed25519 signature of `row_hash`).
    pub signature: Option<Vec<u8>>,
    pub signing_key_id: Option<String>,
    pub commit_intent_id: Option<Uuid>,
}

/// Builder shape for [`insert`]. Callers populate this from a chain
/// helper that picks `seq` + `prev_hash` from
/// [`last_event_for_tenant`] and computes `row_hash` via
/// [`crate::hash_chain::compute_row_hash`].
#[derive(Debug, Clone)]
pub struct NewRevisionEvent {
    pub event_id: Uuid,
    pub tenant_id: Uuid,
    pub revision_id: Uuid,
    pub event_type: String,
    pub seq: i64,
    pub prev_hash: [u8; 32],
    pub row_hash: [u8; 32],
    pub occurred_at: DateTime<Utc>,
    pub actor: Option<Uuid>,
    pub detail: JsonValue,
    pub signature: Option<[u8; 64]>,
    pub signing_key_id: Option<String>,
    pub commit_intent_id: Option<Uuid>,
}

/// Append a new event row. Returns the persisted [`RevisionEvent`] so
/// callers can confirm the stored timestamp / defaults without a
/// follow-up SELECT.
///
/// The DB enforces:
///   * `octet_length(prev_hash) = 32` (matched by the `[u8; 32]` type).
///   * `octet_length(row_hash) = 32` (matched by the `[u8; 32]` type).
///   * `octet_length(signature) = 64 OR signature IS NULL` (matched by
///     `Option<[u8; 64]>`).
///   * `UNIQUE (tenant_id, seq)` — caller surfaces as a chain-collision
///     error.
pub async fn insert(pool: &PgPool, ev: &NewRevisionEvent) -> RevisionResult<RevisionEvent> {
    let row = sqlx::query_as::<_, RevisionEvent>(
        "INSERT INTO revision_events (\
            event_id, tenant_id, revision_id, event_type, seq, \
            prev_hash, row_hash, occurred_at, actor, detail, \
            signature, signing_key_id, commit_intent_id\
         ) VALUES (\
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13\
         ) RETURNING event_id, tenant_id, revision_id, event_type, seq, \
            prev_hash, row_hash, occurred_at, actor, detail, \
            signature, signing_key_id, commit_intent_id",
    )
    .bind(ev.event_id)
    .bind(ev.tenant_id)
    .bind(ev.revision_id)
    .bind(&ev.event_type)
    .bind(ev.seq)
    .bind(ev.prev_hash.as_slice())
    .bind(ev.row_hash.as_slice())
    .bind(ev.occurred_at)
    .bind(ev.actor)
    .bind(&ev.detail)
    .bind(ev.signature.as_ref().map(|s| s.to_vec()))
    .bind(&ev.signing_key_id)
    .bind(ev.commit_intent_id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

/// Fetch a single event by primary key.
pub async fn get_by_id(pool: &PgPool, event_id: Uuid) -> RevisionResult<Option<RevisionEvent>> {
    let row = sqlx::query_as::<_, RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE event_id = $1",
    )
    .bind(event_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// List events for one revision, ordered by `occurred_at` ASC.
///
/// `occurred_at` is the natural chronological axis here; the per-tenant
/// `seq` skips around when multiple revisions interleave in a tenant.
pub async fn list_by_revision(
    pool: &PgPool,
    revision_id: Uuid,
) -> RevisionResult<Vec<RevisionEvent>> {
    let rows = sqlx::query_as::<_, RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE revision_id = $1 \
         ORDER BY occurred_at ASC",
    )
    .bind(revision_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Walk a tenant's chain, optionally starting after `since_seq`
/// (exclusive). Returns rows in `seq ASC` order — the order required
/// by chain verification and by the reconciliation sweeper.
///
/// Pass `since_seq = None` to read the whole chain; pass
/// `Some(last_verified)` to resume verification from where the
/// previous run left off.
pub async fn list_chain_for_tenant(
    pool: &PgPool,
    tenant_id: Uuid,
    since_seq: Option<i64>,
) -> RevisionResult<Vec<RevisionEvent>> {
    let rows = sqlx::query_as::<_, RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE tenant_id = $1 AND seq > $2 \
         ORDER BY seq ASC",
    )
    .bind(tenant_id)
    .bind(since_seq.unwrap_or(0))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Fetch the most-recent event for a tenant (`seq` DESC, limit 1).
///
/// Used to pick the next `prev_hash` + `seq` before an insert. The
/// `revision_events_tenant_seq_idx` index makes this a single-row
/// lookup.
pub async fn last_event_for_tenant(
    pool: &PgPool,
    tenant_id: Uuid,
) -> RevisionResult<Option<RevisionEvent>> {
    let row = sqlx::query_as::<_, RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE tenant_id = $1 \
         ORDER BY seq DESC \
         LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    //! Inline tests.
    //!
    //! Most cases require a live Postgres reachable via `DATABASE_URL`
    //! with migration 138 applied. When the env var is unset or the
    //! server is unreachable, each test skips with a log line per
    //! `.claude/rules/tests.md` (surface unavailability rather than
    //! silently pass). Pure-helper tests (chain emission picking
    //! `prev_hash` from a fixture row) live alongside the DB-backed
    //! cases so the file stays self-contained.

    use super::*;
    use crate::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
    use chrono::TimeZone;
    use serde_json::json;
    use sqlx::postgres::PgPoolOptions;
    use sqlx::Row as _;

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
    }

    /// Insert a parent `agent_revisions` row so the FK on
    /// `revision_events.revision_id` is satisfied. Returns the
    /// `revision_id` so callers can hand it to event fixtures.
    async fn seed_revision(pool: &PgPool, tenant_id: Uuid, agent_id: Uuid) -> Uuid {
        let revision_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agent_revisions (\
                revision_id, tenant_id, agent_id, state, manifest_yaml, \
                manifest_hash, printer_version, binding_mode, submitted_by, \
                proposed_via\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(revision_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind("draft")
        .bind("agent: t\n")
        .bind(vec![0u8; 32])
        .bind(1i32)
        .bind("orchestrator")
        .bind(Uuid::new_v4())
        .bind("cli")
        .execute(pool)
        .await
        .expect("seed agent_revisions");
        revision_id
    }

    /// Wipe events + parent revisions for a tenant between cases so
    /// runs are idempotent against a shared dev DB. Per-test random
    /// tenant UUIDs avoid cross-test interference; this is belt + braces.
    ///
    /// `revision_events` carries the append-only trigger so we use
    /// `session_replication_role = replica` inside a single connection
    /// to suppress non-replica triggers for the duration of the
    /// DELETE. This requires only superuser-or-replication on real
    /// deployments, but the local dev/test role typically has it. If
    /// the role doesn't, the DELETE silently leaks rows from prior
    /// cases — acceptable in test code since each case uses a unique
    /// tenant UUID.
    async fn cleanup(pool: &PgPool, tenant_id: Uuid) {
        let mut conn = match pool.acquire().await {
            Ok(c) => c,
            Err(_) => return,
        };
        // Single connection so the session-level replication-role
        // toggle scopes correctly.
        let _ = sqlx::query("SET session_replication_role = 'replica'")
            .execute(&mut *conn)
            .await;
        let _ = sqlx::query("DELETE FROM revision_events WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&mut *conn)
            .await;
        let _ = sqlx::query("SET session_replication_role = 'origin'")
            .execute(&mut *conn)
            .await;
        let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(&mut *conn)
            .await;
    }

    fn fixture_event(
        tenant_id: Uuid,
        revision_id: Uuid,
        seq: i64,
        prev_hash: [u8; 32],
        row_hash: [u8; 32],
    ) -> NewRevisionEvent {
        NewRevisionEvent {
            event_id: Uuid::new_v4(),
            tenant_id,
            revision_id,
            event_type: "RevisionSubmitted".to_string(),
            seq,
            prev_hash,
            row_hash,
            occurred_at: Utc.with_ymd_and_hms(2026, 5, 30, 12, 0, 0).unwrap(),
            actor: None,
            detail: json!({}),
            signature: None,
            signing_key_id: None,
            commit_intent_id: None,
        }
    }

    #[tokio::test]
    async fn chain_emission_first_event_uses_genesis_hash() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        // Sanity: tenant has no prior events.
        let last = last_event_for_tenant(&pool, tenant_id)
            .await
            .expect("last_event ok");
        assert!(last.is_none(), "fresh tenant must have empty chain");

        // First event picks GENESIS_HASH as prev_hash, seq = 1.
        let occurred_at = Utc.with_ymd_and_hms(2026, 5, 30, 12, 0, 0).unwrap();
        let canonical = canonicalize(
            "RevisionSubmitted",
            revision_id,
            1,
            occurred_at,
            None,
            &json!({}),
        );
        let row_hash = compute_row_hash(&GENESIS_HASH, &canonical);
        let mut ev = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, row_hash);
        ev.occurred_at = occurred_at;

        let stored = insert(&pool, &ev).await.expect("first insert ok");
        assert_eq!(stored.seq, 1);
        assert_eq!(stored.prev_hash.as_slice(), &GENESIS_HASH);
        assert_eq!(stored.row_hash.as_slice(), &row_hash);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn chain_emission_subsequent_event_links_to_prev() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        // Seed first event.
        let t1 = Utc.with_ymd_and_hms(2026, 5, 30, 12, 0, 0).unwrap();
        let c1 = canonicalize("RevisionSubmitted", revision_id, 1, t1, None, &json!({}));
        let h1 = compute_row_hash(&GENESIS_HASH, &c1);
        let mut ev1 = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h1);
        ev1.occurred_at = t1;
        insert(&pool, &ev1).await.expect("seed first event");

        // Read last → use as prev for the second event.
        let last = last_event_for_tenant(&pool, tenant_id)
            .await
            .expect("last_event ok")
            .expect("first event present");
        let mut prev_hash = [0u8; 32];
        prev_hash.copy_from_slice(&last.row_hash);
        let next_seq = last.seq + 1;

        let t2 = Utc.with_ymd_and_hms(2026, 5, 30, 12, 1, 0).unwrap();
        let c2 = canonicalize(
            "RevisionApplied",
            revision_id,
            next_seq,
            t2,
            None,
            &json!({}),
        );
        let h2 = compute_row_hash(&prev_hash, &c2);
        let mut ev2 = fixture_event(tenant_id, revision_id, next_seq, prev_hash, h2);
        ev2.event_type = "RevisionApplied".to_string();
        ev2.occurred_at = t2;

        let stored = insert(&pool, &ev2).await.expect("second insert ok");
        assert_eq!(stored.seq, 2);
        assert_eq!(stored.prev_hash, last.row_hash);
        assert_eq!(stored.row_hash.as_slice(), &h2);

        // list_chain_for_tenant returns both, in seq order.
        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("chain ok");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].seq, 1);
        assert_eq!(chain[1].seq, 2);
        assert_eq!(chain[1].prev_hash, chain[0].row_hash);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn db_update_attempt_raises() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        let canonical = canonicalize(
            "RevisionSubmitted",
            revision_id,
            1,
            Utc::now(),
            None,
            &json!({}),
        );
        let h = compute_row_hash(&GENESIS_HASH, &canonical);
        let ev = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h);
        let stored = insert(&pool, &ev).await.expect("insert ok");

        let err = sqlx::query("UPDATE revision_events SET seq = 999 WHERE event_id = $1")
            .bind(stored.event_id)
            .execute(&pool)
            .await
            .expect_err("trigger must reject UPDATE");
        let db_err = err
            .as_database_error()
            .expect("database error variant present");
        assert_eq!(
            db_err.code().as_deref(),
            Some("P0001"),
            "expected SQLSTATE P0001, got {:?}",
            db_err.code()
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn db_delete_attempt_raises() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        let canonical = canonicalize(
            "RevisionSubmitted",
            revision_id,
            1,
            Utc::now(),
            None,
            &json!({}),
        );
        let h = compute_row_hash(&GENESIS_HASH, &canonical);
        let ev = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h);
        let stored = insert(&pool, &ev).await.expect("insert ok");

        let err = sqlx::query("DELETE FROM revision_events WHERE event_id = $1")
            .bind(stored.event_id)
            .execute(&pool)
            .await
            .expect_err("trigger must reject DELETE");
        let db_err = err
            .as_database_error()
            .expect("database error variant present");
        assert_eq!(db_err.code().as_deref(), Some("P0001"));

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn unique_tenant_seq_constraint() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        let h = compute_row_hash(&GENESIS_HASH, b"x");
        let ev1 = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h);
        insert(&pool, &ev1).await.expect("first insert ok");

        // Same (tenant_id, seq) ⇒ unique violation. event_id differs;
        // the collision is purely on the UNIQUE constraint.
        let ev2 = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h);
        let err = insert(&pool, &ev2)
            .await
            .expect_err("duplicate (tenant_id, seq) must fail");
        match err {
            crate::error::RevisionError::Sqlx(e) => {
                let db_err = e
                    .as_database_error()
                    .expect("database error variant present");
                assert_eq!(db_err.code().as_deref(), Some("23505"));
            }
            other => panic!("expected Sqlx unique-violation, got {other:?}"),
        }

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn commit_intent_id_is_optional() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id).await;

        let h = compute_row_hash(&GENESIS_HASH, b"x");
        let ev = fixture_event(tenant_id, revision_id, 1, GENESIS_HASH, h);
        assert!(
            ev.commit_intent_id.is_none(),
            "fixture must default to NULL commit_intent_id"
        );
        let stored = insert(&pool, &ev).await.expect("insert ok");
        assert!(
            stored.commit_intent_id.is_none(),
            "stored row keeps NULL commit_intent_id"
        );

        // Sanity: the column type is nullable at the DB layer too.
        let nullable: bool = sqlx::query(
            "SELECT is_nullable = 'YES' AS nullable \
             FROM information_schema.columns \
             WHERE table_name = 'revision_events' AND column_name = 'commit_intent_id'",
        )
        .fetch_one(&pool)
        .await
        .expect("information_schema ok")
        .get("nullable");
        assert!(nullable, "commit_intent_id must be NULL-able at MVP-1");

        cleanup(&pool, tenant_id).await;
    }
}
