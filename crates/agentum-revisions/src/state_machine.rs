//! Revision state machine — CAS transitions with chain emission.
//!
//! This module is the single entry point for moving a revision
//! between states. Three contracts:
//!
//!   1. **Edge legality.** [`transition`] consults
//!      [`RevisionState::legal_transitions`] before touching the DB.
//!      Illegal edges return [`StateMachineError::IllegalTransition`]
//!      without opening a transaction.
//!   2. **CAS.** The state flip is a single `UPDATE … WHERE state = $from`;
//!      `rows_affected == 0` means another writer raced us (or the
//!      revision vanished) and we return
//!      [`StateMachineError::ParentStateChanged`]. The DAO does the
//!      heavy lifting at `dao::agent_revisions::transition_state`.
//!   3. **Chain emission.** A `revision_events` row is appended in the
//!      same transaction. `prev_hash` + `seq` are resolved from
//!      [`dao::revision_events::last_event_for_tenant`]; the first
//!      event in a fresh tenant chains to [`hash_chain::GENESIS_HASH`].
//!      Row hash uses [`hash_chain::canonicalize`] +
//!      [`hash_chain::compute_row_hash`] to stay byte-deterministic
//!      across operators (see the `BTreeMap` discipline for
//!      canonicalization).
//!
//! Out of scope here:
//!   * Audit emission to `audit_events` (the API handler that calls
//!     into this module is responsible for that).
//!   * Signing the chain row (`signature` + `signing_key_id` stay NULL).
//!   * `commit_intent_id` anchoring.
//!   * Background stuck-state sweeper.
//!
//! The function operates on `&PgPool` so callers can stay handler-shape.
//! Both writes (CAS update + chain insert) land inside a single
//! `pool.begin()` transaction so a chain-insert failure rolls the CAS
//! flip back atomically.

use chrono::Utc;
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::dao::agent_revisions::{self, AgentRevision};
use crate::dao::revision_events::{self, NewRevisionEvent};
use crate::error::RevisionError;
use crate::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
use crate::state::RevisionState;

/// Event type stamped onto every `revision_events` row emitted by the
/// state machine. The chain detail JSON carries the `from`/`to` pair
/// plus any caller-supplied context, so the event type itself is
/// uniform — downstream consumers filter by `event_type = 'StateChanged'`.
pub const STATE_CHANGED_EVENT_TYPE: &str = "StateChanged";

/// Failure modes from [`transition`].
///
/// Distinct from [`RevisionError`] so callers (API handlers, the apply
/// step orchestrator) can map each variant to a specific HTTP status
/// without rummaging through string fields. The transport-layer
/// `Sqlx` variant carries any sqlx error that wasn't classifiable as
/// one of the above.
#[derive(Debug, thiserror::Error)]
pub enum StateMachineError {
    /// `to` is not in `from.legal_transitions()`. No DB write attempted.
    #[error("illegal transition {from} → {to}")]
    IllegalTransition { from: String, to: String },

    /// The CAS `UPDATE … WHERE state = $from` affected 0 rows. The row
    /// either doesn't exist or moved off `from` before we got the
    /// write lock. Concurrent transitions surface here.
    #[error(
        "parent state changed: revision {revision_id} not in state '{from}' \
         (attempted move to '{to}')"
    )]
    ParentStateChanged {
        revision_id: Uuid,
        from: String,
        to: String,
    },

    /// We tried to read the revision before transitioning and found
    /// nothing. Distinct from `ParentStateChanged` so a missing-FK
    /// caller bug stays legible.
    #[error("revision {revision_id} not found")]
    RevisionNotFound { revision_id: Uuid },

    /// A `sqlx::Error` that didn't fall into one of the typed buckets
    /// above (transport, encode/decode, integrity violations other
    /// than the CAS race).
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),
}

impl From<RevisionError> for StateMachineError {
    fn from(err: RevisionError) -> Self {
        match err {
            RevisionError::StateTransitionConflict {
                revision_id,
                from,
                to,
            } => StateMachineError::ParentStateChanged {
                revision_id,
                from,
                to,
            },
            RevisionError::Sqlx(e) => StateMachineError::Sqlx(e),
            // The encryption / live-collision / approval-key variants
            // are not reachable from the state-machine code path; if
            // they do bubble up (e.g. a future DAO change), surface
            // through Sqlx-shaped error with the formatted Display.
            // We avoid panicking.
            other => StateMachineError::Sqlx(sqlx::Error::Protocol(other.to_string())),
        }
    }
}

/// CAS-transition `revision_id` from `from` to `to`, emitting a
/// `StateChanged` event in the same transaction.
///
/// Steps:
///   1. Reject illegal `from → to` edges via the in-process table.
///   2. Open a transaction.
///   3. Run the DAO CAS update.
///   4. Read `last_event_for_tenant(tenant_id)` to resolve `prev_hash`
///      and `seq`. (Within the same tx so a concurrent emitter's row
///      is invisible to us — Postgres default isolation is READ
///      COMMITTED, but the unique `(tenant_id, seq)` constraint on
///      `revision_events` is the source of truth: a parallel writer
///      that picks the same `seq` collides on insert.)
///   5. Canonicalise + hash the event.
///   6. Insert the chain row inside the same tx.
///   7. Commit. Any failure in 3–6 rolls back atomically.
///
/// `detail` is the caller-supplied JSON shipped into `revision_events.detail`
/// alongside the auto-derived `from`/`to` pair. Use `serde_json::json!({})`
/// when there's no extra context.
pub async fn transition(
    pool: &PgPool,
    revision_id: Uuid,
    from: RevisionState,
    to: RevisionState,
    actor: Option<Uuid>,
    detail: JsonValue,
) -> Result<(), StateMachineError> {
    // 1. Edge check — cheap rejection before opening a transaction.
    if !from.can_transition_to(to) {
        return Err(StateMachineError::IllegalTransition {
            from: from.as_db_str().to_string(),
            to: to.as_db_str().to_string(),
        });
    }

    let mut tx = pool.begin().await?;

    // 2. Read the revision to learn `tenant_id` (the chain is per
    //    tenant, so we need it to pick `prev_hash`/`seq`). We accept
    //    the extra round-trip — it gives us a clean RevisionNotFound
    //    failure mode and keeps `transition()`'s signature
    //    AppState-free.
    let row: Option<AgentRevision> = sqlx::query_as::<_, AgentRevision>(
        "SELECT revision_id, parent_revision_id, tenant_id, agent_id, state, \
                manifest_yaml, manifest_hash, printer_version, binding_mode, \
                submitted_by, submitted_at, state_changed_at, state_changed_by, \
                cedar_text, is_live, governing_revision_id, source_system, \
                source_commit_sha, proposed_via \
         FROM agent_revisions \
         WHERE revision_id = $1 \
         FOR UPDATE",
    )
    .bind(revision_id)
    .fetch_optional(&mut *tx)
    .await?;

    let row = match row {
        Some(r) => r,
        None => {
            // No need to commit — read-only tx rolls back on drop.
            return Err(StateMachineError::RevisionNotFound { revision_id });
        }
    };
    let tenant_id = row.tenant_id;

    // 3. CAS the state column. The DAO surfaces `rows_affected == 0`
    //    as `RevisionError::StateTransitionConflict`, which the
    //    `From` impl lifts into `StateMachineError::ParentStateChanged`.
    agent_revisions::transition_state(
        &mut tx,
        revision_id,
        from.as_db_str(),
        to.as_db_str(),
        actor,
    )
    .await?;

    // 4. Resolve `prev_hash` + `seq` for the chain row. We read inside
    //    the open transaction (with the row-level lock from the FOR
    //    UPDATE above) so the per-tenant ordering is consistent;
    //    parallel writers serialise on the `(tenant_id, seq)` UNIQUE
    //    constraint if they pick the same number.
    let last = revision_events_last_event_in_tx(&mut tx, tenant_id).await?;
    let (prev_hash, next_seq) = match last {
        Some(ev) => {
            // The new event's `prev_hash` is the prior event's
            // `row_hash` (the prior `prev_hash` is its OWN parent).
            if ev.row_hash.len() != 32 {
                // DB CHECK guarantees length-32; if it ever lies,
                // surface as a protocol-shaped sqlx error rather than
                // panicking.
                return Err(StateMachineError::Sqlx(sqlx::Error::Protocol(format!(
                    "revision_events.row_hash for tenant {tenant_id} has length {} (expected 32)",
                    ev.row_hash.len()
                ))));
            }
            let mut ph = [0u8; 32];
            ph.copy_from_slice(&ev.row_hash);
            (ph, ev.seq.saturating_add(1))
        }
        None => (GENESIS_HASH, 1i64),
    };

    // 5. Canonicalise the event and compute the row hash. The
    //    `detail` JSON travels into the chain verbatim alongside an
    //    auto-derived `from`/`to` pair so external verifiers can
    //    reproduce the bytes without knowing the caller's schema.
    let occurred_at = Utc::now();
    let chain_detail = build_chain_detail(from, to, &detail);
    let canonical = canonicalize(
        STATE_CHANGED_EVENT_TYPE,
        revision_id,
        next_seq,
        occurred_at,
        actor,
        &chain_detail,
    );
    let row_hash = compute_row_hash(&prev_hash, &canonical);

    // 6. Insert the chain row inside the same tx. Signing +
    //    commit_intent_id stay NULL at MVP-1.
    let ev = NewRevisionEvent {
        event_id: Uuid::new_v4(),
        tenant_id,
        revision_id,
        event_type: STATE_CHANGED_EVENT_TYPE.to_string(),
        seq: next_seq,
        prev_hash,
        row_hash,
        occurred_at,
        actor,
        detail: chain_detail,
        signature: None,
        signing_key_id: None,
        commit_intent_id: None,
    };
    revision_events_insert_in_tx(&mut tx, &ev).await?;

    // 7. Commit. A failure here rolls back the CAS update too —
    //    chain consistency is atomic with the state flip.
    tx.commit().await?;
    Ok(())
}

/// Build the `detail` JSON shipped into the chain row.
///
/// Top-level keys live in a `BTreeMap<&'static str, _>` per the
/// hash-chain BTreeMap discipline: `serde_json::Map` is BTreeMap-backed
/// by default but `cedar-policy-core`'s transitive `preserve_order` flips
/// it to insertion-ordered, which would forge a
/// non-deterministic canonical form. The nested `extra` block is
/// caller-controlled — callers that hash-anchor on its contents must
/// pre-sort their own keys (documented at `hash_chain::canonicalize`).
fn build_chain_detail(from: RevisionState, to: RevisionState, extra: &JsonValue) -> JsonValue {
    let mut map: std::collections::BTreeMap<&'static str, JsonValue> =
        std::collections::BTreeMap::new();
    map.insert("from", JsonValue::String(from.as_db_str().into()));
    map.insert("to", JsonValue::String(to.as_db_str().into()));
    map.insert("extra", extra.clone());

    // Serialise via `to_value` so the result is a `Value::Object` (the
    // shape `revision_events.detail` expects). `serde_json::to_value`
    // of a `BTreeMap<&str, Value>` is infallible — only the writer's
    // IO can fail, and an in-memory `Value` doesn't do IO. Mirrors
    // `hash_chain::canonicalize`'s documented exception.
    serde_json::to_value(&map)
        .expect("BTreeMap<&str, Value> → Value is infallible for in-memory inputs")
}

/// Mirror of `dao::revision_events::last_event_for_tenant` that runs
/// inside the caller's transaction. The DAO's pool-shape helper would
/// open a fresh connection and miss the row-level lock + concurrent
/// chain row visibility we need.
async fn revision_events_last_event_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
) -> Result<Option<revision_events::RevisionEvent>, sqlx::Error> {
    sqlx::query_as::<_, revision_events::RevisionEvent>(
        "SELECT event_id, tenant_id, revision_id, event_type, seq, \
                prev_hash, row_hash, occurred_at, actor, detail, \
                signature, signing_key_id, commit_intent_id \
         FROM revision_events \
         WHERE tenant_id = $1 \
         ORDER BY seq DESC \
         LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
}

/// Mirror of `dao::revision_events::insert` against the caller's
/// transaction (same rationale as `revision_events_last_event_in_tx`).
async fn revision_events_insert_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ev: &NewRevisionEvent,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO revision_events (\
            event_id, tenant_id, revision_id, event_type, seq, \
            prev_hash, row_hash, occurred_at, actor, detail, \
            signature, signing_key_id, commit_intent_id\
         ) VALUES (\
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13\
         )",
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
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    //! Inline integration tests.
    //!
    //! These require a live Postgres reachable via `DATABASE_URL` with
    //! migrations 137 + 138 applied. When unset, each test logs and
    //! returns cleanly — no silent skip.
    //!
    //! Pure-Rust unit coverage of the legality table lives in
    //! `state.rs`; the cases here exercise the DB round-trip.
    //!
    //! Test ergonomics:
    //!   * Every case uses fresh random `tenant_id` + `agent_id` UUIDs
    //!     so cases don't see each other's rows.
    //!   * The append-only trigger on `revision_events` means cleanup
    //!     uses `session_replication_role = 'replica'` to drop rows.
    //!     Roles without replication permission silently leak rows —
    //!     acceptable since each case scopes its tenant.
    //!   * `seed_revision` mirrors the DAO's fixture so columns match
    //!     migration 137 verbatim.

    use super::*;
    use crate::dao::revision_events::list_chain_for_tenant;
    use serde_json::json;
    use sqlx::postgres::PgPoolOptions;

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
    }

    async fn seed_revision(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_id: Uuid,
        state: RevisionState,
    ) -> Uuid {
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
        .bind(state.as_db_str())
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

    async fn cleanup(pool: &PgPool, tenant_id: Uuid) {
        let mut conn = match pool.acquire().await {
            Ok(c) => c,
            Err(_) => return,
        };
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

    async fn current_state(pool: &PgPool, revision_id: Uuid) -> Option<RevisionState> {
        let s: Option<(String,)> =
            sqlx::query_as("SELECT state FROM agent_revisions WHERE revision_id = $1")
                .bind(revision_id)
                .fetch_optional(pool)
                .await
                .expect("fetch state");
        s.and_then(|(raw,)| RevisionState::from_db_str(&raw))
    }

    /// Illegal-edge rejection is in-process — verifiable without the DB.
    #[test]
    fn illegal_transition_rejected_in_process() {
        // We can call `RevisionState::can_transition_to` directly; the
        // public `transition` function wraps it. Pin the contract here
        // so a regression in either layer surfaces immediately.
        assert!(!RevisionState::Draft.can_transition_to(RevisionState::Live));
        assert!(!RevisionState::Live.can_transition_to(RevisionState::Draft));
        assert!(!RevisionState::Invalid.can_transition_to(RevisionState::Validating));
    }

    #[tokio::test]
    async fn legal_transition_succeeds_and_emits_chain_event() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        transition(
            &pool,
            revision_id,
            RevisionState::Draft,
            RevisionState::Validating,
            None,
            json!({}),
        )
        .await
        .expect("draft → validating");

        // State flipped.
        assert_eq!(
            current_state(&pool, revision_id).await,
            Some(RevisionState::Validating),
        );

        // One chain event landed at seq=1 with GENESIS_HASH as prev.
        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("list chain ok");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].seq, 1);
        assert_eq!(chain[0].event_type, STATE_CHANGED_EVENT_TYPE);
        assert_eq!(chain[0].prev_hash.as_slice(), &GENESIS_HASH);
        assert_eq!(chain[0].revision_id, revision_id);

        // Detail carries from/to.
        assert_eq!(chain[0].detail["from"], json!("draft"));
        assert_eq!(chain[0].detail["to"], json!("validating"));

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn illegal_transition_returns_illegal_transition_error() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        // draft → live is not a legal edge.
        let err = transition(
            &pool,
            revision_id,
            RevisionState::Draft,
            RevisionState::Live,
            None,
            json!({}),
        )
        .await
        .expect_err("must reject illegal edge");
        match err {
            StateMachineError::IllegalTransition { from, to } => {
                assert_eq!(from, "draft");
                assert_eq!(to, "live");
            }
            other => panic!("expected IllegalTransition, got {other:?}"),
        }

        // No chain event emitted.
        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("list chain ok");
        assert!(chain.is_empty(), "no event should land on illegal edge");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn parent_state_changed_when_from_is_stale() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        // Row is currently `draft`. CAS asking for `approved → applied`
        // is legal as an edge, but the actual `from` doesn't match —
        // expect `ParentStateChanged`.
        let err = transition(
            &pool,
            revision_id,
            RevisionState::Approved,
            RevisionState::Applied,
            None,
            json!({}),
        )
        .await
        .expect_err("must surface stale-from-state");
        match err {
            StateMachineError::ParentStateChanged {
                revision_id: r,
                from,
                to,
            } => {
                assert_eq!(r, revision_id);
                assert_eq!(from, "approved");
                assert_eq!(to, "applied");
            }
            other => panic!("expected ParentStateChanged, got {other:?}"),
        }

        // State unchanged + no chain event.
        assert_eq!(
            current_state(&pool, revision_id).await,
            Some(RevisionState::Draft),
        );
        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("list chain ok");
        assert!(chain.is_empty());

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn revision_not_found_for_missing_id() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let missing = Uuid::new_v4();
        let err = transition(
            &pool,
            missing,
            RevisionState::Draft,
            RevisionState::Validating,
            None,
            json!({}),
        )
        .await
        .expect_err("must surface RevisionNotFound");
        match err {
            StateMachineError::RevisionNotFound { revision_id } => {
                assert_eq!(revision_id, missing);
            }
            other => panic!("expected RevisionNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn terminal_state_rejects_all_outgoing_edges() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Invalid).await;

        // Every other state is illegal as a `to` from a terminal.
        for to in RevisionState::ALL {
            if to == RevisionState::Invalid {
                continue;
            }
            let err = transition(
                &pool,
                revision_id,
                RevisionState::Invalid,
                to,
                None,
                json!({}),
            )
            .await
            .expect_err("terminal must reject");
            assert!(
                matches!(err, StateMachineError::IllegalTransition { .. }),
                "expected IllegalTransition, got {err:?}",
            );
        }

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn chain_seq_advances_monotonically_across_transitions() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        // Walk a full legal chain: draft → validating → simulating →
        // approved → applied → live (then we stop; further edges from
        // `live` are tested by the terminal-rejection case).
        for (from, to) in [
            (RevisionState::Draft, RevisionState::Validating),
            (RevisionState::Validating, RevisionState::Simulating),
            (RevisionState::Simulating, RevisionState::Approved),
            (RevisionState::Approved, RevisionState::Applied),
            (RevisionState::Applied, RevisionState::Live),
        ] {
            transition(&pool, revision_id, from, to, None, json!({}))
                .await
                .unwrap_or_else(|e| panic!("{from:?} → {to:?} failed: {e:?}"));
        }

        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("list chain ok");
        assert_eq!(chain.len(), 5);
        for (i, ev) in chain.iter().enumerate() {
            assert_eq!(ev.seq, (i as i64) + 1, "seq advances monotonically");
        }
        // First event chains to GENESIS_HASH; every subsequent event's
        // prev_hash equals the prior event's row_hash.
        assert_eq!(chain[0].prev_hash.as_slice(), &GENESIS_HASH);
        for win in chain.windows(2) {
            assert_eq!(
                win[1].prev_hash, win[0].row_hash,
                "chain link broken between seq {} and {}",
                win[0].seq, win[1].seq,
            );
        }

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn first_transition_on_fresh_tenant_uses_genesis_hash() {
        // Equivalent to the chain-event coverage in
        // `legal_transition_succeeds_and_emits_chain_event`, but
        // separately named so a grep on `genesis` for the spec
        // acceptance criterion lands here.
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        transition(
            &pool,
            revision_id,
            RevisionState::Draft,
            RevisionState::Validating,
            None,
            json!({}),
        )
        .await
        .expect("first transition ok");

        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("chain ok");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].prev_hash.as_slice(), &GENESIS_HASH);
        assert_eq!(chain[0].seq, 1);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn concurrent_cas_race_only_one_winner() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let revision_id = seed_revision(&pool, tenant_id, agent_id, RevisionState::Draft).await;

        // Two transitions racing on the same `from = draft` row. The
        // FOR UPDATE row lock + CAS combo guarantees exactly one wins.
        let pool_a = pool.clone();
        let pool_b = pool.clone();
        let h1 = tokio::spawn(async move {
            transition(
                &pool_a,
                revision_id,
                RevisionState::Draft,
                RevisionState::Validating,
                None,
                json!({"runner": "a"}),
            )
            .await
        });
        let h2 = tokio::spawn(async move {
            transition(
                &pool_b,
                revision_id,
                RevisionState::Draft,
                RevisionState::Validating,
                None,
                json!({"runner": "b"}),
            )
            .await
        });
        let r1 = h1.await.expect("join a");
        let r2 = h2.await.expect("join b");

        let outcomes = [r1, r2];
        let oks = outcomes.iter().filter(|r| r.is_ok()).count();
        let errs = outcomes
            .iter()
            .filter(|r| matches!(r, Err(StateMachineError::ParentStateChanged { .. })))
            .count();
        assert_eq!(oks, 1, "exactly one transition must win");
        assert_eq!(
            errs, 1,
            "the loser must surface ParentStateChanged, got outcomes: {outcomes:?}",
        );

        // Row settled at validating; exactly one chain event landed.
        assert_eq!(
            current_state(&pool, revision_id).await,
            Some(RevisionState::Validating),
        );
        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("chain ok");
        assert_eq!(chain.len(), 1);

        cleanup(&pool, tenant_id).await;
    }
}
