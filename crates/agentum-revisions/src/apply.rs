//! Apply step orchestrator.
//!
//! Bridges the lifecycle state machine and the per-tenant Cedar
//! policy store: takes an `approved` revision, compiles its manifest into
//! Cedar text, persists the result on the `cedar_policies` row, broadcasts
//! a schema-change signal to PDPs, and atomically flips the new revision
//! to `is_live = TRUE` (clearing the previously-live one).
//!
//! Steps:
//!
//! 1. Load the revision; verify state is `approved`.
//! 2. Re-evaluate the approval quorum. The set of recorded decisions can
//!    change between the approve and apply (e.g. a key revocation
//!    invalidates a decision), so we refuse to apply if quorum is no
//!    longer `Met`.
//! 3. Compile manifest → Cedar text via [`agentum_manifest::emit_cedar`]
//!    BEFORE we move the state machine. If compilation fails, the
//!    revision stays in `approved` and the operator investigates.
//! 4. Transition `approved → applied` via [`crate::state_machine::transition`].
//! 5. Open a fresh transaction, take a Postgres per-agent advisory lock,
//!    persist `cedar_text` + `manifest_hash` onto `agent_revisions`, and
//!    upsert the Cedar policy via the caller-supplied [`ApplyHooks`]
//!    (which writes `cedar_policies` and fires `pg_notify`).
//! 6. Transition `applied → rolling_out`.
//! 7. Broadcast `SchemaChanged` (and `Policy`) via
//!    [`ApplyHooks::broadcast_schema_change`].
//! 8. Quorum acks are deferred to M14 (GR-23). There is no
//!    `pdp_revision_acks` table and therefore no signal to await — the
//!    previous unconditional 30-second sleep blocked the API handler and
//!    proved nothing. The live-flip proceeds immediately;
//!    `quorum_status` is `Applied` (F-22: applied + refetch tick published,
//!    no confirmed PDP ack yet — a success status, not `TimeoutPartial`).
//! 9. In a single transaction: clear `is_live` on the previous live
//!    revision (if any), set `is_live = TRUE` on the new revision, and
//!    transition `rolling_out → live`. The advisory lock from step 5 is
//!    re-acquired so the flip is exclusive per `(tenant_id, agent_id)`.
//!
//! ## Constraints and seams
//!
//! - **Advisory lock key**: `pg_advisory_xact_lock(hashtextextended(...))`
//!   over the `(tenant_id, agent_id)` pair. Per-agent, not per-tenant, so
//!   applies to different agents within the same tenant parallelize.
//! - **`is_live` swap is atomic**: the previous live row's `is_live` is
//!   set to FALSE and the new row's set to TRUE in a single transaction
//!   that re-takes the advisory lock. The partial unique index
//!   (`agent_revisions_live_unique`) enforces ≤ 1 live revision
//!   per `(tenant_id, agent_id)`. The order matters: clear the old row
//!   first, then set the new one, so the unique index never sees two
//!   live rows at the same instant.
//! - **`governing_revision_id` stamping (deferred)**: every audit emit
//!   for this agent after the live-flip must stamp `governing_revision_id
//!   = revision_id`. The full integration with the
//!   ClickHouse-side stamping path (the audit emitter caches the live
//!   revision per agent) is a small follow-up; the seam at MVP-1 is the
//!   `is_live` flag itself — emitter code can `SELECT revision_id FROM
//!   agent_revisions WHERE tenant_id=$1 AND agent_id=$2 AND is_live`
//!   under the same primary store this module writes.
//! - **Multi-replica safety**: the per-agent advisory lock makes a
//!   second concurrent apply for the same agent serialize behind the
//!   first. There is no quorum-ack wait (GR-23): a real ack table
//!   requires multi-replica-safe scheduling that is not shipped (M14).
//! - **Post-commit backfill (GR-23)**: the S3-22 per-scope effective-set
//!   backfill runs in its OWN advisory-locked transaction AFTER the
//!   step-5 tree-write tx commits, so the step-5 lock hold no longer
//!   scales with active-scope count. Trade-off: a small window between
//!   the two commits where a TTL-driven PDP refetch can observe the new
//!   capability tree with stale effective sets (SSE invalidation still
//!   fires only after the backfill commits; S3-09 safe-deny bounds it).
//!
//! Out of scope (deferred to follow-up tickets):
//!   * The `pdp_revision_acks` table + true quorum-ack wait (M14).
//!   * `governing_revision_id` audit-emit stamping (the column exists;
//!     the lookup-and-stamp wiring is its own ticket).
//!   * Emergency rollback.
//!   * Bootstrap migration of legacy policies.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use agentum_manifest::{
    emit_cedar, emit_cedar_policies, parse, types::ApprovalBlock, AgentManifest, PrinterVersion,
};

use crate::approval::{evaluate_approval, ApprovalError, ApprovalQuorumStatus};
use crate::dao::agent_revisions::{self, AgentRevision};
use crate::state::RevisionState;
use crate::state_machine::{self, StateMachineError};

/// Outcome of a successful apply step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedRevision {
    pub revision_id: Uuid,
    /// SHA-256 of the compiled Cedar text (32 bytes).
    pub cedar_hash: [u8; 32],
    pub applied_at: DateTime<Utc>,
    pub quorum_status: AppliedQuorumStatus,
}

/// Quorum outcome at the live-flip boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedQuorumStatus {
    /// PDP quorum acked within the wait window (MVP-1: never produced;
    /// reserved for the future ack-table path).
    AckedWithinTimeout,
    /// F-22: the revision was applied and the live-flip + SSE invalidation
    /// broadcast succeeded, but PDP acks are not yet awaited (M14 deferred —
    /// there is no `pdp_revision_acks` table to confirm against). This is the
    /// success status for an immediate apply: the change IS live and the
    /// refetch tick was published; it simply has no confirmed-ack signal. NOT
    /// a failure — distinct from [`AppliedQuorumStatus::TimeoutPartial`].
    Applied,
    /// A real PDP-ack wait window elapsed with only SOME PDPs acking (a
    /// genuine partial timeout). Reserved for the M14 ack-table path; not
    /// produced by the immediate live-flip today.
    TimeoutPartial,
}

/// Failure modes of the apply step. Distinct from [`StateMachineError`]
/// so the API handler maps each variant to a specific HTTP status:
///
/// * `WrongState`, `QuorumNoLongerMet`, `MidAirCollision` → 409
/// * `RevisionNotFound` → 404
/// * `CompilationFailed`, `ManifestParseFailed` → 422
/// * `Sqlx`, `Hook`, `Approval`, `StateMachine` (transport/internal) → 500
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// Revision UUID resolves to no row.
    #[error("revision {0} not found")]
    RevisionNotFound(Uuid),

    /// Revision is in a state other than `approved`. Apply can only
    /// start from `approved`.
    #[error("revision {revision_id} is in state '{state}', expected 'approved'")]
    WrongState {
        revision_id: Uuid,
        state: &'static str,
    },

    /// Re-evaluation of the approval quorum returned anything other than
    /// `Met` — e.g. a recorded decision's signing key was revoked, or
    /// the manifest's approval block changed shape between approve and
    /// apply. The caller must reset the revision (push a new one or
    /// solicit new approvals) before retrying.
    #[error(
        "quorum no longer met for revision {revision_id}: {missing_roles:?} \
         (decisions counted: {decisions_counted})"
    )]
    QuorumNoLongerMet {
        revision_id: Uuid,
        missing_roles: Vec<String>,
        decisions_counted: usize,
    },

    /// Cedar compilation of the manifest failed. State stays at
    /// `applied`; operator investigates and re-pushes a fixed manifest.
    #[error("manifest → Cedar compilation failed for revision {revision_id}: {reason}")]
    CompilationFailed { revision_id: Uuid, reason: String },

    /// Stored manifest YAML did not parse. Indicates upstream validation
    /// drift — `lupid revision push` is supposed to reject non-parsing
    /// manifests at submit time.
    #[error("manifest YAML failed to parse for revision {revision_id}: {reason}")]
    ManifestParseFailed { revision_id: Uuid, reason: String },

    /// Another live row already exists for the same `(tenant_id,
    /// agent_id)` at flip time. Should not happen given the advisory
    /// lock, but the partial unique index catches a missed lock as a
    /// last-resort guard.
    #[error(
        "mid-air collision: another live revision exists for tenant {tenant_id}, agent {agent_id}"
    )]
    MidAirCollision { tenant_id: Uuid, agent_id: Uuid },

    /// State-machine failure surfaced verbatim. Includes the typed
    /// `IllegalTransition` / `ParentStateChanged` / `RevisionNotFound`
    /// from [`StateMachineError`].
    #[error("state machine: {0}")]
    StateMachine(#[from] StateMachineError),

    /// Approval-evaluator failure (other than `QuorumNoLongerMet`,
    /// which we re-shape into our own variant).
    #[error("approval evaluator: {0}")]
    Approval(#[from] ApprovalError),

    /// Caller-supplied hook (policy-store write or SSE broadcast) failed.
    #[error("apply hook ({stage}): {reason}")]
    Hook { stage: &'static str, reason: String },

    /// Transport-layer sqlx error that didn't match a typed bucket.
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),
}

/// FIX-4 (P5-2): supersede the prior live revision(s) THROUGH the append-only
/// hash-chain before the caller swaps `is_live` to `new_revision_id`.
///
/// The historic live-swap only cleared `is_live = FALSE` on the prior row and
/// never transitioned it `live -> superseded`, so the supersede left NO chain
/// event AND stranded the demoted row at `state = 'live', is_live = f` (the
/// ~14 stranded rows the campaign found). Routing the demotion through
/// [`state_machine::transition`] emits the `live -> superseded` chain edge and
/// moves the `state` column, keeping the per-tenant chain complete.
///
/// Only rows currently in `live` state get the chained transition (`live` is
/// the only state with a legal `-> superseded` edge); an anomalous is_live row
/// in another state is left for the caller's `is_live = FALSE` clear and logged,
/// rather than failing the promotion with an IllegalTransition.
///
/// NOTE(CAMP-FIX): the ~14 pre-existing stranded rows are NOT repaired here —
/// that is a one-off data backfill, not a code change.
async fn supersede_prior_live(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    new_revision_id: Uuid,
    actor: Uuid,
) -> Result<(), ApplyError> {
    let prior_live: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT revision_id, state FROM agent_revisions \
          WHERE tenant_id = $1 AND agent_id = $2 \
            AND is_live = TRUE AND revision_id <> $3",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(new_revision_id)
    .fetch_all(pool)
    .await?;

    for (prior_id, prior_state) in &prior_live {
        if prior_state == RevisionState::Live.as_db_str() {
            state_machine::transition(
                pool,
                *prior_id,
                RevisionState::Live,
                RevisionState::Superseded,
                Some(actor),
                json!({"via": "apply_live_swap", "superseded_by": new_revision_id}),
            )
            .await?;
        } else {
            tracing::warn!(
                revision_id = %prior_id,
                state = %prior_state,
                "apply live-swap: prior live row is not in `live` state; \
                 clearing is_live without a chained supersede transition"
            );
        }
    }
    Ok(())
}

/// Derive the union of `declared_tools` from a parsed manifest.
///
/// Mirrors the canonical printer iteration at
/// `agentum-manifest/src/printer/v1.rs:218-227`: the union of
/// `spec.capabilities[*].tools` and `spec.declared_tools[*].name`.
/// Sorted + deduped via `BTreeSet` so the writeback set is deterministic
/// and matches the canonicalised Cedar text.
///
/// **An empty manifest yields an empty `Vec`** — per the
/// `agentum-authz::check_declared_tools` contract (file
/// `crates/agentum-authz/src/declared_tools.rs:44`, "Empty iterator = no
/// fence."), an empty list means *unconstrained*, not *deny-all*. We
/// surface that here as `vec![]`; callers must not substitute a
/// sentinel.
pub(crate) fn derive_declared_tools_union(manifest: &AgentManifest) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    for cap in &manifest.spec.capabilities {
        for tool in &cap.tools {
            set.insert(tool.clone());
        }
    }
    for dt in &manifest.spec.declared_tools {
        set.insert(dt.name.clone());
    }
    set.into_iter().collect()
}

/// Caller-supplied seams: policy-store write and SSE broadcast.
///
/// The apply step writes Cedar source into `cedar_policies` and fires
/// an `urgent` SSE event to PDPs. Both of those are owned by
/// `agentum-authz` / `agentum-api`. Rather than pulling those crates
/// into `agentum-revisions` (which would create a dependency cycle),
/// the caller (the API route handler) implements this trait against
/// `Arc<dyn PolicyStore>` + `Arc<PolicyStore>` (the SSE one in
/// `routes::policy_distribution`).
///
/// Implementations must be `Send + Sync` so the apply step can be
/// invoked from an Axum handler.
#[async_trait::async_trait]
pub trait ApplyHooks: Send + Sync {
    /// Persist Cedar source for `(tenant_id, agent_id)`. The
    /// implementation upserts the row in `cedar_policies`; the DB
    /// trigger fires `pg_notify('agentum_policy_reload', tenant_id)`
    /// so every replica's `PolicyEngine` reloads.
    ///
    /// `source_version` should be the revision UUID as a string so
    /// operators can correlate `cedar_policies.source_version` with
    /// `agent_revisions.revision_id` after the fact.
    async fn put_cedar_policy(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        cedar_source: &str,
        source_version: String,
    ) -> Result<(), String>;

    /// Broadcast a schema-change signal to subscribed PDPs. The
    /// implementation typically fires both `UrgentEvent::Policy` and
    /// `UrgentEvent::SchemaChanged`. Returning
    /// `Ok(0)` (no subscribers) is not an error.
    async fn broadcast_schema_change(
        &self,
        tenant_id: Uuid,
        revision_id: Uuid,
        cedar_hash: &[u8; 32],
    ) -> Result<(), String>;

    /// Invalidate any in-process caches keyed on the agent row whose
    /// `declared_tools` column was just rewritten as part of the
    /// declared_tools-writeback step (W04). The PDP's
    /// `EnforcementBundle` reads `agent.declared_tools` off the
    /// `AgentRegistry` (which is moka-cached); without this hook the
    /// next `/policies/{agent}?bundle=true` would serve the prior
    /// revision's tool set until the cache TTL elapsed and the fence
    /// would silently allow tools the new revision removed.
    ///
    /// Default impl returns `Ok(())` so legacy tests and the
    /// [`NoopBroadcastHooks`] adapter still compile; production
    /// callers MUST override. Returning an error here is non-fatal —
    /// the SSE schema-change broadcast already kicks subscribers to
    /// refetch — so the apply step logs and continues.
    async fn invalidate_agent_cache(
        &self,
        _tenant_id: Uuid,
        _agent_id: Uuid,
    ) -> Result<(), String> {
        Ok(())
    }

    /// POLR-4b: re-execute a `lupid_internal:` console-edit mutation from
    /// the persisted envelope at APPLY time.
    ///
    /// On the fast path the proposing handler's `ApplyStep` mutated the target
    /// table inline. On the queued path that closure is long gone by the time
    /// an approver signs off — the only durable record is the
    /// `(diff_class, diff_payload)` envelope ([`LupidInternalEnvelope`]).
    /// `apply_lupid_internal_revision` calls this hook BEFORE the `is_live`
    /// swap so the mutation actually lands instead of the apply silently
    /// swapping `is_live` over an un-applied change.
    ///
    /// Implementations dispatch on `envelope.diff_class` to the same per-class
    /// mutation the fast-path `ApplyStep` runs, re-derived from
    /// `envelope.diff_payload`. The implementation MUST be idempotent: applying
    /// an already-live revision (e.g. a retry) must be a no-op, not a
    /// double-mutation.
    ///
    /// POLR-5: the `IdentitySchema` class is now replayable too. Its raw
    /// schema `definition` is deliberately omitted from the envelope for
    /// security (dimension `source` paths / ClickHouse codecs leak on the
    /// Revisions diff page), so the definition is persisted as an UNAPPLIED
    /// draft `agent_schemas` row at propose time, stamped with
    /// `manifest_revision_id = revision_id`. The implementation reads the
    /// draft back by `revision_id` (supplied here) and installs it via the
    /// shared schema-install path. `revision_id` is threaded through so the
    /// replay can locate that draft row.
    ///
    /// Default impl returns `Ok(())` (no replay) so legacy test hooks +
    /// [`NoopBroadcastHooks`] still compile and the pre-POLR-4b behaviour
    /// (state walk only) is preserved for callers that have not opted in.
    /// Production callers (`AppStateApplyHooks`) override.
    async fn replay_console_edit(
        &self,
        _tenant_id: Uuid,
        _agent_id: Uuid,
        _revision_id: Uuid,
        _envelope: &crate::orchestrator::LupidInternalEnvelope,
    ) -> Result<(), String> {
        Ok(())
    }

    /// POLR-5 PART A: install the manifest's identity schema as part of the
    /// `apply_revision` sequence, so an approved-and-applied manifest's
    /// `spec.identity_schema` is actually live (identity dimensions present
    /// in the Cedar context) WITHOUT a separate `POST /schema/install`.
    ///
    /// The install touches `AppState` (the per-agent schema DAO, the
    /// ClickHouse audit store, the schema SSE channel) that `agentum-revisions`
    /// cannot reach directly, so it is a hook implemented by
    /// `AppStateApplyHooks`. The schema is passed as its raw JSON `definition`
    /// (the manifest sub-block) — the implementation re-parses it via
    /// `AgentSchema::parse_value` and routes it through the SAME shared
    /// install path the standalone endpoint and the console-edit replay use.
    /// `revision_id` is stamped as the installed row's `manifest_revision_id`
    /// so the OPEN-17 forensic join resolves.
    ///
    /// Idempotent: re-applying a revision (or installing a definition already
    /// live) is a no-op — the install path dedupes on the canonical
    /// `definition_hash`. A `None` definition (manifest declares no identity
    /// schema) is a no-op: implementations return `Ok(())` without touching
    /// the schema tables.
    ///
    /// Default impl returns `Ok(())` (no install) so legacy test hooks +
    /// [`NoopBroadcastHooks`] still compile; production callers
    /// (`AppStateApplyHooks`) override. A failure surfaces as
    /// [`ApplyError::Hook`] — the apply is aborted before the live-flip so a
    /// half-installed schema never goes live.
    async fn install_identity_schema(
        &self,
        _tenant_id: Uuid,
        _agent_id: Uuid,
        _revision_id: Uuid,
        _definition: &serde_json::Value,
    ) -> Result<(), String> {
        Ok(())
    }

    /// S3-22: publish an `UrgentEvent::CapabilityEffectiveSetChanged` per
    /// scope after `apply_revision` backfills the per-scope effective
    /// capability sets against the freshly-applied capability tree.
    ///
    /// Called once, AFTER the step-5 advisory-lock transaction commits,
    /// with one entry per active scope (every distinct
    /// `(scope_dimension, scope_value)` that has at least one
    /// `customer_capability_state` row for `(tenant_id, project_id)`).
    /// The implementation routes each entry through `PolicyStore::publish_urgent`;
    /// it is the cross-replica invalidation signal that drops the L1/L2
    /// cache entries the S3-17 PDP consumer holds.
    ///
    /// Default impl is a no-op so legacy tests + the [`NoopBroadcastHooks`]
    /// adapter still compile; production callers (`AppStateApplyHooks`)
    /// override. Fire-and-forget — returning is unconditional because the
    /// broadcast `Sender::send` "no subscribers" outcome is not a publish
    /// failure (mirrors the toggle-handler publish path at
    /// `crates/agentum-api/src/routes/capabilities.rs:688`).
    fn publish_capability_changes(&self, _scopes: Vec<CapabilityScopeChange>) {}

    /// R23 §6.3: the last policy-schema check before the revision's Cedar
    /// is written. Tool descriptors and the identity schema may have
    /// changed since the revision was proposed, so the apply step
    /// re-validates the exact text it is about to write
    /// (`cedar_source`, the policies-only text) against the agent's
    /// overlay — with the manifest's own identity schema
    /// (`identity_schema`, its raw definition) when it declares one,
    /// since that schema goes live in the same apply.
    ///
    /// `Err(reason)` refuses the apply BEFORE any state transition: the
    /// revision stays `approved` and nothing is written. Implementations
    /// prefix `reason` with `schema_incompatible_with_policy:` so the API
    /// answers 422 with the diagnostics. Only the tenant's `enforce` mode
    /// refuses; `warn` / `off` return `Ok`.
    ///
    /// Default impl returns `Ok(())` so legacy test hooks and
    /// [`NoopBroadcastHooks`] still compile.
    async fn check_policy_schema(
        &self,
        _tenant_id: Uuid,
        _agent_id: Uuid,
        _cedar_source: &str,
        _identity_schema: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// One scope's post-backfill effective-set fingerprint, surfaced to the
/// caller-supplied [`ApplyHooks::publish_capability_changes`] so the API
/// adapter can fan one `UrgentEvent::CapabilityEffectiveSetChanged` per
/// entry onto the SSE plane.
///
/// `capability_set_hash` is the **hex-encoded** SHA-256 from
/// [`agentum_capabilities::cache::compute_set_hash`] — same wire format as
/// the toggle-handler publish path so consumers compare bytes identically
/// across the two emission paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityScopeChange {
    /// The `scope_value` whose materialized effective set was rewritten.
    /// `scope_dimension` is deliberately not carried — today's
    /// `UrgentEvent::CapabilityEffectiveSetChanged` only carries
    /// `scope_value` + hash; per-dimension precision is a v1.1
    /// follow-up (consumers overshoot invalidation, which is cheap).
    pub scope_value: String,
    /// Hex-encoded SHA-256 of the sorted effective-ON capability ids
    /// joined by `\n`. Produced by
    /// [`agentum_capabilities::cache::compute_set_hash`] + `hex::encode`.
    pub capability_set_hash: String,
}

/// No-op hook implementation for tests + first-replica deployments
/// that have no PDP subscribers wired up.
///
/// `put_cedar_policy` is intentionally not no-op-able — the apply
/// step would silently fail to install the policy. Tests that need
/// to skip the policy write use [`MemoryApplyHooks`] instead.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBroadcastHooks;

/// Apply an approved revision. See module-level docs for the full
/// 9-step sequence.
///
/// There is no quorum-ack wait (GR-23): step 8 is a no-op that records
/// `TimeoutPartial` and the live-flip proceeds immediately.
///
/// `project_id` anchors the manifest's capability declarations into the
/// Spec-3 `capabilities` + `capability_closure` tables (S3-19). The
/// `AgentRevision` row itself does NOT carry `project_id` (the
/// migration-137 schema is per-`(tenant_id, agent_id)`); the caller —
/// the orchestrator at `routes/revisions.rs::apply_revision` — already
/// holds the project_id via the AgentResolver lookup (WS-13's 1:1
/// project↔agent invariant means there's exactly one) and threads it
/// through here so the capability writes are atomic with the rest of
/// the apply unit and never require a separate SELECT against
/// `projects` (which would need a TEXT cast since `projects.tenant_id`
/// is TEXT, not UUID).
pub async fn apply_revision(
    pool: &PgPool,
    hooks: &dyn ApplyHooks,
    revision_id: Uuid,
    initiated_by: Uuid,
    project_id: Uuid,
) -> Result<AppliedRevision, ApplyError> {
    // ── 1. Load + state check ───────────────────────────────────────
    let revision = agent_revisions::get_by_id(pool, revision_id)
        .await
        .map_err(|e| match e {
            crate::error::RevisionError::Sqlx(e) => ApplyError::Sqlx(e),
            other => ApplyError::Hook {
                stage: "load_revision",
                reason: other.to_string(),
            },
        })?
        .ok_or(ApplyError::RevisionNotFound(revision_id))?;

    let current_state =
        RevisionState::from_db_str(&revision.state).ok_or_else(|| ApplyError::Hook {
            stage: "load_revision",
            reason: format!("unknown state '{}'", revision.state),
        })?;
    if current_state != RevisionState::Approved {
        return Err(ApplyError::WrongState {
            revision_id,
            state: current_state.as_db_str(),
        });
    }

    let tenant_id = revision.tenant_id;
    let agent_id = revision.agent_id;

    // ── 2. Parse manifest + re-check quorum ─────────────────────────
    //
    // A `lupid_internal:` envelope (console-edit / declarative-apply
    // delta) is NOT a canonical `AgentManifest` — `parse` rejects it. It
    // carries no approval block, so its quorum is vacuously met and the
    // approve-time gate already enforced whatever policy applied. Detect
    // the envelope BEFORE `parse` and short-circuit the manifest-derived
    // steps below (which only make sense for full manifests). Without
    // this guard apply fails identically to the approve path (WD5);
    // mirrors `maybe_advance_after_approval` / `compute_quorum_snapshot`
    // in `agentum-api`.
    if revision
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:")
    {
        return apply_lupid_internal_revision(pool, hooks, revision_id, initiated_by, &revision)
            .await;
    }

    let manifest: AgentManifest =
        parse(&revision.manifest_yaml).map_err(|e| ApplyError::ManifestParseFailed {
            revision_id,
            reason: e.to_string(),
        })?;

    // The manifest's approval block is optional. When absent, treat
    // quorum as trivially met — the original approval gate at the
    // `awaiting_approval → approved` transition has already enforced
    // whatever policy the operator chose.
    if let Some(approval) = manifest.spec.approval.as_ref() {
        let status = evaluate_approval(pool, revision_id, approval).await?;
        match status {
            ApprovalQuorumStatus::Met { .. } => {}
            ApprovalQuorumStatus::Pending {
                missing_roles,
                decisions_counted,
            } => {
                return Err(ApplyError::QuorumNoLongerMet {
                    revision_id,
                    missing_roles,
                    decisions_counted,
                });
            }
            ApprovalQuorumStatus::Vetoed { rule_id, .. } => {
                return Err(ApplyError::QuorumNoLongerMet {
                    revision_id,
                    missing_roles: vec![format!("vetoed_by_rule:{rule_id}")],
                    decisions_counted: 0,
                });
            }
        }
    }
    // Approval-less manifests skip the re-check entirely. We still
    // require the prior state to be `approved`, which the step-1
    // guard enforced.
    let _approval_unused: Option<&ApprovalBlock> = manifest.spec.approval.as_ref();

    // ── 3. Compile manifest → Cedar text ───────────────────────────
    //
    // Two distinct emissions (R72):
    //  * `cedar_text` — the COMBINED canonical doc (`# printer_version`
    //    header + `entity ... {}` schema + policies). This is the
    //    `manifest_hash` input (the hash chain) and the human-readable
    //    `/schema` preview. Its byte shape MUST stay stable — do not change
    //    what feeds it.
    //  * `cedar_policies_text` — the POLICIES-ONLY text (`@advice` +
    //    `permit/forbid ... when {...};`, no `#` header, no `entity` schema).
    //    The combined doc does NOT parse via `PolicySet::from_str` (`#` is not
    //    a Cedar comment and `entity` is schema grammar), so storing it into
    //    `cedar_policies` left manifest-derived policies unloadable. This is
    //    the loadable text we persist + ship in the bundle.
    let cedar_text =
        emit_cedar(&manifest, PrinterVersion::V1).map_err(|e| ApplyError::CompilationFailed {
            revision_id,
            reason: e.to_string(),
        })?;

    let cedar_policies_text = emit_cedar_policies(&manifest, PrinterVersion::V1).map_err(|e| {
        ApplyError::CompilationFailed {
            revision_id,
            reason: e.to_string(),
        }
    })?;

    let cedar_hash = {
        let mut hasher = Sha256::new();
        hasher.update(cedar_text.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    };

    // ── 3b. R23 §6.3: re-validate against the policy schema ─────────
    //
    // Last check before anything is written: descriptors / the identity
    // schema may have changed since the proposal. A refusal leaves the
    // revision `approved` (no transition has happened yet).
    let manifest_identity_schema = match manifest.spec.identity_schema.as_ref() {
        Some(s) => Some(serde_json::to_value(s).map_err(|e| ApplyError::Hook {
            stage: "serialize_identity_schema",
            reason: e.to_string(),
        })?),
        None => None,
    };
    hooks
        .check_policy_schema(
            tenant_id,
            agent_id,
            &cedar_policies_text,
            manifest_identity_schema.as_ref(),
        )
        .await
        .map_err(|reason| ApplyError::Hook {
            stage: "policy_schema",
            reason,
        })?;

    // ── 4. approved → applied ───────────────────────────────────────
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::Approved,
        RevisionState::Applied,
        Some(initiated_by),
        json!({"apply_step": "applied"}),
    )
    .await?;

    // ── 5. Persist cedar_text + write cedar_policies ───────────────
    //
    // The advisory lock is taken inside a fresh transaction so it
    // covers the `agent_revisions` update only. The hook
    // (`put_cedar_policy`) opens its OWN pool connection — the
    // PolicyStore write goes via its own sqlx::AnyPool. Holding the
    // advisory lock across that boundary is unnecessary because the
    // unique key on cedar_policies (`tenant_id, agent_id`) already
    // serializes concurrent writers. The lock here serializes the
    // `agent_revisions.cedar_text` UPDATE against other appliers for
    // the same agent.
    // Mirror the printer's `for cap in spec.capabilities { for tool
    // in cap.tools { ... } } / for dt in spec.declared_tools { ... }`
    // iteration at `agentum-manifest/src/printer/v1.rs:218-227` so the
    // Cedar text and the writeback set come from the same source.
    let derived_declared_tools = derive_declared_tools_union(&manifest);
    let declared_tools_json =
        serde_json::to_string(&derived_declared_tools).map_err(|e| ApplyError::Hook {
            stage: "serialize_declared_tools",
            reason: e.to_string(),
        })?;
    let now_str = Utc::now().to_rfc3339();
    let agent_id_text = agent_id.to_string();

    // S3-22: collected by the POST-COMMIT backfill loop (GR-23);
    // surfaced to `hooks.publish_capability_changes` AFTER the backfill
    // tx commits so subscribers see the new effective-set rows when they
    // refetch.
    let mut scope_changes: Vec<CapabilityScopeChange> = Vec::new();

    // `agent_name` + the typed capability rows are hoisted OUT of the
    // step-5 tx block (GR-23) because the S3-22 backfill — which consumes
    // `capability_rows` to recompute effective sets — now runs in a
    // SECOND, post-commit transaction. `agent_name` borrows `manifest`,
    // which lives for the whole function.
    //
    // Translate `manifest.spec.capabilities[*]` into the typed
    // `agentum_capabilities::registry::Capability` rows expected by
    // S3-07's `insert_revision_capabilities`.
    //
    // An empty `capabilities` list is a legitimate no-op: zero rows
    // inserted, zero closure rows; the existing tests for approval-less /
    // empty manifests must keep passing.
    let agent_name = &manifest.metadata.name;
    let declared_at = Utc::now();
    let capability_rows: Vec<agentum_capabilities::registry::Capability> = manifest
        .spec
        .capabilities
        .iter()
        .map(|c| agentum_capabilities::registry::Capability {
            tenant_id,
            project_id,
            agent_name: agent_name.clone(),
            revision_id,
            capability_id: c.id.clone(),
            parent_id: c.parent_id.clone(),
            display: c.display.clone(),
            description: c.description.clone(),
            customer_visible: c.customer_visible,
            default_enabled: c.default_enabled,
            risk: c.risk.as_str().to_string(),
            irreversible_when_disabled: c.irreversible_when_disabled,
            tools: c.tools.clone(),
            requires_caps: c.requires.clone(),
            display_order: c.display_order,
            declared_at,
        })
        .collect();

    {
        let mut tx = pool.begin().await?;
        acquire_agent_lock(&mut tx, tenant_id, agent_id).await?;
        sqlx::query(
            "UPDATE agent_revisions \
             SET cedar_text = $1, manifest_hash = $2 \
             WHERE revision_id = $3",
        )
        .bind(&cedar_text)
        .bind(cedar_hash.as_slice())
        .bind(revision_id)
        .execute(&mut *tx)
        .await?;

        // W04: write the manifest-derived `declared_tools` union back
        // to the canonical `agents.declared_tools` column. The PDP's
        // `EnforcementBundle.declared_tools` is sourced from this row
        // at `agentum-api/src/routes/policies.rs:1158`; without this
        // UPDATE the B7 declared_tools fence reads stale (or empty)
        // data on the very next request after a revision apply.
        //
        // An **empty** derived set is written verbatim (`[]`) — per
        // the helper contract, that means "unconstrained", not
        // "deny-all". The fence's empty-iterator branch handles it
        // correctly.
        //
        // The UPDATE is intentionally a no-op when no `agents` row
        // exists (`agent_revisions` rows are not strictly FK-bound to
        // `agents.agent_id` in the legacy test schema; in production
        // the agent row is always present at revision apply time).
        // `agent_id_text` is bound as `&str` because `agents.agent_id`
        // is `TEXT` (see `migrations/001_agents.sql`), matching the
        // existing UPDATE pattern in
        // `agentum-identity/src/registry.rs:699`.
        sqlx::query(
            "UPDATE agents \
             SET declared_tools = $1, updated_at = $2 \
             WHERE agent_id = $3",
        )
        .bind(declared_tools_json.as_str())
        .bind(now_str.as_str())
        .bind(agent_id_text.as_str())
        .execute(&mut *tx)
        .await?;

        // ── S3-19: capability registry + closure writeback ──────────
        //
        // Insert the (hoisted) typed `capability_rows` via S3-07's
        // `insert_revision_capabilities`, then build the closure-table
        // rows via S3-08's `build_closure`. Both INSERTs run inside this
        // advisory-lock transaction so the capability tree lands
        // atomically with the cedar_text + declared_tools writeback
        // above. The S3-22 per-scope effective-set backfill that USED to
        // run here moved to its own post-commit tx (GR-23).
        agentum_capabilities::registry::insert_revision_capabilities(&mut tx, &capability_rows)
            .await
            .map_err(|e| ApplyError::Hook {
                stage: "insert_capabilities",
                reason: e.to_string(),
            })?;

        let closure_count = agentum_capabilities::closure::build_closure(
            &mut tx,
            tenant_id,
            project_id,
            agent_name,
            revision_id,
            &capability_rows,
        )
        .await
        .map_err(|e| ApplyError::Hook {
            stage: "build_closure",
            reason: e.to_string(),
        })?;

        tracing::info!(
            target: "agentum::revisions::apply",
            revision_id = %revision_id,
            tenant_id = %tenant_id,
            project_id = %project_id,
            agent_name = %agent_name,
            capability_count = capability_rows.len(),
            closure_rows = closure_count,
            "S3-19: capability registry + closure inserted",
        );

        tx.commit().await?;
    }

    // ── S3-22 (GR-23 revision): backfill effective sets POST-COMMIT ─────
    // Runs in its own advisory-locked tx so the step-5 lock hold no longer
    // scales with active-scope count (~100-500ms at reference scale, unbounded
    // at 10k+ scopes). Trade-off, documented: between the two commits a
    // TTL-driven PDP bundle refetch can observe the new capability tree with
    // stale effective sets. The SSE invalidation (`publish_capability_changes`)
    // still fires only after this tx commits, so no subscriber is *prompted*
    // into the window; stale-set reads self-heal on the next SSE tick or
    // sync poll. A backfill failure surfaces as ApplyError::Hook with the
    // tree already committed — same operator recovery as today (re-apply /
    // toggle write path recomputes; revision remains in `applied`).
    {
        let mut tx = pool.begin().await?;
        acquire_agent_lock(&mut tx, tenant_id, agent_id).await?;

        let active_scopes: Vec<(String, String)> = sqlx::query_as(
            "SELECT DISTINCT scope_dimension, scope_value \
             FROM customer_capability_state \
             WHERE tenant_id = $1 AND project_id = $2",
        )
        .bind(tenant_id)
        .bind(project_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| ApplyError::Hook {
            stage: "list_active_scopes",
            reason: e.to_string(),
        })?;

        for (scope_dim, scope_val) in &active_scopes {
            // Sparse overrides for this scope. Empty Vec → defaults apply.
            let override_rows: Vec<(String, bool)> = sqlx::query_as(
                "SELECT capability_id, enabled \
                 FROM customer_capability_state \
                 WHERE tenant_id = $1 \
                   AND project_id = $2 \
                   AND scope_dimension = $3 \
                   AND scope_value = $4",
            )
            .bind(tenant_id)
            .bind(project_id)
            .bind(scope_dim)
            .bind(scope_val)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| ApplyError::Hook {
                stage: "load_scope_overrides",
                reason: e.to_string(),
            })?;
            let overrides: HashMap<String, bool> = override_rows.into_iter().collect();

            // Recompute against the NEW capability tree. Unknown cap_ids
            // referenced by stale overrides resolve to safe-deny per
            // S3-09 — the override row is preserved (admin-tool cleanup
            // is S3-24+) but doesn't affect Cedar evaluation.
            let effective = agentum_capabilities::effective::compute_effective_set(
                &capability_rows,
                &overrides,
            );
            let set_hash = agentum_capabilities::cache::compute_set_hash(&effective);
            let effective_vec: Vec<String> = effective.iter().cloned().collect();

            sqlx::query(
                "INSERT INTO customer_effective_capabilities \
                   (tenant_id, agent_name, scope_dimension, scope_value, \
                    revision_id, effective_set, set_hash, computed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) \
                 ON CONFLICT (tenant_id, agent_name, scope_dimension, scope_value) \
                 DO UPDATE SET \
                   revision_id = EXCLUDED.revision_id, \
                   effective_set = EXCLUDED.effective_set, \
                   set_hash = EXCLUDED.set_hash, \
                   computed_at = NOW()",
            )
            .bind(tenant_id)
            .bind(agent_name)
            .bind(scope_dim)
            .bind(scope_val)
            .bind(revision_id)
            .bind(&effective_vec)
            .bind(&set_hash)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApplyError::Hook {
                stage: "backfill_effective_set",
                reason: e.to_string(),
            })?;

            scope_changes.push(CapabilityScopeChange {
                scope_value: scope_val.clone(),
                capability_set_hash: hex::encode(&set_hash),
            });
        }

        tracing::info!(
            target: "agentum::revisions::apply",
            revision_id = %revision_id,
            tenant_id = %tenant_id,
            project_id = %project_id,
            agent_name = %agent_name,
            scopes_recomputed = active_scopes.len(),
            "S3-22: backfilled effective sets for active scopes (post-commit)",
        );

        tx.commit().await?;
    }

    // S3-22: AFTER the backfill tx commits, fan an SSE event per scope onto the
    // policy-distribution plane so subscribed PDPs drop their L1/L2
    // cache entries. Fire-and-forget — the broadcast `send` "no
    // subscribers" outcome is not a publish failure. Empty `scope_changes`
    // (no active scopes for this `(tenant, project)`) is a legitimate
    // no-op: nothing to publish.
    if !scope_changes.is_empty() {
        hooks.publish_capability_changes(scope_changes);
    }

    // Drop the AgentRegistry / lookup-cache entry so the bundle
    // endpoint serves the new `declared_tools` on the next request.
    // Non-fatal: log + continue. The SSE schema-change broadcast a
    // few lines down also nudges PDP subscribers.
    if let Err(reason) = hooks.invalidate_agent_cache(tenant_id, agent_id).await {
        tracing::warn!(
            target: "agentum::revisions::apply",
            revision_id = %revision_id,
            tenant_id = %tenant_id,
            agent_id = %agent_id,
            reason = %reason,
            "W04: invalidate_agent_cache hook failed (non-fatal; cross-replica SSE broadcast still in flight)"
        );
    }

    // R72: store the POLICIES-ONLY text (not the combined `cedar_text`) so
    // `cedar_source` is loadable Cedar — both central (`policy.rs`) and the
    // PDP (`engine.rs`) call `PolicySet::from_str` on it. The combined doc
    // stays on `agent_revisions.cedar_text` + `manifest_hash` above.
    hooks
        .put_cedar_policy(
            tenant_id,
            agent_id,
            &cedar_policies_text,
            revision_id.to_string(),
        )
        .await
        .map_err(|reason| ApplyError::Hook {
            stage: "put_cedar_policy",
            reason,
        })?;

    // ── POLR-5 PART A: install the manifest's identity schema ───────
    //
    // An approved manifest declaring `spec.identity_schema` must have that
    // schema actually installed (identity dimensions live in the Cedar
    // context) — not merely stamped as a forensic FK. Route the raw
    // definition through the `install_identity_schema` hook (implemented by
    // `AppStateApplyHooks`), which reuses the SAME shared schema-install
    // path the standalone `POST /schema/install` endpoint uses. Runs BEFORE
    // the live-flip so a half-installed schema never goes live; the install
    // is idempotent (dedupes on `definition_hash`), so re-applying a
    // revision does not double-install. A manifest with no identity schema
    // is a no-op (we skip the hook entirely).
    if let Some(identity_schema) = manifest.spec.identity_schema.as_ref() {
        let definition = serde_json::to_value(identity_schema).map_err(|e| ApplyError::Hook {
            stage: "serialize_identity_schema",
            reason: e.to_string(),
        })?;
        hooks
            .install_identity_schema(tenant_id, agent_id, revision_id, &definition)
            .await
            .map_err(|reason| ApplyError::Hook {
                stage: "install_identity_schema",
                reason,
            })?;
    }

    // ── 6. applied → rolling_out ───────────────────────────────────
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::Applied,
        RevisionState::RollingOut,
        Some(initiated_by),
        json!({"apply_step": "rolling_out"}),
    )
    .await?;

    // ── 7. SSE broadcast to PDPs ────────────────────────────────────
    hooks
        .broadcast_schema_change(tenant_id, revision_id, &cedar_hash)
        .await
        .map_err(|reason| ApplyError::Hook {
            stage: "broadcast_schema_change",
            reason,
        })?;

    // ── 8. Quorum acks — deferred to M14 ───────────────────────────────
    // TODO(M14): real quorum wait against a `pdp_revision_acks` table once
    // the background-job framework lands. Until PDPs write acks there is no
    // signal to await — the previous unconditional 30s sleep (GR-23) blocked
    // the API handler and proved nothing. The live-flip proceeds
    // immediately. F-22: the broadcast above succeeded and the change is
    // live, so the accurate status is `Applied` ("applied + refetch tick
    // published, no confirmed PDP ack yet"), NOT `TimeoutPartial` — the
    // latter implied a partial-failure on a clean success path. A genuine
    // partial-ack timeout is reserved for the M14 ack-table path.
    let quorum_status = AppliedQuorumStatus::Applied;

    // ── 9. Atomic live swap + rolling_out → live ───────────────────
    //
    // Single transaction:
    //   a. Re-take the advisory lock for `(tenant_id, agent_id)`.
    //   b. Clear `is_live` on the previous live revision (if any).
    //   c. Set `is_live = TRUE` on the new revision.
    //   d. CAS-transition the new revision rolling_out → live.
    //
    // The clear-then-set order is load-bearing: the partial unique
    // index on `agent_revisions (tenant_id, agent_id) WHERE is_live`
    // would reject a moment with two `is_live = TRUE` rows. Clearing
    // first guarantees the index sees at most one live row at any
    // instant. The transition() call uses a nested transaction —
    // sqlx::Postgres supports savepoints for that — but to keep the
    // surface small we commit the swap first, then run transition()
    // on the open pool. The advisory lock is released at COMMIT, so
    // the gap between commit and transition() can race with another
    // applier... mitigated by the fact that the new state is now
    // `rolling_out` (which can only move to `live` or `rolled_back`)
    // and the other applier would have had to satisfy the same
    // state-1 check at the same revision_id.

    // FIX-4 (P5-2): supersede the prior live row THROUGH the chain first, so
    // the demotion emits a `live -> superseded` event (and moves `state`)
    // instead of silently stranding it at `state='live', is_live=f`.
    supersede_prior_live(pool, tenant_id, agent_id, revision_id, initiated_by).await?;

    {
        let mut tx = pool.begin().await?;
        acquire_agent_lock(&mut tx, tenant_id, agent_id).await?;

        // Clear the prior live row (if any) BEFORE flipping the new
        // one — never two live rows at the same instant.
        sqlx::query(
            "UPDATE agent_revisions \
             SET is_live = FALSE \
             WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE \
               AND revision_id <> $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(revision_id)
        .execute(&mut *tx)
        .await?;

        // Flip the new row. Catches the partial-unique-index
        // collision (last-resort guard if the advisory lock somehow
        // didn't serialize the writer).
        let flip = sqlx::query(
            "UPDATE agent_revisions \
             SET is_live = TRUE \
             WHERE revision_id = $1",
        )
        .bind(revision_id)
        .execute(&mut *tx)
        .await;
        if let Err(sqlx::Error::Database(db_err)) = &flip {
            if db_err.code().as_deref() == Some("23505") {
                return Err(ApplyError::MidAirCollision {
                    tenant_id,
                    agent_id,
                });
            }
        }
        flip?;

        tx.commit().await?;
    }

    // rolling_out → live (separate transaction so the state machine's
    // own chain-emission tx is independent of the live-swap tx).
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::RollingOut,
        RevisionState::Live,
        Some(initiated_by),
        json!({"apply_step": "live", "quorum_status": format!("{quorum_status:?}")}),
    )
    .await?;

    Ok(AppliedRevision {
        revision_id,
        cedar_hash,
        applied_at: Utc::now(),
        quorum_status,
    })
}

/// Apply a `lupid_internal:` console-edit revision (WD5).
///
/// These rows carry a config-change delta envelope, NOT a canonical
/// `AgentManifest`, so there is no Cedar to compile, no manifest-derived
/// `declared_tools`, and no capability tree to backfill — the console
/// write path that produced the envelope already mutated the live
/// capability/toggle state directly. This helper only drives the
/// revision through the remaining lifecycle (`approved → applied →
/// rolling_out → live`) and atomically flips `is_live` so the record
/// reflects the deployed state and history is consistent.
///
/// Quorum is vacuously met (no approval block), mirroring the
/// short-circuit in `agentum-api`'s `maybe_advance_after_approval` /
/// `compute_quorum_snapshot`. The state precondition (`approved`) was
/// already checked by the caller.
async fn apply_lupid_internal_revision(
    pool: &PgPool,
    hooks: &dyn ApplyHooks,
    revision_id: Uuid,
    initiated_by: Uuid,
    revision: &AgentRevision,
) -> Result<AppliedRevision, ApplyError> {
    let tenant_id = revision.tenant_id;
    let agent_id = revision.agent_id;

    // ── approved → applied ──────────────────────────────────────────
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::Approved,
        RevisionState::Applied,
        Some(initiated_by),
        json!({"apply_step": "applied", "envelope": "lupid_internal"}),
    )
    .await?;

    // ── POLR-4b: replay the console-edit mutation from the envelope ──
    //
    // The fast path mutated the target table inline in the proposing
    // handler's `ApplyStep`; the queued path arrives here with that closure
    // long gone, so the only durable record of the intended change is the
    // `(diff_class, diff_payload)` envelope persisted on this row. Re-execute
    // it via the caller-supplied hook (idempotent — a re-applied live
    // revision is a no-op) BEFORE the `is_live` swap, so the revision records
    // ENFORCED state, not just intent. A replay failure rolls the revision
    // forward to `rolled_back` (a legal edge from `applied`) so the row never
    // sticks in `applied` with nothing applied — mirroring the fast-path
    // on-error branch in `propose_and_maybe_apply`.
    let envelope = crate::orchestrator::parse_lupid_internal_envelope(&revision.manifest_yaml)
        .map_err(|e| ApplyError::Hook {
            stage: "parse_lupid_internal_envelope",
            reason: e.to_string(),
        });
    let envelope = match envelope {
        Ok(env) => env,
        Err(parse_err) => {
            roll_back_from_applied(pool, revision_id, initiated_by, "envelope_parse_failed").await;
            return Err(parse_err);
        }
    };

    // REVISIONS-QUORUM-TRUTH fix 3: derive the real Cedar hash for a
    // raw-Cedar-policy envelope. A `CedarPolicy` console revision carries
    // the operator-authored policy text in `diff_payload.policy` (set by the
    // `PUT /policies/raw` + Policies-page handlers in
    // `agentum-api/src/routes/policies.rs`); SHA-256 over that text mirrors
    // the full-manifest path (apply.rs full-manifest branch). Every OTHER
    // envelope class (capability/schema/MCP/addon/alert) carries NO Cedar
    // text — the console write path mutated the target table directly — so
    // there is nothing to hash and the all-zero sentinel is correct.
    let cedar_hash: [u8; 32] =
        if envelope.diff_class == crate::orchestrator::ProposedDiffClass::CedarPolicy {
            match envelope.diff_payload.get("policy").and_then(|v| v.as_str()) {
                Some(policy_text) => {
                    let mut hasher = Sha256::new();
                    hasher.update(policy_text.as_bytes());
                    let digest = hasher.finalize();
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&digest);
                    out
                }
                // A CedarPolicy envelope with no `policy` string is forward-
                // incompatible/corrupt; fall back to the zero sentinel rather
                // than guess at text we don't have.
                None => [0u8; 32],
            }
        } else {
            // No Cedar text for a non-policy envelope; the hash is all-zero
            // (no policy installed). `AppliedRevision.cedar_hash` is
            // informational here.
            [0u8; 32]
        };

    if let Err(reason) = hooks
        .replay_console_edit(tenant_id, agent_id, revision_id, &envelope)
        .await
    {
        roll_back_from_applied(
            pool,
            revision_id,
            initiated_by,
            "replay_console_edit_failed",
        )
        .await;
        return Err(ApplyError::Hook {
            stage: "replay_console_edit",
            reason,
        });
    }

    // ── applied → rolling_out ───────────────────────────────────────
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::Applied,
        RevisionState::RollingOut,
        Some(initiated_by),
        json!({"apply_step": "rolling_out", "envelope": "lupid_internal"}),
    )
    .await?;

    // ── SSE broadcast to PDPs ───────────────────────────────────────
    // Nudge subscribers to refetch their bundle so any console-side
    // capability/toggle change carried by this envelope propagates.
    hooks
        .broadcast_schema_change(tenant_id, revision_id, &cedar_hash)
        .await
        .map_err(|reason| ApplyError::Hook {
            stage: "broadcast_schema_change",
            reason,
        })?;

    // F-22: clean apply success — broadcast sent, change going live.
    // `Applied`, not `TimeoutPartial` (see the full-manifest path above).
    let quorum_status = AppliedQuorumStatus::Applied;

    // ── Atomic live swap + rolling_out → live ───────────────────────
    // Same clear-then-set ordering as the full-manifest path so the
    // partial unique index never sees two live rows at one instant.
    //
    // FIX-4 (P5-2): supersede the prior live row THROUGH the chain first so
    // the demotion emits a `live -> superseded` event (see the full-manifest
    // path above and `supersede_prior_live`).
    supersede_prior_live(pool, tenant_id, agent_id, revision_id, initiated_by).await?;

    {
        let mut tx = pool.begin().await?;
        acquire_agent_lock(&mut tx, tenant_id, agent_id).await?;

        sqlx::query(
            "UPDATE agent_revisions \
             SET is_live = FALSE \
             WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE \
               AND revision_id <> $3",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .bind(revision_id)
        .execute(&mut *tx)
        .await?;

        let flip = sqlx::query(
            "UPDATE agent_revisions \
             SET is_live = TRUE \
             WHERE revision_id = $1",
        )
        .bind(revision_id)
        .execute(&mut *tx)
        .await;
        if let Err(sqlx::Error::Database(db_err)) = &flip {
            if db_err.code().as_deref() == Some("23505") {
                return Err(ApplyError::MidAirCollision {
                    tenant_id,
                    agent_id,
                });
            }
        }
        flip?;

        tx.commit().await?;
    }

    state_machine::transition(
        pool,
        revision_id,
        RevisionState::RollingOut,
        RevisionState::Live,
        Some(initiated_by),
        json!({"apply_step": "live", "envelope": "lupid_internal", "quorum_status": format!("{quorum_status:?}")}),
    )
    .await?;

    Ok(AppliedRevision {
        revision_id,
        cedar_hash,
        applied_at: Utc::now(),
        quorum_status,
    })
}

/// POLR-4b: best-effort roll a console-edit revision forward from `applied`
/// to `rolled_back` when the apply-time replay (or envelope parse) fails, so
/// the row never sticks in `applied` with nothing applied. Mirrors the
/// fast-path on-error branch in
/// [`crate::orchestrator::propose_and_maybe_apply`]. The rollforward is
/// best-effort: if IT fails we only log — the caller still surfaces the
/// original apply error.
async fn roll_back_from_applied(
    pool: &PgPool,
    revision_id: Uuid,
    initiated_by: Uuid,
    reason: &str,
) {
    if let Err(rollback_err) = state_machine::transition(
        pool,
        revision_id,
        RevisionState::Applied,
        RevisionState::RolledBack,
        Some(initiated_by),
        json!({"apply_step": "rolled_back", "envelope": "lupid_internal", "reason": reason}),
    )
    .await
    {
        tracing::warn!(
            revision_id = %revision_id,
            reason,
            rollback_error = %rollback_err,
            "POLR-4b: applied→rolled_back rollforward failed after console-edit replay error"
        );
    }
}

/// Read the live revision for `(tenant_id, agent_id)`. Provided here so
/// audit emitters that need to stamp `governing_revision_id` can resolve
/// the live revision via the same lookup the apply step writes through.
pub async fn read_live_revision(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> Result<Option<AgentRevision>, ApplyError> {
    agent_revisions::get_live(pool, tenant_id, agent_id)
        .await
        .map_err(|e| match e {
            crate::error::RevisionError::Sqlx(e) => ApplyError::Sqlx(e),
            other => ApplyError::Hook {
                stage: "read_live_revision",
                reason: other.to_string(),
            },
        })
}

/// Take a Postgres per-agent advisory lock for the lifetime of the
/// caller's transaction. `pg_advisory_xact_lock` releases at COMMIT or
/// ROLLBACK — no manual unlock required.
///
/// Uses `hashtextextended` over the concatenation of tenant + agent
/// UUIDs (as TEXT) to derive a stable `bigint` key. Per-agent, not
/// per-tenant: applies against different agents in the same tenant
/// parallelize.
async fn acquire_agent_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> Result<(), sqlx::Error> {
    let key = format!("{tenant_id}:{agent_id}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(key)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

#[async_trait::async_trait]
impl ApplyHooks for NoopBroadcastHooks {
    async fn put_cedar_policy(
        &self,
        _tenant_id: Uuid,
        _agent_id: Uuid,
        _cedar_source: &str,
        _source_version: String,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn broadcast_schema_change(
        &self,
        _tenant_id: Uuid,
        _revision_id: Uuid,
        _cedar_hash: &[u8; 32],
    ) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Integration-shaped tests against a live Postgres reachable via
    //! `DATABASE_URL`. When unset, the suite logs + returns cleanly.
    //!
    //! Test ergonomics:
    //!   * Every case uses fresh random tenant_id + agent_id UUIDs.
    //!   * The append-only trigger on `revision_events` means cleanup
    //!     uses `session_replication_role = 'replica'` to wipe.
    //!   * Hook implementations track call counts in an `Arc<Mutex<_>>`
    //!     so the test can assert "the policy got written exactly once".

    use super::*;

    use std::sync::Arc;
    use std::sync::Mutex;

    use sqlx::postgres::PgPoolOptions;

    /// In-memory hook used to assert what the apply step wrote +
    /// broadcast. Mutex is fine here — tests run single-threaded.
    #[derive(Default)]
    struct MemoryApplyHooks {
        cedar_writes: Mutex<Vec<(Uuid, Uuid, String, String)>>,
        broadcasts: Mutex<Vec<(Uuid, Uuid, [u8; 32])>>,
        /// S3-22 — captures each `publish_capability_changes` invocation
        /// as a Vec of `(scope_value, capability_set_hash_hex)` tuples
        /// so tests can assert the per-scope SSE fan-out matches the
        /// backfilled scopes.
        capability_publishes: Mutex<Vec<Vec<(String, String)>>>,
        /// When true, `put_cedar_policy` returns an error to simulate
        /// a downstream policy-store failure.
        fail_cedar: Mutex<bool>,
        /// POLR-4b — each `replay_console_edit` invocation, captured as
        /// `(tenant_id, agent_id, diff_class_snake, diff_payload)` so tests
        /// can assert the queued-apply path actually re-executed the mutation
        /// (not a no-op `is_live` swap).
        replays: Mutex<Vec<(Uuid, Uuid, String, serde_json::Value)>>,
        /// When true, `replay_console_edit` returns an error to simulate a
        /// failed mutation re-execution (asserts the rollforward path).
        fail_replay: Mutex<bool>,
        /// POLR-5 — each `install_identity_schema` invocation, captured as
        /// `(tenant_id, agent_id, revision_id, definition)` so the manifest
        /// apply test can assert the schema-install hook fired (not skipped).
        schema_installs: Mutex<Vec<(Uuid, Uuid, Uuid, serde_json::Value)>>,
        /// R23 — when set, `check_policy_schema` refuses with this reason
        /// (the tenant is in `enforce` and the text has a schema error).
        refuse_schema: Mutex<Option<String>>,
        /// R23 — every text `check_policy_schema` was asked about.
        schema_checks: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ApplyHooks for MemoryApplyHooks {
        async fn put_cedar_policy(
            &self,
            tenant_id: Uuid,
            agent_id: Uuid,
            cedar_source: &str,
            source_version: String,
        ) -> Result<(), String> {
            if *self.fail_cedar.lock().expect("test mutex") {
                return Err("simulated policy store outage".into());
            }
            self.cedar_writes.lock().expect("test mutex").push((
                tenant_id,
                agent_id,
                cedar_source.to_string(),
                source_version,
            ));
            Ok(())
        }

        async fn broadcast_schema_change(
            &self,
            tenant_id: Uuid,
            revision_id: Uuid,
            cedar_hash: &[u8; 32],
        ) -> Result<(), String> {
            self.broadcasts
                .lock()
                .expect("test mutex")
                .push((tenant_id, revision_id, *cedar_hash));
            Ok(())
        }

        fn publish_capability_changes(&self, scopes: Vec<CapabilityScopeChange>) {
            let tuples: Vec<(String, String)> = scopes
                .into_iter()
                .map(|c| (c.scope_value, c.capability_set_hash))
                .collect();
            self.capability_publishes
                .lock()
                .expect("test mutex")
                .push(tuples);
        }

        async fn replay_console_edit(
            &self,
            tenant_id: Uuid,
            agent_id: Uuid,
            _revision_id: Uuid,
            envelope: &crate::orchestrator::LupidInternalEnvelope,
        ) -> Result<(), String> {
            if *self.fail_replay.lock().expect("test mutex") {
                return Err("simulated replay failure".into());
            }
            let class = serde_json::to_value(envelope.diff_class)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            self.replays.lock().expect("test mutex").push((
                tenant_id,
                agent_id,
                class,
                envelope.diff_payload.clone(),
            ));
            Ok(())
        }

        async fn install_identity_schema(
            &self,
            tenant_id: Uuid,
            agent_id: Uuid,
            revision_id: Uuid,
            definition: &serde_json::Value,
        ) -> Result<(), String> {
            self.schema_installs.lock().expect("test mutex").push((
                tenant_id,
                agent_id,
                revision_id,
                definition.clone(),
            ));
            Ok(())
        }

        async fn check_policy_schema(
            &self,
            _tenant_id: Uuid,
            _agent_id: Uuid,
            cedar_source: &str,
            _identity_schema: Option<&serde_json::Value>,
        ) -> Result<(), String> {
            self.schema_checks
                .lock()
                .expect("test mutex")
                .push(cedar_source.to_string());
            match self.refuse_schema.lock().expect("test mutex").clone() {
                Some(reason) => Err(reason),
                None => Ok(()),
            }
        }
    }

    /// R23 `revision_apply_revalidates_and_refuses_in_enforce`: the apply
    /// step re-validates the exact policies-only text it is about to write;
    /// a refusal (enforce + a schema error) aborts BEFORE any transition —
    /// the revision stays `approved`, nothing is written or broadcast.
    #[tokio::test]
    async fn revision_apply_revalidates_and_refuses_in_enforce() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let yaml = minimal_manifest_yaml("agent-schema-refused");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;
        let hooks = Arc::new(MemoryApplyHooks::default());
        *hooks.refuse_schema.lock().expect("mutex") =
            Some("schema_incompatible_with_policy: [..]".to_string());
        let err = apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect_err("refused");
        match err {
            ApplyError::Hook { stage, reason } => {
                assert_eq!(stage, "policy_schema");
                assert!(reason.starts_with("schema_incompatible_with_policy:"));
            }
            other => panic!("expected the policy_schema hook error, got {other:?}"),
        }
        let checks = hooks.schema_checks.lock().expect("mutex").clone();
        assert_eq!(checks.len(), 1, "checked once");
        assert!(
            !checks[0].starts_with('#'),
            "the policies-only text is checked"
        );
        assert!(hooks.cedar_writes.lock().expect("mutex").is_empty());
        assert!(hooks.broadcasts.lock().expect("mutex").is_empty());
        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "approved", "no transition happened");
        assert!(!fetched.is_live);

        // The same revision applies once the check passes (warn / fixed).
        *hooks.refuse_schema.lock().expect("mutex") = None;
        apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect("apply ok");
        assert_eq!(hooks.cedar_writes.lock().expect("mutex").len(), 1);
        cleanup(&pool, tenant_id).await;
    }

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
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

    /// Minimal valid manifest body. Approval block is omitted so the
    /// re-check at step 2 trivially passes.
    fn minimal_manifest_yaml(slug: &str) -> String {
        format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  \
               name: {slug}\n\
             spec:\n  \
               runtime:\n    \
                 binding_mode: orchestrator\n    \
                 entry: main\n\
             "
        )
    }

    /// Seed a fully-formed revision row in the given state.
    async fn seed_revision(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_id: Uuid,
        state: RevisionState,
        is_live: bool,
        manifest_yaml: &str,
    ) -> Uuid {
        let revision_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agent_revisions (\
                revision_id, tenant_id, agent_id, state, manifest_yaml, \
                manifest_hash, printer_version, binding_mode, submitted_by, \
                proposed_via, is_live\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(revision_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(state.as_db_str())
        .bind(manifest_yaml)
        .bind(vec![0u8; 32])
        .bind(1i32)
        .bind("orchestrator")
        .bind(Uuid::new_v4())
        .bind("cli")
        .bind(is_live)
        .execute(pool)
        .await
        .expect("seed agent_revisions");
        revision_id
    }

    #[tokio::test]
    async fn apply_happy_path() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = minimal_manifest_yaml("agent-happy");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = Arc::new(MemoryApplyHooks::default());
        let result = apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect("apply ok");
        assert_eq!(result.revision_id, revision_id);
        // F-22: a clean apply reports `Applied`, not `TimeoutPartial`.
        assert_eq!(result.quorum_status, AppliedQuorumStatus::Applied);

        // State machine advanced to live.
        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "live");
        assert!(fetched.is_live, "new revision is now live");
        assert!(
            fetched.cedar_text.is_some(),
            "cedar_text populated after compilation"
        );
        assert_eq!(
            fetched.manifest_hash.len(),
            32,
            "manifest_hash still 32 bytes"
        );

        // Hooks fired exactly once each.
        let writes = hooks.cedar_writes.lock().expect("mutex").clone();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, tenant_id);
        assert_eq!(writes[0].1, agent_id);
        assert_eq!(writes[0].3, revision_id.to_string());
        let broadcasts = hooks.broadcasts.lock().expect("mutex").clone();
        assert_eq!(broadcasts.len(), 1);
        assert_eq!(broadcasts[0].0, tenant_id);
        assert_eq!(broadcasts[0].1, revision_id);

        // POLR-5: a manifest with NO identity schema must NOT fire the
        // install hook.
        let installs = hooks.schema_installs.lock().expect("mutex").clone();
        assert!(
            installs.is_empty(),
            "no identity schema declared → install hook skipped"
        );

        cleanup(&pool, tenant_id).await;
    }

    /// A manifest body declaring an identity schema (POLR-5 PART A). The
    /// dimensions block + `customer_id` / `user_class` from the spec's
    /// verification scenario.
    fn manifest_with_identity_schema_yaml(slug: &str) -> String {
        format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  \
               name: {slug}\n\
             spec:\n  \
               runtime:\n    \
                 binding_mode: orchestrator\n    \
                 entry: main\n  \
               identity_schema:\n    \
                 version: 1\n    \
                 scoping_dimension: customer_id\n    \
                 dimensions:\n      \
                   - name: customer_id\n        \
                     scoping: true\n        \
                     source:\n          \
                       kind: context\n          \
                       path: customer.id\n      \
                   - name: user_class\n        \
                     source:\n          \
                       kind: context\n          \
                       path: user.class\n"
        )
    }

    /// POLR-5 PART A: an approved manifest that DECLARES an identity schema
    /// fires `install_identity_schema` exactly once during apply, with the
    /// revision_id stamped and the schema's dimensions in the definition —
    /// so the schema is installed atomically with the rest of the revision,
    /// WITHOUT a separate `POST /schema/install`.
    #[tokio::test]
    async fn apply_installs_manifest_identity_schema() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = manifest_with_identity_schema_yaml("agent-schema");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = Arc::new(MemoryApplyHooks::default());
        apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect("apply ok");

        let installs = hooks.schema_installs.lock().expect("mutex").clone();
        assert_eq!(installs.len(), 1, "identity schema installed exactly once");
        assert_eq!(installs[0].0, tenant_id);
        assert_eq!(installs[0].1, agent_id);
        assert_eq!(
            installs[0].2, revision_id,
            "install stamped with the applying revision_id"
        );
        // Definition carries the declared dimensions.
        let def = &installs[0].3;
        let names: Vec<&str> = def
            .get("dimensions")
            .and_then(|d| d.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|d| d.get("name").and_then(|n| n.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        assert!(names.contains(&"customer_id"));
        assert!(names.contains(&"user_class"));

        cleanup(&pool, tenant_id).await;
    }

    /// A `lupid_internal:` console-edit envelope (WD5) is not a canonical
    /// manifest — `parse` rejects it. Apply must short-circuit the
    /// manifest-derived steps and still drive the revision
    /// `approved → live`, flipping `is_live`. No Cedar policy is written
    /// (the envelope carries no manifest), but the schema-change
    /// broadcast still fires so PDPs refetch.
    #[tokio::test]
    async fn apply_lupid_internal_envelope_succeeds() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Shape mirrors `build_lupid_internal_envelope` in orchestrator.rs.
        // POLR-4b: a real CedarPolicy console-edit envelope (so the apply-time
        // parse + replay dispatch exercises the queued path end-to-end).
        let yaml = "lupid_internal:\n  \
                    source: dashboard_edit\n  \
                    diff_class: cedar_policy\n  \
                    title: console edit\n  \
                    diff_payload:\n    \
                      op: update\n    \
                      policy: \"permit(principal, action, resource);\"\n";
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            yaml,
        )
        .await;

        let hooks = Arc::new(MemoryApplyHooks::default());
        let result = apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect("apply lupid_internal ok");
        assert_eq!(result.revision_id, revision_id);
        // F-22: a clean apply reports `Applied`, not `TimeoutPartial`.
        assert_eq!(result.quorum_status, AppliedQuorumStatus::Applied);

        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "live", "envelope revision advanced to live");
        assert!(fetched.is_live, "envelope revision is now live");

        // POLR-4b: the queued apply REPLAYED the console-edit mutation exactly
        // once (not a no-op `is_live` swap) — keyed by diff_class + payload.
        let replays = hooks.replays.lock().expect("mutex").clone();
        assert_eq!(replays.len(), 1, "console-edit mutation replayed once");
        assert_eq!(replays[0].0, tenant_id);
        assert_eq!(replays[0].1, agent_id);
        assert_eq!(replays[0].2, "cedar_policy");
        assert_eq!(replays[0].3["op"], "update");

        // The `cedar_writes` hook is the MANIFEST-apply channel (put_cedar_policy);
        // an envelope drives the replay channel instead, so that stays empty.
        // The schema-change broadcast still fires once so subscribed PDPs refetch.
        let writes = hooks.cedar_writes.lock().expect("mutex").clone();
        assert!(
            writes.is_empty(),
            "no manifest cedar policy written for envelope"
        );
        let broadcasts = hooks.broadcasts.lock().expect("mutex").clone();
        assert_eq!(broadcasts.len(), 1);
        assert_eq!(broadcasts[0].0, tenant_id);
        assert_eq!(broadcasts[0].1, revision_id);

        cleanup(&pool, tenant_id).await;
    }

    /// POLR-4b: a replay FAILURE rolls the revision forward to `rolled_back`
    /// (a legal edge from `applied`) instead of leaving it stuck in `applied`
    /// with nothing applied, and surfaces `ApplyError::Hook`. The revision is
    /// NOT marked live.
    #[tokio::test]
    async fn apply_lupid_internal_replay_failure_rolls_back() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = "lupid_internal:\n  \
                    source: dashboard_edit\n  \
                    diff_class: cedar_policy\n  \
                    title: console edit\n  \
                    diff_payload:\n    \
                      op: update\n    \
                      policy: \"permit(principal, action, resource);\"\n";
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            yaml,
        )
        .await;

        let hooks = Arc::new(MemoryApplyHooks::default());
        *hooks.fail_replay.lock().expect("mutex") = true;

        let err = apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect_err("replay failure must surface");
        match err {
            ApplyError::Hook { stage, .. } => assert_eq!(stage, "replay_console_edit"),
            other => panic!("expected Hook(replay_console_edit), got {other:?}"),
        }

        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(
            fetched.state, "rolled_back",
            "failed replay rolls applied → rolled_back"
        );
        assert!(!fetched.is_live, "failed-replay revision is NOT live");

        // No broadcast — we never reached the is_live swap.
        let broadcasts = hooks.broadcasts.lock().expect("mutex").clone();
        assert!(broadcasts.is_empty(), "no broadcast on rolled-back replay");

        cleanup(&pool, tenant_id).await;
    }

    /// POLR-4b: an envelope whose `diff_class` does not deserialize (corrupt /
    /// forward-incompatible) fails the apply-time parse and rolls back rather
    /// than swapping `is_live` over an un-applied change.
    #[tokio::test]
    async fn apply_lupid_internal_bad_envelope_rolls_back() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // `neutral` is not a `ProposedDiffClass` variant → parse error.
        let yaml = "lupid_internal:\n  \
                    source: dashboard_edit\n  \
                    diff_class: neutral\n  \
                    title: console edit\n  \
                    diff_payload: {}\n";
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            yaml,
        )
        .await;

        let hooks = Arc::new(MemoryApplyHooks::default());
        let err = apply_revision(
            &pool,
            hooks.as_ref(),
            revision_id,
            Uuid::new_v4(),
            Uuid::new_v4(),
        )
        .await
        .expect_err("bad envelope must surface");
        match err {
            ApplyError::Hook { stage, .. } => {
                assert_eq!(stage, "parse_lupid_internal_envelope")
            }
            other => panic!("expected Hook(parse), got {other:?}"),
        }

        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "rolled_back");
        assert!(!fetched.is_live);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn apply_rejects_unapproved() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = minimal_manifest_yaml("agent-wrong-state");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Validating,
            false,
            &yaml,
        )
        .await;

        let hooks = NoopBroadcastHooks;
        let err = apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect_err("must reject non-approved");
        match err {
            ApplyError::WrongState {
                revision_id: r,
                state,
            } => {
                assert_eq!(r, revision_id);
                assert_eq!(state, "validating");
            }
            other => panic!("expected WrongState, got {other:?}"),
        }

        // No state drift.
        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "validating");
        assert!(fetched.cedar_text.is_none());

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn apply_rejects_missing_revision() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let missing = Uuid::new_v4();
        let hooks = NoopBroadcastHooks;
        let err = apply_revision(&pool, &hooks, missing, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect_err("must surface RevisionNotFound");
        assert!(
            matches!(err, ApplyError::RevisionNotFound(id) if id == missing),
            "expected RevisionNotFound, got {err:?}"
        );
    }

    #[tokio::test]
    async fn apply_compiles_cedar() {
        // Re-verifies the happy-path post-condition: `cedar_text` is
        // populated with the printer's output. Pinned separately so a
        // future tweak to the happy-path assertions doesn't drop this
        // contract.
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = minimal_manifest_yaml("agent-cedar");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect("apply ok");

        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        let cedar_text = fetched.cedar_text.expect("cedar_text populated");
        // The exact bytes come from the printer; we only pin the
        // properties that matter here. The persisted `cedar_text` column is
        // the COMBINED canonical doc (manifest_hash input + /schema preview),
        // so it still carries the `# printer_version` header.
        assert!(!cedar_text.is_empty(), "cedar_text must be non-empty");
        assert!(
            cedar_text.contains("# printer_version:"),
            "agent_revisions.cedar_text stays the combined doc"
        );

        // R72: the hook (→ cedar_policies / bundle) gets the POLICIES-ONLY
        // text, NOT the combined doc — it must be loadable Cedar with no `#`
        // header and no `entity` schema block.
        let writes = hooks.cedar_writes.lock().expect("mutex").clone();
        assert_eq!(writes.len(), 1);
        let stored_policy = &writes[0].2;
        assert!(
            !stored_policy.contains("# printer_version:"),
            "cedar_policies text must not carry the `#` header"
        );
        assert!(
            !stored_policy.contains("entity "),
            "cedar_policies text must not carry the schema block"
        );
        // The loadability contract (PolicySet::from_str on the emitter
        // output) is exercised in agentum-manifest's printer tests, which
        // already depend on `cedar-policy`. Here we keep the cheaper
        // structural checks that prove the apply path stores the
        // policies-only text rather than the combined doc.

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn apply_atomic_live_swap() {
        // Pre-existing live revision must be cleared by the apply
        // step; exactly one row ends with `is_live = TRUE`.
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Seed the prior live row.
        let prior_yaml = minimal_manifest_yaml("agent-prior");
        let prior_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Live,
            true,
            &prior_yaml,
        )
        .await;

        // Seed the new approved revision.
        let new_yaml = minimal_manifest_yaml("agent-prior"); // same slug ok
        let new_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &new_yaml,
        )
        .await;

        let hooks = NoopBroadcastHooks;
        apply_revision(&pool, &hooks, new_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect("apply ok");

        // Exactly one live row, and it's the new one.
        let live_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM agent_revisions \
             WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(live_count.0, 1, "exactly one live row after swap");

        let new = agent_revisions::get_by_id(&pool, new_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert!(new.is_live);
        assert_eq!(new.state, "live");

        let prior = agent_revisions::get_by_id(&pool, prior_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert!(!prior.is_live, "prior revision no longer live");
        // The prior revision's state remains `live` — we don't
        // demote it here. (Rollback semantics are separate; the apply
        // step only flips the `is_live` flag.)

        cleanup(&pool, tenant_id).await;
    }

    /// POLR-1 revert-as-forward core guarantee: a rollback creates a NEW
    /// revision carrying the prior-good manifest (A), runs it through the
    /// SAME `apply_revision` path, and lands it `live` with the persisted
    /// manifest byte-equal to A — while the bad revision (B) is no longer
    /// live. History is never mutated. This exercises the central
    /// invariant the API `perform_rollback` handler relies on: feeding A's
    /// manifest into a fresh Approved revision and applying it restores A.
    #[tokio::test]
    async fn revert_as_forward_restores_prior_manifest_and_goes_live() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Revision A — the prior good shape (live).
        let manifest_a = minimal_manifest_yaml("agent-revert");
        let rev_a = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Live,
            false,
            &manifest_a,
        )
        .await;

        // Revision B — the bad shape that went live after A.
        let manifest_b = minimal_manifest_yaml("agent-revert-bad");
        let rev_b = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Live,
            true,
            &manifest_b,
        )
        .await;

        // Revision C — the revert-as-forward revision the handler would
        // create: a fresh Approved revision carrying A's manifest, parented
        // on the bad revision B so the chain threads A → B → C.
        let rev_c = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &manifest_a,
        )
        .await;
        sqlx::query("UPDATE agent_revisions SET parent_revision_id = $1 WHERE revision_id = $2")
            .bind(rev_b)
            .bind(rev_c)
            .execute(&pool)
            .await
            .expect("set parent");

        let hooks = Arc::new(MemoryApplyHooks::default());
        apply_revision(&pool, hooks.as_ref(), rev_c, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect("revert apply ok");

        // C is live and carries A's manifest verbatim.
        let c = agent_revisions::get_by_id(&pool, rev_c)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(c.state, "live", "revert revision is live");
        assert!(c.is_live, "revert revision flagged is_live");
        assert_eq!(
            c.manifest_yaml, manifest_a,
            "revert revision manifest is byte-equal to prior good revision A"
        );

        // Exactly one live row, and the bad revision B is no longer it.
        let live_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM agent_revisions \
             WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(live_count.0, 1, "exactly one live row after revert");

        let b = agent_revisions::get_by_id(&pool, rev_b)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert!(!b.is_live, "bad revision B no longer live");

        // History never mutated: A's row is untouched.
        let a = agent_revisions::get_by_id(&pool, rev_a)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(a.manifest_yaml, manifest_a, "A's manifest is unchanged");

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn apply_advisory_lock_blocks_concurrent() {
        // Two concurrent apply calls on the same `(tenant, agent)`
        // pair: the advisory lock serializes them; the loser sees its
        // state-machine CAS fail (the first call has already moved
        // the revision off `approved`).
        //
        // We seed TWO approved revisions for the same agent. Each
        // call uses its own revision_id. The advisory lock ensures
        // the writes to `agent_revisions` for the same agent
        // serialize; the second caller successfully applies its own
        // revision because the lock is released after the first one
        // commits, but the FIRST caller's revision is the one that
        // ends as the prior-live by the time the second flips.
        //
        // The narrower assertion: at the end, EXACTLY ONE revision is
        // `is_live = TRUE` for that `(tenant, agent)`. That's the
        // load-bearing invariant.
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = minimal_manifest_yaml("agent-lock");
        let rev_a = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;
        let rev_b = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let pool_a = pool.clone();
        let pool_b = pool.clone();
        let project_a = Uuid::new_v4();
        let project_b = Uuid::new_v4();
        let h_a = tokio::spawn(async move {
            apply_revision(
                &pool_a,
                &NoopBroadcastHooks,
                rev_a,
                Uuid::new_v4(),
                project_a,
            )
            .await
        });
        let h_b = tokio::spawn(async move {
            apply_revision(
                &pool_b,
                &NoopBroadcastHooks,
                rev_b,
                Uuid::new_v4(),
                project_b,
            )
            .await
        });
        let r_a = h_a.await.expect("join a");
        let r_b = h_b.await.expect("join b");

        // Both calls operate on independent revision_ids, so both
        // can succeed legitimately — the lock guarantees the
        // `is_live` swap happens serially, not that one fails. The
        // load-bearing invariant: at most one live row at any
        // moment, and exactly one at the end.
        let live_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM agent_revisions \
             WHERE tenant_id = $1 AND agent_id = $2 AND is_live = TRUE",
        )
        .bind(tenant_id)
        .bind(agent_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(
            live_count.0, 1,
            "exactly one live row after two concurrent applies (results: a={r_a:?}, b={r_b:?})"
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn apply_surfaces_hook_failure() {
        // If `put_cedar_policy` fails, the apply step returns
        // ApplyError::Hook and the revision sits at `applied` (the
        // state-machine transition before the hook call has already
        // landed; the operator investigates and either retries or
        // pushes a fixed manifest).
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let yaml = minimal_manifest_yaml("agent-hookfail");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        *hooks.fail_cedar.lock().expect("mutex") = true;
        let err = apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect_err("must surface hook failure");
        assert!(
            matches!(&err, ApplyError::Hook { stage, .. } if *stage == "put_cedar_policy"),
            "expected Hook {{ stage = put_cedar_policy }}, got {err:?}"
        );

        // Revision is parked at `applied`.
        let fetched = agent_revisions::get_by_id(&pool, revision_id)
            .await
            .expect("get_by_id ok")
            .expect("row exists");
        assert_eq!(fetched.state, "applied");
        assert!(
            fetched.cedar_text.is_some(),
            "cedar_text populated before hook fired"
        );

        cleanup(&pool, tenant_id).await;
    }

    // ── W04: declared_tools writeback ─────────────────────────────────

    /// Manifest yaml carrying explicit capabilities + tools so the
    /// printer's fold-into-Cedar and the writeback path both see a
    /// non-empty union.
    fn manifest_yaml_with_tools(slug: &str, cap_id: &str, tools: &[&str]) -> String {
        let tool_lines = tools
            .iter()
            .map(|t| format!("        - {t}"))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  \
               name: {slug}\n\
             spec:\n  \
               runtime:\n    \
                 binding_mode: orchestrator\n    \
                 entry: main\n  \
               capabilities:\n    \
                 - id: {cap_id}\n      \
                   default_enabled: false\n      \
                   risk: medium\n      \
                   tools:\n{tool_lines}\n\
             "
        )
    }

    /// Seed a row in `agents` matching the apply-step's bind shape so
    /// the writeback UPDATE actually finds a target row. The schema is
    /// the production `migrations/001_agents.sql` shape (`agent_id`
    /// TEXT, `declared_tools` TEXT JSON default `'[]'`).
    async fn seed_agent_row(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_id: Uuid,
        initial_tools_json: &str,
    ) {
        let now = chrono::Utc::now().to_rfc3339();
        // Use ON CONFLICT so the same (tenant, agent) used across two
        // sequential applies in `apply_writeback_overwrites_prior_set`
        // doesn't trip the PRIMARY KEY on the second seed.
        sqlx::query(
            "INSERT INTO agents (\
                agent_id, tenant_id, name, owner_email, declared_tools, \
                public_key_pem, private_key_enc, created_at, updated_at\
             ) VALUES ($1, $2, $3, $4, $5, '', '', $6, $6) \
             ON CONFLICT (agent_id) DO UPDATE SET declared_tools = EXCLUDED.declared_tools",
        )
        .bind(agent_id.to_string())
        .bind(tenant_id.to_string())
        // `name` is UNIQUE in the test fixture's schema; randomise.
        .bind(format!("agent-{}", agent_id.simple()))
        .bind("test@lupid.local")
        .bind(initial_tools_json)
        .bind(&now)
        .execute(pool)
        .await
        .expect("seed agents row");
    }

    async fn read_declared_tools(pool: &PgPool, agent_id: Uuid) -> Option<Vec<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT declared_tools FROM agents WHERE agent_id = $1")
                .bind(agent_id.to_string())
                .fetch_optional(pool)
                .await
                .expect("select declared_tools");
        row.and_then(|(s,)| serde_json::from_str::<Vec<String>>(&s).ok())
    }

    async fn cleanup_agent(pool: &PgPool, agent_id: Uuid) {
        let _ = sqlx::query("DELETE FROM agents WHERE agent_id = $1")
            .bind(agent_id.to_string())
            .execute(pool)
            .await;
    }

    /// Apply a revision with `declared_tools: [tool_a, tool_b]` and
    /// assert the writeback lands both names on the `agents` row.
    #[tokio::test]
    async fn apply_writes_declared_tools_back_to_agents_row() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;

        let yaml = manifest_yaml_with_tools("agent-w04", "search", &["tool_a", "tool_b"]);
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect("apply ok");

        let tools = read_declared_tools(&pool, agent_id)
            .await
            .expect("declared_tools populated");
        // BTreeSet ordering => sorted.
        assert_eq!(tools, vec!["tool_a".to_string(), "tool_b".to_string()]);

        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Regression: revision N has `[a, b]`, revision N+1 has `[c]`.
    /// After the second apply the bundle must reflect `[c]`, not the
    /// union (`[a, b, c]`) and not the prior set (`[a, b]`).
    #[tokio::test]
    async fn apply_writeback_overwrites_prior_set() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;

        // ── Revision N: [a, b] ────────────────────────────────────
        let yaml_n = manifest_yaml_with_tools("agent-w04-rev", "search", &["a", "b"]);
        let rev_n = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml_n,
        )
        .await;
        let hooks = MemoryApplyHooks::default();
        // Use the same `project_id` across both applies so revisions N and
        // N+1 land under the same project — mirrors a real revision chain.
        let project_id = Uuid::new_v4();
        apply_revision(&pool, &hooks, rev_n, Uuid::new_v4(), project_id)
            .await
            .expect("apply N ok");
        let after_n = read_declared_tools(&pool, agent_id).await.expect("row");
        assert_eq!(after_n, vec!["a".to_string(), "b".to_string()]);

        // ── Revision N+1: [c] ─────────────────────────────────────
        let yaml_n1 = manifest_yaml_with_tools("agent-w04-rev2", "search", &["c"]);
        let rev_n1 = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml_n1,
        )
        .await;
        apply_revision(&pool, &hooks, rev_n1, Uuid::new_v4(), project_id)
            .await
            .expect("apply N+1 ok");
        let after_n1 = read_declared_tools(&pool, agent_id).await.expect("row");
        assert_eq!(
            after_n1,
            vec!["c".to_string()],
            "post-apply must reflect ONLY the new revision's set"
        );

        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Manifest with NO capabilities/tools — the derived set is `[]`,
    /// and the writeback persists `[]`. Per
    /// `agentum-authz::check_declared_tools`, an empty list means
    /// "unconstrained", not "deny-all"; the writeback MUST not
    /// substitute a sentinel.
    #[tokio::test]
    async fn apply_empty_declared_tools_writes_empty_set() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        // Pre-existing declared_tools — proves the writeback clears it
        // to the new (empty) set rather than leaving it stale.
        seed_agent_row(&pool, tenant_id, agent_id, "[\"old_tool\"]").await;

        let yaml = minimal_manifest_yaml("agent-w04-empty");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;
        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), Uuid::new_v4())
            .await
            .expect("apply ok");

        let tools = read_declared_tools(&pool, agent_id).await.expect("row");
        assert!(
            tools.is_empty(),
            "empty manifest must write `[]`, not a sentinel; got {tools:?}"
        );

        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    // ── S3-19: capability registry + closure writeback ───────────────

    /// Manifest with 3 capabilities, one of which has a `parent_id`
    /// hierarchy edge and one of which has a `requires` dep. After
    /// apply, the `capabilities` table holds all three rows and the
    /// `capability_closure` table holds the expected self-edges + the
    /// proper ancestor edge for the parented capability.
    #[tokio::test]
    async fn apply_writes_capabilities_and_closure() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_name = "agent-s3-19";

        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;

        // Manifest with `root` (top-level), `child` (parented under
        // `root`), and `dependent` (requires `root`). Each cap declares
        // a single tool name so the 1:1 tool↔capability binding
        // invariant holds.
        let yaml = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: root\n      default_enabled: true\n      risk: low\n      tools: [t_root]\n    \
                 - id: child\n      parent_id: root\n      default_enabled: false\n      risk: medium\n      tools: [t_child]\n    \
                 - id: dependent\n      requires: [root]\n      default_enabled: false\n      risk: high\n      tools: [t_dep]\n"
        );

        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), project_id)
            .await
            .expect("apply ok");

        // Three capability rows are present under this
        // (tenant, project, revision).
        let caps = agentum_capabilities::registry::list_by_revision(
            &pool,
            tenant_id,
            project_id,
            revision_id,
        )
        .await
        .expect("list_by_revision ok");
        assert_eq!(caps.len(), 3, "three capabilities written; got {caps:?}");
        let cap_ids: std::collections::BTreeSet<_> =
            caps.iter().map(|c| c.capability_id.as_str()).collect();
        assert!(cap_ids.contains("root"));
        assert!(cap_ids.contains("child"));
        assert!(cap_ids.contains("dependent"));

        // Closure rows include self-edges for all three + one proper
        // ancestor edge (`root` → `child` at depth 1). `dependent`'s
        // `requires` is NOT a closure edge — closure tracks
        // `parent_id` only.
        let closure_rows: Vec<(String, String, i32)> = sqlx::query_as(
            "SELECT ancestor, descendant, depth FROM capability_closure \
             WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
             ORDER BY ancestor, descendant, depth",
        )
        .bind(tenant_id)
        .bind(project_id)
        .bind(revision_id)
        .fetch_all(&pool)
        .await
        .expect("closure select");
        // Self-edges: (root, root, 0), (child, child, 0), (dependent,
        // dependent, 0). Ancestor edge: (root, child, 1). Total = 4.
        assert_eq!(
            closure_rows.len(),
            4,
            "expected 3 self-edges + 1 parent edge; got {closure_rows:?}"
        );
        assert!(
            closure_rows
                .iter()
                .any(|(a, d, dp)| a == "root" && d == "child" && *dp == 1),
            "missing (root → child, depth=1); got {closure_rows:?}"
        );

        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Manifest with `capabilities: []` apply succeeds and writes zero
    /// rows into the capability + closure tables.
    #[tokio::test]
    async fn apply_empty_capabilities_writes_zero_rows() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();

        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;

        let yaml = minimal_manifest_yaml("agent-s3-19-empty");
        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), project_id)
            .await
            .expect("apply ok");

        let caps = agentum_capabilities::registry::list_by_revision(
            &pool,
            tenant_id,
            project_id,
            revision_id,
        )
        .await
        .expect("list_by_revision ok");
        assert!(
            caps.is_empty(),
            "empty manifest must write zero capability rows; got {caps:?}"
        );

        let closure_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM capability_closure \
             WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3",
        )
        .bind(tenant_id)
        .bind(project_id)
        .bind(revision_id)
        .fetch_one(&pool)
        .await
        .expect("closure count");
        assert_eq!(
            closure_count.0, 0,
            "empty manifest must write zero closure rows"
        );

        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Truncate the capability + closure tables for a tenant between
    /// tests. The closure table has an FK on capabilities so order
    /// matters; we wipe closure first, then capabilities.
    async fn cleanup_capabilities(pool: &PgPool, tenant_id: Uuid) {
        let _ = sqlx::query("DELETE FROM capability_closure WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM capabilities WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    // ── S3-22: per-scope effective-set backfill ──────────────────────

    /// Wipe the per-scope state + materialized effective-set rows
    /// between tests. `customer_capability_state` has an FK on
    /// `projects(project_id)` ON DELETE CASCADE, but the tests don't
    /// create a projects row — we seed `customer_capability_state` via
    /// raw INSERT. Wipe by `tenant_id` to be safe.
    async fn cleanup_scope_state(pool: &PgPool, tenant_id: Uuid) {
        let _ = sqlx::query("DELETE FROM customer_effective_capabilities WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM customer_capability_state WHERE tenant_id = $1")
            .bind(tenant_id)
            .execute(pool)
            .await;
    }

    /// Seed the `tenants → workspaces → projects` ancestor chain so the
    /// `customer_capability_state` FK on `projects(project_id)` is
    /// satisfied. Idempotent via `ON CONFLICT DO NOTHING`.
    async fn seed_project_row(pool: &PgPool, tenant_id: Uuid, project_id: Uuid) {
        let tenant_text = tenant_id.to_string();
        let workspace_id = Uuid::new_v4();

        // tenants — required parent of workspaces.
        let _ = sqlx::query(
            "INSERT INTO tenants (tenant_id, name, tier) \
             VALUES ($1, $2, 'free') \
             ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(&tenant_text)
        .bind(format!("test-tenant-{}", tenant_id.simple()))
        .execute(pool)
        .await;

        // workspaces — required parent of projects.
        let _ = sqlx::query(
            "INSERT INTO workspaces \
               (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1, $2, $3, $4, 'test@lupid.local') \
             ON CONFLICT (workspace_id) DO NOTHING",
        )
        .bind(workspace_id)
        .bind(&tenant_text)
        .bind(format!("ws-{}", workspace_id.simple()))
        .bind(format!("ws-{}", workspace_id.simple()))
        .execute(pool)
        .await;

        // projects — direct parent of customer_capability_state.
        let _ = sqlx::query(
            "INSERT INTO projects \
               (project_id, workspace_id, tenant_id, name, slug, archetype, created_by_email) \
             VALUES ($1, $2, $3, $4, $5, 'agent', 'test@lupid.local') \
             ON CONFLICT (project_id) DO NOTHING",
        )
        .bind(project_id)
        .bind(workspace_id)
        .bind(&tenant_text)
        .bind(format!("project-{}", project_id.simple()))
        .bind(format!("project-{}", project_id.simple()))
        .execute(pool)
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_override(
        pool: &PgPool,
        tenant_id: Uuid,
        project_id: Uuid,
        agent_name: &str,
        scope_dim: &str,
        scope_val: &str,
        capability_id: &str,
        enabled: bool,
    ) {
        sqlx::query(
            "INSERT INTO customer_capability_state \
               (tenant_id, project_id, agent_name, scope_dimension, scope_value, \
                capability_id, enabled, set_by_actor_id, set_by_actor_role, set_via) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'api') \
             ON CONFLICT (tenant_id, project_id, scope_dimension, scope_value, capability_id) \
             DO UPDATE SET enabled = EXCLUDED.enabled",
        )
        .bind(tenant_id)
        .bind(project_id)
        .bind(agent_name)
        .bind(scope_dim)
        .bind(scope_val)
        .bind(capability_id)
        .bind(enabled)
        .bind("test-actor")
        .bind("operator")
        .execute(pool)
        .await
        .expect("seed customer_capability_state");
    }

    async fn read_effective_set(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_name: &str,
        scope_dim: &str,
        scope_val: &str,
    ) -> Option<(Vec<String>, Vec<u8>, Uuid)> {
        sqlx::query_as(
            "SELECT effective_set, set_hash, revision_id \
             FROM customer_effective_capabilities \
             WHERE tenant_id = $1 AND agent_name = $2 \
               AND scope_dimension = $3 AND scope_value = $4",
        )
        .bind(tenant_id)
        .bind(agent_name)
        .bind(scope_dim)
        .bind(scope_val)
        .fetch_optional(pool)
        .await
        .expect("select effective set")
    }

    /// 0 active scopes → no `customer_effective_capabilities` rows,
    /// no `publish_capability_changes` call.
    #[tokio::test]
    async fn apply_backfill_zero_active_scopes_is_noop() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_name = "agent-s3-22-empty";

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;

        let yaml = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: root\n      default_enabled: true\n      risk: low\n      tools: [t_root]\n"
        );

        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), project_id)
            .await
            .expect("apply ok");

        // No effective-set rows written.
        let count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM customer_effective_capabilities WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count");
        assert_eq!(count.0, 0, "no active scopes => zero backfill rows");

        // `publish_capability_changes` never invoked.
        let pubs = hooks.capability_publishes.lock().expect("mutex").clone();
        assert!(
            pubs.is_empty(),
            "no active scopes => no publish_capability_changes; got {pubs:?}"
        );

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// N active scopes (each with at least one override) → N
    /// `customer_effective_capabilities` rows + exactly one
    /// `publish_capability_changes` call carrying N entries.
    #[tokio::test]
    async fn apply_backfill_n_active_scopes_emits_n_events() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_name = "agent-s3-22-n";

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;
        seed_project_row(&pool, tenant_id, project_id).await;

        // Pre-seed two active scopes BEFORE apply — they reference a
        // capability that the manifest declares (cap.A).
        for scope_val in ["scope-x", "scope-y"] {
            seed_override(
                &pool, tenant_id, project_id, agent_name, "tenant", scope_val, "cap.A", false,
            )
            .await;
        }

        let yaml = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: cap.A\n      default_enabled: true\n      risk: low\n      tools: [t_a]\n    \
                 - id: cap.B\n      default_enabled: true\n      risk: low\n      tools: [t_b]\n"
        );

        let revision_id = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, revision_id, Uuid::new_v4(), project_id)
            .await
            .expect("apply ok");

        // Each scope: cap.A overridden to false, cap.B defaults to true.
        // Expected effective set = {"cap.B"}.
        let expected: Vec<String> = vec!["cap.B".to_string()];
        for scope_val in ["scope-x", "scope-y"] {
            let row = read_effective_set(&pool, tenant_id, agent_name, "tenant", scope_val)
                .await
                .unwrap_or_else(|| panic!("missing effective_set row for {scope_val}"));
            assert_eq!(row.0, expected, "scope {scope_val} effective set");
            assert_eq!(row.2, revision_id, "scope {scope_val} revision_id stamp");
            // Hash determinism: matches compute_set_hash over the same
            // sorted set.
            let mut set: BTreeSet<String> = BTreeSet::new();
            for cap in &expected {
                set.insert(cap.clone());
            }
            assert_eq!(
                row.1,
                agentum_capabilities::cache::compute_set_hash(&set),
                "scope {scope_val} hash matches canonical algorithm",
            );
        }

        // Exactly one publish_capability_changes call, carrying the 2
        // scopes with their hex hashes. Hashes are deterministic and
        // identical (both scopes have the same effective set).
        let pubs = hooks.capability_publishes.lock().expect("mutex").clone();
        assert_eq!(pubs.len(), 1, "one publish call; got {pubs:?}");
        let mut scope_values: Vec<String> = pubs[0].iter().map(|(s, _)| s.clone()).collect();
        scope_values.sort();
        assert_eq!(
            scope_values,
            vec!["scope-x".to_string(), "scope-y".to_string()]
        );
        let mut set: BTreeSet<String> = BTreeSet::new();
        set.insert("cap.B".to_string());
        let expected_hex = hex::encode(agentum_capabilities::cache::compute_set_hash(&set));
        for (_, hash_hex) in &pubs[0] {
            assert_eq!(
                hash_hex, &expected_hex,
                "wire-format hex hash matches compute_set_hash"
            );
        }

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Stale-override survival: rev1 declares cap.A, customer overrides
    /// cap.A=false for scope-x, rev2 removes cap.A. After rev2 apply
    /// the effective set for scope-x must not include cap.A, and the
    /// stale `customer_capability_state` row is preserved (per S3-22
    /// § Risk — cleanup is a future operator-tooling concern; S3-09's
    /// "unknown cap → safe-deny" handles the row at evaluate time).
    #[tokio::test]
    async fn apply_backfill_stale_override_preserved_but_inert() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_name = "agent-s3-22-stale";

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;
        seed_project_row(&pool, tenant_id, project_id).await;

        // ── Revision 1: cap.A + cap.B ─────────────────────────────
        let yaml1 = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: cap.A\n      default_enabled: true\n      risk: low\n      tools: [t_a]\n    \
                 - id: cap.B\n      default_enabled: true\n      risk: low\n      tools: [t_b]\n"
        );
        let rev1 = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml1,
        )
        .await;

        // Override cap.A=false for scope-x BEFORE the rev1 apply.
        seed_override(
            &pool, tenant_id, project_id, agent_name, "tenant", "scope-x", "cap.A", false,
        )
        .await;

        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, rev1, Uuid::new_v4(), project_id)
            .await
            .expect("rev1 apply ok");

        // After rev1: effective_set = {"cap.B"} (cap.A overridden off).
        let after1 = read_effective_set(&pool, tenant_id, agent_name, "tenant", "scope-x")
            .await
            .expect("row present");
        assert_eq!(after1.0, vec!["cap.B".to_string()]);

        // ── Revision 2: REMOVE cap.A, keep cap.B ──────────────────
        // Distinct slug because `agents.name` is UNIQUE in the test
        // fixture schema; metadata.name only affects the manifest's
        // own slug (used as `agent_name` for the capability rows).
        let yaml2 = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: cap.B\n      default_enabled: true\n      risk: low\n      tools: [t_b]\n"
        );
        let rev2 = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml2,
        )
        .await;
        apply_revision(&pool, &hooks, rev2, Uuid::new_v4(), project_id)
            .await
            .expect("rev2 apply ok");

        // After rev2: cap.A no longer in capability_rows; effective
        // set computed against new tree is still {"cap.B"} — the stale
        // override on cap.A resolves to safe-deny per S3-09 and does
        // not appear in the materialized set.
        let after2 = read_effective_set(&pool, tenant_id, agent_name, "tenant", "scope-x")
            .await
            .expect("row present post-rev2");
        assert_eq!(after2.0, vec!["cap.B".to_string()]);
        assert!(
            !after2.0.iter().any(|c| c == "cap.A"),
            "removed cap must not appear in materialized effective set"
        );
        assert_eq!(after2.2, rev2, "row stamped with rev2 revision_id");

        // Stale override row is preserved (admin tooling cleanup is
        // S3-24+ per spec).
        let stale: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM customer_capability_state \
             WHERE tenant_id = $1 AND project_id = $2 \
               AND scope_dimension = 'tenant' AND scope_value = 'scope-x' \
               AND capability_id = 'cap.A'",
        )
        .bind(tenant_id)
        .bind(project_id)
        .fetch_one(&pool)
        .await
        .expect("count stale override");
        assert_eq!(stale.0, 1, "stale customer_capability_state row preserved");

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Hash determinism: two applies of the same capability tree
    /// against the same overrides produce the same `set_hash`. This is
    /// a regression guard on S3-10's `compute_set_hash`.
    #[tokio::test]
    async fn apply_backfill_hash_is_deterministic() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let project_id = Uuid::new_v4();
        let agent_name = "agent-s3-22-hash";

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        seed_agent_row(&pool, tenant_id, agent_id, "[]").await;
        seed_project_row(&pool, tenant_id, project_id).await;
        seed_override(
            &pool, tenant_id, project_id, agent_name, "tenant", "scope-z", "cap.A", false,
        )
        .await;

        let yaml = format!(
            "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: {agent_name}\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: cap.A\n      default_enabled: true\n      risk: low\n      tools: [t_a]\n    \
                 - id: cap.B\n      default_enabled: true\n      risk: low\n      tools: [t_b]\n"
        );

        let rev1 = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;
        let hooks = MemoryApplyHooks::default();
        apply_revision(&pool, &hooks, rev1, Uuid::new_v4(), project_id)
            .await
            .expect("rev1 apply ok");
        let h1 = read_effective_set(&pool, tenant_id, agent_name, "tenant", "scope-z")
            .await
            .expect("row")
            .1;

        // Apply a second revision with the identical capability tree.
        let rev2 = seed_revision(
            &pool,
            tenant_id,
            agent_id,
            RevisionState::Approved,
            false,
            &yaml,
        )
        .await;
        apply_revision(&pool, &hooks, rev2, Uuid::new_v4(), project_id)
            .await
            .expect("rev2 apply ok");
        let h2 = read_effective_set(&pool, tenant_id, agent_name, "tenant", "scope-z")
            .await
            .expect("row")
            .1;

        assert_eq!(h1, h2, "same effective set => same hash bytes");

        cleanup_scope_state(&pool, tenant_id).await;
        cleanup_capabilities(&pool, tenant_id).await;
        cleanup_agent(&pool, agent_id).await;
        cleanup(&pool, tenant_id).await;
    }

    /// Pure-unit cover for `derive_declared_tools_union`. No DB.
    #[test]
    fn derive_union_dedupes_and_sorts() {
        // Build a manifest by parsing a yaml that exercises both
        // sources: `capabilities[*].tools` and `declared_tools[*].name`.
        let yaml = "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: u\n\
             spec:\n  \
               runtime:\n    binding_mode: orchestrator\n    entry: main\n  \
               capabilities:\n    \
                 - id: a\n      default_enabled: false\n      risk: medium\n      tools: [bravo, alpha]\n    \
                 - id: b\n      default_enabled: false\n      risk: medium\n      tools: [bravo, charlie]\n  \
               declared_tools:\n    \
                 - name: delta\n      capability: a\n    \
                 - name: alpha\n      capability: b\n";
        let manifest = parse(yaml).expect("parse ok");
        let set = derive_declared_tools_union(&manifest);
        assert_eq!(
            set,
            vec![
                "alpha".to_string(),
                "bravo".to_string(),
                "charlie".to_string(),
                "delta".to_string(),
            ]
        );
    }

    #[test]
    fn derive_union_empty_manifest_yields_empty_vec() {
        let yaml = "apiVersion: lupid.dev/v1\n\
             kind: AgentManifest\n\
             metadata:\n  name: e\n\
             spec:\n  runtime:\n    binding_mode: orchestrator\n    entry: main\n";
        let manifest = parse(yaml).expect("parse ok");
        assert!(derive_declared_tools_union(&manifest).is_empty());
    }
}
