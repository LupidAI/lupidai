//! `propose_and_maybe_apply` orchestrator.
//!
//! The single entry point every mutation handler calls to route a
//! direct UI edit through the existing Revisions backbone. Lives in
//! `agentum-revisions` (not `agentum-api`) so the agent_revisions row
//! insert, the cascade SOD check, the state-machine transitions, and the
//! apply orchestration all sit next to the rest of the revisions code and
//! its tests.
//!
//! # Architecture
//!
//! Every "direct PUT" surface in the dashboard (Edit Agent drawer, Policies
//! page, MCP Servers, Addons, Schema, Alert rules, Vault credentials)
//! creates a Revision via this function instead of mutating the target
//! table directly: every permanent change to agent config is "a PR for
//! agents."
//!
//! ## Fast path (self-approve)
//!
//! When the proposing actor's role is at-or-above the project's
//! `approval_threshold_role`, the orchestrator:
//!
//! 1. INSERTs an `agent_revisions` row in state `draft`.
//! 2. Looks up `projects.approval_threshold_role`.
//! 3. Runs the cascade SOD check (`check_sod_with_cascade`). Self-
//!    approval is allowed when the actor's role >= threshold AND the
//!    actor is NOT an Operator (hard invariant).
//! 4. Records a server-attested approval decision via the existing
//!    `approval::record_approval_decision`.
//! 5. Transitions `draft → applied` (skipping the validating/simulating/
//!    awaiting_approval intermediates because the fast-path actor is
//!    self-trusting and the UI surfaces don't need a per-edit Cedar
//!    simulation).
//! 6. Calls the caller-provided [`ApplyStep::apply`] to perform the
//!    actual mutation (e.g. `UPDATE agents SET purpose=$1`). The
//!    transition fires from inside this fn so a partial apply (DB
//!    failure mid-update) rolls the revision state forward to
//!    `rolled_back` via the on-error branch below.
//! 7. Transitions `applied → live`, marks the revision live, runs the
//!    [`ApplyStep::propagate`] hook (best-effort PDP bundle nudge), and
//!    returns [`ProposalOutcome::AppliedLive`].
//!
//! ## Queued path (operator / cascade-disabled admin)
//!
//! When the actor's role is below threshold, the orchestrator:
//!
//! 1. INSERTs the `agent_revisions` row in state `draft`.
//! 2. Transitions `draft → awaiting_approval` directly. The pending
//!    approval row is visible to Owner+ approvers via the existing
//!    Revisions API; once they approve via `lupid revision approve` or
//!    the dashboard's revision detail page, the existing
//!    `apply::apply_revision` orchestrator handles the rest.
//! 3. Returns [`ProposalOutcome::QueuedAwaitingApproval`].
//!
//! Note: the queued path's later "apply" call (after a separate approver
//! signs off) is NOT this orchestrator — it's the existing apply step
//! invoked by the approval handler. The connection point is the
//! `RevisionApplyContext` JSON blob persisted onto the revision row, which
//! tells the future apply step what to re-execute.
//!
//! # `manifest_yaml` for "small edits"
//!
//! The schema requires `manifest_yaml TEXT NOT NULL`. Full manifest
//! pushes via `lupid revision push` populate it with the customer-authored
//! YAML. UI-driven config edits don't have a full manifest to push — they
//! mutate ONE section (capabilities, declared_tools, MCP, etc.). We emit a
//! minimal envelope:
//!
//! ```yaml
//! lupid_internal:
//!   source: "dashboard_edit"
//!   diff_class: "ManifestMetadata"
//!   title: "Edit purpose: 'old' → 'new'"
//!   diff_payload: {...}
//! ```
//!
//! `envelope_hash` is SHA-256 of this canonical YAML envelope. The draft row
//! stores it in the `manifest_hash` column purely as a placeholder; `simulate`
//! later overwrites that column with the real canonical-Cedar hash (OPEN-17).
//! It is not byte-equal to a full-manifest-push hash, but is enough for the
//! idempotency-key semantics on this orchestrator's own writes (no two
//! identical edits land as two distinct revisions in flight at once). Callers
//! must not compare `manifest_hash` across rows until both are in state
//! ≥ `simulating`.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::approval::{check_sod_with_cascade, record_self_approval_decision, CascadeRole};
use crate::dao::approval_keys::PgApprovalKeysDao;
use crate::dao::revision_events::{
    insert as insert_revision_event, last_event_for_tenant, NewRevisionEvent,
};
use crate::error::{RevisionError, RevisionResult};
use crate::hash_chain::{canonicalize, compute_row_hash, GENESIS_HASH};
use crate::state::RevisionState;
use crate::state_machine;

/// Shape of the small-edit change being proposed.
///
/// Matches the seven direct-edit surfaces. The `manifest_yaml` envelope
/// tags the row with this so the future approver UI can render an
/// appropriate diff view and the audit log carries a useful event type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposedDiffClass {
    /// Agent metadata edits (purpose, framework, capabilities,
    /// declared_tools, data_classes, trust_level, owner_email).
    ///
    /// POLR-4: retained for backwards compatibility. The `update_agent`
    /// handler now routes to the finer-grained [`Self::AgentMetaOnly`] /
    /// [`Self::AgentCapabilityChange`] split so an edit's blast radius is
    /// explicit in the diff class. Existing callers that still emit
    /// `ManifestMetadata` keep their prior fast-path behaviour.
    ManifestMetadata,
    /// Purpose / name / framework / owner_email / trust_level / data_classes
    /// edits that provably do NOT change `capabilities` or `declared_tools`.
    /// These cannot widen the enforcement surface.
    AgentMetaOnly,
    /// Agent metadata edit that changes `capabilities` and/or
    /// `declared_tools` — it alters the enforcement surface (PDP
    /// `EnforcementBundle.declared_tools`, Cedar principal `capabilities`
    /// set). POLR-4/D1 wants this routed to the always-queue path; that flip
    /// is gated on the queued console-edit apply re-executing the mutation
    /// (see [`fast_path_eligible`]). Carrying it as a distinct class now means
    /// the routing decision lives in one place when the prerequisite lands.
    AgentCapabilityChange,
    /// GATE-1: an agent edit that **WIDENS** the enforceable surface —
    /// `declared_tools` and/or `capabilities` gain at least one entry the agent
    /// did not already have. Always queues for a distinct approver, mirroring
    /// [`Self::PostureWeakening`]: adding to the allowlist is the DANGEROUS
    /// direction, because the declared-tools set is exactly what the PDP fence
    /// enforces (`EnforcementBundle.declared_tools`). Narrowing the set, or
    /// re-sending an unchanged one, stays [`Self::AgentCapabilityChange`]
    /// (fast-path eligible) — removing a tool cannot grant new reach.
    ///
    /// Replayable on the queued path by the SAME agent-metadata replay as
    /// `AgentCapabilityChange` (the persisted `UpdateAgentRequest` in
    /// `diff_payload`), so approval genuinely applies the edit.
    ToolSurfaceWidening,
    /// Posture change that WEAKENS governance: `enforce → observe` or
    /// `enforce → inherit` (the per-agent override cleared back to the global
    /// `gateway_mode`). Always queues for a second approver regardless of the
    /// tenant's two-person setting (asymmetric F-4): disabling enforcement is
    /// the high-blast-radius direction an attacker or mistake would take, so it
    /// is never fast-path-eligible. A TIGHTENING flip (anything → `enforce`)
    /// stays [`Self::AgentCapabilityChange`] — fast-path-eligible, queued only
    /// by the cascade-SOD threshold when two-person is ON.
    PostureWeakening,
    /// Task J (J-2): a posture change that STRENGTHENS governance and changes
    /// nothing else — `observe → enforce`, `NULL → enforce`, or `observe →
    /// cleared` where a cleared posture means enforce. Re-arming enforcement
    /// is the safe direction, so it applies immediately for an at-threshold
    /// actor and is exempt from the tenant's two-person switch
    /// ([`two_person_exempt`]). The cascade-SOD role threshold still applies.
    PostureStrengthening,
    /// Operator-authored Cedar policy edits via the Policies page.
    /// Writes go to `cedar_policies` rows with `source='operator_authored'`.
    CedarPolicy,
    /// MCP server inventory CRUD.
    McpInventory,
    /// Addon enable/disable at any scope.
    AddonState,
    /// Alert rule create/update/delete.
    AlertRule,
    /// Identity schema install.
    IdentitySchema,
    /// Vault credential source registration.
    /// NOTE: vault LEASE issue/revoke remains runtime-direct;
    /// only credential-source REGISTRATION is revision-gated.
    VaultCredential,
    /// Per-scope capability enable/disable (`PUT .../capabilities/:cap_id`).
    ///
    /// POLR-2 (owner decision D4): a toggle flips `customer_capability_state`
    /// for a `(scope_dimension, scope_value)` and re-publishes the scope's
    /// effective set. Routed through the gate so every toggle is a recorded,
    /// signed (POLR-3) revision instead of a direct write. Fully replayable
    /// from `diff_payload = {scope_dimension, scope_value, capability_id,
    /// enabled}` — the payload is non-secret and carries everything the
    /// queued-apply replay needs to re-execute the toggle.
    CapabilityToggle,
    /// Tenant- or workspace-scope settings change that touches an
    /// enforcement / compliance-critical lever (F-39/F-40, owner-decided:
    /// RISK-KEY the two-person gate). The critical set is `mcp_fence_enabled`
    /// (disables the MCP tool fence tenant-wide), the compliance profile
    /// selection + audit-retention overrides, the `require_two_person` switch
    /// itself, and the workspace `cascade_tenant_admins` authority lever.
    ///
    /// Unlike the scope-keyed routing that previously let tenant/workspace
    /// settings apply directly, this class ALWAYS queues for a second approver
    /// (`fast_path_eligible` returns false) regardless of scope — the
    /// highest-blast-radius surface must be at least as gated as a project
    /// `approval_threshold_role` tweak. Fully replayable from a non-secret
    /// `diff_payload` carrying only the critical fields being changed (booleans
    /// / profile name / retention ints), so the queued path re-executes the
    /// settings UPDATE on approval. Non-critical settings in the same scope
    /// keep applying directly.
    EnforcementCriticalSetting,
    /// Task D (2026-10-07): a per-tenant shell command catalog override that
    /// LOWERS a sub-action's approval tier, classifies an uncatalogued
    /// command, or deletes an override whose catalog tier is lower. Raising
    /// risk is written immediately and never creates a revision. ALWAYS
    /// queues (`fast_path_eligible` returns false); the only single-actor
    /// path is the approve-time low-risk self-approval gate (tenant setting
    /// `allow_self_approve_low_risk_shell`, Owner/TenantSuperAdmin, never a
    /// hard-floor entry). Replayable from a non-secret `diff_payload`
    /// (`{op: "upsert"|"delete", action, tier, reason}`).
    ShellCatalogOverride,
}

/// Diff classes the console fast path may apply directly. A class is
/// eligible iff its `ApplyStep` provably cannot touch (a) the
/// manifest-compiled `agent_revisions.cedar_text` channel or (b) the
/// revision-anchored capability tree (`capabilities`,
/// `capability_closure`, `customer_effective_capabilities`). Those two
/// surfaces are functions of a parsed `AgentManifest` and may only
/// change via `apply::apply_revision` (manifest push → approve → apply).
/// `CedarPolicy` is eligible because the Policies-page steps write the
/// *operator_authored* `cedar_policies` channel through
/// `cedar_policy_write::write_cedar_policy` (pg_notify → reload → SSE),
/// not the manifest-compiled channel.
///
/// EXHAUSTIVE on purpose — adding a `ProposedDiffClass` variant forces
/// a routing decision here at compile time. A capability-bearing class
/// MUST return false (routed to the queued path → full apply).
///
/// POLR-4 (owner decision D1) + POLR-4b — the D1 flip:
///
/// D1 wants `CedarPolicy`, `IdentitySchema`, and capability/declared_tools
/// changes (`AgentCapabilityChange`) to ALWAYS queue for a second approver,
/// with an Owner break-glass override that records a signed `break_glass`
/// decision row.
///
/// POLR-4b built the queued-apply re-execution keystone: the queued path's
/// apply (`apply::apply_revision` → `apply_lupid_internal_revision`) now
/// REPLAYS the persisted `(diff_class, diff_payload)` envelope through
/// `ApplyHooks::replay_console_edit` before the `is_live` swap, so a queued
/// console edit actually applies instead of swapping `is_live` over nothing.
///
/// With replay in place, `CedarPolicy` and `AgentCapabilityChange` flip to
/// `false` here — both are provably replayable from their persisted payload
/// (the Cedar text / the serialized `UpdateAgentRequest` are carried in
/// `diff_payload`). An Owner editing one of these now lands in
/// `awaiting_approval` (two-person), with the Owner break-glass / emergency
/// path (`AttestationClass::BreakGlass`) still available for signed override.
///
/// POLR-5 (owner decision: Option 2) completes the D1 flip for
/// `IdentitySchema`. Its `diff_payload` still intentionally OMITS the raw
/// schema `definition` for security (dimension `source` paths / ClickHouse
/// codecs can reveal customer attribute layouts — see `routes/schema.rs`
/// install handler), so it cannot be replayed from the envelope. Instead the
/// propose path persists the definition as an UNAPPLIED draft `agent_schemas`
/// row stamped with the revision id; the apply-time replay
/// (`AppStateApplyHooks::replay_console_edit` → `replay_identity_schema`)
/// reads that draft and installs it through the shared
/// `install_agent_schema_core` path. With a durable definition to replay from,
/// `IdentitySchema` flips to `false` here — an Owner editing a schema now lands
/// in `awaiting_approval` (two-person), break-glass override still available.
pub fn fast_path_eligible(diff_class: ProposedDiffClass) -> bool {
    match diff_class {
        // Always-two-person classes. Per the D1 owner decision
        // (POLICY_REVISION_ASSESSMENT_2026-06-14 §"D1 — Gate strictness"),
        // ONLY `CedarPolicy` and `IdentitySchema` always queue for a second
        // approver — these are the operator-authored-policy / schema-install
        // surfaces. Both are replayable on the queued path: CedarPolicy from
        // its persisted `diff_payload` (POLR-4b); IdentitySchema from a draft
        // `agent_schemas` row persisted at propose time (POLR-5 PART B).
        // Asymmetric F-4: a posture change that WEAKENS governance
        // (enforce→observe/inherit) ALWAYS queues for a second approver, even
        // on a tenant where two-person is OFF — disabling enforcement is the
        // dangerous direction. It joins CedarPolicy/IdentitySchema as an
        // always-queue class. (A tightening flip stays AgentCapabilityChange,
        // below.) Replayable on the queued path via the same agent-metadata
        // replay as AgentCapabilityChange (the persisted UpdateAgentRequest).
        // F-39/F-40 (owner decision: RISK-KEY the two-person gate):
        // enforcement/compliance-critical tenant + workspace settings ALWAYS
        // queue regardless of scope. This is the highest-blast-radius
        // surface (disable the MCP fence tenant-wide, relax compliance
        // retention, flip the two-person switch itself, cascade tenant admins
        // into every project) and was previously the LEAST gated because the
        // old gate was scope-keyed, not risk-keyed. Replayable on the queued
        // path from a non-secret `diff_payload` (`replay_enforcement_critical_setting`).
        ProposedDiffClass::CedarPolicy
        | ProposedDiffClass::IdentitySchema
        | ProposedDiffClass::PostureWeakening
        // GATE-1: widening the enforceable tool/capability surface joins the
        // always-queue classes — same asymmetry as PostureWeakening.
        | ProposedDiffClass::ToolSurfaceWidening
        | ProposedDiffClass::EnforcementCriticalSetting
        // Task D: lowering a shell command's approval tier always queues.
        | ProposedDiffClass::ShellCatalogOverride => false,
        // Fast-path-eligible: non-enforcement-surface classes PLUS
        // `AgentCapabilityChange`.
        //
        // POLR-4b over-extended D1 by flipping `AgentCapabilityChange` to
        // always-queue; D1 names only `CedarPolicy` + `IdentitySchema`. An
        // agent-metadata edit that touches `capabilities` / `declared_tools`
        // stays fast-path-eligible for an at-or-above-threshold actor: its
        // fast-path `ApplyStep` applies the FULL `UpdateAgentRequest` (every
        // changed field) and the W04 writeback keeps `agents.declared_tools`
        // — the source the PDP bundle fence reads — current. The split into
        // `AgentMetaOnly` / `AgentCapabilityChange` is retained so the diff
        // class still records the edit's blast radius (and so an Operator is
        // queued by the cascade-SOD threshold, not by the class).
        ProposedDiffClass::ManifestMetadata
        | ProposedDiffClass::AgentMetaOnly
        | ProposedDiffClass::AgentCapabilityChange
        | ProposedDiffClass::McpInventory
        | ProposedDiffClass::AddonState
        | ProposedDiffClass::AlertRule
        | ProposedDiffClass::VaultCredential
        // POLR-2 / D4: an Owner+ may fast-path a capability toggle; an
        // Operator is routed to the queued path by the cascade-SOD threshold
        // check, NOT by the class. The toggle is fully replayable from its
        // `diff_payload` (POLR-4b replay seam), so the queued path actually
        // applies on approval.
        | ProposedDiffClass::CapabilityToggle
        // Task J (J-2): turning enforcement back on is always fast-path.
        | ProposedDiffClass::PostureStrengthening => true,
    }
}

/// Task J (J-2): classes the tenant's `require_two_person` switch does NOT
/// hold back from the fast path. Only a posture STRENGTHENING qualifies:
/// the two-person rule exists so one actor cannot weaken controls alone, and
/// re-arming enforcement can only narrow what agents may do. The cascade-SOD
/// role threshold still gates it.
pub fn two_person_exempt(diff_class: ProposedDiffClass) -> bool {
    matches!(diff_class, ProposedDiffClass::PostureStrengthening)
}

/// Input bundle passed to [`propose_and_maybe_apply`].
///
/// Holds everything the orchestrator needs to insert the revision row,
/// run the cascade SOD check, and (on fast path) invoke the apply step.
#[derive(Debug)]
pub struct ProposalInput {
    pub tenant_id: Uuid,
    /// The agent owning this configuration. Required even for project-
    /// scope changes (addons, members) because the `agent_revisions`
    /// table is per-agent — at the cost of a slightly weird denormalisation
    /// for non-per-agent changes (every project's agent gets its own
    /// revision row). Documented trade-off: simpler queries on the
    /// Revisions page; no schema change to the agent_revisions table.
    pub agent_id: Uuid,
    pub project_id: Uuid,
    /// The proposer's actor_pseudonym. The caller resolves
    /// OperatorIdentity → actor_pseudonym at the API boundary and
    /// passes it in.
    pub actor_pseudonym_id: Uuid,
    /// The proposer's role on the project. Drives the cascade SOD
    /// check. The caller computes this from the project's effective
    /// grants (Owner | Admin | Operator | Viewer).
    pub actor_role: CascadeRole,
    pub diff_class: ProposedDiffClass,
    /// Free-form JSON payload describing the change. Persisted in the
    /// `manifest_yaml` envelope. NEVER contains plaintext secrets
    /// (vault credential register passes secret_ref only).
    pub diff_payload: serde_json::Value,
    /// Human-readable one-line summary. Shown on the Revisions list
    /// page; included in audit events.
    pub title: String,
    /// SCHEMA-CONSOLE-AUTHORING (2026-06-17, owner-authorized): admit a
    /// DIRECT identity-schema install (the `POST /agents/:id/schema`
    /// endpoint — console "Add schema" OR `lupid schema push`) to the
    /// self-approval fast path, even though `IdentitySchema` is otherwise
    /// always-two-person (`fast_path_eligible` returns false for it). The
    /// override is intentionally narrow: it only relaxes the queue gate for
    /// `ProposedDiffClass::IdentitySchema`, and the fast path STILL only
    /// runs when the cascade-SOD check passes (Owner/SuperAdmin at any
    /// threshold; Admin at threshold=Admin; Operator/Viewer never). The
    /// manifest/revision path (`POST /revisions`) leaves this `false`, so
    /// IdentitySchema there keeps its two-person review. Without this, a
    /// single-operator (e.g. SDK-onboarded) tenant could never apply a
    /// schema — every install stranded in an approverless queue.
    pub console_fast_path: bool,
}

/// Outcome of a proposal. Returned to the API handler so the response
/// shape can interpret which UX message to show.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ProposalOutcome {
    /// Self-approved fast path completed end-to-end. The mutation has
    /// been applied to the target table and the revision is `live`.
    /// Frontend toast: `Saved · Revision #N` with View link.
    AppliedLive { revision_id: Uuid },
    /// Below-threshold actor proposed; revision sits in
    /// `awaiting_approval` until an Owner+ approves separately.
    /// Frontend toast: `Submitted for approval · Revision #N`.
    QueuedAwaitingApproval { revision_id: Uuid },
}

/// The actual mutation to run on the fast path.
///
/// Each handler implements this trait with its specific UPDATE
/// or INSERT. Called by [`propose_and_maybe_apply`] AFTER the SOD check
/// + state transitions have committed and the revision is in `applied`
/// state. A successful return triggers the final `applied → live`
/// transition; an error rolls the revision to `rolled_back` and surfaces
/// the underlying [`RevisionError`].
///
/// The transaction boundary is the apply step's responsibility — most
/// implementations will `state.pool.begin().await?`, do their writes,
/// then `tx.commit().await?`. The orchestrator owns the agent_revisions
/// row writes in a separate transaction so a failed apply doesn't leave
/// the revisions table inconsistent.
#[async_trait::async_trait]
pub trait ApplyStep: Send + Sync {
    async fn apply(&self, pool: &PgPool) -> Result<(), agentum_core::AgentumError>;

    /// Post-live propagation: invalidate caches / nudge PDP subscribers
    /// whose contents derive from the mutation `apply()` performed.
    /// Called AFTER the applied→live transition + `mark_as_live` commit.
    /// Errors are logged by the orchestrator and never roll back the
    /// revision (the mutation is already live; SSE is best-effort,
    /// mirroring `ApplyHooks::invalidate_agent_cache`).
    async fn propagate(&self) -> Result<(), String> {
        Ok(())
    }
}

/// The orchestrator entry point. Documented at module top.
///
/// `keys` is the tenant approval-keys DAO. POLR-3: the fast path uses it to
/// record a signed `server_attested` self-approval decision BEFORE the
/// draft→applied transition, so every fast-path apply leaves Ed25519
/// cryptographic proof (the slow `/revisions/:id/approve` path already did).
pub async fn propose_and_maybe_apply<A: ApplyStep>(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    input: ProposalInput,
    apply_step: A,
) -> RevisionResult<ProposalOutcome> {
    let revision_id = Uuid::new_v4();
    let manifest_yaml = build_lupid_internal_envelope(&input)?;
    // OPEN-17: this is the YAML-envelope hash, NOT the canonical-Cedar hash.
    // It is written into the draft row's `manifest_hash` column as a
    // placeholder; `simulate` overwrites it with the real Cedar-hash.
    let envelope_hash = sha256_bytes(manifest_yaml.as_bytes());
    let now = Utc::now();

    // Thread the per-agent revision chain. Parent = the most-recent
    // non-draft revision for this (tenant_id, agent_id). Prefers the
    // currently-live row, falling back to the latest submitted to cover
    // edge cases where no revision is `is_live` yet (e.g. a queued
    // revision that hasn't been approved). NULL on the very first
    // revision for an agent — rendered as the "Genesis revision" empty
    // state on the diff page.
    let parent_revision_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT revision_id FROM agent_revisions
          WHERE tenant_id = $1 AND agent_id = $2
            AND state <> 'draft'
          ORDER BY is_live DESC NULLS LAST, submitted_at DESC
          LIMIT 1",
    )
    .bind(input.tenant_id)
    .bind(input.agent_id)
    .fetch_optional(pool)
    .await?;

    // 1. INSERT the agent_revisions row in `draft` state.
    sqlx::query(
        "INSERT INTO agent_revisions (
            revision_id, parent_revision_id, tenant_id, agent_id, state,
            manifest_yaml, manifest_hash, printer_version,
            binding_mode, submitted_by, submitted_at,
            state_changed_at, proposed_via
        ) VALUES (
            $1, $2, $3, $4, 'draft',
            $5, $6, 1,
            'orchestrator', $7, $8,
            $8, 'console'
        )",
    )
    .bind(revision_id)
    .bind(parent_revision_id)
    .bind(input.tenant_id)
    .bind(input.agent_id)
    .bind(&manifest_yaml)
    .bind(&envelope_hash[..])
    .bind(input.actor_pseudonym_id)
    .bind(now)
    .execute(pool)
    .await?;

    // 1b. (G10a) Emit the `RevisionSubmitted` chain event so the
    //     `/revisions/:id/canonical-bytes` endpoint and the
    //     `/revisions/:id/approve` ceremony work. Without this, every
    //     orchestrator-created revision was unwireable to approval —
    //     `load_submission_event_canonical` 404'd permanently.
    //
    //     Detail payload mirrors the manifest envelope produced for the
    //     revision; canonicalization + row-hash use the same helpers as
    //     the standalone manifest push path so existing chain verifiers
    //     keep working.
    //
    //     Failures here are non-fatal — the revision row already
    //     committed and downstream callers can fall back to alternative
    //     application paths (re-propose at higher role, etc.). We log a
    //     warn so an operator can investigate.
    let detail = serde_json::json!({
        "diff_class": input.diff_class,
        "title": input.title,
        "envelope_hash_hex": hex::encode(envelope_hash),
        "diff_payload": input.diff_payload,
    });
    let seq = match last_event_for_tenant(pool, input.tenant_id).await {
        Ok(Some(prev)) => prev.seq + 1,
        Ok(None) => 1,
        Err(e) => {
            tracing::warn!(
                tenant_id = %input.tenant_id,
                revision_id = %revision_id,
                error = %e,
                "G10a: failed to read prior chain head; skipping RevisionSubmitted event"
            );
            // Skip event emission rather than fail the proposal.
            // Continue to the threshold/apply path below.
            -1
        }
    };
    // Canonical bytes of the `RevisionSubmitted` event. POLR-3: the
    // fast-path self-approval signs THESE bytes (the same ones the slow
    // `/revisions/:id/approve` path signs via `load_submission_event_canonical`),
    // so the signed decision row verifies against the chain. `None` when the
    // chain head could not be read (event emission skipped) — the fast path
    // then proceeds without a signed row rather than failing the proposal,
    // mirroring the pre-existing best-effort posture of the event emit.
    let mut submission_canonical: Option<Vec<u8>> = None;
    if seq >= 0 {
        // DAO returns Vec<u8>; convert to fixed [u8; 32] (DB enforces length 32).
        let prev_hash: [u8; 32] = match last_event_for_tenant(pool, input.tenant_id).await {
            Ok(Some(prev)) => prev.row_hash.as_slice().try_into().unwrap_or(GENESIS_HASH),
            _ => GENESIS_HASH,
        };
        let canonical = canonicalize(
            "RevisionSubmitted",
            revision_id,
            seq,
            now,
            Some(input.actor_pseudonym_id),
            &detail,
        );
        let row_hash = compute_row_hash(&prev_hash, &canonical);
        let event = NewRevisionEvent {
            event_id: Uuid::new_v4(),
            tenant_id: input.tenant_id,
            revision_id,
            event_type: "RevisionSubmitted".to_string(),
            seq,
            prev_hash,
            row_hash,
            occurred_at: now,
            actor: Some(input.actor_pseudonym_id),
            detail,
            signature: None,
            signing_key_id: None,
            commit_intent_id: None,
        };
        match insert_revision_event(pool, &event).await {
            Ok(_) => submission_canonical = Some(canonical),
            Err(e) => {
                tracing::warn!(
                    tenant_id = %input.tenant_id,
                    revision_id = %revision_id,
                    error = %e,
                    "G10a: failed to insert RevisionSubmitted event; \
                     approval ceremony will 404 on canonical-bytes for this revision"
                );
            }
        }
    }

    // 2. Look up the project's approval threshold.
    let threshold = fetch_project_threshold(pool, input.project_id).await?;

    // 3. Cascade SOD check: can the proposer self-approve?
    let sod = check_sod_with_cascade(
        pool,
        revision_id,
        input.actor_pseudonym_id,
        input.actor_role,
        threshold,
    )
    .await;

    // ENGINE-LIVE-ASSESSMENT 2026-06-20 (Revision): enforceable two-person
    // control. On this orchestrator the proposer IS the freshly-inserted
    // revision's `submitted_by`, so EVERY fast-path apply here is a
    // submitter==approver self-approval. When the tenant requires two-person
    // control, refuse the fast path entirely and route to the queued
    // `awaiting_approval` path — a DISTINCT approver must sign off via the
    // strict `/revisions/:id/approve` ceremony before the change goes live.
    //
    // Resolved here (not threaded through the 20+ caller struct literals) from
    // `tenant_settings.require_two_person` against the orchestrator's own pool.
    // Existing tenants stored NULL ⇒ OFF (the running single-operator dev
    // tenant and any in-flight revision are NOT retroactively bricked); NEW
    // tenants default the column to 1 ⇒ ON (migration 200). Read-failure is
    // best-effort: a query error logs and treats the tenant as NOT requiring
    // two-person (matching the pre-feature behaviour), never failing the
    // proposal on a settings read.
    let two_person_blocks_fast_path = tenant_requires_two_person(pool, input.tenant_id).await;

    // GR-12: an SOD-passing proposer self-approves ONLY when the diff
    // class provably cannot touch the manifest-compiled Cedar channel or
    // the revision-anchored capability tree (`fast_path_eligible`). An
    // SOD-passing but ineligible class falls through to the queued path
    // for explicit approval + the full `apply::apply_revision` pipeline.
    match sod {
        Ok(())
            // ENGINE-LIVE-ASSESSMENT 2026-06-20: the two-person hard switch
            // gates the WHOLE self-approval branch (including the
            // SCHEMA-CONSOLE-AUTHORING IdentitySchema override) — when ON, no
            // submitter==approver fast-path apply is permitted.
            if (!two_person_blocks_fast_path || two_person_exempt(input.diff_class))
                && (fast_path_eligible(input.diff_class)
                    // SCHEMA-CONSOLE-AUTHORING: a direct schema install
                    // (console / `lupid schema push`) carries
                    // `console_fast_path`, admitting IdentitySchema — and ONLY
                    // IdentitySchema — to this self-approval branch. The `sod`
                    // guard already gates by role/threshold above, so this
                    // never lets an Operator/Viewer self-approve. CedarPolicy
                    // and the manifest-revision schema path
                    // (console_fast_path == false) keep their two-person review.
                    || (input.console_fast_path
                        && matches!(input.diff_class, ProposedDiffClass::IdentitySchema))) =>
        {
            // POLR-3: record a signed `server_attested` self-approval
            // decision BEFORE the draft→applied transition. The proposer is
            // self-approving under fast-path (cascade-SOD) rules; signing the
            // SAME `RevisionSubmitted` canonical bytes the slow path signs
            // leaves Ed25519 cryptographic proof on every fast-path apply.
            //
            // If the chain head could not be read above (`submission_canonical`
            // is None) we cannot produce verifiable canonical bytes — log and
            // proceed rather than fail the proposal (the apply itself is the
            // user-visible operation; the signed row is an accountability
            // artifact, and the same best-effort posture already applies to the
            // RevisionSubmitted event emit it derives from).
            match &submission_canonical {
                Some(canonical) => {
                    record_self_approval_decision(
                        pool,
                        keys,
                        revision_id,
                        input.actor_pseudonym_id,
                        canonical,
                        &[cascade_role_str(input.actor_role).to_string()],
                    )
                    .await
                    .map_err(|e| {
                        RevisionError::Internal(format!(
                            "fast-path self-approval signing failed: {e}"
                        ))
                    })?;
                }
                None => {
                    tracing::warn!(
                        tenant_id = %input.tenant_id,
                        revision_id = %revision_id,
                        "POLR-3: no RevisionSubmitted canonical bytes available; \
                         fast-path apply proceeds WITHOUT a signed decision row"
                    );
                }
            }

            // Fast path — proposer can self-approve. Transition forward
            // through the chain-evented state machine (CAS + legal-edge
            // check), run the apply step, then flip live.
            //
            // ENGINE-LIVE-ASSESSMENT 2026-06-20: stamp `self_approved: true`
            // on the chain-evented transition detail so the single-actor
            // approval is VISIBLE in the durable revision_events chain (the
            // operator console + audit read it), not just inferable from the
            // ServerAttested decision class. This is unconditional on the
            // fast path — the submitter is always the approver here.
            sm_transition(
                pool,
                revision_id,
                RevisionState::Draft,
                RevisionState::Applied,
                input.actor_pseudonym_id,
                serde_json::json!({
                    "via": "console_fast_path",
                    "diff_class": input.diff_class,
                    "self_approved": true,
                    "approver_pseudonym_id": input.actor_pseudonym_id,
                }),
            )
            .await?;

            if let Err(e) = apply_step.apply(pool).await {
                // GR-12: the doc promised an on-error branch — provide it.
                // The mutation failed mid-flight; roll the revision forward
                // to `rolled_back` (a legal edge from `applied`) so the row
                // never sticks in `applied` with nothing applied. The
                // rollforward is best-effort; if IT fails we log and still
                // surface the original apply error.
                let apply_err = RevisionError::Internal(format!("apply step failed: {e}"));
                if let Err(rollback_err) = sm_transition(
                    pool,
                    revision_id,
                    RevisionState::Applied,
                    RevisionState::RolledBack,
                    input.actor_pseudonym_id,
                    serde_json::json!({
                        "via": "console_fast_path",
                        "reason": "apply_step_failed",
                        "error": e.to_string(),
                    }),
                )
                .await
                {
                    tracing::warn!(
                        revision_id = %revision_id,
                        rollback_error = %rollback_err,
                        "GR-12: applied→rolled_back rollforward failed after apply error"
                    );
                }
                return Err(apply_err);
            }

            sm_transition(
                pool,
                revision_id,
                RevisionState::Applied,
                RevisionState::Live,
                input.actor_pseudonym_id,
                serde_json::json!({"via": "console_fast_path", "diff_class": input.diff_class}),
            )
            .await?;
            // Mark this revision as the live one. The partial unique index
            // (agent_revisions_live_unique on (tenant_id, agent_id) WHERE
            // is_live) enforces exactly-one — we supersede the prior live
            // row first.
            mark_as_live(
                pool,
                input.tenant_id,
                input.agent_id,
                revision_id,
                input.actor_pseudonym_id,
            )
            .await?;

            // GR-12: post-live propagation hook (PDP bundle nudge / cache
            // invalidation). Best-effort — a failure leaves remote PDPs on
            // the 60s poll backstop, never rolls the (already-live) revision.
            if let Err(reason) = apply_step.propagate().await {
                tracing::warn!(
                    revision_id = %revision_id,
                    reason,
                    "fast-path propagate hook failed (non-fatal)"
                );
            }

            Ok(ProposalOutcome::AppliedLive { revision_id })
        }
        _ => {
            // Queued path — below threshold (or an SOD-passing but
            // fast-path-ineligible class). Sits awaiting an Owner+
            // approver. The orchestrator does NOT auto-apply later;
            // an explicit approval call (CLI or dashboard) is required.
            sm_transition(
                pool,
                revision_id,
                RevisionState::Draft,
                RevisionState::AwaitingApproval,
                input.actor_pseudonym_id,
                serde_json::json!({"via": "console_fast_path", "diff_class": input.diff_class}),
            )
            .await?;
            Ok(ProposalOutcome::QueuedAwaitingApproval { revision_id })
        }
    }
}

/// Thin adapter over [`crate::state_machine::transition`] that maps the
/// typed [`crate::state_machine::StateMachineError`] into
/// [`RevisionError::Internal`] for the orchestrator's error surface.
async fn sm_transition(
    pool: &PgPool,
    revision_id: Uuid,
    from: RevisionState,
    to: RevisionState,
    actor: Uuid,
    detail: serde_json::Value,
) -> RevisionResult<()> {
    state_machine::transition(pool, revision_id, from, to, Some(actor), detail)
        .await
        .map_err(|e| RevisionError::Internal(e.to_string()))
}

/// The `(diff_class, diff_payload)` recovered from a persisted
/// `lupid_internal:` envelope. Returned by [`parse_lupid_internal_envelope`]
/// so the queued-apply path (`apply::apply_lupid_internal_revision`) can
/// re-execute the console-edit mutation from the stored row instead of the
/// (long-gone) request-scoped `ApplyStep` closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LupidInternalEnvelope {
    pub diff_class: ProposedDiffClass,
    pub diff_payload: serde_json::Value,
    pub title: String,
}

/// Parse a persisted `lupid_internal:` envelope back into its
/// `(diff_class, diff_payload, title)`. The inverse of
/// [`build_lupid_internal_envelope`].
///
/// POLR-4b: the queued-apply re-execution keystone. A console-edit revision's
/// mutation runs INLINE in the proposing handler's `ApplyStep` on the fast
/// path, but a below-threshold (queued) proposal walks
/// draft → awaiting_approval → … → applied with the closure already dropped.
/// At apply time the only durable record of the intended change is this
/// envelope (persisted in `agent_revisions.manifest_yaml`). Recovering the
/// typed `(diff_class, diff_payload)` here lets the apply step dispatch the
/// mutation idempotently from the payload, so a queued edit actually applies
/// instead of swapping `is_live` over nothing.
///
/// Returns `Err` when the YAML does not carry a `lupid_internal:` map with a
/// recognised `diff_class`. Callers detect the `lupid_internal:` prefix
/// before calling, so a parse failure here is a corrupt/forward-incompatible
/// envelope, not a full-manifest row.
pub fn parse_lupid_internal_envelope(manifest_yaml: &str) -> RevisionResult<LupidInternalEnvelope> {
    #[derive(Deserialize)]
    struct Outer {
        lupid_internal: Inner,
    }
    #[derive(Deserialize)]
    struct Inner {
        diff_class: ProposedDiffClass,
        #[serde(default)]
        diff_payload: serde_json::Value,
        #[serde(default)]
        title: String,
    }
    let outer: Outer = serde_yaml::from_str(manifest_yaml).map_err(|e| {
        RevisionError::Internal(format!("lupid_internal envelope parse failed: {e}"))
    })?;
    Ok(LupidInternalEnvelope {
        diff_class: outer.lupid_internal.diff_class,
        diff_payload: outer.lupid_internal.diff_payload,
        title: outer.lupid_internal.title,
    })
}

/// Build the YAML envelope persisted into `agent_revisions.manifest_yaml`
/// for a UI-driven small edit. Deterministic-enough for the orchestrator's
/// own idempotency-key purposes; not byte-equal to a full manifest push.
///
/// PASS2-CLEAN-01 (Item B): on serialization failure this returns a hard
/// `Err` rather than falling back to `"---"`. A `"---"` body does not start
/// with the `lupid_internal:` prefix, so the WD5 envelope guard in
/// `apply.rs` (`manifest_yaml.trim_start().starts_with("lupid_internal:")`)
/// would route the revision down the canonical-manifest apply path instead
/// of the console-edit path — silently mis-applying the edit. Failing here
/// keeps the invariant: the returned body always starts with
/// `lupid_internal:`, or the proposal errors before any row is written.
fn build_lupid_internal_envelope(input: &ProposalInput) -> RevisionResult<String> {
    let envelope = serde_json::json!({
        "lupid_internal": {
            "source": "dashboard_edit",
            "diff_class": input.diff_class,
            "title": input.title,
            "diff_payload": input.diff_payload,
        }
    });
    // serde_yaml emits keys in insertion order. Wrapping through serde_json
    // first guarantees a stable key order.
    serde_yaml::to_string(&envelope).map_err(|e| {
        RevisionError::Internal(format!("lupid_internal envelope serialization failed: {e}"))
    })
}

/// Canonical lowercase wire string for a [`CascadeRole`], persisted onto the
/// fast-path self-approval decision's `claimed_roles`. Mirrors the role
/// strings the slow `/revisions/:id/approve` path asserts (`op.role.as_str()`)
/// so the quorum evaluator's case-insensitive membership test treats both
/// uniformly.
fn cascade_role_str(role: CascadeRole) -> &'static str {
    match role {
        CascadeRole::Viewer => "viewer",
        CascadeRole::Operator => "operator",
        CascadeRole::Admin => "admin",
        CascadeRole::Owner => "owner",
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

/// Resolve the tenant's effective `require_two_person` switch from
/// `tenant_settings` (ENGINE-LIVE-ASSESSMENT 2026-06-20, Revision).
///
/// `tenant_settings.tenant_id` is a TEXT primary key — for DB-backed
/// operators it is the tenant UUID stringified, matching the binding the API
/// resolvers (`effective_mcp_fence_enabled` etc.) use. The column is
/// `SMALLINT NULL` (the same `AnyPool`-safe storage as the other tenant flags;
/// the orchestrator holds a typed `PgPool`, so `Option<i16>` decodes directly).
///
/// Resolution: row absent OR column NULL OR 0 ⇒ `false` (OFF — fast-path
/// self-approval permitted, the legacy posture existing tenants keep); 1 ⇒
/// `true` (ON — submitter==approver self-approval refused). On a query error
/// we log and return `false` so a settings-read hiccup never fails an
/// otherwise-valid proposal (best-effort, matching the pre-feature behaviour).
async fn tenant_requires_two_person(pool: &PgPool, tenant_id: Uuid) -> bool {
    match sqlx::query_scalar::<_, Option<i16>>(
        "SELECT require_two_person FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(tenant_id.to_string())
    .fetch_optional(pool)
    .await
    {
        Ok(Some(Some(v))) => v == 1,
        Ok(_) => false, // row absent or column NULL ⇒ OFF (legacy posture)
        Err(e) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %e,
                "require_two_person read failed; treating tenant as NOT requiring two-person"
            );
            false
        }
    }
}

async fn fetch_project_threshold(pool: &PgPool, project_id: Uuid) -> RevisionResult<CascadeRole> {
    use std::str::FromStr;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT approval_threshold_role FROM projects WHERE project_id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?;
    let (text,) = row.ok_or_else(|| {
        RevisionError::Internal(format!(
            "project not found for threshold lookup: {project_id}"
        ))
    })?;
    CascadeRole::from_str(&text)
        .map_err(|e| RevisionError::Internal(format!("invalid approval_threshold_role: {e}")))
}

/// Promote `revision_id` to the live row for its agent, superseding whatever
/// was live before.
///
/// FIX-4 (P5-2): the prior-live demotion used to be a raw
/// `UPDATE ... SET state = 'superseded'` that bypassed the append-only
/// `revision_events` hash-chain every other transition emits — so a supersede
/// left NO `live -> superseded` chain event and the chain silently lost an
/// edge. We now route the demotion through `sm_transition`
/// (`state_machine::transition`), which CAS-updates the state AND appends the
/// chain row in one atomic tx, exactly like every other transition. The
/// `is_live` boolean is a separate concern from the `state` column, so we clear
/// it (and flip the new row) in a follow-up tx after the chain edge is emitted.
///
/// NOTE(CAMP-FIX): pre-existing rows that were superseded by the old raw path
/// (and the ~14 rows stranded at `state='live', is_live=f` by the queued
/// `apply.rs` swap, which never wrote `state='superseded'` at all) are NOT
/// repaired here — that is a one-off data backfill, not a code change. The DAO
/// change only makes future supersessions chain-complete.
async fn mark_as_live(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    revision_id: Uuid,
    actor: Uuid,
) -> RevisionResult<()> {
    // Identify the prior live row(s) (there should be at most one, enforced by
    // the partial unique index on is_live=TRUE). Route each through the state
    // machine so a `live -> superseded` chain event is emitted.
    let prior_live: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT revision_id, state FROM agent_revisions \
          WHERE tenant_id = $1 AND agent_id = $2 \
            AND is_live = TRUE AND revision_id <> $3",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(revision_id)
    .fetch_all(pool)
    .await?;

    for (prior_id, prior_state) in &prior_live {
        // Only `live` has a legal `-> superseded` edge. A prior row that is
        // is_live=TRUE but in some other state is anomalous; skip the chained
        // transition (it would be an IllegalTransition) and let the is_live
        // clear below still demote it, rather than failing the promotion.
        if prior_state == RevisionState::Live.as_db_str() {
            sm_transition(
                pool,
                *prior_id,
                RevisionState::Live,
                RevisionState::Superseded,
                actor,
                serde_json::json!({
                    "via": "mark_as_live",
                    "superseded_by": revision_id,
                }),
            )
            .await?;
        } else {
            tracing::warn!(
                revision_id = %prior_id,
                state = %prior_state,
                "mark_as_live: prior live row is not in `live` state; \
                 clearing is_live without a chained supersede transition"
            );
        }
    }

    // Clear is_live on the prior row(s) and flip the new one. The partial
    // unique index on is_live=TRUE requires the clear to precede the flip.
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE agent_revisions SET is_live = FALSE \
          WHERE tenant_id = $1 AND agent_id = $2 \
            AND is_live = TRUE AND revision_id <> $3",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(revision_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE agent_revisions SET is_live = TRUE WHERE revision_id = $1")
        .bind(revision_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Pure unit tests for the envelope shape + hash determinism. DB-backed
    //! integration tests for the full propose_and_maybe_apply round-trip
    //! live under `crates/agentum-revisions/tests/orchestrator_integration.rs`
    //! once the test DB harness is ready.

    use super::*;

    fn sample_input(diff_payload: serde_json::Value) -> ProposalInput {
        ProposalInput {
            console_fast_path: false,
            tenant_id: Uuid::nil(),
            agent_id: Uuid::nil(),
            project_id: Uuid::nil(),
            actor_pseudonym_id: Uuid::nil(),
            actor_role: CascadeRole::Owner,
            diff_class: ProposedDiffClass::ManifestMetadata,
            diff_payload,
            title: "test edit".to_string(),
        }
    }

    #[test]
    fn envelope_includes_diff_class_and_title() {
        let input = sample_input(serde_json::json!({"purpose": "new"}));
        let yaml = build_lupid_internal_envelope(&input).expect("envelope serializes");
        assert!(yaml.contains("manifest_metadata"));
        assert!(yaml.contains("test edit"));
        assert!(yaml.contains("dashboard_edit"));
        assert!(yaml.contains("new"));
    }

    /// PASS2-CLEAN-01 (Item B): the envelope MUST start with the
    /// `lupid_internal:` prefix the WD5 apply guard keys on — never the
    /// `"---"` fallback that would silently route the revision down the
    /// canonical-manifest apply path. `build_lupid_internal_envelope` either
    /// returns a body with that prefix or errors; it never returns `"---"`.
    #[test]
    fn envelope_always_starts_with_lupid_internal_or_errors() {
        let input = sample_input(serde_json::json!({"purpose": "new"}));
        let yaml = build_lupid_internal_envelope(&input).expect("envelope serializes");
        assert!(
            yaml.trim_start().starts_with("lupid_internal:"),
            "envelope must carry the WD5 guard prefix, got: {yaml}"
        );
        assert_ne!(
            yaml.trim(),
            "---",
            "must never fall back to the \"---\" body"
        );
    }

    #[test]
    fn envelope_is_deterministic_for_same_input() {
        let a = build_lupid_internal_envelope(&sample_input(serde_json::json!({"x": 1})))
            .expect("envelope serializes");
        let b = build_lupid_internal_envelope(&sample_input(serde_json::json!({"x": 1})))
            .expect("envelope serializes");
        assert_eq!(a, b);
    }

    #[test]
    fn envelope_differs_when_diff_payload_differs() {
        let a = build_lupid_internal_envelope(&sample_input(serde_json::json!({"x": 1})))
            .expect("envelope serializes");
        let b = build_lupid_internal_envelope(&sample_input(serde_json::json!({"x": 2})))
            .expect("envelope serializes");
        assert_ne!(a, b);
    }

    #[test]
    fn sha256_bytes_is_32_bytes() {
        let h = sha256_bytes(b"hello");
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn all_diff_classes_serialize_to_snake_case() {
        let cases = [
            (ProposedDiffClass::ManifestMetadata, "manifest_metadata"),
            (ProposedDiffClass::AgentMetaOnly, "agent_meta_only"),
            (
                ProposedDiffClass::AgentCapabilityChange,
                "agent_capability_change",
            ),
            (ProposedDiffClass::PostureWeakening, "posture_weakening"),
            (
                ProposedDiffClass::PostureStrengthening,
                "posture_strengthening",
            ),
            (ProposedDiffClass::CedarPolicy, "cedar_policy"),
            (ProposedDiffClass::McpInventory, "mcp_inventory"),
            (ProposedDiffClass::AddonState, "addon_state"),
            (ProposedDiffClass::AlertRule, "alert_rule"),
            (ProposedDiffClass::IdentitySchema, "identity_schema"),
            (ProposedDiffClass::VaultCredential, "vault_credential"),
            (ProposedDiffClass::CapabilityToggle, "capability_toggle"),
            (
                ProposedDiffClass::EnforcementCriticalSetting,
                "enforcement_critical_setting",
            ),
        ];
        for (variant, expected) in cases {
            let json = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(json, format!("\"{expected}\""));
        }
    }

    /// The pinned eligibility table. Per the D1 owner decision
    /// (POLICY_REVISION_ASSESSMENT_2026-06-14 §"D1 — Gate strictness"), ONLY
    /// `CedarPolicy` and `IdentitySchema` always queue for a second approver.
    /// `AgentCapabilityChange` stays fast-path-eligible: D1 names only the two
    /// policy/schema surfaces, and its fast-path `ApplyStep` applies the FULL
    /// `UpdateAgentRequest` (every changed field), keeping the W04 writeback
    /// current. POLR-4b's flip of `AgentCapabilityChange` to `false`
    /// over-extended D1 and dropped fields on a single fast-path edit (it
    /// queued instead of applying); this table pins the corrected routing so
    /// any further flip is a deliberate, visible change.
    ///
    /// IdentitySchema (`false`) is replayable via a draft `agent_schemas` row
    /// the apply-time replay reads + installs (POLR-5 PART B).
    #[test]
    fn fast_path_eligibility_table() {
        let cases = [
            (ProposedDiffClass::ManifestMetadata, true),
            (ProposedDiffClass::AgentMetaOnly, true),
            // D1 names only CedarPolicy + IdentitySchema as always-queue; a
            // capability/declared_tools edit fast-applies the full request.
            (ProposedDiffClass::AgentCapabilityChange, true),
            // Asymmetric F-4: weakening enforcement ALWAYS queues, even with
            // two-person OFF — never fast-path-eligible.
            (ProposedDiffClass::PostureWeakening, false),
            // Task J (J-2): turning enforcement back ON is always fast-path.
            (ProposedDiffClass::PostureStrengthening, true),
            (ProposedDiffClass::CedarPolicy, false),
            (ProposedDiffClass::McpInventory, true),
            (ProposedDiffClass::AddonState, true),
            (ProposedDiffClass::AlertRule, true),
            // D1 always-queue — replayable via a draft agent_schemas row.
            (ProposedDiffClass::IdentitySchema, false),
            (ProposedDiffClass::VaultCredential, true),
            // POLR-2 / D4: Owner+ may fast-path; Operator is queued by the
            // threshold check, not the class. Replayable from `diff_payload`.
            (ProposedDiffClass::CapabilityToggle, true),
            // F-39/F-40 (risk-key the two-person gate): enforcement/compliance-
            // critical tenant + workspace settings ALWAYS queue. Replayable
            // from a non-secret `diff_payload`.
            (ProposedDiffClass::EnforcementCriticalSetting, false),
            // Task D: lowering a shell command's approval tier (or classifying
            // an uncatalogued command) ALWAYS queues; self-approvable only via
            // the tenant's low-risk self-approval gate at approve time.
            (ProposedDiffClass::ShellCatalogOverride, false),
        ];
        for (variant, expected) in cases {
            assert_eq!(
                fast_path_eligible(variant),
                expected,
                "fast_path_eligible({variant:?}) drifted from the pinned table",
            );
        }
    }

    /// Asymmetric F-4: a posture change that WEAKENS governance is never
    /// fast-path-eligible — it always queues for a second approver, like
    /// `CedarPolicy` / `IdentitySchema`. (The DB-backed proof that an
    /// at-or-above-threshold actor on a two-person-OFF tenant still queues lives
    /// in `tests/orchestrator_integration.rs`.)
    #[test]
    fn posture_weakening_is_never_fast_path_eligible() {
        assert!(
            !fast_path_eligible(ProposedDiffClass::PostureWeakening),
            "PostureWeakening must always queue regardless of two-person setting",
        );
    }

    /// Task J (J-2): only a posture STRENGTHENING is exempt from the
    /// tenant's two-person switch — re-arming enforcement must never wait for
    /// a second approver. Every other class keeps the two-person gate.
    #[test]
    fn only_posture_strengthening_is_two_person_exempt() {
        assert!(two_person_exempt(ProposedDiffClass::PostureStrengthening));
        for c in [
            ProposedDiffClass::ManifestMetadata,
            ProposedDiffClass::AgentMetaOnly,
            ProposedDiffClass::AgentCapabilityChange,
            ProposedDiffClass::ToolSurfaceWidening,
            ProposedDiffClass::PostureWeakening,
            ProposedDiffClass::CedarPolicy,
            ProposedDiffClass::IdentitySchema,
            ProposedDiffClass::CapabilityToggle,
            ProposedDiffClass::EnforcementCriticalSetting,
            ProposedDiffClass::ShellCatalogOverride,
        ] {
            assert!(!two_person_exempt(c), "{c:?}");
        }
    }

    /// POLR-4b: `parse_lupid_internal_envelope` is the exact inverse of
    /// `build_lupid_internal_envelope` — the queued-apply path recovers the
    /// `(diff_class, diff_payload, title)` it needs to re-execute the mutation.
    #[test]
    fn envelope_round_trips_through_parse() {
        let payload = serde_json::json!({
            "op": "update",
            "author_mode": "manual",
            "policy": "permit(principal, action, resource);",
        });
        let input = ProposalInput {
            console_fast_path: false,
            diff_class: ProposedDiffClass::CedarPolicy,
            title: "Edit Cedar policy: agent x".to_string(),
            ..sample_input(payload.clone())
        };
        let yaml = build_lupid_internal_envelope(&input).expect("envelope serializes");
        let parsed = parse_lupid_internal_envelope(&yaml).expect("envelope parses");
        assert_eq!(parsed.diff_class, ProposedDiffClass::CedarPolicy);
        assert_eq!(parsed.diff_payload, payload);
        assert_eq!(parsed.title, "Edit Cedar policy: agent x");
    }

    /// Round-trip for the metadata class — the payload is a serialized
    /// `UpdateAgentRequest`, which the apply-time replay re-deserializes.
    #[test]
    fn envelope_round_trips_for_capability_change() {
        let payload = serde_json::json!({
            "capabilities": ["cap.read", "cap.write"],
            "purpose": "updated purpose",
        });
        let input = ProposalInput {
            console_fast_path: false,
            diff_class: ProposedDiffClass::AgentCapabilityChange,
            ..sample_input(payload.clone())
        };
        let yaml = build_lupid_internal_envelope(&input).expect("serializes");
        let parsed = parse_lupid_internal_envelope(&yaml).expect("parses");
        assert_eq!(parsed.diff_class, ProposedDiffClass::AgentCapabilityChange);
        assert_eq!(parsed.diff_payload, payload);
    }

    /// A non-`lupid_internal:` body (a full manifest) is NOT a console-edit
    /// envelope — parse must error rather than mis-classify it.
    #[test]
    fn parse_rejects_non_envelope_yaml() {
        let manifest = "apiVersion: lupid.dev/v1\nkind: Agent\n";
        assert!(parse_lupid_internal_envelope(manifest).is_err());
    }

    /// GR-12: a struct implementing only `apply` gets the default no-op
    /// `propagate` returning `Ok(())`.
    #[tokio::test]
    async fn default_propagate_is_noop_ok() {
        struct OnlyApply;
        #[async_trait::async_trait]
        impl ApplyStep for OnlyApply {
            async fn apply(&self, _pool: &PgPool) -> Result<(), agentum_core::AgentumError> {
                Ok(())
            }
        }
        assert_eq!(OnlyApply.propagate().await, Ok(()));
    }

    // ── FIX-4 (P5-2): DB-backed proof that `mark_as_live` supersedes the
    //    prior live revision THROUGH the append-only chain (emits a
    //    `live -> superseded` `revision_events` row) instead of the old raw
    //    UPDATE that silently skipped it. Skips cleanly when DATABASE_URL is
    //    unset/unreachable — no silent pass, no real network dependency in CI
    //    without a DB. Mirrors the harness in `state_machine.rs`.

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        sqlx::postgres::PgPoolOptions::new()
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
        is_live: bool,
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
        .bind("agent: t\n")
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

    #[tokio::test]
    async fn mark_as_live_supersede_emits_chain_event() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let actor = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Prior revision is currently live; the new revision is already at
        // `live` state (post applied->live transition) but not yet is_live.
        let prior = seed_revision(&pool, tenant_id, agent_id, RevisionState::Live, true).await;
        let new_rev = seed_revision(&pool, tenant_id, agent_id, RevisionState::Live, false).await;

        mark_as_live(&pool, tenant_id, agent_id, new_rev, actor)
            .await
            .expect("mark_as_live");

        // Prior row is now superseded and no longer live; new row is live.
        let prior_state: (String, bool) =
            sqlx::query_as("SELECT state, is_live FROM agent_revisions WHERE revision_id = $1")
                .bind(prior)
                .fetch_one(&pool)
                .await
                .expect("fetch prior");
        assert_eq!(prior_state.0, RevisionState::Superseded.as_db_str());
        assert!(!prior_state.1, "prior row must no longer be is_live");

        let new_live: bool =
            sqlx::query_scalar("SELECT is_live FROM agent_revisions WHERE revision_id = $1")
                .bind(new_rev)
                .fetch_one(&pool)
                .await
                .expect("fetch new");
        assert!(new_live, "new row must be is_live");

        // The supersede emitted a chain event for the PRIOR revision with
        // from=live, to=superseded — the whole point of FIX-4.
        let chain = crate::dao::revision_events::list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("list chain");
        let supersede = chain
            .iter()
            .find(|e| e.revision_id == prior && e.detail["to"] == serde_json::json!("superseded"));
        let supersede = supersede.expect("a live->superseded chain event for the prior revision");
        assert_eq!(supersede.detail["from"], serde_json::json!("live"));

        cleanup(&pool, tenant_id).await;
    }
    /// GATE-1: widening the enforceable surface must NEVER be fast-path
    /// eligible — that is the hole that let an at-or-above-threshold Admin
    /// self-approve adding a tool to the very allowlist the PDP fence enforces.
    /// Narrowing stays fast-path (removing a tool cannot grant new reach), and
    /// the pre-existing always-queue classes are unchanged.
    #[test]
    fn yel_gate1_tool_surface_widening_is_never_fast_path() {
        // The new always-queue class.
        assert!(
            !fast_path_eligible(ProposedDiffClass::ToolSurfaceWidening),
            "widening the tool/capability surface MUST queue for a distinct approver"
        );
        // Regression guard on the established always-queue set.
        for c in [
            ProposedDiffClass::CedarPolicy,
            ProposedDiffClass::IdentitySchema,
            ProposedDiffClass::PostureWeakening,
            ProposedDiffClass::EnforcementCriticalSetting,
        ] {
            assert!(!fast_path_eligible(c), "{c:?} must remain always-queue");
        }
        // Narrowing / unchanged sets keep the documented fast path.
        assert!(
            fast_path_eligible(ProposedDiffClass::AgentCapabilityChange),
            "narrowing or re-sending an unchanged set stays fast-path eligible"
        );
        assert!(fast_path_eligible(ProposedDiffClass::AgentMetaOnly));
    }
}
