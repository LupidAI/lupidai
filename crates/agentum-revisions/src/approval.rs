//! Approval evaluator.
//!
//! Two responsibilities, both bounded:
//!
//!   1. **Record** a signed approval decision against an
//!      `agent_revisions` row ([`record_approval_decision`]).
//!      Pipeline: SOD pre-check → resolve tenant's active approval key
//!      → sign canonical bytes via [`crate::signing::sign`] →
//!      `INSERT` row. SOD is the *first* gate: a submitter cannot
//!      approve their own revision.
//!   2. **Evaluate** the manifest's `approval.rules` against the set
//!      of recorded decisions ([`evaluate_approval`]). The semantics
//!      are an "all-rules-union": every rule in `manifest.approval.rules`
//!      must independently pass. The output is one of
//!      [`ApprovalQuorumStatus::Met`] / `Pending` / `Vetoed`.
//!
//! ## What this module deliberately does NOT do (out-of-scope, deferred)
//!
//! * Full attestation-class pipeline. [`AttestationClass`] is a typed
//!   enum but only the wire-string round-trip is wired here; the
//!   WebAuthn `client_attested` flow and the `break_glass` flow are
//!   deferred.
//! * Pluggable approval-surface adapter (Slack / Teams / email).
//! * Full approval-rule DSL parser (`if`, `count(role) > N`, `&&`/`||`,
//!   `diff_change in [...]`). The current evaluator implements
//!   a SIMPLE subset:
//!     - Every entry of `rule.require` is treated as a required role.
//!     - Quorum is satisfied when at least one recorded decision has
//!       claimed that role for THIS revision.
//!     - `rule.if_predicate` and `rule.diff_change` are NOT inspected —
//!       the evaluator conservatively treats every rule as in-scope.
//!     - `count(role) >= N` is approximated as N = 1 (any one approver
//!       with the role). The richer `count >= N` form arrives with the
//!       lexer.
//! * The `awaiting_approval → approved` state-machine trigger — that
//!   transition lives on the API handler, which reads our
//!   [`ApprovalQuorumStatus`] and calls
//!   [`crate::state_machine::transition`].
//!
//! ## Role resolution contract
//!
//! This module does NOT couple to a directory or identity store. Callers pass
//! the approver's claimed roles as an explicit
//! `claimed_roles: &[String]` parameter; the caller (API handler) is
//! responsible for verifying the approver's authorisation before
//! invoking us. We persist the asserted role set on the
//! `revision_approval_decisions.detail` JSONB column under the `roles` key, so
//! the evaluator can replay quorum analysis without round-tripping to
//! the directory.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::dao::approval_keys::PgApprovalKeysDao;
use crate::error::RevisionError;
use crate::signing;

/// Postgres `SQLSTATE` for unique-violation; surfaced to the typed
/// `DuplicateDecision` variant.
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Three-tier attestation class. Migration 141's CHECK constraint
/// enumerates the same three wire strings.
///
/// Only the enum round-trip is implemented here. The full per-class
/// validation surface (WebAuthn binding for `ClientAttested`, break-glass
/// audit for `BreakGlass`) is deferred — see module-level docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationClass {
    /// WebAuthn / passkey-attested. Production default once the WebAuthn
    /// flow ships.
    ClientAttested,
    /// Server-attested (operator console session). Default for the
    /// customer console flow.
    ServerAttested,
    /// Break-glass / emergency override. Audited heavily.
    BreakGlass,
}

impl AttestationClass {
    /// Wire format — matches migration 141's CHECK enumeration.
    pub fn as_db_str(self) -> &'static str {
        match self {
            AttestationClass::ClientAttested => "client_attested",
            AttestationClass::ServerAttested => "server_attested",
            AttestationClass::BreakGlass => "break_glass",
        }
    }

    /// Inverse of [`Self::as_db_str`]. Returns `None` for any string
    /// the DB CHECK would reject so callers reading raw rows surface
    /// unknowns rather than guessing.
    pub fn from_db_str(s: &str) -> Option<Self> {
        Some(match s {
            "client_attested" => AttestationClass::ClientAttested,
            "server_attested" => AttestationClass::ServerAttested,
            "break_glass" => AttestationClass::BreakGlass,
            _ => return None,
        })
    }
}

/// One row of `revision_approval_decisions`. Field ordering matches migration 141.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDecision {
    pub decision_id: Uuid,
    pub revision_id: Uuid,
    pub tenant_id: Uuid,
    pub approver_pseudonym_id: Uuid,
    pub attestation_class: AttestationClass,
    pub key_id: Uuid,
    pub signed_canonical_bytes: Vec<u8>,
    /// Detached Ed25519 signature, always exactly 64 bytes.
    pub signature: Vec<u8>,
    pub signed_at: DateTime<Utc>,
    pub detail: serde_json::Value,
}

/// Outcome of [`evaluate_approval`].
///
/// `Met` and `Vetoed` are sink states for the API layer's
/// state-machine transition; `Pending` lists what is still required
/// so the operator console can surface a precise call-to-action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalQuorumStatus {
    /// Every manifest rule passes against the recorded decisions.
    /// The API handler is free to transition `awaiting_approval →
    /// approved`.
    Met {
        /// Number of recorded decisions consulted to reach `Met`.
        /// Surfaces in audit + UI as "approved by N reviewers".
        decisions_counted: usize,
    },
    /// At least one rule is not yet satisfied. `missing_roles`
    /// aggregates the union of roles required by unsatisfied rules,
    /// so the UI can render the gap precisely.
    Pending {
        /// Roles still required somewhere across the rules set.
        missing_roles: Vec<String>,
        /// Number of decisions consulted so far. Useful for
        /// "2 of 3 reviews complete" UX.
        decisions_counted: usize,
    },
    /// A rule with an explicit `veto` action has fired. Currently
    /// the manifest schema does not model veto actions
    /// (`ApprovalRule.action` is not a field yet), so this
    /// variant is reserved for the future lexer rollout. Returning
    /// `Vetoed` here today requires a manual call (no internal path
    /// produces it yet); kept in the public enum so downstream
    /// consumers (API handler, frontend) can pattern-match exhaustively.
    Vetoed {
        /// Identifier of the manifest rule that vetoed.
        rule_id: String,
        /// Approver who triggered the veto.
        approver_pseudonym_id: Uuid,
    },
}

/// Failure modes of the approval surface.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    /// SOD violation — the approver IS the original submitter. The
    /// caller surfaces this as HTTP 403.
    #[error(
        "segregation-of-duties violation: approver {approver} cannot approve their own \
         revision (submitted by the same pseudonym)"
    )]
    SegregationOfDutiesViolation { submitter: Uuid, approver: Uuid },

    /// Tenant has no active approval key. Production tenants are
    /// provisioned with one at onboarding; a missing key
    /// usually means the tenant has not been bootstrapped.
    #[error("tenant {0} has no active approval key — cannot sign decision")]
    NoActiveApprovalKey(Uuid),

    /// Revision UUID resolves to no row.
    #[error("revision {0} not found")]
    RevisionNotFound(Uuid),

    /// Same approver already cast a decision in this attestation
    /// class for this revision. The DB partial unique constraint
    /// surfaces this as SQLSTATE 23505.
    #[error("approver {approver} already recorded a {class} decision on revision {revision_id}")]
    DuplicateDecision {
        revision_id: Uuid,
        approver: Uuid,
        class: &'static str,
    },

    /// Pass-through for any other DAO failure (Sqlx encode/decode,
    /// pool error, etc.).
    #[error("revision dao: {0}")]
    Revision(#[from] RevisionError),

    /// Pass-through for raw transport errors that don't have a
    /// dedicated typed variant.
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),
}

/// Result alias for the public surface.
pub type ApprovalResult<T> = Result<T, ApprovalError>;

// ─── Public surface ────────────────────────────────────────────────────

/// Segregation-of-duties check: refuse if the approver IS the
/// submitter of the revision.
///
/// Called by [`record_approval_decision`] as the FIRST gate. Exposed
/// publicly so the API handler can surface SOD failures before paying
/// the cost of signing (e.g. immediate 403 on a `POST
/// /revisions/{id}/decisions` body whose actor is the submitter).
pub async fn check_sod(
    pool: &PgPool,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
) -> ApprovalResult<()> {
    let row: Option<(Uuid,)> =
        sqlx::query_as("SELECT submitted_by FROM agent_revisions WHERE revision_id = $1")
            .bind(revision_id)
            .fetch_optional(pool)
            .await?;
    let (submitter,) = row.ok_or(ApprovalError::RevisionNotFound(revision_id))?;
    if submitter == approver_pseudonym_id {
        return Err(ApprovalError::SegregationOfDutiesViolation {
            submitter,
            approver: approver_pseudonym_id,
        });
    }
    Ok(())
}

/// Cascade-aware SOD check.
///
/// Same SOD semantics as [`check_sod`] (proposer cannot self-approve)
/// except: if the project's `approval_threshold_role` allows the
/// `actor_role` to self-approve, the gate is satisfied even when
/// `submitter == approver_pseudonym_id`.
///
/// Cascade rules:
///
/// | actor_role | threshold = Owner | threshold = Admin |
/// |------------|-------------------|-------------------|
/// | Owner      | self-approve OK   | self-approve OK   |
/// | Admin      | reject (SOD)      | self-approve OK   |
/// | Operator   | reject (SOD)      | reject (SOD)      |
/// | Viewer     | reject (SOD)      | reject (SOD)      |
///
/// **Operators NEVER self-approve regardless of the threshold value.**
/// This is the load-bearing invariant; do not relax it without a fresh
/// product decision.
///
/// Used by the [`crate::orchestrator::propose_and_maybe_apply`] helper
/// when an Owner-or-Admin submits a Revision through the Edit
/// Agent / Policies / MCP / Addons / Schema / Alert-rule UI surfaces.
/// The existing CLI `lupid revision approve` path keeps using the
/// strict 3-arg `check_sod` — manifest pushes via CLI are a developer-
/// proposes-then-team-approves flow, not a single-actor fast-path.
pub async fn check_sod_with_cascade(
    pool: &PgPool,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    actor_role: CascadeRole,
    threshold_role: CascadeRole,
) -> ApprovalResult<()> {
    let row: Option<(Uuid,)> =
        sqlx::query_as("SELECT submitted_by FROM agent_revisions WHERE revision_id = $1")
            .bind(revision_id)
            .fetch_optional(pool)
            .await?;
    let (submitter,) = row.ok_or(ApprovalError::RevisionNotFound(revision_id))?;
    if submitter != approver_pseudonym_id {
        // Always OK when approver != submitter — same as strict check_sod.
        return Ok(());
    }
    // Self-approval. Allowed only when actor_role >= threshold_role AND
    // actor_role is NOT Operator (the hard invariant).
    if actor_role.can_self_approve_at_threshold(threshold_role) {
        return Ok(());
    }
    Err(ApprovalError::SegregationOfDutiesViolation {
        submitter,
        approver: approver_pseudonym_id,
    })
}

/// Project-scope console RBAC tier, used by the cascade SOD check.
///
/// The variants intentionally match the Lupid console role hierarchy
/// (see `agentum-core/src/models/operator.rs`'s `OperatorRole`). We keep
/// a private mirror here to avoid pulling the entire `OperatorRole`
/// surface into `agentum-revisions` (which is meant to be auth-agnostic).
/// Callers translate at the API boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CascadeRole {
    Viewer,
    Operator,
    Admin,
    Owner,
}

impl CascadeRole {
    fn rank(self) -> u8 {
        match self {
            CascadeRole::Viewer => 0,
            CascadeRole::Operator => 1,
            CascadeRole::Admin => 2,
            CascadeRole::Owner => 3,
        }
    }

    /// `true` iff a `self`-role actor may self-approve their own Revision
    /// when the project's threshold is `threshold`. Operators ALWAYS get
    /// `false` (the hard invariant); other roles `true` when their rank
    /// is at-or-above the threshold's rank.
    fn can_self_approve_at_threshold(self, threshold: CascadeRole) -> bool {
        // Hard invariant: Operators (and Viewers) never self-approve.
        if matches!(self, CascadeRole::Operator | CascadeRole::Viewer) {
            return false;
        }
        self.rank() >= threshold.rank()
    }
}

impl std::str::FromStr for CascadeRole {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Viewer" | "viewer" => Ok(CascadeRole::Viewer),
            "Operator" | "operator" => Ok(CascadeRole::Operator),
            "Admin" | "admin" => Ok(CascadeRole::Admin),
            "Owner" | "owner" => Ok(CascadeRole::Owner),
            other => Err(format!("unknown role '{other}'")),
        }
    }
}

/// Record a signed approval decision on `revision_id`.
///
/// Order of operations is load-bearing:
///   1. SOD check ([`check_sod`]). Refuse before signing.
///   2. Resolve the tenant's active approval key (signs under the
///      *currently active* key — retired keys cannot sign new
///      decisions; the verifier still accepts their historical sigs).
///   3. Sign the canonical bytes via [`crate::signing::sign`].
///   4. INSERT the row.
///
/// `claimed_roles` is the asserted role set for this approver. We
/// persist it onto the `detail` JSONB column under the `roles` key
/// so the evaluator can replay quorum analysis without re-resolving
/// against a directory. The caller (API handler) is responsible for
/// authenticating that the approver actually holds these roles.
#[allow(clippy::too_many_arguments)]
pub async fn record_approval_decision(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    attestation_class: AttestationClass,
    canonical_bytes: &[u8],
    claimed_roles: &[String],
    // CAPSTONE-WEBAUTHN — when the approval was `client_attested`, the
    // verified WebAuthn assertion metadata is threaded in here and merged
    // into the decision `detail` JSONB under the `webauthn` key. `None` for
    // `server_attested` / `break_glass` (their behaviour is unchanged: no
    // `webauthn` key is written). This is an additional auditable binding —
    // the server-side Ed25519 signature over the canonical bytes is still
    // produced and remains the durable chain artifact.
    webauthn_detail: Option<serde_json::Value>,
) -> ApprovalResult<ApprovalDecision> {
    // 1. SOD gate — first thing, before signing.
    check_sod(pool, revision_id, approver_pseudonym_id).await?;

    sign_and_insert_decision(
        pool,
        keys,
        revision_id,
        approver_pseudonym_id,
        attestation_class,
        canonical_bytes,
        claimed_roles,
        // Strict two-person path: the tenant's key must already be
        // provisioned (admin tooling). Never auto-mint here.
        false,
        webauthn_detail,
        // Strict path: a distinct approver signed (check_sod ran). NOT a
        // self-approval — no `self_approved` marker.
        false,
    )
    .await
}

/// Record a signed **self-approval** decision on `revision_id` WITHOUT the
/// strict segregation-of-duties gate.
///
/// POLR-3: the console fast path (`orchestrator::propose_and_maybe_apply`)
/// runs the *cascade* SOD check ([`check_sod_with_cascade`]) before it ever
/// reaches the apply step — an Owner/Admin self-approving under their
/// project's `approval_threshold_role`. That cascade gate has already
/// authorized the self-approval, so the strict `check_sod` in
/// [`record_approval_decision`] (which refuses `submitter == approver`)
/// would wrongly reject it. This sibling records the SAME signed,
/// Ed25519-attested decision row the slow path produces, signing the SAME
/// canonical bytes, but pins the attestation class to
/// [`AttestationClass::ServerAttested`] so audits can always distinguish a
/// two-person approval from a fast-path self-approval.
///
/// **Do not call this from the slow `/revisions/:id/approve` path** — that
/// path MUST keep the strict [`check_sod`] gate. This function is the
/// fast-path-only accountability artifact.
pub async fn record_self_approval_decision(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    canonical_bytes: &[u8],
    claimed_roles: &[String],
) -> ApprovalResult<ApprovalDecision> {
    // NB: NO strict `check_sod` here — the cascade SOD gate in the
    // orchestrator already authorized this self-approval. The class is
    // hard-pinned to ServerAttested so this can never masquerade as a
    // two-person `client_attested` decision.
    //
    // S2-A05: the fast path is the self-provisioning path. A fresh tenant
    // (or one whose key was never minted through admin tooling) must still
    // leave a signed decision row, so we auto-mint the active key on first
    // use here. Without this, every fast-path console edit (MCP / vault /
    // agent-update / addon / alert) on an un-provisioned tenant hard-fails
    // with `NoActiveApprovalKey`.
    sign_and_insert_decision(
        pool,
        keys,
        revision_id,
        approver_pseudonym_id,
        AttestationClass::ServerAttested,
        canonical_bytes,
        claimed_roles,
        true,
        // Fast-path self-approval is always server-attested — never carries
        // a WebAuthn assertion.
        None,
        // ENGINE-LIVE-ASSESSMENT 2026-06-20: this IS the single-actor
        // self-approval path — stamp `detail.self_approved = true` for
        // operator/auditor visibility.
        true,
    )
    .await
}

/// `detail.self_approval_basis` value stamped on a decision recorded through
/// the Task D low-risk shell self-approval gate (an Owner/TenantSuperAdmin
/// approving their OWN revision on a tenant with
/// `allow_self_approve_low_risk_shell` ON, after the server re-proved the
/// change is solely added permits of effective-Low shell sub-actions, or a
/// non-hard-floor shell catalog override).
pub const SELF_APPROVAL_BASIS_LOW_RISK_SHELL: &str = "low_risk_shell";

impl ApprovalDecision {
    /// `true` iff this decision was recorded through the gated low-risk
    /// self-approval path ([`record_gated_self_approval_decision`]). Such a
    /// decision satisfies the no-approval-block quorum even though the
    /// approver is the submitter. Server-written + signed, so the marker is
    /// trustworthy on read-back.
    pub fn is_gated_self_approval(&self) -> bool {
        self.detail
            .get("self_approval_basis")
            .and_then(serde_json::Value::as_str)
            == Some(SELF_APPROVAL_BASIS_LOW_RISK_SHELL)
    }
}

/// Record a signed **gated self-approval** decision (Task D).
///
/// The caller (the API approve handler) has ALREADY proven, at approve time
/// and against the current live state, that the self-approval gate passes:
/// tenant setting ON, approver == submitter, approver holds a tenant-scope
/// TenantOwner/TenantSuperAdmin grant, and the recomputed change is eligible.
/// This function therefore skips the strict [`check_sod`] (which would refuse
/// submitter == approver) but otherwise mirrors [`record_approval_decision`]:
/// it requires an explicitly provisioned tenant key (no auto-mint) and keeps
/// the caller's attestation class + WebAuthn detail.
///
/// The decision `detail` carries `self_approved = true`,
/// `self_approval_basis = "low_risk_shell"` and the caller-supplied
/// `self_approval` evidence object (e.g. the added actions), so auditors and
/// the console badge can always tell it apart from a two-person approval.
///
/// `BreakGlass` is refused here — break-glass keeps its own path untouched.
#[allow(clippy::too_many_arguments)]
pub async fn record_gated_self_approval_decision(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    attestation_class: AttestationClass,
    canonical_bytes: &[u8],
    claimed_roles: &[String],
    webauthn_detail: Option<serde_json::Value>,
    evidence: serde_json::Value,
) -> ApprovalResult<ApprovalDecision> {
    // Defence in depth: the gate only ever applies to the submitter's own
    // revision, and never to break-glass.
    let row: Option<(Uuid,)> =
        sqlx::query_as("SELECT submitted_by FROM agent_revisions WHERE revision_id = $1")
            .bind(revision_id)
            .fetch_optional(pool)
            .await?;
    let (submitter,) = row.ok_or(ApprovalError::RevisionNotFound(revision_id))?;
    if submitter != approver_pseudonym_id || attestation_class == AttestationClass::BreakGlass {
        return Err(ApprovalError::SegregationOfDutiesViolation {
            submitter,
            approver: approver_pseudonym_id,
        });
    }
    let mut extra = serde_json::Map::new();
    extra.insert(
        "self_approval_basis".to_string(),
        serde_json::Value::String(SELF_APPROVAL_BASIS_LOW_RISK_SHELL.to_string()),
    );
    extra.insert("self_approval".to_string(), evidence);
    let webauthn_and_extra = GatedDetail {
        webauthn: webauthn_detail,
        extra,
    };
    sign_and_insert_decision_with_extra(
        pool,
        keys,
        revision_id,
        approver_pseudonym_id,
        attestation_class,
        canonical_bytes,
        claimed_roles,
        false,
        webauthn_and_extra,
        true,
    )
    .await
}

/// Extra `detail` keys for [`sign_and_insert_decision_with_extra`].
struct GatedDetail {
    webauthn: Option<serde_json::Value>,
    extra: serde_json::Map<String, serde_json::Value>,
}

/// Shared sign-and-insert tail for [`record_approval_decision`] and
/// [`record_self_approval_decision`]. Resolves the tenant's active key,
/// signs the canonical bytes, and INSERTs the decision row. SOD gating is
/// the caller's responsibility (the strict path runs [`check_sod`] first;
/// the fast path relies on the orchestrator's cascade gate).
#[allow(clippy::too_many_arguments)]
async fn sign_and_insert_decision(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    attestation_class: AttestationClass,
    canonical_bytes: &[u8],
    claimed_roles: &[String],
    auto_provision_key: bool,
    webauthn_detail: Option<serde_json::Value>,
    self_approved: bool,
) -> ApprovalResult<ApprovalDecision> {
    sign_and_insert_decision_with_extra(
        pool,
        keys,
        revision_id,
        approver_pseudonym_id,
        attestation_class,
        canonical_bytes,
        claimed_roles,
        auto_provision_key,
        GatedDetail {
            webauthn: webauthn_detail,
            extra: serde_json::Map::new(),
        },
        self_approved,
    )
    .await
}

/// [`sign_and_insert_decision`] plus extra top-level `detail` keys (Task D
/// gated self-approval evidence). With an empty `extra` map the row shape is
/// byte-identical to the pre-Task-D detail.
#[allow(clippy::too_many_arguments)]
async fn sign_and_insert_decision_with_extra(
    pool: &PgPool,
    keys: &PgApprovalKeysDao,
    revision_id: Uuid,
    approver_pseudonym_id: Uuid,
    attestation_class: AttestationClass,
    canonical_bytes: &[u8],
    claimed_roles: &[String],
    // S2-A05: when `true` (fast-path self-approval only) mint the tenant's
    // active key on demand if none exists. The strict two-person approve
    // path passes `false` — it requires an explicitly-provisioned key.
    auto_provision_key: bool,
    // CAPSTONE-WEBAUTHN — verified client-attested assertion metadata to
    // embed under `detail.webauthn` (`gated.webauthn`; `None` for every
    // non-client-attested path) + Task D extra keys (`gated.extra`).
    gated: GatedDetail,
    // ENGINE-LIVE-ASSESSMENT 2026-06-20 (Revision): when `true`, the decision
    // was cast by the SUBMITTER themselves (the cascade fast-path
    // self-approval). Stamps `detail.self_approved = true` so an operator /
    // auditor can SEE a single-actor approval happened, regardless of any
    // per-tenant `require_two_person` flag. The strict two-person path passes
    // `false` and the marker is omitted (shape unchanged for that path).
    self_approved: bool,
) -> ApprovalResult<ApprovalDecision> {
    // 2. Resolve the revision row's tenant_id (so we can sign under
    //    the right tenant's active key).
    let (tenant_id,): (Uuid,) =
        sqlx::query_as("SELECT tenant_id FROM agent_revisions WHERE revision_id = $1")
            .bind(revision_id)
            .fetch_one(pool)
            .await
            .map_err(|e| match e {
                sqlx::Error::RowNotFound => {
                    // check_sod handles this earlier, but a concurrent
                    // delete between the two calls is conceivable.
                    ApprovalError::RevisionNotFound(revision_id)
                }
                other => ApprovalError::Sqlx(other),
            })?;

    let active_key = if auto_provision_key {
        // Fast-path self-approval: mint on first use (S2-A05).
        keys.ensure_active_for_tenant(tenant_id).await?
    } else {
        keys.get_active_for_tenant(tenant_id)
            .await?
            .ok_or(ApprovalError::NoActiveApprovalKey(tenant_id))?
    };

    // 3. Sign canonical bytes under the tenant's active key. The
    //    signing module decrypts + zeroizes the seed internally.
    let signature = signing::sign(keys, active_key.key_id, canonical_bytes).await?;
    let signature_bytes = signature.to_bytes().to_vec();

    // Build the detail JSONB. Roles are deduped + sorted for
    // deterministic byte-output (useful for downstream diffing).
    let mut roles_sorted: BTreeSet<&str> = BTreeSet::new();
    for r in claimed_roles {
        roles_sorted.insert(r.as_str());
    }
    let mut detail = serde_json::json!({
        "roles": roles_sorted.iter().copied().collect::<Vec<_>>(),
    });
    // CAPSTONE-WEBAUTHN — when a verified client-attested assertion was
    // supplied, attach it under `detail.webauthn`. The migration-141 row
    // shape is otherwise unchanged (the `signature` column still holds the
    // server-side Ed25519 signature over the canonical bytes). Defensive:
    // only insert when both the value is present AND `detail` is an object.
    if let Some(webauthn) = gated.webauthn {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("webauthn".to_string(), webauthn);
        }
    }
    // Task D — gated self-approval evidence (`self_approval_basis`,
    // `self_approval`). Empty for every other path.
    if let Some(obj) = detail.as_object_mut() {
        for (k, v) in gated.extra {
            obj.insert(k, v);
        }
    }
    // ENGINE-LIVE-ASSESSMENT 2026-06-20 — make single-actor self-approval
    // VISIBLE. Stamp `detail.self_approved = true` so the operator console +
    // any forensic query on `revision_approval_decisions.detail` can always
    // distinguish a submitter==approver fast-path approval from a genuine
    // two-person sign-off, even when `require_two_person` is OFF.
    if self_approved {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("self_approved".to_string(), serde_json::Value::Bool(true));
        }
    }

    // 4. INSERT. Map unique-violation onto DuplicateDecision.
    let decision_id = Uuid::new_v4();
    let class_str = attestation_class.as_db_str();
    let result = sqlx::query(
        "INSERT INTO revision_approval_decisions (\
            decision_id, revision_id, tenant_id, approver_pseudonym_id, \
            attestation_class, key_id, signed_canonical_bytes, signature, detail\
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(decision_id)
    .bind(revision_id)
    .bind(tenant_id)
    .bind(approver_pseudonym_id)
    .bind(class_str)
    .bind(active_key.key_id)
    .bind(canonical_bytes)
    .bind(&signature_bytes)
    .bind(&detail)
    .execute(pool)
    .await;

    if let Err(e) = result {
        if let Some(db_err) = e.as_database_error() {
            if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
                return Err(ApprovalError::DuplicateDecision {
                    revision_id,
                    approver: approver_pseudonym_id,
                    class: class_str,
                });
            }
        }
        return Err(ApprovalError::Sqlx(e));
    }

    // Fetch back to read the server-side `signed_at`.
    let row: ApprovalDecisionRow = sqlx::query_as(
        "SELECT decision_id, revision_id, tenant_id, approver_pseudonym_id, \
                attestation_class, key_id, signed_canonical_bytes, signature, \
                signed_at, detail \
         FROM revision_approval_decisions \
         WHERE decision_id = $1",
    )
    .bind(decision_id)
    .fetch_one(pool)
    .await?;

    ApprovalDecision::try_from(row).map_err(ApprovalError::Revision)
}

/// Evaluate the manifest's `approval.rules` against the set of
/// recorded decisions for `revision_id`.
///
/// Semantics — see module-level docs. The implemented subset:
///   * Every rule must pass.
///   * A rule passes when, for every role in `rule.require`, at
///     least one recorded decision asserts that role.
///   * If any rule is unsatisfied → `Pending` with the union of
///     missing roles.
///   * `if_predicate` / `diff_change` filters are not yet inspected
///     (the lexer owns that).
pub async fn evaluate_approval(
    pool: &PgPool,
    revision_id: Uuid,
    approval: &agentum_manifest::types::ApprovalBlock,
) -> ApprovalResult<ApprovalQuorumStatus> {
    let decisions = list_decisions_for_revision(pool, revision_id).await?;

    // Build a single union role-set across all recorded decisions.
    // The quorum predicate is set-membership; rule.require[i]
    // is satisfied iff some decision asserted that role.
    // PASS2-API-01 item D — normalize asserted role strings to lowercase so the
    // membership test below is case-insensitive. Without this, a decision that
    // asserted `Owner` would never satisfy a rule requiring `owner` (latent
    // case mismatch); the canonical OperatorRole printer emits mixed case while
    // manifest `rule.require` strings are author-controlled free-form.
    let mut asserted: BTreeSet<String> = BTreeSet::new();
    for d in &decisions {
        if let Some(roles) = d.detail.get("roles").and_then(|v| v.as_array()) {
            for r in roles {
                if let Some(s) = r.as_str() {
                    asserted.insert(s.to_lowercase());
                }
            }
        }
    }

    let decisions_counted = decisions.len();

    // For each rule, collect the roles it requires that aren't yet
    // asserted. If any rule has any gap, the overall status is
    // Pending and we union the gaps across rules.
    let mut missing_union: BTreeSet<String> = BTreeSet::new();
    for rule in &approval.rules {
        for required in &rule.require {
            // Lowercase the required side too (asserted is already lowercased).
            if !asserted.contains(&required.to_lowercase()) {
                missing_union.insert(required.clone());
            }
        }
    }

    if missing_union.is_empty() {
        Ok(ApprovalQuorumStatus::Met { decisions_counted })
    } else {
        Ok(ApprovalQuorumStatus::Pending {
            missing_roles: missing_union.into_iter().collect(),
            decisions_counted,
        })
    }
}

/// Read every recorded decision for a revision. Public so the API
/// handler can render the decision history alongside the quorum
/// status (e.g. "2 of 3 reviewers approved").
pub async fn list_decisions_for_revision(
    pool: &PgPool,
    revision_id: Uuid,
) -> ApprovalResult<Vec<ApprovalDecision>> {
    let rows = sqlx::query_as::<_, ApprovalDecisionRow>(
        "SELECT decision_id, revision_id, tenant_id, approver_pseudonym_id, \
                attestation_class, key_id, signed_canonical_bytes, signature, \
                signed_at, detail \
         FROM revision_approval_decisions \
         WHERE revision_id = $1 \
         ORDER BY signed_at ASC",
    )
    .bind(revision_id)
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|r| ApprovalDecision::try_from(r).map_err(ApprovalError::Revision))
        .collect()
}

// ─── Row plumbing ─────────────────────────────────────────────────────

/// `FromRow` shape mirroring the SELECT list. Kept private so the
/// public surface stays in [`ApprovalDecision`]'s shape.
#[derive(sqlx::FromRow)]
struct ApprovalDecisionRow {
    decision_id: Uuid,
    revision_id: Uuid,
    tenant_id: Uuid,
    approver_pseudonym_id: Uuid,
    attestation_class: String,
    key_id: Uuid,
    signed_canonical_bytes: Vec<u8>,
    signature: Vec<u8>,
    signed_at: DateTime<Utc>,
    detail: serde_json::Value,
}

impl TryFrom<ApprovalDecisionRow> for ApprovalDecision {
    type Error = RevisionError;

    fn try_from(r: ApprovalDecisionRow) -> Result<Self, Self::Error> {
        let class = AttestationClass::from_db_str(&r.attestation_class).ok_or_else(|| {
            RevisionError::Encryption(format!(
                "revision_approval_decisions row {} has unknown attestation_class {:?}",
                r.decision_id, r.attestation_class
            ))
        })?;
        if r.signature.len() != 64 {
            return Err(RevisionError::Encryption(format!(
                "revision_approval_decisions row {} has signature of length {} (expected 64)",
                r.decision_id,
                r.signature.len()
            )));
        }
        Ok(ApprovalDecision {
            decision_id: r.decision_id,
            revision_id: r.revision_id,
            tenant_id: r.tenant_id,
            approver_pseudonym_id: r.approver_pseudonym_id,
            attestation_class: class,
            key_id: r.key_id,
            signed_canonical_bytes: r.signed_canonical_bytes,
            signature: r.signature,
            signed_at: r.signed_at,
            detail: r.detail,
        })
    }
}

#[cfg(test)]
mod tests {
    //! Pure unit tests for the enum + status shape. DB-backed tests for
    //! the SOD gate / sign+insert / evaluator live under
    //! `crates/agentum-revisions/tests/approval_integration.rs` and skip
    //! cleanly when `DATABASE_URL` is unset.
    //!
    //! These inline tests pin:
    //!   * Wire-string round-trip of every `AttestationClass` variant.
    //!   * Unknown attestation strings return `None`.
    //!   * The `ApprovalQuorumStatus` enum is exhaustive.

    use super::*;

    #[test]
    fn z22_cascade_matrix_owner_threshold() {
        // threshold = Owner: only Owners can self-approve
        let t = CascadeRole::Owner;
        assert!(CascadeRole::Owner.can_self_approve_at_threshold(t));
        assert!(!CascadeRole::Admin.can_self_approve_at_threshold(t));
        assert!(!CascadeRole::Operator.can_self_approve_at_threshold(t));
        assert!(!CascadeRole::Viewer.can_self_approve_at_threshold(t));
    }

    #[test]
    fn z22_cascade_matrix_admin_threshold() {
        // threshold = Admin (cascade enabled): Owner + Admin can self-approve
        let t = CascadeRole::Admin;
        assert!(CascadeRole::Owner.can_self_approve_at_threshold(t));
        assert!(CascadeRole::Admin.can_self_approve_at_threshold(t));
        // Operators NEVER self-approve regardless of threshold — hard invariant.
        assert!(!CascadeRole::Operator.can_self_approve_at_threshold(t));
        assert!(!CascadeRole::Viewer.can_self_approve_at_threshold(t));
    }

    #[test]
    fn z22_operator_never_self_approves_at_any_threshold() {
        // Even if some future code raised the threshold below Operator's rank
        // (e.g. a "threshold = Operator" admin error), Operator must still be
        // rejected by the hard invariant. This pins that guarantee.
        for t in [
            CascadeRole::Viewer,
            CascadeRole::Operator,
            CascadeRole::Admin,
            CascadeRole::Owner,
        ] {
            assert!(
                !CascadeRole::Operator.can_self_approve_at_threshold(t),
                "Operator self-approved at threshold {t:?} — invariant violated"
            );
            assert!(
                !CascadeRole::Viewer.can_self_approve_at_threshold(t),
                "Viewer self-approved at threshold {t:?} — invariant violated"
            );
        }
    }

    #[test]
    fn z22_cascade_role_from_str() {
        use std::str::FromStr;
        assert_eq!(CascadeRole::from_str("Owner").unwrap(), CascadeRole::Owner);
        assert_eq!(CascadeRole::from_str("admin").unwrap(), CascadeRole::Admin);
        assert_eq!(
            CascadeRole::from_str("Operator").unwrap(),
            CascadeRole::Operator
        );
        assert_eq!(
            CascadeRole::from_str("viewer").unwrap(),
            CascadeRole::Viewer
        );
        assert!(CascadeRole::from_str("superadmin").is_err());
    }

    #[test]
    fn attestation_class_round_trips() {
        let cases = [
            (AttestationClass::ClientAttested, "client_attested"),
            (AttestationClass::ServerAttested, "server_attested"),
            (AttestationClass::BreakGlass, "break_glass"),
        ];
        for (variant, wire) in cases {
            assert_eq!(variant.as_db_str(), wire);
            assert_eq!(AttestationClass::from_db_str(wire), Some(variant));
        }
    }

    #[test]
    fn attestation_class_unknown_is_none() {
        assert_eq!(AttestationClass::from_db_str(""), None);
        assert_eq!(AttestationClass::from_db_str("CLIENT_ATTESTED"), None);
        assert_eq!(AttestationClass::from_db_str("server"), None);
    }

    #[test]
    fn attestation_class_serde_uses_snake_case() {
        let json =
            serde_json::to_string(&AttestationClass::ClientAttested).expect("serialise infallible");
        assert_eq!(json, "\"client_attested\"");
        let parsed: AttestationClass =
            serde_json::from_str("\"break_glass\"").expect("snake_case deserialises");
        assert_eq!(parsed, AttestationClass::BreakGlass);
    }

    /// Exhaustiveness pin — the three variants of
    /// [`ApprovalQuorumStatus`] are matched explicitly so a future
    /// "add another outcome" change is caught at compile time.
    #[test]
    fn quorum_status_is_exhaustive() {
        let cases: [ApprovalQuorumStatus; 3] = [
            ApprovalQuorumStatus::Met {
                decisions_counted: 0,
            },
            ApprovalQuorumStatus::Pending {
                missing_roles: vec![],
                decisions_counted: 0,
            },
            ApprovalQuorumStatus::Vetoed {
                rule_id: "rule-id".to_string(),
                approver_pseudonym_id: Uuid::nil(),
            },
        ];
        for case in cases {
            // Force exhaustive match so a new variant breaks the test.
            match case {
                ApprovalQuorumStatus::Met { .. } => {}
                ApprovalQuorumStatus::Pending { .. } => {}
                ApprovalQuorumStatus::Vetoed { .. } => {}
            }
        }
    }
}
