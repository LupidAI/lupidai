//! Simulation orchestrator — the `validating → simulating → awaiting_approval` bridge.
//!
//! The state machine ships the edge legality table; the parser and
//! canonical Cedar printer ship the manifest passes. This module composes
//! them: read the revision, parse, validate, emit Cedar, classify the
//! manifest-level diff against the previous live revision, advance state.
//!
//! Three contracts:
//!
//!   1. **State entry.** `simulate` only accepts a revision currently in
//!      [`RevisionState::Validating`] or [`RevisionState::Simulating`].
//!      Anything else returns [`SimulationError::WrongState`] without
//!      writing.
//!   2. **State exit.** Successful simulation always lands the revision on
//!      [`RevisionState::AwaitingApproval`] (the approval evaluator owns the
//!      auto-approve short-circuit; we never collapse the awaiting-approval
//!      state ourselves).
//!   3. **Inconclusive ⇒ Widened downstream.** [`DiffClass::pessimistic_downstream`]
//!      is the single point of truth; callers that hand a `DiffClass` to an
//!      approval-rule evaluator must route through it.
//!
//! Out of scope:
//!   * Synthetic-context cross-product sweep (the full Cedar widened-vs-narrowed
//!     classifier).
//!   * Historical audit replay ("47 events would have been blocked").
//!   * Auto-skip-to-Approved on `DiffClass::NoOp` — the approval evaluator
//!     owns the `Simulating → Approved` edge; we always emit
//!     `Simulating → AwaitingApproval` and let it decide.

use std::collections::BTreeMap;

use agentum_manifest::{
    emit_cedar, parse as parse_manifest, validate as validate_manifest, AgentManifest, ParseError,
    PrintError, PrinterVersion, ValidationIssue,
};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::dao::agent_revisions;
use crate::state::RevisionState;
use crate::state_machine::{self, StateMachineError};

/// Manifest-level diff classification.
///
/// The pessimistic downstream mapping is intentional: anything we couldn't
/// classify cleanly defaults to `Widened` so the approval evaluator gates
/// it. See [`Self::pessimistic_downstream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffClass {
    /// New capability / tool / dimension added, OR `binding_mode` changed,
    /// OR a previously narrower constraint loosened.
    Widened,
    /// Pure removal (capability / tool / dimension removed) with no
    /// additions.
    Narrowed,
    /// Direction unclear (changes in both directions, e.g. `require_hitl`
    /// flipped both ways across capabilities). Cardinal rule: treat as
    /// `Widened` for any approval / gating decision.
    Inconclusive,
    /// Canonical Cedar identical to previous live revision. Idempotent
    /// push (manifest invariant 6).
    NoOp,
}

impl DiffClass {
    /// Stable wire string (snake_case). Used in chain detail JSON and any
    /// future API surface.
    pub fn as_str(self) -> &'static str {
        match self {
            DiffClass::Widened => "widened",
            DiffClass::Narrowed => "narrowed",
            DiffClass::Inconclusive => "inconclusive",
            DiffClass::NoOp => "noop",
        }
    }

    /// The downstream coercion: `Inconclusive ⇒ Widened`.
    ///
    /// Callers handing a `DiffClass` to the approval evaluator or
    /// auto-approve rule predicate must route through this to stay
    /// safe-pessimistic.
    pub fn pessimistic_downstream(self) -> DiffClass {
        match self {
            DiffClass::Inconclusive => DiffClass::Widened,
            other => other,
        }
    }
}

/// Output of [`simulate`]. Metadata-only — the report carries no policy
/// evaluation results; it captures enough for the approval evaluator to
/// gate on diff class + issue count.
#[derive(Debug, Clone)]
pub struct SimulationReport {
    pub revision_id: Uuid,
    pub validation_issues: Vec<ValidationIssue>,
    pub diff_class: DiffClass,
    /// Byte length of the canonical Cedar text emitted from the manifest.
    pub cedar_bytes_len: usize,
    /// SHA-256 of the canonical Cedar text. 32 bytes.
    pub manifest_hash: Vec<u8>,
    /// PE-7 — access this revision would REMOVE relative to the current
    /// live revision. `apply` fully overwrites the agent's stored Cedar
    /// (replace-by-`(tenant,agent)`), so a partial manifest silently drops
    /// existing permits. This surfaces those removals explicitly so the
    /// approver sees a partial-manifest clobber before approving. Entries
    /// are prefixed by surface: `capability:<id>`, `tool:<name>`,
    /// `dimension:<name>`. Empty for the first revision, a NoOp, or a
    /// widened-only diff. Removal stays possible — this is visibility, not
    /// a merge.
    pub dropped_permissions: Vec<String>,
}

/// Failure modes from [`simulate`].
#[derive(Debug, thiserror::Error)]
pub enum SimulationError {
    /// Caller invoked `simulate` on a revision whose current state is not
    /// `Validating` (entry) or `Simulating` (idempotent re-run).
    #[error("simulate requires state validating or simulating, found {found}")]
    WrongState { found: String },

    /// Revision row not found.
    #[error("revision {revision_id} not found")]
    RevisionNotFound { revision_id: Uuid },

    /// Manifest YAML failed to parse / envelope check.
    #[error("manifest parse: {0}")]
    Parse(#[from] ParseError),

    /// Cedar printer rejected the manifest (currently only via
    /// `UnsupportedVersion`).
    #[error("cedar print: {0}")]
    Print(#[from] PrintError),

    /// State-machine transition failed (illegal edge, race, or DB error).
    #[error("state machine: {0}")]
    StateMachine(#[from] StateMachineError),

    /// Database transport / row-state read failure outside the state-machine
    /// path.
    #[error("sqlx: {0}")]
    Sqlx(#[from] sqlx::Error),
}

/// Drive a revision through the simulation step.
///
/// Steps:
///   1. Read the revision; verify state is `Validating` or `Simulating`.
///   2. If `Validating`, advance `Validating → Simulating` via the state machine.
///   3. Parse the manifest YAML.
///   4. Run the 25-rule validator and collect all issues.
///   5. Emit canonical Cedar text (printer v1). Compute SHA-256.
///   6. Load previous live revision for `(tenant, agent)`.
///   7. Classify the diff:
///      * `NoOp` if `manifest_hash` matches previous live.
///      * `Widened` if previous live is absent (first revision opens the door).
///      * Otherwise compute the manifest-level diff and classify.
///   8. Advance `Simulating → AwaitingApproval` via the state machine.
///   9. Return the `SimulationReport`.
///
/// On any post-state-machine-advance failure the revision is left in
/// `Simulating`; the stuck-state sweeper drives the timeout-to-`Invalid`
/// path.
pub async fn simulate(
    pool: &PgPool,
    revision_id: Uuid,
) -> Result<SimulationReport, SimulationError> {
    // 1. Read the row + verify entry state.
    let row = agent_revisions::get_by_id(pool, revision_id)
        .await
        .map_err(map_revision_error)?
        .ok_or(SimulationError::RevisionNotFound { revision_id })?;
    let current_state = RevisionState::from_db_str(&row.state).ok_or_else(|| {
        // The DB CHECK constraint should make this unreachable. Surface
        // as a Sqlx-shaped protocol error rather than panicking.
        SimulationError::Sqlx(sqlx::Error::Protocol(format!(
            "revision {revision_id} has unknown state '{}'",
            row.state
        )))
    })?;

    match current_state {
        RevisionState::Validating | RevisionState::Simulating => {}
        other => {
            return Err(SimulationError::WrongState {
                found: other.as_db_str().to_string(),
            });
        }
    }

    // 2. Advance into Simulating if we entered from Validating.
    if current_state == RevisionState::Validating {
        let detail = chain_detail_with_step("enter_simulating", JsonValue::Null);
        state_machine::transition(
            pool,
            revision_id,
            RevisionState::Validating,
            RevisionState::Simulating,
            row.state_changed_by,
            detail,
        )
        .await?;
    }

    // 3a. Defensive new-revision guard. A console/dashboard edit persists
    //     a top-level `lupid_internal:` envelope (build_lupid_internal_envelope,
    //     orchestrator.rs:509), not a canonical manifest — the strict
    //     `deny_unknown_fields` parser rejects it. If such a revision is ever
    //     simulated, short-circuit the manifest-derived steps (validate /
    //     emit Cedar) and classify conservatively as Widened, mirroring the
    //     apply path's envelope branch (apply.rs:392). There is no canonical
    //     Cedar for an envelope, so hash the YAML bytes directly (same shape
    //     the orchestrator seeds) rather than emitting from a manifest.
    if row
        .manifest_yaml
        .trim_start()
        .starts_with("lupid_internal:")
    {
        let manifest_hash = sha256_hex(row.manifest_yaml.as_bytes());
        let exit_detail = chain_detail_simulation_complete(DiffClass::Widened, 0, 0);
        state_machine::transition(
            pool,
            revision_id,
            RevisionState::Simulating,
            RevisionState::AwaitingApproval,
            row.state_changed_by,
            exit_detail,
        )
        .await?;
        return Ok(SimulationReport {
            revision_id,
            validation_issues: Vec::new(),
            diff_class: DiffClass::Widened,
            cedar_bytes_len: 0,
            manifest_hash,
            dropped_permissions: Vec::new(),
        });
    }

    // 3. Parse the manifest. A parse failure is a "this revision can't
    //    leave simulating cleanly" condition; we surface the typed error
    //    to the caller and leave the row in Simulating (the sweeper
    //    drives the timeout-to-Invalid path).
    let manifest: AgentManifest = parse_manifest(&row.manifest_yaml)?;

    // 4. Validate. Issues never halt simulation; the report carries them.
    let validation_issues = validate_manifest(&manifest);

    // 5. Emit canonical Cedar + hash.
    let cedar_text = emit_cedar(&manifest, PrinterVersion::V1)?;
    let cedar_bytes_len = cedar_text.len();
    let manifest_hash = sha256_hex(cedar_text.as_bytes());

    // 6. Load previous live revision.
    let previous = agent_revisions::get_live(pool, row.tenant_id, row.agent_id)
        .await
        .map_err(map_revision_error)?;

    // 7. Classify the diff. PE-7: for a parent that parses cleanly, also
    //    collect the permits/tools/dimensions this revision would REMOVE so
    //    the approver sees a partial-manifest clobber. The first-revision,
    //    NoOp, and metadata-envelope branches drop nothing (there is no
    //    prior canonical policy to narrow against).
    let (diff_class, dropped_permissions) = match previous {
        None => {
            // First-ever revision for this agent — there's no prior
            // policy to narrow. Conservative: classify as widened.
            (DiffClass::Widened, Vec::new())
        }
        Some(prev) if prev.manifest_hash == manifest_hash => (DiffClass::NoOp, Vec::new()),
        Some(prev)
            if prev
                .manifest_yaml
                .trim_start()
                .starts_with("lupid_internal:") =>
        {
            // Console/dashboard parent is a metadata envelope, not a
            // canonical manifest (build_lupid_internal_envelope,
            // orchestrator.rs:509) — the strict `deny_unknown_fields`
            // parser rejects it. Mirror the guards already in apply.rs:392,
            // approve (revisions.rs:461), and diff-render (revisions.rs:1518):
            // a clean manifest superseding a metadata-only parent opens
            // policy the envelope never expressed, so classify
            // conservatively as Widened — the same pessimistic default as
            // the None/first-revision branch.
            (DiffClass::Widened, Vec::new())
        }
        Some(prev) => {
            let prev_manifest: AgentManifest = parse_manifest(&prev.manifest_yaml)?;
            let report = classify_manifest_diff_detailed(&prev_manifest, &manifest);
            let dropped = collect_dropped_permissions(&report);
            (report.diff_class, dropped)
        }
    };

    // 8. Advance Simulating → AwaitingApproval.
    let exit_detail =
        chain_detail_simulation_complete(diff_class, validation_issues.len(), cedar_bytes_len);
    state_machine::transition(
        pool,
        revision_id,
        RevisionState::Simulating,
        RevisionState::AwaitingApproval,
        row.state_changed_by,
        exit_detail,
    )
    .await?;

    Ok(SimulationReport {
        revision_id,
        validation_issues,
        diff_class,
        cedar_bytes_len,
        manifest_hash,
        dropped_permissions,
    })
}

/// PE-7 — flatten the `removed` bags of a [`ManifestDiffReport`] into a
/// surface-prefixed list of access this revision would REMOVE relative to
/// the current live revision.
///
/// Reuses the existing widened/narrowed classifier's per-surface removal
/// sets (capabilities, tools, identity dimensions) rather than re-deriving
/// a compiled-Cedar permit set. The result is surfaced to the approver so a
/// partial-manifest overwrite is never silent; it does NOT change apply
/// semantics (the manifest stays the full declarative source — removal is
/// still possible, just visible).
fn collect_dropped_permissions(report: &ManifestDiffReport) -> Vec<String> {
    let mut dropped = Vec::new();
    for cap in &report.capabilities.removed {
        dropped.push(format!("capability:{cap}"));
    }
    for tool in &report.tools.removed {
        dropped.push(format!("tool:{tool}"));
    }
    for dim in &report.dimensions.removed {
        dropped.push(format!("dimension:{dim}"));
    }
    dropped
}

/// Lift a `RevisionError` from the DAO surface into the local error type.
///
/// The DAO returns its own enum; the only paths we hit here are
/// transport-shaped (`Sqlx`) and the live-collision path is unreachable
/// because we only `get_*` and never insert. Other variants surface as a
/// `Sqlx::Protocol` carrying the formatted message — no panics.
fn map_revision_error(err: crate::error::RevisionError) -> SimulationError {
    match err {
        crate::error::RevisionError::Sqlx(e) => SimulationError::Sqlx(e),
        other => SimulationError::Sqlx(sqlx::Error::Protocol(other.to_string())),
    }
}

/// Compute SHA-256 over the canonical Cedar bytes. Returns the 32-byte
/// digest as a `Vec<u8>` matching the `agent_revisions.manifest_hash`
/// column shape.
fn sha256_hex(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

/// Build the chain `detail` JSON for the entry transition.
///
/// Uses `BTreeMap<&'static str, _>` per the hash-chain discipline:
/// `serde_json::Map`'s `preserve_order` feature is enabled transitively
/// via cedar-policy-core and would forge a non-deterministic canonical
/// form. Same pattern as `state_machine::build_chain_detail`.
fn chain_detail_with_step(step: &'static str, extra: JsonValue) -> JsonValue {
    let mut map: BTreeMap<&'static str, JsonValue> = BTreeMap::new();
    map.insert("step", JsonValue::String(step.to_string()));
    if !extra.is_null() {
        map.insert("extra", extra);
    }
    // BTreeMap<&str, Value> → Value is infallible for in-memory data,
    // matching the documented exception in state_machine.rs.
    serde_json::to_value(&map)
        .expect("BTreeMap<&str, Value> → Value is infallible for in-memory inputs")
}

/// Build the chain `detail` JSON for the exit (`Simulating → AwaitingApproval`)
/// transition. Carries the diff class, validation-issue count, and Cedar
/// byte length so downstream consumers don't re-do the work.
fn chain_detail_simulation_complete(
    diff_class: DiffClass,
    issue_count: usize,
    cedar_bytes_len: usize,
) -> JsonValue {
    let mut map: BTreeMap<&'static str, JsonValue> = BTreeMap::new();
    map.insert("step", JsonValue::String("simulation_complete".to_string()));
    map.insert(
        "diff_class",
        JsonValue::String(diff_class.as_str().to_string()),
    );
    map.insert(
        "issues",
        JsonValue::Number(serde_json::Number::from(issue_count)),
    );
    map.insert(
        "cedar_bytes",
        JsonValue::Number(serde_json::Number::from(cedar_bytes_len)),
    );
    serde_json::to_value(&map)
        .expect("BTreeMap<&str, Value> → Value is infallible for in-memory inputs")
}

/// Classify the manifest-level diff between `prev` and `new`.
///
/// Thin wrapper over [`classify_manifest_diff_detailed`] — preserved
/// byte-identical so existing callers (the revision-list endpoint, the
/// chain-detail JSON in `chain_detail_simulation_complete`) keep their
/// historical wire contract. The richer per-surface payload lives on
/// the detailed entry point and is consumed by the diff endpoint
/// (`crates/agentum-api/src/routes/revisions.rs`) to populate
/// per-block diff cards.
///
/// The classifier is intentionally narrow: it looks at four surfaces —
/// `binding_mode`, capabilities, declared tools, identity schema dimensions —
/// and projects each to an "added / removed / changed" bag. The full
/// synthetic-context Cedar sweep is out of scope here.
///
/// Rules (in order):
///   * Binding-mode change ⇒ `Widened` (cross-archetype invariant).
///   * Any addition (capability, tool, dimension) ⇒ `Widened`.
///   * Pure removal (any of the above, no additions) ⇒ `Narrowed`.
///   * Changes only on `require_hitl` / `shared` / dimension scoping
///     flags in both directions ⇒ `Inconclusive` (treated as `Widened`
///     downstream).
///   * No structural deltas ⇒ defensively `Inconclusive` (hash already
///     matched in the caller; if we got here without matching, the
///     canonicalisation is hiding a delta we can't classify).
pub fn classify_manifest_diff(prev: &AgentManifest, new: &AgentManifest) -> DiffClass {
    classify_manifest_diff_detailed(prev, new).diff_class
}

/// Per-surface diff payload returned alongside the overall [`DiffClass`].
///
/// Exposes what [`classify_manifest_diff`] already computes internally so
/// callers (the diff endpoint, the diff page) can render per-surface
/// blocks without re-deriving the diff.
///
/// The `binding_mode_changed` flag captures the cross-archetype
/// invariant short-circuit: a `binding_mode` flip on its own renders the
/// diff `Widened`, even when no surface added/removed/changed counts moved.
#[derive(Debug, Clone)]
pub struct ManifestDiffReport {
    pub diff_class: DiffClass,
    pub capabilities: SurfaceDiff,
    pub tools: SurfaceDiff,
    pub dimensions: SurfaceDiff,
    pub binding_mode_changed: bool,
}

/// Compute the per-surface diff bags **and** the overall [`DiffClass`].
///
/// The classification rules are byte-identical to
/// [`classify_manifest_diff`] (which is now a thin wrapper) — the
/// detailed entry point exists so the diff endpoint can render
/// per-surface blocks (added / removed / changed) alongside the overall
/// badge. If you change the classification rules here, update both
/// `classify_manifest_diff_wrapper_byte_identical` and the historical
/// chain-detail wire contract in the same change.
pub fn classify_manifest_diff_detailed(
    prev: &AgentManifest,
    new: &AgentManifest,
) -> ManifestDiffReport {
    let capabilities = capability_diff(prev, new);
    let tools = tool_diff(prev, new);
    let dimensions = dimension_diff(prev, new);
    let binding_mode_changed = prev.spec.runtime.binding_mode != new.spec.runtime.binding_mode;

    // 1. Binding-mode change is always widening — short-circuit so the
    //    overall class matches the historical rule.
    if binding_mode_changed {
        return ManifestDiffReport {
            diff_class: DiffClass::Widened,
            capabilities,
            tools,
            dimensions,
            binding_mode_changed,
        };
    }

    let has_addition =
        !capabilities.added.is_empty() || !tools.added.is_empty() || !dimensions.added.is_empty();
    let has_removal = !capabilities.removed.is_empty()
        || !tools.removed.is_empty()
        || !dimensions.removed.is_empty();
    let has_change = capabilities.changed > 0 || tools.changed > 0;

    let diff_class = match (has_addition, has_removal, has_change) {
        (true, _, _) => DiffClass::Widened,
        (false, true, _) => DiffClass::Narrowed,
        // Pure flag flips in both directions, or canonicalisation-hidden
        // changes — neither clearly widens nor narrows.
        (false, false, _) => DiffClass::Inconclusive,
    };

    ManifestDiffReport {
        diff_class,
        capabilities,
        tools,
        dimensions,
        binding_mode_changed,
    }
}

/// Per-surface diff bag — only counts what we need for the classifier.
///
/// Public so the diff endpoint wire layer can read the per-surface
/// payload from [`ManifestDiffReport`] and translate to `DiffBlock`
/// entries. Intentionally NOT `Serialize`: the wire layer owns the
/// translation so the simulation crate stays free of `serde` wire
/// concerns.
#[derive(Debug, Default, Clone)]
pub struct SurfaceDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Count of items whose identifying key matched but whose flags
    /// (e.g. `require_hitl`, `capability` rebind) changed.
    pub changed: usize,
}

fn capability_diff(prev: &AgentManifest, new: &AgentManifest) -> SurfaceDiff {
    let prev_ids: BTreeMap<&str, &agentum_manifest::types::CapabilityDecl> = prev
        .spec
        .capabilities
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let new_ids: BTreeMap<&str, &agentum_manifest::types::CapabilityDecl> = new
        .spec
        .capabilities
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();

    let mut diff = SurfaceDiff::default();
    for id in new_ids.keys() {
        if !prev_ids.contains_key(id) {
            diff.added.push((*id).to_string());
        }
    }
    for (id, prev_cap) in &prev_ids {
        match new_ids.get(id) {
            None => diff.removed.push((*id).to_string()),
            Some(new_cap) => {
                if prev_cap.require_hitl != new_cap.require_hitl
                    || prev_cap.shared != new_cap.shared
                    || prev_cap.requires != new_cap.requires
                {
                    diff.changed += 1;
                }
            }
        }
    }
    diff
}

fn tool_diff(prev: &AgentManifest, new: &AgentManifest) -> SurfaceDiff {
    // Both the inline `declared_tools[]` list and the per-capability
    // `tools[]` list contribute to the effective tool set. Build a
    // `tool_name -> capability` map from both sources for each side.
    let prev_tools = effective_tool_bindings(prev);
    let new_tools = effective_tool_bindings(new);

    let mut diff = SurfaceDiff::default();
    for name in new_tools.keys() {
        if !prev_tools.contains_key(name) {
            diff.added.push(name.clone());
        }
    }
    for (name, prev_cap) in &prev_tools {
        match new_tools.get(name) {
            None => diff.removed.push(name.clone()),
            Some(new_cap) if new_cap != prev_cap => diff.changed += 1,
            Some(_) => {}
        }
    }
    diff
}

/// Build the effective `tool_name -> capability_id` map. Per the
/// cross-archetype invariants — capabilities[*].tools[] is the
/// auto-derived source; `declared_tools[]` may carry explicit bindings
/// too. We union them; if both name the same tool with different
/// capabilities, the explicit `declared_tools[]` entry wins (matches the
/// validator's rule-10 conflict semantics).
fn effective_tool_bindings(m: &AgentManifest) -> BTreeMap<String, String> {
    let mut bindings: BTreeMap<String, String> = BTreeMap::new();
    for cap in &m.spec.capabilities {
        for tool in &cap.tools {
            bindings.insert(tool.clone(), cap.id.clone());
        }
    }
    // Explicit declared_tools[] override the auto-derived form for the
    // same tool name. Validator rule 10 catches genuine conflicts; this
    // map is the canonical "what does the manifest say" reading.
    for dt in &m.spec.declared_tools {
        bindings.insert(dt.name.clone(), dt.capability.clone());
    }
    bindings
}

fn dimension_diff(prev: &AgentManifest, new: &AgentManifest) -> SurfaceDiff {
    // Project each side's identity schema (if any) to a sorted set of
    // dimension names. We don't need the typed `Dimension` value here —
    // the classifier only looks at presence/absence.
    let prev_names: std::collections::BTreeSet<&str> = prev
        .spec
        .identity_schema
        .as_ref()
        .map(|s| s.dimensions.iter().map(|d| d.name.as_str()).collect())
        .unwrap_or_default();
    let new_names: std::collections::BTreeSet<&str> = new
        .spec
        .identity_schema
        .as_ref()
        .map(|s| s.dimensions.iter().map(|d| d.name.as_str()).collect())
        .unwrap_or_default();

    let mut diff = SurfaceDiff::default();
    for name in &new_names {
        if !prev_names.contains(name) {
            diff.added.push((*name).to_string());
        }
    }
    for name in &prev_names {
        if !new_names.contains(name) {
            diff.removed.push((*name).to_string());
        }
    }
    // We deliberately don't count dimension *flag* changes (e.g.
    // `scoping`) as a `changed` bump here — the identity-schema spec
    // treats schema-version bumps as additive. A dimension's flags
    // shifting under the same name is
    // either a no-op (canonicalises identically) or a schema-version
    // event that the schema migrator owns.
    diff
}

#[cfg(test)]
mod tests {
    //! Inline tests.
    //!
    //! Pure-Rust tests cover the classifier directly. DB-gated tests
    //! skip cleanly when `DATABASE_URL` is unset.

    use super::*;
    use crate::dao::revision_events::list_chain_for_tenant;
    use crate::hash_chain::GENESIS_HASH;
    use sqlx::postgres::PgPoolOptions;

    // ── Pure-Rust classifier tests ────────────────────────────────────

    fn manifest_with(yaml: &str) -> AgentManifest {
        parse_manifest(yaml).expect("test manifest must parse")
    }

    const BASE_YAML: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
"#;

    #[test]
    fn classifier_widened_on_added_capability() {
        let prev = manifest_with(BASE_YAML);
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let new = manifest_with(new_yaml);
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Widened);
    }

    #[test]
    fn classifier_narrowed_on_removed_capability() {
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let prev = manifest_with(prev_yaml);
        let new = manifest_with(BASE_YAML);
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Narrowed);
    }

    #[test]
    fn classifier_widened_on_binding_mode_change() {
        let prev = manifest_with(BASE_YAML);
        let new_yaml = BASE_YAML.replace("orchestrator", "per_subagent");
        let new = manifest_with(&new_yaml);
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Widened);
    }

    #[test]
    fn classifier_widened_on_added_tool() {
        let prev = manifest_with(BASE_YAML);
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search, brave_search]
"#;
        let new = manifest_with(new_yaml);
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Widened);
    }

    #[test]
    fn classifier_narrowed_on_removed_tool() {
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search, brave_search]
"#;
        let prev = manifest_with(prev_yaml);
        let new = manifest_with(BASE_YAML);
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Narrowed);
    }

    #[test]
    fn classifier_inconclusive_on_pure_flag_flip() {
        let prev = manifest_with(BASE_YAML);
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
      require_hitl: true
"#;
        let new = manifest_with(new_yaml);
        // The only difference is the require_hitl flip — no additions,
        // no removals; classifier surfaces inconclusive.
        assert_eq!(classify_manifest_diff(&prev, &new), DiffClass::Inconclusive);
    }

    #[test]
    fn pessimistic_downstream_promotes_inconclusive_to_widened() {
        assert_eq!(
            DiffClass::Inconclusive.pessimistic_downstream(),
            DiffClass::Widened,
        );
        assert_eq!(
            DiffClass::Widened.pessimistic_downstream(),
            DiffClass::Widened,
        );
        assert_eq!(
            DiffClass::Narrowed.pessimistic_downstream(),
            DiffClass::Narrowed,
        );
        assert_eq!(DiffClass::NoOp.pessimistic_downstream(), DiffClass::NoOp);
    }

    #[test]
    fn diff_class_as_str_is_snake_case() {
        assert_eq!(DiffClass::Widened.as_str(), "widened");
        assert_eq!(DiffClass::Narrowed.as_str(), "narrowed");
        assert_eq!(DiffClass::Inconclusive.as_str(), "inconclusive");
        assert_eq!(DiffClass::NoOp.as_str(), "noop");
    }

    // ── Per-surface detailed-classifier tests ──────────────────────────

    #[test]
    fn classify_manifest_diff_detailed_returns_per_surface_bags() {
        // A widened-multi-surface fixture: prev has one capability + one
        // dimension; new adds a second capability with a new tool and a
        // second dimension.
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
  identity_schema:
    version: 1
    dimensions:
      - name: account
        source: { kind: context, path: account_id }
"#;
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
  identity_schema:
    version: 1
    dimensions:
      - name: account
        source: { kind: context, path: account_id }
      - name: region
        source: { kind: context, path: region }
"#;
        let prev = manifest_with(prev_yaml);
        let new = manifest_with(new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);

        assert_eq!(report.diff_class, DiffClass::Widened);
        assert!(!report.binding_mode_changed);
        assert_eq!(report.capabilities.added, vec!["code_exec".to_string()]);
        assert!(report.capabilities.removed.is_empty());
        assert_eq!(report.capabilities.changed, 0);
        assert_eq!(report.tools.added, vec!["bash".to_string()]);
        assert!(report.tools.removed.is_empty());
        assert_eq!(report.dimensions.added, vec!["region".to_string()]);
        assert!(report.dimensions.removed.is_empty());
    }

    #[test]
    fn classify_manifest_diff_detailed_surfaces_binding_mode_flip() {
        let prev = manifest_with(BASE_YAML);
        let new_yaml = BASE_YAML.replace("orchestrator", "per_subagent");
        let new = manifest_with(&new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);

        assert_eq!(report.diff_class, DiffClass::Widened);
        assert!(report.binding_mode_changed);
        // Per-surface bags are empty in the binding-mode-only path.
        assert!(report.capabilities.added.is_empty());
        assert!(report.capabilities.removed.is_empty());
        assert_eq!(report.capabilities.changed, 0);
        assert!(report.tools.added.is_empty());
        assert!(report.dimensions.added.is_empty());
    }

    #[test]
    fn classify_manifest_diff_wrapper_byte_identical() {
        // Pin the byte-identical contract: for ≥ 6 manifest pairs covering
        // every overall-class branch, the thin wrapper returns the same
        // `DiffClass` we shipped before introducing the detailed entry
        // point. Drives the chain-detail JSON wire contract (the
        // exit-transition `detail.diff_class` is emitted from this exact
        // value at simulation_complete).
        let widened_add_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let widened_multi_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search, brave_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let inconclusive_flip_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
      require_hitl: true
"#;
        let bm_change_yaml = BASE_YAML.replace("orchestrator", "per_subagent");

        let pairs: Vec<(&str, &str, DiffClass)> = vec![
            // NoOp — identical manifests, no structural change. Wrapper
            // classifies as Inconclusive (no canonicalisation occurs in
            // the classifier path; the hash-equal NoOp short-circuit
            // lives in the simulate() caller, not here).
            (BASE_YAML, BASE_YAML, DiffClass::Inconclusive),
            (BASE_YAML, widened_add_yaml, DiffClass::Widened),
            (BASE_YAML, widened_multi_yaml, DiffClass::Widened),
            (widened_add_yaml, BASE_YAML, DiffClass::Narrowed),
            (BASE_YAML, inconclusive_flip_yaml, DiffClass::Inconclusive),
            (BASE_YAML, bm_change_yaml.as_str(), DiffClass::Widened),
        ];
        for (i, (prev_yaml, new_yaml, expected)) in pairs.iter().enumerate() {
            let prev = manifest_with(prev_yaml);
            let new = manifest_with(new_yaml);
            let wrapper = classify_manifest_diff(&prev, &new);
            let detailed = classify_manifest_diff_detailed(&prev, &new).diff_class;
            assert_eq!(
                wrapper, *expected,
                "pair {i}: wrapper diverged from frozen expectation"
            );
            assert_eq!(
                detailed, wrapper,
                "pair {i}: detailed.diff_class must equal wrapper output"
            );
        }
    }

    // ── PE-7 dropped-permission collection ────────────────────────────

    #[test]
    fn dropped_permissions_names_removed_capabilities_and_tools() {
        // prev has web_search + code_exec (tavily_search + bash);
        // new keeps only web_search (tavily_search). code_exec + bash drop.
        let prev_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let prev = manifest_with(prev_yaml);
        let new = manifest_with(BASE_YAML);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let dropped = collect_dropped_permissions(&report);
        assert!(
            dropped.contains(&"capability:code_exec".to_string()),
            "expected code_exec drop, got {dropped:?}"
        );
        assert!(
            dropped.contains(&"tool:bash".to_string()),
            "expected bash drop, got {dropped:?}"
        );
        assert!(
            !dropped.iter().any(|d| d.contains("web_search")),
            "web_search is retained, must not appear: {dropped:?}"
        );
    }

    #[test]
    fn dropped_permissions_empty_on_pure_additions() {
        // new = prev + code_exec/bash (only additions). Nothing removed.
        let new_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let prev = manifest_with(BASE_YAML);
        let new = manifest_with(new_yaml);
        let report = classify_manifest_diff_detailed(&prev, &new);
        let dropped = collect_dropped_permissions(&report);
        assert!(
            dropped.is_empty(),
            "pure additions drop nothing; got {dropped:?}"
        );
    }

    // ── DB-gated tests ────────────────────────────────────────────────

    async fn try_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect(&url)
            .await
            .ok()
    }

    /// Seed a Validating revision with the given manifest YAML.
    async fn seed_validating(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_id: Uuid,
        manifest_yaml: &str,
        is_live: bool,
    ) -> Uuid {
        let revision_id = Uuid::new_v4();
        // Hash the YAML directly — we don't depend on the Cedar emit
        // here because the test seed feeds whatever bytes we want.
        let mut hasher = Sha256::new();
        hasher.update(manifest_yaml.as_bytes());
        let hash = hasher.finalize().to_vec();

        let state = if is_live {
            RevisionState::Live.as_db_str()
        } else {
            RevisionState::Validating.as_db_str()
        };

        sqlx::query(
            "INSERT INTO agent_revisions (\
                revision_id, tenant_id, agent_id, state, manifest_yaml, \
                manifest_hash, printer_version, binding_mode, submitted_by, \
                is_live, proposed_via\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(revision_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(state)
        .bind(manifest_yaml)
        .bind(&hash)
        .bind(1i32)
        .bind("orchestrator")
        .bind(Uuid::new_v4())
        .bind(is_live)
        .bind("cli")
        .execute(pool)
        .await
        .expect("seed agent_revisions");
        revision_id
    }

    /// Seed a previous live revision whose `manifest_hash` matches what
    /// the Cedar printer will produce for the given YAML — used so the
    /// NoOp branch lights up correctly.
    async fn seed_live_with_cedar_hash(
        pool: &PgPool,
        tenant_id: Uuid,
        agent_id: Uuid,
        manifest_yaml: &str,
    ) -> Uuid {
        let manifest = parse_manifest(manifest_yaml).expect("seed manifest must parse");
        let cedar = emit_cedar(&manifest, PrinterVersion::V1).expect("seed cedar emit ok");
        let hash = sha256_hex(cedar.as_bytes());

        let revision_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO agent_revisions (\
                revision_id, tenant_id, agent_id, state, manifest_yaml, \
                manifest_hash, printer_version, binding_mode, submitted_by, \
                is_live, proposed_via\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(revision_id)
        .bind(tenant_id)
        .bind(agent_id)
        .bind(RevisionState::Live.as_db_str())
        .bind(manifest_yaml)
        .bind(&hash)
        .bind(1i32)
        .bind(&manifest.spec.runtime.binding_mode)
        .bind(Uuid::new_v4())
        .bind(true)
        .bind("cli")
        .execute(pool)
        .await
        .expect("seed live agent_revisions");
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

    #[tokio::test]
    async fn simulate_advances_state() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, false).await;

        let report = simulate(&pool, rev).await.expect("simulate ok");
        assert_eq!(report.revision_id, rev);
        assert_eq!(
            current_state(&pool, rev).await,
            Some(RevisionState::AwaitingApproval),
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_collects_validation_issues() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Rule 3 — invalid binding_mode. Parse accepts (parser only
        // enforces apiVersion + kind); validator must flag it.
        let yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: bad
spec:
  runtime:
    binding_mode: not_a_real_mode
"#;
        let rev = seed_validating(&pool, tenant_id, agent_id, yaml, false).await;

        let report = simulate(&pool, rev)
            .await
            .expect("simulate ok despite issues");
        assert!(
            !report.validation_issues.is_empty(),
            "validator must surface at least one issue for bad binding_mode",
        );
        // Simulation still advances; validation issues are metadata.
        assert_eq!(
            current_state(&pool, rev).await,
            Some(RevisionState::AwaitingApproval),
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_emits_chain_events() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, false).await;

        simulate(&pool, rev).await.expect("simulate ok");

        let chain = list_chain_for_tenant(&pool, tenant_id, None)
            .await
            .expect("chain ok");
        assert_eq!(chain.len(), 2, "two transitions = two chain rows");
        assert_eq!(chain[0].seq, 1);
        assert_eq!(chain[0].prev_hash.as_slice(), &GENESIS_HASH);
        assert_eq!(chain[1].seq, 2);
        assert_eq!(chain[1].prev_hash, chain[0].row_hash);

        // Detail JSONs carry the right `step` keys.
        assert_eq!(
            chain[0].detail["extra"]["step"],
            JsonValue::String("enter_simulating".to_string()),
        );
        assert_eq!(
            chain[1].detail["extra"]["step"],
            JsonValue::String("simulation_complete".to_string()),
        );
        // Exit detail carries diff_class.
        assert!(chain[1].detail["extra"]["diff_class"].is_string());

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_diff_class_widened() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Seed a previous live revision with one capability...
        seed_live_with_cedar_hash(&pool, tenant_id, agent_id, BASE_YAML).await;

        // ...then a Validating revision that adds one more capability.
        let widened_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        let rev = seed_validating(&pool, tenant_id, agent_id, widened_yaml, false).await;

        let report = simulate(&pool, rev).await.expect("simulate ok");
        assert_eq!(report.diff_class, DiffClass::Widened);

        cleanup(&pool, tenant_id).await;
    }

    /// R70: a console/dashboard-onboarded agent's live parent is a
    /// `lupid_internal:` envelope (build_lupid_internal_envelope,
    /// orchestrator.rs:507), NOT a canonical manifest — the strict
    /// `deny_unknown_fields` parser rejects it. Pushing a clean canonical
    /// manifest to supersede it must NOT blow up in the diff-classifier with
    /// `SimulationError::Parse`; it must classify conservatively as Widened.
    #[tokio::test]
    async fn simulate_lupid_internal_parent_classifies_widened() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Seed a live parent whose manifest_yaml is a console envelope, not
        // a canonical manifest. `seed_validating` hashes the YAML bytes
        // directly, so it does not require the envelope to parse.
        let envelope_yaml = r#"lupid_internal:
  source: dashboard_edit
  diff_class: widened
  title: console edit
  diff_payload:
    foo: bar
"#;
        seed_validating(&pool, tenant_id, agent_id, envelope_yaml, true).await;

        // Push a clean canonical manifest superseding the envelope parent.
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, false).await;

        let report = simulate(&pool, rev)
            .await
            .expect("simulate must not choke on a lupid_internal parent");
        assert_eq!(
            report.diff_class,
            DiffClass::Widened,
            "clean manifest superseding a metadata-only envelope parent must classify Widened",
        );
        assert_eq!(
            current_state(&pool, rev).await,
            Some(RevisionState::AwaitingApproval),
        );

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_diff_class_narrowed() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        let wide_yaml = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  capabilities:
    - id: web_search
      default_enabled: true
      risk: low
      tools: [tavily_search]
    - id: code_exec
      default_enabled: false
      risk: high
      tools: [bash]
"#;
        seed_live_with_cedar_hash(&pool, tenant_id, agent_id, wide_yaml).await;

        // New revision drops the code_exec capability.
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, false).await;
        let report = simulate(&pool, rev).await.expect("simulate ok");
        assert_eq!(report.diff_class, DiffClass::Narrowed);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_diff_class_noop() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Seed a previous live whose manifest_hash matches what the
        // printer will produce for BASE_YAML, then submit BASE_YAML again.
        seed_live_with_cedar_hash(&pool, tenant_id, agent_id, BASE_YAML).await;
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, false).await;

        let report = simulate(&pool, rev).await.expect("simulate ok");
        assert_eq!(report.diff_class, DiffClass::NoOp);

        cleanup(&pool, tenant_id).await;
    }

    #[tokio::test]
    async fn simulate_rejects_non_validating_state() {
        let Some(pool) = try_pool().await else {
            eprintln!("DATABASE_URL unset or unreachable; skipping");
            return;
        };
        let tenant_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        cleanup(&pool, tenant_id).await;

        // Seed in Live; simulate must refuse.
        let rev = seed_validating(&pool, tenant_id, agent_id, BASE_YAML, true).await;
        let err = simulate(&pool, rev).await.expect_err("must reject");
        match err {
            SimulationError::WrongState { found } => assert_eq!(found, "live"),
            other => panic!("expected WrongState, got {other:?}"),
        }

        cleanup(&pool, tenant_id).await;
    }
}
