//! In-process Cedar policy evaluation engine.
//!
//! `LocalEngine` stores the current policy set behind an `ArcSwap` so readers
//! never block writers — the syncer thread atomically swaps in a new
//! `LoadedPolicy` whenever the policy text changes (hash-guarded to avoid
//! spurious re-parses on identical refreshes).
//!
//! ## Decision cache
//!
//! Cedar evaluation is fast (~1–5 µs) but still involves regex matching, policy
//! iteration, and multiple heap allocations.  The vast majority of real
//! deployments have a small, stable set of (principal, action, resource) tuples
//! that appear on every hot path.  We exploit this with a generation-stamped
//! decision cache:
//!
//! - **Key**: `u64` — AHash of `(principal, action, resource)` concatenated with
//!   length-separated delimiters to avoid collisions across different field
//!   lengths.
//! - **Value**: `CachedDecision` — `(allow: bool, rule_id: Option<Arc<str>>,
//!   generation: u64)`.
//! - **Invalidation**: every `load()` that changes the policy bumps an
//!   `AtomicU64` generation counter.  Cached entries from an earlier generation
//!   are treated as misses and overwritten.
//! - **Storage**: `moka::sync::Cache` — Window-TinyLFU eviction gives O(1)
//!   amortised eviction off the hot path with 30-60% better hit rate than LRU
//!   on real traces (per the Caffeine paper).
//! - **Capacity bound**: configurable via `LocalEngine::with_cache_size()`;
//!   defaults to 4096 entries. Moka handles eviction automatically.
//!
//! Cache hit path: ~50 ns (atomic load + hashmap lookup).
//! Cache miss path: ~2–5 µs (Cedar evaluation + cache insert).

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use tokio::sync::oneshot;

use agentum_authz_core::{
    collect_advice, erroring_forbid, has_errors, normalize_action_scopes, strip_json_nulls,
    validate_advice_annotations, validate_with, PolicyDiagnostic, SchemaOverlay, ValidateOptions,
    ValidationMode,
};
use ahash::RandomState;
use arc_swap::ArcSwap;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};
use chrono::{DateTime, Utc};
use moka::sync::Cache as MokaCache;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hitl::{HitlGrantCache, HitlGrantKey, HitlGrantValue, CLOCK_SKEW_GRACE_SECS};
use crate::state::{DescribeInputs, EnforcementBundle, LoadedState};

// ─── HITL pre-flight hold signalling ────────────────────────────────────────

/// C3-01: the outcome delivered to a parked R22 pre-flight hold waiter.
///
/// The R22 proxy registers a oneshot waiter (`register_hitl_waiter`) before it
/// POSTs the approval request to central, then awaits the receiver. Central's
/// decision arrives over SSE:
/// - APPROVE → [`record_hitl_grant`](LocalEngine::record_hitl_grant) records the
///   grant AND fires `Granted` so the held request forwards immediately.
/// - DENY → [`signal_hitl_deny`](LocalEngine::signal_hitl_deny) fires `Denied`
///   so the held request is released with a 403 immediately, instead of
///   waiting out the full hold-window timeout (the original C3-01 bug). No grant
///   is recorded on deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitlSignal {
    /// The approval was granted — forward the held request upstream.
    Granted,
    /// The approval was explicitly denied — release the held request with 403.
    Denied,
}

// ─── Cache configuration ──────────────────────────────────────────────────────

/// Default maximum number of cached decisions.
const DEFAULT_CACHE_CAPACITY: u64 = 4096;

/// Shared AHash state, initialised once.  RandomState uses random seeds at
/// creation time so every process has distinct hashes — prevents DDOS via
/// hash flooding while still being extremely fast (uses AES-NI on x86-64).
static HASH_STATE: OnceLock<RandomState> = OnceLock::new();

#[inline]
fn hash_state() -> &'static RandomState {
    HASH_STATE.get_or_init(RandomState::new)
}

// ─── Cached Cedar entity type names ──────────────────────────────────────────
// Parsed once at startup; cloned cheaply on every authorize() call instead of
// re-parsing the static strings each time.

static AGENT_TYPE: OnceLock<EntityTypeName> = OnceLock::new();
static ACTION_TYPE: OnceLock<EntityTypeName> = OnceLock::new();
static RESOURCE_TYPE: OnceLock<EntityTypeName> = OnceLock::new();

#[inline]
fn agent_type() -> EntityTypeName {
    AGENT_TYPE
        .get_or_init(|| {
            EntityTypeName::from_str("Agentum::Agent").expect("static Cedar type is valid")
        })
        .clone()
}

#[inline]
fn action_type() -> EntityTypeName {
    ACTION_TYPE
        .get_or_init(|| {
            EntityTypeName::from_str("Agentum::Action").expect("static Cedar type is valid")
        })
        .clone()
}

#[inline]
fn resource_type() -> EntityTypeName {
    RESOURCE_TYPE
        .get_or_init(|| {
            EntityTypeName::from_str("Agentum::Resource").expect("static Cedar type is valid")
        })
        .clone()
}

// ─── Loaded policy snapshot ───────────────────────────────────────────────────

/// A successfully parsed Cedar policy set together with metadata about when it
/// was loaded and what content it represents.
pub struct LoadedPolicy {
    pub policy_set: PolicySet,
    pub synced_at: DateTime<Utc>,
    /// SHA-256 hex digest of the raw policy text — used as a change-detection
    /// key so we avoid re-parsing identical refreshes.
    pub policy_hash: String,
}

// ─── Schema validation at load (R23 §6.4) ─────────────────────────────────────

/// Env override of the bundle's `policy_validation` mode (`off` | `warn` |
/// `enforce`). An operator setting; anything else is ignored.
pub const POLICY_VALIDATION_ENV: &str = "AGENTUM_PDP_POLICY_VALIDATION";

/// The validation mode of one load: the env override when it names a mode,
/// else the bundle's `policy_validation` when it names one, else `warn`.
pub fn resolve_validation_mode(env: Option<&str>, bundle: Option<&str>) -> ValidationMode {
    env.and_then(ValidationMode::parse)
        .or_else(|| bundle.and_then(ValidationMode::parse))
        .unwrap_or(ValidationMode::Warn)
}

/// The first finding of a validation, for the heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationFinding {
    pub code: String,
    pub message: String,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

/// What the last schema validation of a bundle found (R23 §6.4). Reported in
/// the heartbeat so central can show "device X rejected policy H".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValidationReport {
    /// SHA-256 of the validated policy text.
    pub policy_hash: String,
    /// `off` | `warn` | `enforce`.
    pub mode: String,
    /// Number of errors.
    pub errors: u32,
    /// Number of warnings.
    pub warnings: u32,
    /// The first error (or, without errors, the first warning).
    pub first: Option<ValidationFinding>,
    /// The policy was refused (`enforce` with errors); the engine kept the
    /// policy it had.
    pub rejected: bool,
}

impl PolicyValidationReport {
    fn new(
        policy_hash: &str,
        mode: ValidationMode,
        diagnostics: &[PolicyDiagnostic],
        rejected: bool,
    ) -> Self {
        let errors = diagnostics.iter().filter(|d| d.is_error()).count();
        let first = diagnostics
            .iter()
            .find(|d| d.is_error())
            .or_else(|| diagnostics.first())
            .map(|d| ValidationFinding {
                code: d.code.clone(),
                message: d.message.clone(),
                line: d.line,
                column: d.column,
            });
        Self {
            policy_hash: policy_hash.to_string(),
            mode: mode.as_str().to_string(),
            errors: u32::try_from(errors).unwrap_or(u32::MAX),
            warnings: u32::try_from(diagnostics.len() - errors).unwrap_or(u32::MAX),
            first,
            rejected,
        }
    }
}

/// The schema findings for `policy_text` under `bundle`'s overlay and
/// descriptors. A descriptor the bundle carries that breaks the descriptor
/// rules is an error (`invalid_descriptor`): it would describe calls wrongly.
/// `Err` only when the validator itself failed.
fn validate_bundle_policy(
    policy_text: &str,
    bundle: &EnforcementBundle,
) -> Result<Vec<PolicyDiagnostic>, agentum_authz_core::SchemaError> {
    let overlay = SchemaOverlay {
        dimensions: bundle.schema_overlay.dimensions.clone(),
        descriptors: bundle.tool_descriptors.clone(),
    };
    let options = ValidateOptions {
        // A central older than R23 ships no overlay: an undeclared top-level
        // key may be one of the agent's identity dimensions.
        lenient_unknown_attributes: bundle.policy_model_version
            < agentum_policy_model::SCHEMA_VERSION,
        ..ValidateOptions::default()
    };
    let mut diagnostics = validate_with(policy_text, &overlay, &options)?;
    for e in agentum_policy_model::descriptor::validate_set(&bundle.tool_descriptors) {
        diagnostics.push(PolicyDiagnostic {
            severity: agentum_authz_core::DiagnosticSeverity::Error,
            code: "invalid_descriptor".to_string(),
            message: e.to_string(),
            policy_id: None,
            line: None,
            column: None,
            end_line: None,
            end_column: None,
            hint: Some("fix the tool descriptor central ships for this agent".to_string()),
        });
    }
    // An identity dimension named like a context key the builders own is
    // not in the context (the facet's value is): a policy testing
    // `context.<name>` for the dimension's value silently means something
    // else. Reported, never refused here — the name belongs to the agent's
    // identity schema, which central owns.
    for dim in &bundle.schema_overlay.dimensions {
        if agentum_policy_model::context::is_reserved_key(&dim.attribute) {
            diagnostics.push(PolicyDiagnostic {
                severity: agentum_authz_core::DiagnosticSeverity::Warning,
                code: "reserved_dimension".to_string(),
                message: format!(
                    "identity dimension `{}` has the name of a context key the planes own; \
                     its value is not in the Cedar context",
                    dim.attribute
                ),
                policy_id: None,
                line: None,
                column: None,
                end_line: None,
                end_column: None,
                hint: Some("rename the identity dimension".to_string()),
            });
        }
    }
    Ok(diagnostics)
}

// ─── Decision cache entry ─────────────────────────────────────────────────────

/// A cached authorization decision.
///
/// `generation` must match `LocalEngine::generation` for the entry to be
/// considered valid.  A mismatch means the policy has changed since this entry
/// was written and the decision must be re-evaluated.
///
/// `policy_hash` is intentionally absent — it is read from the already-held
/// `LoadedPolicy` guard on every cache hit, avoiding a 64-byte heap allocation
/// per entry and a clone on every hit.
///
/// `rule_id` uses `Arc<str>` so multiple cache entries for the same rule share
/// the allocation rather than each holding an independent heap string.
#[derive(Clone)]
struct CachedDecision {
    allow: bool,
    rule_id: Option<Arc<str>>,
    /// Raw `@advice("…")` annotation values from every contributing
    /// policy. `Arc<[…]>` keeps the cache entry small and shareable across
    /// hits — `Vec` would clone per hit. Stored as raw strings so
    /// the wire shape matches central's `Vec<String>` and the SDK consumes
    /// PDP and central responses identically.
    advice: Arc<[String]>,
    generation: u64,
    /// Task B fix I1: the deny came from an EMPTY policy set (no Cedar policy
    /// installed). A cache hit must reproduce the cold path's `deny_no_policy`
    /// classification, not collapse to `deny_cedar_policy`.
    no_policy: bool,
    /// Task B fix I3: Cedar reported evaluation errors for this request.
    eval_errors: bool,
    /// R21: the deny is the fail-closed answer to a `forbid` whose condition
    /// errored (`rule_id` names it). A cache hit must reproduce the cold
    /// path's `forbid_error:<policy_id>` reason.
    forbid_error: bool,
}

// ─── Authorization result ─────────────────────────────────────────────────────

/// The result of a local Cedar authorization check.
///
/// `Deserialize` is derived so the `#[serde(default)]` field contract
/// (notably HITL-1's `hitl_pending`) is round-trip-testable and so callers
/// that persist / replay a result can reconstruct it; the additive derive is
/// inert for the serialize-only production paths.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthzResult {
    /// `"allow"` or `"deny"`.
    pub decision: String,
    /// The first matching policy ID, if the decision was `allow`.
    pub rule_id: Option<String>,
    /// Human-readable reason — set when no policy is loaded or on deny.
    pub reason: Option<String>,
    /// SHA-256 hex of the policy text that was used to make this decision.
    pub policy_hash: String,
    /// Always `true` — indicates the decision was made locally without a
    /// remote gateway round-trip.
    pub evaluated_locally: bool,
    /// Raw `@advice("…")` annotation values from every contributing
    /// policy. Empty when no annotated policy matched. The SDK re-parses
    /// these strings (matching the central path) to decide whether a
    /// `Deny` outcome (or HITL-gated allow) should escalate to
    /// `session.requestApproval(...)`. This matches the central
    /// engine's `AuthzDecision::advice` wire shape (`Vec<String>`).
    ///
    /// R38 TODO (SDK-side): the `addon.policy.hitl` add-on gates whether a
    /// `require_hitl` advice should actually escalate. The decision data is
    /// SDK-side (advice re-parse happens there), so the gate is wired in the
    /// SDK against `EnforcementBundle::enabled_addons` (delivered by R38) —
    /// not here. The PDP stays sync and bundle-driven per the PDP-no-DB
    /// contract; the bundle field is the contract surface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// Categorical deny code (`agentum_authz_core::DenyCode::as_str`).
    /// `None` on `allow`; populated at every PDP deny site so the SDK
    /// (and operator dashboards) can branch on the *category* rather than
    /// regex-matching `reason`. The PDP only emits a deny_code on
    /// PDP-specific denies today; Cedar denials are surfaced bare so the
    /// SDK's existing Cedar-deny path keeps working unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_code: Option<String>,
    /// Free-form audit-event note. Populated by short-circuiting code paths
    /// that want to surface the *why* of a decision without smearing it
    /// into `decision_source` (ADR-0014 reserves that field for the
    /// canonical plane vocabulary).
    ///
    /// W02 sets `note = Some("hitl_grant_consumed")` when an authorize
    /// call is short-circuited by a previously-recorded HITL grant; the
    /// caller forwards this to the audit pipeline so the row carries the
    /// grant correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// HITL-1: `true` iff this is a `deny` whose collected `advice` carries a
    /// `require_hitl` directive (parsed via the canonical
    /// `agentum_authz_core::HitlAdvice::from_advice`). Derived convenience flag so
    /// a `require_hitl` decision is an explicit, non-droppable signal rather
    /// than an easily-ignored `advice[]` side field — `advice` stays the
    /// canonical wire shape; this is the derived flag.
    ///
    /// Always `false` on `allow` (including the W02 grant short-circuit, which
    /// returns `decision == "allow"` before Cedar runs) and on denies whose
    /// advice carries no `require_hitl` directive.
    #[serde(default)]
    pub hitl_pending: bool,
    /// Task B fix I3: `true` when Cedar reported evaluation ERRORS for this
    /// request. Cedar skips a policy whose condition errored; R21 turns an
    /// erroring `forbid` into a deny (`reason = forbid_error:<policy_id>`),
    /// an erroring `permit` stays skipped. Internal classification input
    /// for [`AuthzResult::is_default_deny`]; never on the wire
    /// (`serde(skip)`), so the PDP response shape is unchanged.
    #[serde(skip)]
    pub eval_errors: bool,
}

impl AuthzResult {
    /// Task B (2026-10-07): `true` iff this is a Cedar **default deny** — the
    /// policy set was evaluated and NO permit and NO forbid matched
    /// (`deny_code == deny_cedar_policy` with no determining `rule_id`).
    ///
    /// Everything else that denies is NOT a default deny and must never be
    /// softened by an observe posture: an explicit `forbid` (Cedar reports
    /// it as the determining `rule_id`, cold and cached alike), a
    /// `require_hitl` deny, and every structural PDP deny (suspended /
    /// inactive agent, no policy installed, declared-tools fence, MCP grant
    /// fence, stale bundle — each carries its own `deny_code`). Pure
    /// classification of an already-made decision; changes no behaviour.
    ///
    /// A deny produced while Cedar reported evaluation errors is never a
    /// default deny either (Task B fix I3). Since R21 an erroring `forbid`
    /// denies and is named in `rule_id`; an erroring `permit` leaves
    /// `rule_id` empty and is excluded here by `eval_errors`.
    pub fn is_default_deny(&self) -> bool {
        self.decision != "allow"
            && self.rule_id.is_none()
            && !self.hitl_pending
            && !self.eval_errors
            && self.deny_code.as_deref() == Some(agentum_authz_core::DenyCode::CedarPolicy.as_str())
    }

    /// R23 §7: does this decision deny a request that is evaluated in
    /// FORBID-ONLY mode (the program and `@unanalyzable` requests of a tool
    /// call on the cloud planes)? Only a deny a `forbid` produced (Cedar names
    /// it in `rule_id`, an erroring forbid included), a `require_hitl` deny or
    /// a structural PDP deny (its own `deny_code`) counts. A Cedar deny with
    /// no determining policy is the absence of a permit — also when a permit
    /// errored (`eval_errors` without `rule_id`), which
    /// [`Self::is_default_deny`] deliberately does not call a default deny.
    pub fn denies_in_forbid_only_mode(&self) -> bool {
        self.decision != "allow"
            && (self.rule_id.is_some()
                || self.hitl_pending
                || self.deny_code.as_deref()
                    != Some(agentum_authz_core::DenyCode::CedarPolicy.as_str()))
    }
}

// ─── Engine ───────────────────────────────────────────────────────────────────

/// Thread-safe, lock-free authorization engine.
///
/// The policy is held behind an `ArcSwap<Option<LoadedPolicy>>` so any number
/// of concurrent `authorize()` calls read the current snapshot while the
/// background syncer atomically installs a new one.
///
/// Authorization decisions are cached in a `moka::sync::Cache` keyed by a u64
/// AHash of `(principal, action, resource)`.  Each entry carries a generation
/// stamp; when `load()` installs a new policy it bumps the generation so stale
/// entries are invalidated without any locking or clearing.  Moka's
/// Window-TinyLFU algorithm handles capacity eviction automatically.
pub struct LocalEngine {
    /// Atomic-swap target carrying both the parsed Cedar policy AND the
    /// enforcement bundle that produced it. Both swap together so a reader
    /// never observes a torn state where policy text and entity-attribute
    /// metadata disagree.
    state: ArcSwap<Option<LoadedState>>,
    cache: MokaCache<u64, CachedDecision>,
    generation: AtomicU64,
    authorizer: Authorizer,
    /// SSE-driven fail-CLOSED blocklist (W01). When central publishes an
    /// `agent_suspended` urgent event (`UrgentEvent::AgentSuspended` at
    /// `crates/agentum-api/src/routes/policy_distribution.rs:162`), the PDP's
    /// SSE subscriber inserts the agent id here so subsequent
    /// `authorize_with_context` calls short-circuit to deny BEFORE the
    /// `agent_status` early-deny, BEFORE the declared_tools fence, BEFORE
    /// the cache lookup, and BEFORE any Cedar evaluation. Independent of
    /// the bundle's `agent_status` so a suspend lands within one SSE
    /// hop (~sub-second) rather than waiting for the next bundle refetch.
    ///
    /// `RwLock<HashSet>` rather than `ArcSwap`: writes are extremely rare
    /// (suspend SSE events) and reads are hot but only a single
    /// `read().contains()` per `authorize_with_context` call. std `RwLock`'s
    /// reader fast-path is sufficient and avoids a new workspace dep.
    /// Poison recovery follows the same pattern as `record_event` in
    /// `sse_subscriber.rs`: `match lock() { Ok(g) => g, Err(p) =>
    /// p.into_inner() }`.
    suspended_agents: Arc<RwLock<HashSet<String>>>,
    /// W02 — post-approval HITL grant cache. Keyed by `(agent_id, tool,
    /// args_hash)` with a per-entry expiry. A hit (within TTL) short-circuits
    /// `authorize_with_context` to `Allow` so a re-presented tool call after
    /// human approval doesn't re-fire the `require_hitl` advice. See
    /// `crates/agentum-pdp/src/hitl.rs` for the cache impl + args-hash
    /// algorithm.
    ///
    /// Bounded at 10 000 entries per PDP instance (moka Window-TinyLFU
    /// capacity eviction). Per-entry TTL is enforced inline on lookup —
    /// moka itself holds no expiry. The cache lives outside the decision
    /// cache because grants are operator-driven control plane state, not a
    /// cached Cedar evaluation, and must survive policy reloads (which bump
    /// `generation` and invalidate the decision cache).
    hitl_grants: HitlGrantCache,
    /// HITL-4 — pre-flight hold waiter registry. The R22 reverse proxy
    /// (`proxy.rs`) registers a `oneshot::Sender` under a [`HitlGrantKey`]
    /// **before** it POSTs the approval-request to central, then awaits the
    /// matching receiver with a `tokio::time::timeout`. When the grant
    /// arrives over SSE, [`record_hitl_grant`](Self::record_hitl_grant)
    /// records the grant in `hitl_grants` AND fires any waiter for that key,
    /// waking the parked proxy task so its fast re-check hits the populated
    /// cache and forwards upstream.
    ///
    /// `std::sync::Mutex<HashMap>` (not DashMap) deliberately: every access
    /// is a single short critical section (insert one sender, or remove +
    /// `send`), the lock is never held across an `.await`, and this avoids a
    /// new crate dependency plus the DashMap "Ref held across a second op on
    /// the same map" deadlock footgun. The proxy and the SSE-driven
    /// `record_hitl_grant` reference the SAME `Arc<LocalEngine>`, so they
    /// share this map without any extra wiring.
    /// C3-01: the waiter now carries a [`HitlSignal`] so an explicit central
    /// DENY (fired over SSE via [`signal_hitl_deny`](Self::signal_hitl_deny))
    /// releases the held R22 request immediately with a 403, instead of the
    /// pre-fix behaviour where only grants were signalled and a deny had to
    /// wait out the full hold-window timeout. The grant path still fires
    /// [`HitlSignal::Granted`]; the timeout in `proxy.rs` remains the fallback.
    hitl_waiters: Mutex<HashMap<HitlGrantKey, oneshot::Sender<HitlSignal>>>,
    /// DLP-1/2 — whether THIS engine has ever pushed operator-authored
    /// patterns into the process-wide DLP detector
    /// (`agentum_mitm_core::body_filter`). `load()` touches that global only
    /// when the incoming bundle carries patterns (install) or this flag is set
    /// (a previously-installed pattern was removed → reinstall builtins). An
    /// engine whose bundles never carried a pattern leaves the global alone,
    /// so it cannot clobber what another `LocalEngine` in the same process
    /// installed. A real PDP/shield process runs ONE engine, so the installed
    /// detector is byte-identical to the unconditional reinstall it replaces.
    dlp_patterns_installed: std::sync::atomic::AtomicBool,
    /// R23 §6.4: the last schema validation of a bundle (heartbeat).
    validation_report: Mutex<Option<PolicyValidationReport>>,
    /// R23 §6.4: the policy hash whose `warn` findings were last logged, so a
    /// policy's findings are logged once, not on every bundle-only change.
    validation_logged: Mutex<Option<String>>,
    /// R23 §6.4: the combined hash of the last bundle refused in `enforce`,
    /// with the refusal. The syncer re-presents the same bundle every poll;
    /// it is refused again without validating it again.
    last_rejected: Mutex<Option<(String, String)>>,
    /// Test-only race-injection flag. When true,
    /// `authorize_with_context` performs an extra `generation.fetch_add(1)`
    /// after Cedar evaluation but before the `gen_after` re-check, which
    /// deterministically reproduces the "writer bumped while we were
    /// evaluating" condition. Always `false` in production. Drained on
    /// each use so a single set triggers exactly one race.
    #[cfg(test)]
    inject_race_bump: std::sync::atomic::AtomicBool,
}

impl LocalEngine {
    /// Create a new engine with no policy loaded and the default cache size
    /// of 4096 entries.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cache_size(DEFAULT_CACHE_CAPACITY)
    }

    /// Create a new engine with a configurable maximum cache capacity.
    #[must_use]
    pub fn with_cache_size(capacity: u64) -> Self {
        Self {
            state: ArcSwap::from_pointee(None),
            cache: MokaCache::builder().max_capacity(capacity).build(),
            generation: AtomicU64::new(0),
            authorizer: Authorizer::new(),
            suspended_agents: Arc::new(RwLock::new(HashSet::new())),
            hitl_grants: HitlGrantCache::new(),
            hitl_waiters: Mutex::new(HashMap::new()),
            dlp_patterns_installed: std::sync::atomic::AtomicBool::new(false),
            validation_report: Mutex::new(None),
            validation_logged: Mutex::new(None),
            last_rejected: Mutex::new(None),
            #[cfg(test)]
            inject_race_bump: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// True when `bundle` carries at least one operator-authored DLP regex
    /// (agent-level or in any per-scope override) — i.e. when compiling it
    /// would yield something other than the builtins-only detector.
    /// `per_kind` / `min_severity` are action tables, not detector input, so
    /// they do not count.
    fn bundle_has_dlp_patterns(bundle: &EnforcementBundle) -> bool {
        bundle
            .dlp
            .as_ref()
            .is_some_and(|cfg| !cfg.custom_regex.is_empty())
            || bundle
                .dlp_by_scope
                .values()
                .any(|cfg| !cfg.custom_regex.is_empty())
    }

    /// Parse `policy_text` into a Cedar `PolicySet`, validate every
    /// `@advice("require_hitl…")` annotation (parity with the central
    /// engine), and atomically swap in a new `LoadedState` carrying both the
    /// policy and the supplied `bundle` — **but only if the policy hash
    /// differs from the currently loaded one**.
    ///
    /// On parse failure or malformed `@advice`, the previously-installed
    /// state is preserved (fail-CLOSED at install, fail-SAFE for
    /// already-loaded). This mirrors `agentum_authz_core::PolicyEngine`'s install
    /// boundary — a typo in `@advice("require_hitl:aprovals=2")` rejects the
    /// sync instead of silently downgrading HITL.
    ///
    /// Returns `Ok(true)` when the policy was updated, `Ok(false)` when the
    /// content is unchanged.
    /// DLP-1 — compile the bundle's `dlp.custom_regex[]` (agent-level AND
    /// every per-scope override) into the process DLP detector.
    ///
    /// THE BUG THIS CLOSES: those entries were parsed, content-hashed (so a
    /// change looked like it propagated) and editable in the console, but the
    /// scanner was a builtins-only process static — so an operator pattern
    /// matched **nothing, silently**. This is the missing compile step.
    ///
    /// Semantics:
    /// * Patterns from all scopes are unioned and de-duplicated on
    ///   `(kind, pattern)`; a per-scope pattern can only ADD detections. Which
    ///   ACTION a finding gets remains per-scope (`dlp_by_scope`), unchanged.
    /// * Always reinstalls — including installing builtins-only when the last
    ///   pattern is removed, so deletions take effect. Only runs on a real
    ///   bundle change (the unchanged path returns before this), so the regex
    ///   rebuild is never on a request path.
    /// * Bad operator input (uncompilable regex, unknown `kind`) is SKIPPED and
    ///   logged per pattern; the builtins always survive.
    fn install_bundle_dlp_patterns(bundle: &EnforcementBundle) {
        fn specs_of(cfg: &crate::state::DlpBundleConfig) -> Vec<agentum_dlp::CustomPatternSpec> {
            cfg.custom_regex
                .iter()
                .map(|rx| agentum_dlp::CustomPatternSpec {
                    name: rx.name.clone(),
                    pattern: rx.pattern.clone(),
                    kind: rx.kind.clone(),
                })
                .collect()
        }
        fn build(specs: &[agentum_dlp::CustomPatternSpec], label: &str) -> agentum_dlp::Detector {
            let (detector, errors) = agentum_dlp::Detector::with_custom_patterns(specs);
            for e in &errors {
                tracing::warn!(scope = label, "{e}");
            }
            detector
        }

        // DLP-2: the AGENT-LEVEL baseline only. This used to be the UNION of
        // every scope's patterns, which meant tenant A's custom regex matched
        // tenant B's traffic — B's content could be masked or blocked by a rule B
        // never configured. Scope patterns now live in per-scope detectors below.
        let agent_specs: Vec<agentum_dlp::CustomPatternSpec> =
            bundle.dlp.as_ref().map(specs_of).unwrap_or_default();
        let agent_requested = agent_specs.len();
        agentum_mitm_core::body_filter::install_dlp_detector(build(&agent_specs, "agent"));

        // One detector per scope = agent baseline + that scope's own patterns, so a
        // scope can only ADD detections relative to the agent, never inherit a
        // sibling tenant's. Always reinstalled (empty map included) so deleting a
        // scope's DLP config takes effect. Runs only on a real bundle change, never
        // on a request path.
        let mut by_scope: std::collections::HashMap<String, agentum_dlp::Detector> =
            std::collections::HashMap::new();
        for (scope, cfg) in &bundle.dlp_by_scope {
            let mut specs = agent_specs.clone();
            let mut seen: std::collections::BTreeSet<(String, String)> = specs
                .iter()
                .map(|s| (s.kind.clone(), s.pattern.clone()))
                .collect();
            for sp in specs_of(cfg) {
                if seen.insert((sp.kind.clone(), sp.pattern.clone())) {
                    specs.push(sp);
                }
            }
            by_scope.insert(scope.clone(), build(&specs, scope));
        }
        let scoped_count = by_scope.len();
        agentum_mitm_core::body_filter::install_dlp_detectors_by_scope(by_scope);

        if agent_requested > 0 || scoped_count > 0 {
            tracing::info!(
                agent_patterns = agent_requested,
                scopes = scoped_count,
                "installed operator-authored DLP patterns from bundle (per-scope isolated)"
            );
        }
    }

    pub fn load(&self, policy_text: &str, bundle: EnforcementBundle) -> anyhow::Result<bool> {
        let policy_hash = sha256_hex(policy_text);
        let bundle_hash = bundle.content_hash();
        let combined_hash = format!("{policy_hash}:{bundle_hash}");

        // ── GR-09: restart/refetch catch-up for unsuspend ──────────────────
        // The SSE `agent_suspended` fast-path inserts into `suspended_agents`
        // out-of-band; a fresh bundle that says "active" is central's
        // authoritative signal that any such entry is stale. Runs BEFORE the
        // unchanged short-circuit below: a suspend→activate flip-flop can yield
        // a bundle byte-identical to the pre-suspend one (which would
        // short-circuit on `combined_hash` equality), so reconciliation must
        // not be gated on a content change.
        if bundle.agent_status == "active" && !bundle.agent_id.is_empty() {
            self.activate_agent(&bundle.agent_id);
        }
        // ── GR-07: additive grant reconciliation (bundle catch-up) ─────────
        // Insert-only: SSE-delivered grants not (yet/anymore) in the bundle
        // are never removed; expired / unparseable entries are skipped (warn).
        // Idempotent: `record_hitl_grant()` overwrites same-key slots.
        //
        // HITL-4: route through `record_hitl_grant` (not `hitl_grants.record`)
        // so a grant delivered via bundle catch-up *also* fires any pre-flight
        // hold waiter registered by the R22 proxy. Without this, a held request
        // hangs until its timeout even though the grant is present — the bundle
        // catch-up is the SSE-gap backstop and must wake waiters too. The
        // record semantics are identical (record-first, then waiter-fire); a
        // missing waiter is a benign no-op.
        let now = Utc::now();
        for g in &bundle.hitl_grants {
            if g.tool.is_empty() || g.args_hash.is_empty() {
                continue;
            }
            let Ok(expires_at) =
                DateTime::parse_from_rfc3339(&g.expires_at).map(|d| d.with_timezone(&Utc))
            else {
                tracing::warn!(
                    tool = %g.tool,
                    raw = %g.expires_at,
                    "bundle hitl_grant has unparseable expires_at — skipped"
                );
                continue;
            };
            if expires_at + chrono::Duration::seconds(CLOCK_SKEW_GRACE_SECS) <= now {
                continue;
            }
            self.record_hitl_grant(
                HitlGrantKey {
                    agent_id: bundle.agent_id.clone(),
                    tool: g.tool.clone(),
                    args_hash: g.args_hash.clone(),
                },
                HitlGrantValue {
                    granted_by: g.granted_by.clone(),
                    granted_at: now,
                    expires_at,
                },
            );
        }

        // Check current combined hash without taking a write lock. A
        // bundle-only change (capabilities flip, new tool→server mapping,
        // etc.) bumps `bundle_hash` even when `policy_text` is identical,
        // so the engine reloads instead of silently keeping stale entity
        // attributes.
        let guard = self.state.load();
        if let Some(ref current) = **guard {
            if current.combined_hash == combined_hash {
                tracing::debug!(
                    policy_hash = %policy_hash,
                    bundle_hash = %bundle_hash,
                    "policy and bundle unchanged — skipping swap"
                );
                return Ok(false);
            }
        }
        drop(guard);

        let policy_set = policy_text
            .parse::<PolicySet>()
            .map_err(|e| anyhow::anyhow!("Cedar policy parse error: {e}"))?;

        // Reject malformed @advice at the install boundary.
        // `tenant_label` here is the bundle's agent_id so the
        // `agentum_policy_advice_parse_failed_total{tenant=...}` metric is
        // queryable per agent on PDP-emitted failures.
        let tenant_label = if bundle.agent_id.is_empty() {
            "agentum-pdp"
        } else {
            bundle.agent_id.as_str()
        };
        validate_advice_annotations(&policy_set, tenant_label)
            .map_err(|e| anyhow::anyhow!("invalid @advice annotation in policy bundle: {e}"))?;

        // ── R23 §1.3: `action == <canonical id>` → `action in [<id>]` ──────
        // A canonical id (`tool:mcp:<server>:<tool>`, `http:<method>`) is never
        // the action of a request, only an ancestor of it, so `==` on it would
        // be dead. Only the loaded set is rewritten; text and hash are kept.
        let policy_set = normalize_action_scopes(&policy_set)
            .map_err(|e| anyhow::anyhow!("policy action scope rewrite failed: {e}"))?;

        // ── R23 §6.4: schema validation ───────────────────────────────────
        // `enforce` + errors → refused: the state is not swapped, the engine
        // keeps the last policy that loaded (deny-all when there is none).
        // `warn` → loads; the findings are logged once per policy.
        let env_mode = std::env::var(POLICY_VALIDATION_ENV).ok();
        let mode =
            resolve_validation_mode(env_mode.as_deref(), bundle.policy_validation.as_deref());
        if mode != ValidationMode::Off {
            if let Some(refusal) = self.already_rejected(&combined_hash) {
                return Err(anyhow::anyhow!(refusal));
            }
            let diagnostics = match validate_bundle_policy(policy_text, &bundle) {
                Ok(d) => d,
                Err(e) if mode == ValidationMode::Enforce => {
                    // The validator itself failed: nothing says the policy is
                    // sound, so `enforce` refuses it (fail closed).
                    let refusal = format!("policy schema validation could not run: {e}");
                    self.remember_rejection(&combined_hash, &refusal);
                    return Err(anyhow::anyhow!(refusal));
                }
                Err(e) => {
                    tracing::warn!(error = %e, policy_hash = %policy_hash, "policy schema validation could not run — loading (warn mode)");
                    Vec::new()
                }
            };
            let rejected = mode == ValidationMode::Enforce && has_errors(&diagnostics);
            let report = PolicyValidationReport::new(&policy_hash, mode, &diagnostics, rejected);
            self.set_validation_report(report.clone());
            if rejected {
                metrics::counter!("agentum_pdp_policy_schema_rejected_total").increment(1);
                let first = report.first.as_ref().map_or(String::new(), |f| {
                    format!(
                        " — first: {} at {}:{}: {}",
                        f.code,
                        f.line.unwrap_or(0),
                        f.column.unwrap_or(0),
                        f.message
                    )
                });
                let refusal = format!(
                    "policy {policy_hash} failed schema validation ({} error(s)){first}",
                    report.errors
                );
                tracing::error!(policy_hash = %policy_hash, errors = report.errors, "policy refused by schema validation (enforce) — keeping the last good policy{first}");
                self.remember_rejection(&combined_hash, &refusal);
                return Err(anyhow::anyhow!(refusal));
            }
            if !diagnostics.is_empty() && self.first_log_for(&policy_hash) {
                for d in &diagnostics {
                    tracing::warn!(
                        policy_hash = %policy_hash,
                        severity = ?d.severity,
                        code = %d.code,
                        policy_id = ?d.policy_id,
                        line = ?d.line,
                        column = ?d.column,
                        "policy schema finding (warn mode — policy loaded): {}",
                        d.message
                    );
                }
            }
        } else {
            self.set_validation_report(PolicyValidationReport::new(&policy_hash, mode, &[], false));
        }

        let loaded_policy = LoadedPolicy {
            policy_set,
            synced_at: Utc::now(),
            policy_hash: policy_hash.clone(),
        };

        // Install the new state, then bump the generation counter. The
        // store-then-bump order alone is not sufficient — readers that
        // pinned the OLD state via `state.load()` before the store must
        // additionally re-check `generation` after evaluation (`gen_after`
        // guard in `authorize_with_context`) and skip the cache insert if
        // it changed. See `agentum-authz::policy.rs::check_cached` for the
        // canonical pattern.
        let describe = Arc::new(DescribeInputs::from_bundle(&bundle));
        self.state.store(Arc::new(Some(LoadedState {
            policy: loaded_policy,
            bundle,
            combined_hash,
            describe,
        })));
        // DLP-1 — compile this bundle's operator-authored DLP patterns into
        // the process detector. Runs only on an ACTUAL change (the
        // unchanged-hash path returned `Ok(false)` above), so the regex rebuild
        // is not on any hot path. Read back from the freshly-stored state since
        // `bundle` was moved into it.
        //
        // The process global is touched only when there is something to
        // install, or when this engine installed patterns earlier and the new
        // bundle dropped them (deletion must still take effect). A bundle with
        // no patterns on an engine that never installed any is a no-op: the
        // global already IS the builtins-only detector that would be written.
        if let Some(state) = self.state.load().as_ref() {
            let wants = Self::bundle_has_dlp_patterns(&state.bundle);
            let had = self.dlp_patterns_installed.swap(wants, Ordering::SeqCst);
            if wants || had {
                Self::install_bundle_dlp_patterns(&state.bundle);
            }
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        // Flip the loaded gauge to 1 once the first bundle lands. Idempotent
        // on every successful `load`: the global recorder de-dups by metric name +
        // labels, and the gauge stays at 1.0 for the process lifetime (there's no
        // "unload" path in v2).
        metrics::gauge!("agentum_pdp_policy_loaded").set(1.0);
        tracing::info!(policy_hash = %policy_hash, bundle_hash = %bundle_hash, "policy set updated");
        Ok(true)
    }

    fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        match m.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn already_rejected(&self, combined_hash: &str) -> Option<String> {
        Self::lock_or_recover(&self.last_rejected)
            .as_ref()
            .filter(|(h, _)| h == combined_hash)
            .map(|(_, refusal)| refusal.clone())
    }

    fn remember_rejection(&self, combined_hash: &str, refusal: &str) {
        *Self::lock_or_recover(&self.last_rejected) =
            Some((combined_hash.to_string(), refusal.to_string()));
    }

    fn set_validation_report(&self, report: PolicyValidationReport) {
        *Self::lock_or_recover(&self.validation_report) = Some(report);
    }

    /// `true` the first time it is asked about `policy_hash` (until another
    /// policy is asked about).
    fn first_log_for(&self, policy_hash: &str) -> bool {
        let mut logged = Self::lock_or_recover(&self.validation_logged);
        if logged.as_deref() == Some(policy_hash) {
            return false;
        }
        *logged = Some(policy_hash.to_string());
        true
    }

    /// R23 §6.4: what the last schema validation found (`None` before the
    /// first bundle). Reported in the heartbeat.
    pub fn policy_validation_report(&self) -> Option<PolicyValidationReport> {
        Self::lock_or_recover(&self.validation_report).clone()
    }

    /// R23: the descriptors and the MCP directory of the loaded bundle (the
    /// built-ins and no registered server before the first load).
    pub fn describe_inputs(&self) -> Arc<DescribeInputs> {
        match self.state.load().as_ref() {
            Some(state) => Arc::clone(&state.describe),
            None => DescribeInputs::builtin(),
        }
    }

    /// R23 §7: the context v3 of a request whose context a caller handed in
    /// (`/v1/authorize`, `/v1/authorize/batch`). Arguments, session and user
    /// ids, MCP server claims, `user` and non-reserved keys (identity
    /// dimensions) are kept; every other key is rebuilt — the MCP identity
    /// from the bundle's registered servers, never from the caller. The
    /// argument hash is over the caller's raw `arguments`, so a HITL grant
    /// computed by the SDK keeps matching.
    pub fn untrusted_context(
        &self,
        plane: agentum_policy_model::context::Plane,
        action: &str,
        caller: serde_json::Value,
    ) -> serde_json::Value {
        let inputs = self.describe_inputs();
        agentum_policy_model::context::from_untrusted(
            plane,
            action,
            caller,
            &inputs.descriptors,
            &inputs.mcp,
        )
        .value
    }

    /// R23 §7: the Cedar requests of an SDK-plane request whose context a
    /// caller handed in (`/v1/authorize` and the batch route), described the
    /// way central `/sdk/evaluate` and the R22 plane describe them.
    ///
    /// * The base context is [`Self::untrusted_context`] (which caller keys
    ///   are kept, MCP identity from the registry, arguments hashed raw).
    /// * A tool call (`tool:<name>`) with `arguments` is also described with
    ///   `describe::tool_call(…, Sdk, …)`: the base request then carries the
    ///   descriptor's role facts (`files`, `net`, `command`, …) and the call's
    ///   program and `@unanalyzable` requests are returned for a FORBID-ONLY
    ///   check. Every caller key the base context keeps (identity
    ///   dimensions, custom keys) is copied onto each described request.
    /// * `mcp.tool.call` on the canonical resource `mcp/<sid>/<tool>` names
    ///   the MCP tool by its resource: the server id is resolved through the
    ///   bundle's registry, so the request sits under
    ///   `tool:mcp:<server>:<tool>` (§1.2).
    pub fn untrusted_requests(
        &self,
        plane: agentum_policy_model::context::Plane,
        action: &str,
        resource: &str,
        caller: serde_json::Value,
    ) -> UntrustedRequests {
        use agentum_policy_model::action::{classify, tool_name, unescape_tool_name, Family};
        use agentum_policy_model::context::is_reserved_key;
        use agentum_policy_model::mcp::McpHint;

        let inputs = self.describe_inputs();
        let text = |k: &str| {
            caller
                .get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let (session_id, user_id) = (text("session_id"), text("user_id"));
        let (server_name, server_url) = (text("mcp_server_name"), text("mcp_server_url"));
        let user = caller.get("user").cloned();
        let is_tool_call = matches!(classify(action).family, Family::Tool | Family::McpTool);
        // Raw text of the caller's arguments: its hash equals the one
        // `from_untrusted` takes over the value (canonical JSON of the
        // parsed value), so a HITL grant matches either way.
        let arguments_json = if is_tool_call {
            caller.get("arguments").map(serde_json::Value::to_string)
        } else {
            None
        };

        let mut base = agentum_policy_model::context::from_untrusted(
            plane,
            action,
            caller,
            &inputs.descriptors,
            &inputs.mcp,
        )
        .value;

        if action == "mcp.tool.call" {
            if let Some((sid, tool)) = mcp_resource(resource) {
                let hint = McpHint {
                    server_id: sid,
                    tool,
                    server_name: &server_name,
                    server_url: &server_url,
                    ..McpHint::default()
                };
                if let Some(resolved) = inputs.mcp.resolve("", Some(&hint)) {
                    set_mcp_identity(&mut base, &resolved);
                }
            }
        }

        let Some(arguments_json) = arguments_json else {
            return UntrustedRequests {
                base,
                programs: Vec::new(),
            };
        };
        let tool = tool_name(action)
            .map(unescape_tool_name)
            .unwrap_or_default();
        let has_hint = !server_name.is_empty() || !server_url.is_empty();
        let hint = McpHint {
            server_name: &server_name,
            server_url: &server_url,
            ..McpHint::default()
        };
        let meta = agentum_policy_model::context::CallMeta {
            session_id: &session_id,
            user_id: &user_id,
            user: user.as_ref(),
            mcp: has_hint.then_some(hint),
            ..agentum_policy_model::context::CallMeta::default()
        };
        let described = agentum_llm_filter::describe::tool_call(
            &inputs.descriptors,
            &inputs.mcp,
            plane,
            &tool,
            &arguments_json,
            &meta,
        );
        // The caller keys the base context kept: identity dimensions and
        // custom keys (every reserved key is the builders').
        let kept: Vec<(String, serde_json::Value)> = base
            .as_object()
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| !is_reserved_key(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let with_kept = |mut value: serde_json::Value| {
            if let Some(m) = value.as_object_mut() {
                for (k, v) in &kept {
                    m.insert(k.clone(), v.clone());
                }
            }
            value
        };
        let mut programs = Vec::new();
        for r in described.requests {
            if r.kind == agentum_llm_filter::ShellRequestKind::Base {
                base = with_kept(r.context.value);
            } else {
                programs.push((r.action, with_kept(r.context.value)));
            }
        }
        UntrustedRequests { base, programs }
    }

    /// Evaluate a Cedar authorization request in-process.
    ///
    /// Hot path (cache hit): one atomic load + one hashmap lookup ≈ 50 ns.
    /// Cold path (cache miss): Cedar evaluation + cache insert ≈ 2–5 µs.
    ///
    /// Returns `deny` immediately when no policy has been loaded yet, so the
    /// PDP is safe to query before the first sync completes.
    pub fn authorize(&self, agent_id: &str, action: &str, resource: &str) -> AuthzResult {
        self.authorize_with_context(agent_id, action, resource, &serde_json::Value::Null)
    }

    /// Like [`authorize`](Self::authorize) but accepts a caller-provided
    /// JSON object to populate the Cedar evaluation `context`. The object
    /// keys map 1:1 to Cedar context record fields — e.g. passing
    /// `{"path": "/api/orders", "user": {"email": "…", "trust": "verified"}}`
    /// makes `context.path` and `context.user.email` available to policies.
    ///
    /// The context JSON is included in the cache key (SHA-256 of the
    /// canonical form), so evaluations for different contexts never alias.
    ///
    /// Passing `Value::Null` is equivalent to `Context::empty()`.
    pub fn authorize_with_context(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
        context: &serde_json::Value,
    ) -> AuthzResult {
        // ── W01: SSE-driven suspend short-circuit ──────────────────────────
        // Fail-CLOSED: an agent marked suspended via the central SSE
        // `agent_suspended` event denies with `deny_code = "agent_suspended"`
        // BEFORE any other check — before the no-policy guard, before the
        // bundle's `agent_status` early-deny, before the declared_tools fence,
        // before the cache lookup, and before any Cedar evaluation. This is
        // the W01 contract: central suspends propagate to the PDP within one
        // SSE hop instead of waiting for the next bundle refetch.
        //
        // The deny is intentionally NOT cached — `suspended_agents` is
        // checked on every call, so the `agent_activated` event (GR-09,
        // handled by `activate_agent`) takes effect on the next call without
        // needing to bump the engine's generation counter.
        //
        // `policy_hash` is read from the current LoadedState if available,
        // else empty string — matches the no-policy-loaded shape so SDK
        // consumers don't see a torn payload.
        if self.is_suspended(agent_id) {
            let policy_hash = {
                let guard = self.state.load();
                (**guard)
                    .as_ref()
                    .map(|s| s.policy.policy_hash.clone())
                    .unwrap_or_default()
            };
            return AuthzResult {
                decision: "deny".to_string(),
                rule_id: None,
                reason: Some(format!("agent {agent_id} suspended by central")),
                policy_hash,
                evaluated_locally: true,
                advice: Vec::new(),
                deny_code: Some("agent_suspended".to_string()),
                note: None,
                hitl_pending: false,
                eval_errors: false,
            };
        }

        // ── W02: HITL post-approval grant short-circuit ────────────────────
        // After the W01 suspend gate and BEFORE the no-policy guard / Cedar
        // evaluation: if the action is a tool call (`tool:<name>`) and a
        // non-expired grant exists for `(agent_id, tool_name,
        // grant_args_hash(context))`, return `Allow` immediately and tag the
        // result with `note = "hitl_grant_consumed"` so the caller's audit
        // pipeline can record the grant correlation.
        //
        // Per ADR-0014 the `decision_source` field stays `"inproc"` for the
        // PDP plane; the *why* of this allow lives in the audit note, not
        // smeared into `decision_source`.
        //
        // The lookup keys on the tool-call `arguments` member of the context
        // only (JSON null when absent / non-object), NOT the entire merged
        // context. This matches the SDK ledger (GR-08:
        // `hashArgsCanonical(args.arguments)`, undefined → "null") and makes
        // central-pushed grants (the only source; C-3) computable by
        // recorders that cannot know the full merged context (session_id,
        // user_id, server-merged dimensions) of a future call. Non-tool
        // actions (HTTP, generic resource access) skip the grant check.
        // R23 §3: a context built by the R23 builders carries
        // `arguments_hash`, the hash of the RAW arguments (the projection in
        // `context.arguments` is cut and masked); the lookup keys on it, so a
        // grant the SDK computed over the raw arguments keeps matching.
        // HITL-GAP-01: also fast-path `llm:` actions (R22 `llm:chat.completion`),
        // not just `tool:`. The grant key uses the bare action name, so an
        // existing grant for `chat.completion` short-circuits to Allow on every
        // retry instead of re-running Cedar + re-entering the pre-flight hold.
        if let Some(tool_name) = action
            .strip_prefix("tool:")
            .or_else(|| action.strip_prefix("llm:"))
        {
            let args_hash = crate::hitl::grant_args_hash(context);
            let grant_key = HitlGrantKey {
                agent_id: agent_id.to_string(),
                tool: tool_name.to_string(),
                args_hash,
            };
            if let Some(grant) = self.hitl_grants.lookup(&grant_key) {
                let policy_hash = {
                    let guard = self.state.load();
                    (**guard)
                        .as_ref()
                        .map(|s| s.policy.policy_hash.clone())
                        .unwrap_or_default()
                };
                tracing::debug!(
                    agent_id,
                    tool = %tool_name,
                    granted_by = %grant.granted_by,
                    "hitl_grant_consumed"
                );
                metrics::counter!("agentum_pdp_hitl_grants_consumed_total").increment(1);
                return AuthzResult {
                    decision: "allow".to_string(),
                    rule_id: None,
                    reason: None,
                    policy_hash,
                    evaluated_locally: true,
                    advice: Vec::new(),
                    deny_code: None,
                    note: Some("hitl_grant_consumed".to_string()),
                    // W02 grant short-circuit returns an allow before Cedar;
                    // a granted call is never HITL-pending.
                    hitl_pending: false,
                    eval_errors: false,
                };
            }
        }

        // Read `generation` BEFORE `state` so the writer's
        // `state.store(NEW)` / `generation.fetch_add` pair gives us a
        // happens-before edge: if we observe `current_gen >= post-bump`,
        // the subsequent `state.load()` is guaranteed to see the new
        // state. The `gen_after` re-check at the end of the cold path
        // closes the *other* window — a concurrent reload between this
        // load and the cache insert below — by skipping the insert when
        // the generation moved, so the next caller misses and
        // re-evaluates against the fresh state. See
        // `agentum-authz/src/policy.rs::check_cached` for the canonical
        // pattern.
        let current_gen = self.generation.load(Ordering::Acquire);
        let guard = self.state.load();

        let Some(state) = guard.as_ref() else {
            return AuthzResult {
                decision: "deny".to_string(),
                rule_id: None,
                reason: Some("no policy loaded".to_string()),
                policy_hash: String::new(),
                evaluated_locally: true,
                advice: Vec::new(),
                // OPEN-36: distinguish "no bundle pushed yet" from an explicit
                // Cedar forbid deny so SDK/dashboard can branch on the code.
                deny_code: Some(agentum_authz_core::DenyCode::NoPolicy.as_str().to_string()),
                note: None,
                hitl_pending: false,
                eval_errors: false,
            };
        };

        let loaded = &state.policy;
        let bundle = &state.bundle;

        // B3 Slice 2: resolve the per-customer effective posture ONCE, here
        // where `context` is in scope. This is the posture the fences below
        // branch on instead of the raw `bundle.governance_posture` — a customer
        // in `effective_posture_by_scope` uses its override; everyone else (and
        // every agent with no per-customer posture set) falls back to the global
        // `governance_posture`, so behavior is byte-for-byte identical when the
        // override map is empty.
        let effective_posture = resolve_effective_posture(bundle, context);

        // ── Agent-status early-deny ────────────────────────────────────────
        // If the bundle's `agent_status` is anything other than `"active"`,
        // short-circuit to deny BEFORE the cache lookup and BEFORE Cedar
        // evaluation. This is defense-in-depth — even an operator policy
        // that mistakenly permits the action cannot resurrect a suspended /
        // quarantined / killed / decommissioned agent. Fail-CLOSED on
        // unknown future status strings: only the exact literal `"active"`
        // passes through.
        //
        // The deny is NOT cached: the bundle's `content_hash` already
        // includes `agent_status`, so a status flip back to `"active"`
        // forces `LocalEngine::load` past the equality short-circuit and a
        // fresh `LoadedState` lands. The next `authorize_with_context`
        // observes the new bundle and stops short-circuiting.
        if bundle.agent_status != "active" {
            return AuthzResult {
                decision: "deny".to_string(),
                rule_id: None,
                reason: Some(format!(
                    "agent {}: status={}",
                    agent_id, bundle.agent_status
                )),
                policy_hash: loaded.policy_hash.clone(),
                evaluated_locally: true,
                advice: Vec::new(),
                deny_code: Some(
                    agentum_authz_core::DenyCode::DenyAgentInactive
                        .as_str()
                        .to_string(),
                ),
                note: None,
                hitl_pending: false,
                eval_errors: false,
            };
        }

        // ── declared_tools early-deny ─────────────────────────────────────
        // If the requested action is a tool call (`"tool:<name>"`) and
        // `<name>` is not in the bundle's `declared_tools` set, short-circuit
        // to deny BEFORE the cache lookup and BEFORE Cedar evaluation. Same
        // reasoning as the agent-status fence: a stale cached `allow` for a tool subsequently
        // removed from `declared_tools` would otherwise leak through until
        // the bundle's `content_hash` change forces a fresh `LoadedState`.
        // Placing the fence here ensures the `declared_tools` registration
        // contract is enforced regardless of what the Cedar policy permits.
        //
        // The helper is protocol-agnostic — strip the `"tool:"` prefix at
        // the call site so the helper sees the bare tool name. Actions
        // without that prefix (HTTP, generic resource access) bypass the
        // fence and continue to Cedar evaluation.
        //
        // Empty `declared_tools` is treated as "unconstrained" by the
        // helper, preserving legacy behavior for agents registered without
        // the field populated and for the default permit-all seed.
        // GOVERNED-CAPABILITY-LIFECYCLE Phase A: the fence now branches on the
        // bundle's `governance_posture`.
        //   - None (inherit) → byte-for-byte the legacy fence: empty
        //     `declared_tools` = unconstrained, non-empty = block undeclared.
        //   - Observe → evaluate but NEVER block: an undeclared tool is allowed
        //     through and the result carries `note = "would_block_declared_tools"`
        //     so the audit pipeline records a would-deny (learning mode).
        //   - Enforce → default-deny: block undeclared tools AND treat an EMPTY
        //     declared set as deny-ALL-tools (not unconstrained).
        // The deny is NOT cached (same rationale as before — posture and
        // declared_tools both participate in `content_hash`).
        let mut would_block_note: Option<String> = None;
        if let Some(tool_name) = action.strip_prefix("tool:") {
            // ── F-7: MCP wire-forms bypass the declared_tools (Gate-1) fence ──
            // An MCP tool arrives as the LLM-plane wire-form
            // `{ident}____{tool}____mcp` (e.g. `fs-demo____read_file____mcp`).
            // MCP tools are *granted* (`mcp_granted_tools` / `mcp_server_access`
            // / `mcp_granted_server_ids` / `mcp_aliases`), NOT *declared*, so the
            // `declared_tools` check would wrongly `DeclaredToolsMismatch`-deny a
            // GRANTED MCP tool in Enforce before the authoritative MCP fences
            // below ever run. Skip Gate-1 for the `____mcp` wire-form and let it
            // fall through to the MCP server-access + per-tool grant fences,
            // which ARE the grant check on this plane (and which already branch
            // on posture via `mcp_fence_observe_only`). Non-MCP tools keep the
            // exact legacy Gate-1 behavior, byte-for-byte.
            // F-MCP: an MCP tool arrives in EITHER wire form — `{id}____{tool}____mcp`
            // (LLM-response plane) OR `{tool}_mcp_{server}` (SDK `governMcpToolCall`
            // / `namespacedToolName`). Both are GRANTED (not declared) and must
            // bypass Gate-1 to the MCP grant + Cedar fences. Mirrors the canonical
            // `agentum_llm_filter::is_mcp_marker`. (Before: only `____mcp` was
            // detected, so SDK-plane granted MCP tools were wrongly declared_tools-denied.)
            let is_mcp_wire_form = {
                let ends_form = tool_name
                    .strip_suffix("____mcp")
                    .map(|s| {
                        let mut it = s.splitn(2, "____");
                        matches!((it.next(), it.next()), (Some(a), Some(b)) if !a.is_empty() && !b.is_empty())
                    })
                    .unwrap_or(false);
                let mid_form = tool_name
                    .find("_mcp_")
                    .map(|i| {
                        !tool_name[..i].is_empty() && !tool_name[i + "_mcp_".len()..].is_empty()
                    })
                    .unwrap_or(false);
                ends_form || mid_form
            };
            // AGN-1: Dify-class MCP tools arrive as the BARE protocol tool name (no
            // `____mcp` / `_mcp_` delimiter). Detect them via the bundle's declared MCP
            // tool inventory so they ALSO bypass the Gate-1 declared_tools fence and reach
            // the MCP server-access fence below (`check_mcp_server_access`, which already
            // keys on the bare name). Agnostic: any framework whose MCP tools are in the
            // bundle is covered — not just the two wire shapes.
            let is_mcp_wire_form =
                is_mcp_wire_form || bundle.tool_to_server.contains_key(tool_name);
            if !is_mcp_wire_form {
                // SCOPE-1: narrow the allowlist to the request's scope before
                // fencing. Empty map ⇒ borrows `bundle.declared_tools` unchanged.
                let scoped_declared =
                    effective_declared_tools(bundle, tool_scope_value(bundle, context));
                // Task 2b: a per-command shell sub-action (`tool:bash:kubectl:get`)
                // is fenced by its BASE tool (`bash`) — the sub-action itself is
                // never declared; Cedar decides it. A tool literally declared
                // with a ':' in its name keeps matching exactly.
                let fence_name = match tool_name.split_once(':') {
                    Some((base, _)) if !scoped_declared.contains(tool_name) => base,
                    _ => tool_name,
                };
                match agentum_authz_core::check_declared_tools_with_posture(
                    &*scoped_declared,
                    fence_name,
                    effective_posture,
                ) {
                    agentum_authz_core::PostureDecision::Allow => {}
                    agentum_authz_core::PostureDecision::WouldDeny(_) => {
                        // Observe mode: do not block. Stamp the result so the audit
                        // layer can emit a `would_block` / observed event. The tool
                        // continues to the MCP fence + Cedar evaluation below.
                        would_block_note = Some("would_block_declared_tools".to_string());
                    }
                    agentum_authz_core::PostureDecision::Deny(mismatch) => {
                        return AuthzResult {
                            decision: "deny".to_string(),
                            rule_id: None,
                            reason: Some(format!(
                                "tool '{}' is not in agent's declared_tools",
                                mismatch.tool_name
                            )),
                            policy_hash: loaded.policy_hash.clone(),
                            evaluated_locally: true,
                            advice: Vec::new(),
                            deny_code: Some(
                                agentum_authz_core::DenyCode::DeclaredToolsMismatch
                                    .as_str()
                                    .to_string(),
                            ),
                            note: None,
                            hitl_pending: false,
                            eval_errors: false,
                        };
                    }
                }
            }

            // ── PASS2-MCP-01: MCP server-access fence ──────────────────────
            // After the declared_tools fence and BEFORE the cache lookup /
            // Cedar evaluation: if this tool resolves to an MCP server (via
            // the bundle's `tool_to_server`) and the bundle's active
            // `mcp_server_access` allowlist excludes that server, short-circuit
            // to deny. This makes MCP server-access control enforce on the
            // PDP-direct plane too — not just at the cloud MCP gateway
            // (`agentum-mcp/src/gateway.rs:291`). The allowlist is pre-resolved
            // centrally at bundle-build time, so the PDP stays sync with no DB
            // (L01-L03). Placed here (not in Cedar) so a grant/revoke is
            // enforced regardless of what the customer-authored policy permits,
            // mirroring the declared_tools fence rationale.
            //
            // The deny is NOT cached: `mcp_server_access` participates in the
            // bundle's `content_hash`, so a grant/revoke bumps the generation
            // and lands a fresh `LoadedState` — the next call re-evaluates
            // against the new allowlist.
            //
            // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W4: unify the posture gate
            // across the MCP fences with the declared-tools fence above. Under
            // `Observe`, an MCP-fence `Err` becomes a would-deny note (learning
            // mode — allow through, record the gap); under `Enforce` and
            // `None` (inherit) the fence blocks exactly as before.
            if let Err(server_name) = bundle.check_mcp_server_access(tool_name) {
                if mcp_fence_observe_only(effective_posture) {
                    would_block_note
                        .get_or_insert_with(|| "would_block_mcp_server_access".to_string());
                } else {
                    return AuthzResult {
                        decision: "deny".to_string(),
                        rule_id: None,
                        reason: Some(format!(
                            "agent not granted access to MCP server '{server_name}'"
                        )),
                        policy_hash: loaded.policy_hash.clone(),
                        evaluated_locally: true,
                        advice: Vec::new(),
                        deny_code: Some(
                            agentum_authz_core::DenyCode::DenyMcpServerNotGranted
                                .as_str()
                                .to_string(),
                        ),
                        note: None,
                        hitl_pending: false,
                        eval_errors: false,
                    };
                }
            }

            // ── Phase 2b (item 2): tool-level grant fence ──────────────────
            // The SDK reports the observed MCP server in the context
            // (`mcp_server_url` / `mcp_server_name`, Phase-2b SDK). Resolve it
            // to the canonical `server_id` via the bundle and deny a tool the
            // grant's `allowed_tools` excludes — parity with the R22 + central
            // fences ("the grant IS the tool-level policy"). Bundle-only (PDP
            // stays sync; no DB). Skipped when the context carries no server
            // hint (older SDK) — dual-accept. Not cached: `mcp_granted_tools`
            // participates in `content_hash`, so a grant change re-evaluates.
            if let Some(sid) = bundle.resolve_mcp_server_id_from_context(context) {
                let bare = crate::state::mcp_bare_tool(tool_name);
                if let Err(reason) = bundle.check_mcp_tool_access(&sid, &bare) {
                    // W4: Observe → would-deny note (learning); Enforce / Inherit
                    // → block (legacy behavior preserved for `None`).
                    if mcp_fence_observe_only(effective_posture) {
                        would_block_note
                            .get_or_insert_with(|| "would_block_mcp_tool_access".to_string());
                    } else {
                        return AuthzResult {
                            decision: "deny".to_string(),
                            rule_id: None,
                            reason: Some(reason),
                            policy_hash: loaded.policy_hash.clone(),
                            evaluated_locally: true,
                            advice: Vec::new(),
                            deny_code: Some(
                                agentum_authz_core::DenyCode::DenyMcpServerNotGranted
                                    .as_str()
                                    .to_string(),
                            ),
                            note: None,
                            hitl_pending: false,
                            eval_errors: false,
                        };
                    }
                }
            }
        }

        // ── Canonical `mcp.tool.call` grant fence (SDK / PDP plane) ───────────
        // The SDK/PDP plane sends the CANONICAL MCP vocabulary to
        // `/v1/authorize`: `action == "mcp.tool.call"`, `resource ==
        // "mcp/{server_id}/{tool}"` (server_id already canonical — R22 resolves
        // it before delegating here; a canonical SDK ships it directly). The
        // legacy `tool:<name>` fence above never fires for this shape, so before
        // this fix a permissive Cedar policy would ALLOW an ungranted MCP tool
        // on this plane while R22 (which runs the same grant inline) blocked it.
        //
        // Apply the SAME grant the R22 Gate-2 fence applies — gated by
        // `mcp_fence_enabled` so endpoint/legacy bundles (fence OFF) keep falling
        // through to ordinary Cedar and never start denying. The shared helper
        // `EnforcementBundle::check_mcp_canonical_grant` is the single source of
        // truth so the two planes cannot drift.
        //
        // The deny is NOT cached: `mcp_fence_enabled` / `mcp_granted_server_ids`
        // / `mcp_granted_tools` all participate in the bundle's `content_hash`,
        // so a grant/fence change bumps the generation and lands a fresh
        // `LoadedState` — the next call re-evaluates against the new grant.
        if action == "mcp.tool.call" {
            if let Some((server_id, plain_tool)) = parse_canonical_mcp_resource(resource) {
                // US-7d-3 (GAP-6): the canonical grant fence MUST be scope-aware
                // so an operator-approved custom server (per-scope additive grant)
                // reaches on this plane too — not just the R22 fence. The resolved
                // dimensions are merged FLAT into the Cedar context (top-level
                // string keys, via `merge_dimensions_into_context`); collect them
                // and hand them to the scope-narrowed check. `apply_scope_narrowing`
                // reads only the specific `scope_dimension` keys it needs, so extra
                // context keys (e.g. `mcp_server_url`) are harmlessly ignored.
                let scope_dims: std::collections::BTreeMap<String, String> = context
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Err(reason) =
                    bundle.check_mcp_canonical_grant_scoped(server_id, plain_tool, &scope_dims)
                {
                    // W4: Observe → would-deny note (learning); Enforce / Inherit
                    // → block (legacy behavior preserved for `None`).
                    if mcp_fence_observe_only(effective_posture) {
                        would_block_note
                            .get_or_insert_with(|| "would_block_mcp_canonical_grant".to_string());
                    } else {
                        return AuthzResult {
                            decision: "deny".to_string(),
                            rule_id: None,
                            reason: Some(reason),
                            policy_hash: loaded.policy_hash.clone(),
                            evaluated_locally: true,
                            advice: Vec::new(),
                            deny_code: Some(
                                agentum_authz_core::DenyCode::DenyMcpServerNotGranted
                                    .as_str()
                                    .to_string(),
                            ),
                            note: None,
                            hitl_pending: false,
                            eval_errors: false,
                        };
                    }
                }
            } else if bundle.mcp_fence_enabled && !bundle.tool_to_server.contains_key(resource) {
                // PE-4: the canonical `mcp.tool.call` action MUST carry either a
                // canonical `mcp/{server_id}/{tool}` resource (R22 resolves it before
                // delegating; a canonical SDK ships it) OR a resource the agent's own
                // MCP inventory knows (`tool_to_server`, keyed by bare name / wire-form)
                // — the latter gets `resource.mcp_server` projected by `build_entities`
                // so SERVER-SCOPED Cedar permits legitimately authorize it. A resource
                // that is NEITHER canonical NOR a known MCP tool would otherwise skip the
                // grant fence AND the projection and fall through to a permissive broad
                // `permit(mcp.tool.call)` — the grant bypass. Fail-closed ONLY for that
                // genuinely-unmapped case. Gated on `mcp_fence_enabled` so legacy/endpoint
                // fence-off bundles keep falling through (matches check_mcp_canonical_grant).
                if mcp_fence_observe_only(effective_posture) {
                    would_block_note
                        .get_or_insert_with(|| "would_block_mcp_noncanonical_resource".to_string());
                } else {
                    return AuthzResult {
                        decision: "deny".to_string(),
                        rule_id: None,
                        reason: Some(format!(
                            "mcp.tool.call requires a canonical 'mcp/<server_id>/<tool>' resource; got '{resource}'"
                        )),
                        policy_hash: loaded.policy_hash.clone(),
                        evaluated_locally: true,
                        advice: Vec::new(),
                        deny_code: Some(
                            agentum_authz_core::DenyCode::DenyMcpServerNotGranted
                                .as_str()
                                .to_string(),
                        ),
                        note: None,
                        hitl_pending: false,
                        eval_errors: false,
                    };
                }
            }
        }

        // Context participates in the cache key so different user bindings
        // never share a cached allow/deny.
        let ctx_digest = if context.is_null() {
            0u64
        } else {
            let hs = hash_state();
            let mut h = hs.build_hasher();
            h.write(context.to_string().as_bytes());
            h.finish()
        };
        let key = cache_key_ctx(agent_id, action, resource, ctx_digest);

        // ── Cache lookup (hot path) ──────────────────────────────────────────
        if let Some(entry) = self.cache.get(&key) {
            if entry.generation == current_gen {
                tracing::trace!(agent_id, action, resource, "cache hit");
                // Fresh-generation hit. Stale-generation entries are
                // intentionally counted as misses (they fall through to
                // re-eval + cache insert) so hit-rate dashboards reflect
                // useful cache work, not entries from a stale policy.
                metrics::counter!("agentum_pdp_cache_hits_total").increment(1);
                let decision = if entry.allow { "allow" } else { "deny" }.to_string();
                let advice: Vec<String> = entry.advice.iter().cloned().collect();
                // HITL-1: derive the flag from the cached advice too — a
                // cached `require_hitl` deny must still surface as pending.
                let hitl_pending =
                    !entry.allow && agentum_authz_core::HitlAdvice::from_advice(&advice).is_some();
                // ENG-2: a cached DENY previously returned reason=None AND
                // deny_code=None — reconstruct both from the cached rule_id so a
                // cache-hit deny self-explains exactly like a cold-path deny.
                let deny = !entry.allow;
                return AuthzResult {
                    decision,
                    rule_id: entry.rule_id.as_ref().map(|r| r.to_string()),
                    reason: if deny && entry.no_policy {
                        // Task B fix I1: mirror the cold path exactly.
                        Some("no Cedar policy installed for agent — fail closed".to_string())
                    } else if deny {
                        Some(cedar_deny_reason(
                            entry.rule_id.as_deref(),
                            entry.forbid_error,
                        ))
                    } else {
                        None
                    },
                    policy_hash: loaded.policy_hash.clone(), // from loaded, not cache entry
                    evaluated_locally: true,
                    advice,
                    deny_code: if deny {
                        let code = if entry.no_policy {
                            agentum_authz_core::DenyCode::NoPolicy
                        } else {
                            agentum_authz_core::DenyCode::CedarPolicy
                        };
                        Some(code.as_str().to_string())
                    } else {
                        None
                    },
                    // GOVERNED-CAPABILITY-LIFECYCLE Phase A: an observe-mode
                    // would-deny is a per-request signal, not part of the cached
                    // decision — stamp it onto the (otherwise allow) result here.
                    note: would_block_note.clone(),
                    hitl_pending,
                    eval_errors: entry.eval_errors,
                };
            }
            // stale generation entry — fall through to re-evaluate
        }
        // Every fall-through (absent key OR stale-generation entry) is a
        // miss. Counted here once so the increment site is unambiguous regardless
        // of whether the `gen_after` guard skips the subsequent insert.
        metrics::counter!("agentum_pdp_cache_misses_total").increment(1);

        // ── Cedar evaluation (cold path) ─────────────────────────────────────
        let principal = match build_uid(agent_type(), agent_id) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(agent_id, error = %e, "invalid principal — denying");
                return deny_with_reason(&loaded.policy_hash, format!("invalid principal: {e}"));
            }
        };

        let action_uid = match build_uid(action_type(), action) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(action, error = %e, "invalid action — denying");
                return deny_with_reason(&loaded.policy_hash, format!("invalid action: {e}"));
            }
        };

        let resource_uid = match build_uid(resource_type(), resource) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(resource, error = %e, "invalid resource — denying");
                return deny_with_reason(&loaded.policy_hash, format!("invalid resource: {e}"));
            }
        };

        // Build a Cedar Context from the caller's JSON. `Value::Null` (the
        // old default) maps to Context::empty(); any object is parsed via
        // Cedar's JSON-to-context constructor. A parse error denies (safe
        // default) but logs — callers should be producing well-formed
        // contexts, so a failure here is a code bug, not a request attack.
        //
        // R21: JSON `null` has no Cedar value and used to fail the whole
        // construction (a deny for a call whose only fault was an unset
        // optional argument). Nulls are dropped first — see
        // [`strip_json_nulls`].
        //
        // R21: an `mcp.tool.call` context also names the server being called
        // ([`mcp_call_context`]). The facts are a function of `resource` and
        // the bundle, so the cache key above (resource + the caller's
        // context, per bundle generation) still identifies the decision.
        let cedar_context = {
            let mcp_context;
            let context = if action == MCP_TOOL_CALL_ACTION {
                mcp_context = mcp_call_context(bundle, resource, context);
                &*mcp_context
            } else {
                context
            };
            if context.is_null() {
                Context::empty()
            } else {
                match Context::from_json_value(strip_json_nulls(context).into_owned(), None) {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "Cedar context construction failed — denying");
                        return deny_with_reason(
                            &loaded.policy_hash,
                            format!("context construction error: {e}"),
                        );
                    }
                }
            }
        };

        let request = match Request::new(
            principal.clone(),
            action_uid.clone(),
            resource_uid.clone(),
            cedar_context,
            None,
        ) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "Cedar request construction failed — denying");
                return deny_with_reason(
                    &loaded.policy_hash,
                    format!("request construction error: {e}"),
                );
            }
        };

        // Build a Cedar `Entities` set whose principal carries the bundle's
        // capability flags + declared tools and whose resource carries the
        // matching MCP server descriptor (when applicable). Cedar policies
        // that read `principal.capabilities.*`, `principal.declared_tools`,
        // or `resource.mcp_server.*` resolve against these attributes —
        // an earlier version passed `Entities::empty()` and every such
        // reference evaluated as `undefined`.
        //
        // Threat model: entity attributes come solely from the bundle, which
        // is signed at the gateway. A buggy or malicious caller cannot inject
        // `principal.capabilities` via the context JSON.
        let entities = match build_entities_from_bundle(
            &principal,
            &resource_uid,
            &action_uid,
            resource,
            bundle,
            context,
        ) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "Cedar entities construction failed — denying");
                return deny_with_reason(
                    &loaded.policy_hash,
                    format!("entities construction error: {e}"),
                );
            }
        };

        let response = self
            .authorizer
            .is_authorized(&request, &loaded.policy_set, &entities);

        // Walk every contributing policy and pull its `@advice` annotation
        // verbatim. The SDK re-parses these strings (matching the central
        // engine's wire contract — see `agentum-authz/src/policy.rs`); we no
        // longer wrap into `HitlAdvice` here so PDP and central return a
        // byte-identical `advice` shape (`Vec<String>`).
        //
        // R21: a `forbid` whose condition errored is skipped by Cedar, which
        // would silently disable it (a typo, or a context key this plane does
        // not send). Fail closed instead: the request is denied and the
        // forbid is named. The deny is a hard one — it carries NO advice, so
        // a `require_hitl` on some other matching policy cannot turn a broken
        // forbid into an approvable call. Erroring permits stay skipped.
        let forbid_error = erroring_forbid(&response, &loaded.policy_set);
        if let Some(id) = forbid_error.as_deref() {
            metrics::counter!("agentum_pdp_forbid_eval_errors_total").increment(1);
            // Policy id only: an evaluation error message can quote values
            // taken from the request context.
            tracing::warn!(
                agent_id,
                action,
                policy_id = id,
                "cedar: a forbid policy errored during evaluation — denying (fail closed)"
            );
        }
        let advice = if forbid_error.is_some() {
            Vec::new()
        } else {
            collect_advice(&response, &loaded.policy_set)
        };
        let advice_arc: Arc<[String]> = advice.clone().into();

        // HITL-1: a `require_hitl` directive in the collected advice makes a
        // deny an explicit pending-HITL signal. Use the canonical parser the
        // PDP already links (`agentum_authz_core::HitlAdvice::from_advice`) — do not
        // hand-roll a parse. The flag is only meaningful on `deny`; the allow
        // branch below hard-codes `false`.
        let advice_requires_hitl = agentum_authz_core::HitlAdvice::from_advice(&advice).is_some();

        // Task B fix I3: an erroring policy is skipped by Cedar, so an
        // erroring `forbid` can never be the determining rule — record that
        // errors happened so the deny is not mistaken for a default deny.
        let eval_errors = response.diagnostics().errors().next().is_some();

        let is_forbid_error = forbid_error.is_some();
        let rule_id = forbid_error.or_else(|| {
            response
                .diagnostics()
                .reason()
                .next()
                .map(ToString::to_string)
        });

        let allow = !is_forbid_error && response.decision() == Decision::Allow;
        let policy_hash = loaded.policy_hash.clone();
        // OPEN-36: no matching rule + an empty PolicySet ⇒ no Cedar policy is
        // installed. Computed once so the cache entry carries it (fix I1).
        let no_policy =
            !allow && rule_id.is_none() && loaded.policy_set.policies().next().is_none();

        // ── Cache insert — moka handles capacity eviction automatically ───────
        // Race guard: if a policy reload bumped the generation while we
        // were evaluating against the (potentially now-stale) ArcSwap
        // snapshot pinned above, DO NOT pollute the cache with a decision
        // that may not reflect the new policy. The next read will miss
        // and re-evaluate against the fresh state. Mirrors
        // `agentum-authz/src/policy.rs::check_cached`.
        #[cfg(test)]
        if self.inject_race_bump.swap(false, Ordering::SeqCst) {
            // Test-only: simulate a concurrent reload landing between
            // Cedar evaluation and the `gen_after` re-check.
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        let gen_after = self.generation.load(Ordering::Acquire);
        if gen_after == current_gen {
            let rule_id_arc: Option<Arc<str>> = rule_id.as_deref().map(Arc::from);
            self.cache.insert(
                key,
                CachedDecision {
                    allow,
                    rule_id: rule_id_arc,
                    advice: advice_arc,
                    generation: current_gen,
                    no_policy,
                    eval_errors,
                    forbid_error: is_forbid_error,
                },
            );
        } else {
            tracing::trace!(
                current_gen,
                gen_after,
                "skipping cache insert — generation bumped during evaluation"
            );
        }

        if allow {
            tracing::debug!(agent_id, action, resource, rule_id = ?rule_id, "cedar: allow");
            AuthzResult {
                decision: "allow".to_string(),
                rule_id,
                reason: None,
                policy_hash,
                evaluated_locally: true,
                advice,
                deny_code: None,
                // GOVERNED-CAPABILITY-LIFECYCLE Phase A: observe-mode would-deny
                // signal (the tool was undeclared but the posture is learning
                // only, so it was NOT blocked — the audit pipeline records it).
                note: would_block_note,
                // Allow is never HITL-pending; the gated-allow case is handled
                // SDK-side off `advice`, not via this deny-only flag.
                hitl_pending: false,
                eval_errors,
            }
        } else {
            // For explicit forbid() policies, diagnostics().reason() returns the
            // forbid policy ID — populate rule_id so callers can identify which
            // forbid rule caused the denial, matching the allow path behaviour.
            //
            // OPEN-36: mirror the central `agentum-authz` run_cedar discriminant.
            // No matching rule + an empty PolicySet ⇒ no Cedar policy is
            // installed (a policy-less tenant that never pushed Cedar text);
            // classify as `NoPolicy` rather than `CedarPolicy` so callers can
            // distinguish "fail-closed, nothing loaded" from "an explicit
            // forbid matched".
            let deny_code_str = if no_policy {
                agentum_authz_core::DenyCode::NoPolicy.as_str()
            } else {
                agentum_authz_core::DenyCode::CedarPolicy.as_str()
            };
            // ENG-2: always populate a human reason (never None) — the R22
            // preflight surfaces it to the chat client, so a Cedar forbid must
            // name the matched rule instead of collapsing to the generic
            // "denied by local policy" fallback.
            let deny_reason = if no_policy {
                "no Cedar policy installed for agent — fail closed".to_string()
            } else {
                cedar_deny_reason(rule_id.as_deref(), is_forbid_error)
            };
            tracing::debug!(agent_id, action, resource, rule_id = ?rule_id, deny_code = deny_code_str, "cedar: deny");
            AuthzResult {
                decision: "deny".to_string(),
                rule_id,
                reason: Some(deny_reason),
                policy_hash,
                evaluated_locally: true,
                advice,
                deny_code: Some(deny_code_str.to_string()),
                // GOVERNED-CAPABILITY-LIFECYCLE Phase A: surface the observe
                // would-deny signal alongside a Cedar deny (the declared-tools
                // fence would also have blocked, audit-relevant in learning mode).
                note: would_block_note,
                // HITL-1: deny + `require_hitl` advice ⇒ explicit pending flag.
                hitl_pending: advice_requires_hitl,
                eval_errors,
            }
        }
    }

    /// Return the current policy hash and sync timestamp, if a policy is loaded.
    pub fn status(&self) -> Option<(String, DateTime<Utc>)> {
        let guard = self.state.load();
        (**guard)
            .as_ref()
            .map(|s| (s.policy.policy_hash.clone(), s.policy.synced_at))
    }

    /// Get the SHA-256 hash of the currently loaded policy, or `None` if no
    /// policy is loaded.
    pub fn policy_hash(&self) -> Option<String> {
        let guard = self.state.load();
        guard
            .as_ref()
            .as_ref()
            .map(|s| s.policy.policy_hash.clone())
    }

    /// Get the hex `content_hash()` of the currently-loaded
    /// [`EnforcementBundle`], or `None` if no bundle is loaded.
    ///
    /// PE-6: unlike [`policy_hash`](Self::policy_hash) (a Cedar-text-only
    /// fingerprint), this covers ALL policy-relevant bundle fields (grants,
    /// capabilities, posture, declared_tools, …). A grant / capability /
    /// posture push flips live enforcement and bumps this hash while the
    /// Cedar-text `policy_hash` stays put — so operators can observe
    /// non-Cedar syncs. Not on the hot path (health probe / audit emit only),
    /// so it recomputes off the live bundle rather than caching.
    pub fn bundle_content_hash(&self) -> Option<String> {
        let guard = self.state.load();
        (**guard).as_ref().map(|s| s.bundle.content_hash())
    }

    /// Snapshot the currently-loaded [`EnforcementBundle`], if any.
    ///
    /// R22: the LLM reverse-proxy plane reads `declared_tools` (Gate-1) and
    /// the MCP fence inputs off the live bundle on every proxied response. Returns a clone so the caller holds no `ArcSwap`
    /// guard across an `.await` (workspace lock-across-await rule). The clone
    /// cost is amortised — proxied LLM responses are far rarer than the
    /// `/v1/authorize` hot path, and the bundle is small.
    pub fn current_bundle_snapshot(&self) -> Option<crate::state::EnforcementBundle> {
        let guard = self.state.load();
        (**guard).as_ref().map(|s| s.bundle.clone())
    }

    /// R45a: snapshot the loaded bundle's `enabled_addons` list.
    ///
    /// Returns the effective-ON add-on IDs (R38) so the `/v1/authorize`
    /// handlers can echo them on the wire and the SDK can gate HITL / PII
    /// enforcement on add-on state. Empty when no policy is loaded —
    /// fail-OPEN per the R38 contract documented on
    /// `EnforcementBundle::enabled_addons` (an empty list means "no add-on
    /// enrichment available", which consumers treat as "addon enabled").
    /// Returns a clone; the caller holds no `ArcSwap` guard across `.await`
    /// and the bundle's add-on list is small.
    pub fn loaded_enabled_addons(&self) -> Vec<String> {
        let guard = self.state.load();
        (**guard)
            .as_ref()
            .map(|s| s.bundle.enabled_addons.clone())
            .unwrap_or_default()
    }

    /// Current number of entries in the decision cache.
    ///
    /// Note: moka's `entry_count()` is eventually consistent — pending
    /// maintenance tasks may not yet be reflected. Call
    /// `cache.run_pending_tasks()` before this if you need an exact count.
    #[cfg(test)]
    pub fn cache_len(&self) -> usize {
        self.cache.run_pending_tasks();
        self.cache.entry_count() as usize
    }

    /// Current generation counter value.
    #[cfg(test)]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// W01: mark `agent_id` as suspended. Subsequent
    /// `authorize_with_context` calls for this principal short-circuit to
    /// deny with `deny_code = "agent_suspended"` and never consult policy.
    ///
    /// Idempotent — re-suspending an already-suspended agent is a no-op.
    /// Also invalidates any cached decisions for the principal so an
    /// in-flight cache hit cannot serve a stale allow.
    pub fn suspend_agent(&self, agent_id: &str) {
        let mut guard = match self.suspended_agents.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(agent_id.to_string());
        drop(guard);
        // Drop any cached decisions whose principal is this agent. The
        // cache key is an opaque AHash so we can't filter by principal
        // without a key-side index; invalidate every entry to guarantee
        // no stale `allow` survives. Suspends are rare (operator-initiated)
        // so the full-cache cost is acceptable. A future ticket can
        // introduce a (principal -> Vec<key>) shadow index if hot.
        self.invalidate_agent_cache(agent_id);
    }

    /// GR-09 / W01b: remove `agent_id` from the SSE-driven fail-CLOSED
    /// blocklist. Idempotent. No decision-cache invalidation needed: the
    /// suspend deny is never cached (see `authorize_with_context`), and cached
    /// pre-suspend allows were already dropped by `suspend_agent`.
    pub fn activate_agent(&self, agent_id: &str) {
        let mut guard = match self.suspended_agents.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.remove(agent_id) {
            drop(guard);
            tracing::info!(
                agent_id,
                "agent reactivated — fail-CLOSED short-circuit cleared"
            );
        }
    }

    /// W01: return `true` iff a prior `suspend_agent` call (typically
    /// driven by the SSE `agent_suspended` event from central) marked
    /// this agent as suspended.
    #[must_use]
    pub fn is_suspended(&self, agent_id: &str) -> bool {
        let guard = match self.suspended_agents.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.contains(agent_id)
    }

    /// W01: drop every cached decision for `agent_id`.
    ///
    /// The cache key is an opaque AHash with no principal-side index, so
    /// "invalidate per-agent" today means "invalidate the whole cache".
    /// Acceptable because suspend events are rare and the next batch of
    /// authorize calls warms cache entries that survive. The signature is
    /// kept agent-scoped so a future shadow index can implement the
    /// surgical version without changing callers.
    pub fn invalidate_agent_cache(&self, _agent_id: &str) {
        self.cache.invalidate_all();
    }

    // ── W02: HITL grant cache ─────────────────────────────────────────────

    /// Record a HITL post-approval grant. Subsequent
    /// `authorize_with_context` calls matching the key (`agent_id`, `tool`,
    /// `args_hash`) within the value's `expires_at` short-circuit to
    /// `Allow` without consulting policy.
    ///
    /// Overwrites any prior grant on the same key (re-approval extends the
    /// window).
    ///
    /// HITL-4: after the grant is recorded, any pre-flight hold waiter
    /// registered for the same key (by the R22 proxy via
    /// [`register_hitl_waiter`](Self::register_hitl_waiter)) is fired. The
    /// grant is recorded **first**, then the waiter signalled, so the woken
    /// task's fast re-check (`lookup_hitl_grant`) is guaranteed to hit the
    /// populated cache. A dropped sender (waiter already gone / timed out) is
    /// a no-op — the `send` error is intentionally ignored.
    pub fn record_hitl_grant(&self, key: HitlGrantKey, value: HitlGrantValue) {
        self.hitl_grants.record(key.clone(), value);
        // Take the sender out under the lock, drop the guard, then send — the
        // guard never spans the `send` and is never held across an `.await`.
        let waiter = {
            let mut guard = match self.hitl_waiters.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.remove(&key)
        };
        if let Some(tx) = waiter {
            // Receiver may have been dropped (timeout / client disconnect);
            // a failed send is benign — the cache already carries the grant.
            let _ = tx.send(HitlSignal::Granted);
        }
    }

    /// C3-01: signal an explicit HITL DENY to any pre-flight hold waiter
    /// registered for `key`, releasing the held R22 request immediately with a
    /// 403 rather than waiting out the hold-window timeout. Fired by the SSE
    /// subscriber on a central `hitl_deny` event. Unlike `record_hitl_grant`,
    /// this records NO grant — it only wakes the waiter with [`HitlSignal::Denied`].
    /// A missing / already-consumed waiter is a no-op (the timeout fallback in
    /// `proxy.rs` still denies fail-CLOSED), and a dropped receiver makes the
    /// `send` a benign no-op.
    pub fn signal_hitl_deny(&self, key: &HitlGrantKey) {
        let waiter = {
            let mut guard = match self.hitl_waiters.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.remove(key)
        };
        if let Some(tx) = waiter {
            let _ = tx.send(HitlSignal::Denied);
        }
    }

    /// HITL-4: register a pre-flight hold waiter for `key` and return the
    /// receiver to await. The caller (R22 proxy) MUST register the waiter
    /// **before** POSTing the approval-request to central, then immediately
    /// fast-exit-check [`lookup_hitl_grant`](Self::lookup_hitl_grant) — this
    /// closes the "grant arrives before the waiter is registered" race
    /// (fix H-R1): if the grant landed between registration and the check,
    /// the cache lookup picks it up; otherwise the SSE-driven
    /// `record_hitl_grant` will fire this receiver.
    ///
    /// Re-registering the same key replaces any prior sender (the old waiter
    /// then resolves with a `RecvError`, which the caller treats as a
    /// fail-CLOSED deny — safe).
    #[must_use]
    pub fn register_hitl_waiter(&self, key: HitlGrantKey) -> oneshot::Receiver<HitlSignal> {
        let (tx, rx) = oneshot::channel();
        let mut guard = match self.hitl_waiters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.insert(key, tx);
        rx
    }

    /// HITL-4: drop a previously-registered waiter without firing it. Called
    /// by the proxy on any early-exit (POST failure, semaphore overflow) so a
    /// stale sender is not left in the map. No-op when the slot was already
    /// consumed by `record_hitl_grant`.
    pub fn cancel_hitl_waiter(&self, key: &HitlGrantKey) {
        let mut guard = match self.hitl_waiters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.remove(key);
    }

    /// Look up a HITL grant (production-safe). Returns the live grant value
    /// when a non-expired slot exists for `key`. The R22 proxy uses this for
    /// the register-before-POST fast-exit re-check.
    #[must_use]
    pub fn lookup_hitl_grant(&self, key: &HitlGrantKey) -> Option<Arc<HitlGrantValue>> {
        self.hitl_grants.lookup(key)
    }

    /// Revoke a HITL grant. Returns `true` when a slot was actually removed.
    pub fn revoke_hitl_grant(&self, key: &HitlGrantKey) -> bool {
        self.hitl_grants.revoke(key)
    }

    /// Current number of HITL grants in the cache (test-only).
    #[cfg(test)]
    pub fn hitl_grant_count(&self) -> usize {
        self.hitl_grants.len()
    }

    /// Test-only: arm a one-shot race injection. The next call to
    /// `authorize_with_context` will perform an extra
    /// `generation.fetch_add(1)` after Cedar evaluation but before the
    /// `gen_after` re-check, deterministically simulating a concurrent
    /// reload landing during evaluation. The `gen_after` guard must skip
    /// the cache insert. NOT exposed in production builds.
    #[cfg(test)]
    pub fn arm_race_bump(&self) {
        self.inject_race_bump
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Compute a u64 cache key for a `(principal, action, resource)` triple.
///
/// Uses AHash (AES-NI accelerated on x86-64) with length-separated fields to
/// ensure `("ab", "c", "d")` and `("a", "bc", "d")` produce different keys.
#[inline]
#[allow(dead_code)]
fn cache_key(principal: &str, action: &str, resource: &str) -> u64 {
    cache_key_ctx(principal, action, resource, 0)
}

/// Cache key variant that includes a pre-computed context digest. Distinct
/// context digests never collide in cache slots — required once the PDP
/// honours session-user bindings.
#[inline]
fn cache_key_ctx(principal: &str, action: &str, resource: &str, ctx_digest: u64) -> u64 {
    let hs = hash_state();
    let mut h = hs.build_hasher();
    // Length-prefix each field to prevent cross-field collisions.
    h.write_usize(principal.len());
    h.write(principal.as_bytes());
    h.write_usize(action.len());
    h.write(action.as_bytes());
    h.write_usize(resource.len());
    h.write(resource.as_bytes());
    h.write_u64(ctx_digest);
    h.finish()
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// The Cedar action of an MCP tool call on the canonical vocabulary.
const MCP_TOOL_CALL_ACTION: &str = "mcp.tool.call";

/// Context key: the registered name of the MCP server being called. This is
/// what a generated server-scoped rule reads (`agentum-policy-dsl`:
/// `context.mcp_server_name == "<server>"`), and what the cloud MCP gateway
/// sends under the same name.
pub const MCP_SERVER_NAME_KEY: &str = "mcp_server_name";
/// Context key: the registered URL of the MCP server being called.
pub const MCP_SERVER_URL_KEY: &str = "mcp_server_url";

/// R21: the Cedar context of an `mcp.tool.call` request — `context` plus the
/// facts of the MCP server being called, so that the context is complete on
/// this plane: [`MCP_SERVER_NAME_KEY`] and [`MCP_SERVER_URL_KEY`] are always
/// present, as strings.
///
/// The R22 proxy evaluates an MCP call on the request's identity dimensions
/// only. A rule that names a server (`context.mcp_server_name == "jira"`)
/// then read a key that was never there: the rule errored on every MCP call,
/// which Cedar skips — so the rule did nothing — and, now that an erroring
/// `forbid` denies, it denied tools on every other server too.
///
/// * Canonical resource `mcp/{server_id}/{tool}` (what R22 always sends):
///   the name and URL the bundle registers for that server; empty strings
///   when the bundle does not describe it. These REPLACE anything the caller
///   put under the two keys — an identity dimension named `mcp_server_name`
///   must not be able to rename the server and step around a forbid.
/// * Any other resource: the server is not identified, so a key the caller
///   supplied as a string is kept and a missing one becomes the empty string.
///
/// A `context` that is neither an object nor `null` is returned as it is
/// (the context build then fails and the request is denied).
pub fn mcp_call_context<'a>(
    bundle: &EnforcementBundle,
    resource: &str,
    context: &'a serde_json::Value,
) -> std::borrow::Cow<'a, serde_json::Value> {
    use serde_json::Value;
    let mut map = match context {
        Value::Null => serde_json::Map::new(),
        Value::Object(map) => map.clone(),
        _ => return std::borrow::Cow::Borrowed(context),
    };
    match parse_canonical_mcp_resource(resource) {
        Some((server_id, _tool)) => {
            let (name, url) = bundle.mcp_server_facts(server_id).unwrap_or(("", ""));
            map.insert(
                MCP_SERVER_NAME_KEY.to_string(),
                Value::String(name.to_string()),
            );
            map.insert(
                MCP_SERVER_URL_KEY.to_string(),
                Value::String(url.to_string()),
            );
        }
        None => {
            for key in [MCP_SERVER_NAME_KEY, MCP_SERVER_URL_KEY] {
                if !map.get(key).is_some_and(Value::is_string) {
                    map.insert(key.to_string(), Value::String(String::new()));
                }
            }
        }
    }
    std::borrow::Cow::Owned(Value::Object(map))
}

/// Parse the canonical `mcp.tool.call` resource `mcp/{server_id}/{tool}` into
/// its `(server_id, tool)` parts. The format is emitted by the R22 fence
/// (`proxy.rs::tool_call_allowed`) and by a canonical-vocabulary SDK. Returns
/// `None` when `resource` is not in this shape (no `mcp/` prefix, missing
/// segments, or an empty server_id/tool) — the caller then skips the grant
/// fence and lets ordinary Cedar evaluate, so a malformed resource cannot start
/// denying. A `tool` containing further `/` is preserved verbatim (split once).
fn parse_canonical_mcp_resource(resource: &str) -> Option<(&str, &str)> {
    let rest = resource.strip_prefix("mcp/")?;
    let (server_id, tool) = rest.split_once('/')?;
    if server_id.is_empty() || tool.is_empty() {
        return None;
    }
    Some((server_id, tool))
}

/// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W4 — is the bundle's posture
/// learning-only (`Observe`) for the MCP fences? When `true`, an MCP-fence
/// grant `Err` is converted to a would-deny note instead of a hard deny,
/// unifying the MCP fences with the declared-tools fence (both block under
/// `Enforce`, both learn-only under `Observe`).
///
/// `None` (inherit) and `Enforce` both return `false` so the MCP fences keep
/// their EXACT legacy blocking behavior — a `None`-posture agent (the vast
/// majority) is byte-for-byte unchanged on every MCP fence.
pub(crate) fn mcp_fence_observe_only(
    posture: Option<agentum_core::models::agent::GovernancePosture>,
) -> bool {
    matches!(
        posture,
        Some(agentum_core::models::agent::GovernancePosture::Observe)
    )
}

/// B3 Slice 2 — resolve the effective governance posture for THIS request by
/// its per-customer scope, falling back to the per-agent global posture.
///
/// The scope value is the `identity_model_primary_key` dimension's value in the
/// request `context`. When the bundle carries a per-scope override for that
/// value (`effective_posture_by_scope`), that override wins; otherwise the
/// bundle's global `governance_posture` applies. An empty override map (older
/// central, or no per-customer posture set) yields exactly the pre-slice-2
/// behavior for every scope — the fences see `bundle.governance_posture`.
/// SCOPE-1 — the scope value the per-scope TOOL surface resolves against.
///
/// Deliberately the SAME key the per-scope CAPABILITY projection uses
/// ([`EnforcementBundle::scoping_dimension`]), **not**
/// `identity_model_primary_key` which [`resolve_effective_posture`] uses.
/// Reason: `declared_tools` and `effective_capabilities_by_scope` are handed to
/// `build_entities` in one argument list, so narrowing them on DIFFERENT
/// dimensions for the same request would be incoherent — a principal could hold
/// tenant A's capabilities and tenant B's tool allowlist. (The posture/capability
/// key divergence is pre-existing and tracked separately.)
pub(crate) fn tool_scope_value<'a>(
    bundle: &EnforcementBundle,
    context: &'a serde_json::Value,
) -> Option<&'a str> {
    bundle
        .scoping_dimension
        .as_deref()
        .and_then(|dim| context.get(dim).and_then(|v| v.as_str()))
}

/// SCOPE-2 — the per-scope capability override for a request, or `None` to
/// use the agent-level [`EnforcementBundle::capabilities`].
///
/// The historical rule was "any miss falls back to agent defaults", which is a
/// FAIL-OPEN on a shared gateway: there the agent-level set is the union of every
/// tenant's capabilities, so an unknown or un-backfilled scope inherits all of it.
/// `capability_fence_mode = "strict"` makes a miss yield an EMPTY map instead,
/// which projects an empty `principal.capabilities` Set so no capability-gated
/// Cedar rule can match. Off (the default) keeps the legacy fallback byte-for-byte.
///
/// Keyed on `scoping_dimension` — the same key as
/// [`effective_declared_tools`], because both are projected into
/// `build_entities` for one principal and must not disagree.
pub(crate) fn per_scope_capabilities(
    bundle: &EnforcementBundle,
    context: &serde_json::Value,
) -> Option<std::collections::HashMap<String, serde_json::Value>> {
    if bundle.effective_capabilities_by_scope.is_empty() {
        return None; // no per-scope map at all: legacy static path
    }
    let scope = bundle
        .scoping_dimension
        .as_deref()
        .and_then(|dim| context.get(dim).and_then(|v| v.as_str()));
    match scope.and_then(|sv| bundle.effective_capabilities_by_scope.get(sv)) {
        Some(caps) => Some(
            caps.iter()
                .map(|c| (c.clone(), serde_json::Value::Bool(true)))
                .collect(),
        ),
        None => match crate::proxy::McpScopeMode::parse(&bundle.capability_fence_mode) {
            // Strict + miss => deny-all.
            crate::proxy::McpScopeMode::Strict => Some(std::collections::HashMap::new()),
            // Off => agent defaults (legacy).
            crate::proxy::McpScopeMode::Off => None,
        },
    }
}

/// SCOPE-1 — the effective declared-tools ALLOW-list for a resolved scope.
///
/// A scope may only be more restrictive, so a scope entry is INTERSECTED with the
/// agent-level set and can never widen it. Empty map ⇒ `Cow::Borrowed` of the
/// agent set: byte-identical legacy behaviour with no allocation on the hot path.
///
/// An empty RESULT is not ambiguous here: `check_declared_tools_with_posture`
/// already resolves "empty means deny-all vs unconstrained" from the posture
/// (FENCE-1 — `Enforce` denies all, `Inherit` passes all). Do not re-encode
/// that distinction in a wrapper type; it would eventually contradict the posture.
pub(crate) fn effective_declared_tools<'a>(
    bundle: &'a EnforcementBundle,
    scope: Option<&str>,
) -> std::borrow::Cow<'a, std::collections::HashSet<String>> {
    use std::borrow::Cow;
    if bundle.declared_tools_by_scope.is_empty() {
        return Cow::Borrowed(&bundle.declared_tools);
    }
    match scope.and_then(|s| bundle.declared_tools_by_scope.get(s)) {
        // Agent level unconstrained (empty = no fence) → the scope constrains it.
        Some(entry) if bundle.declared_tools.is_empty() => Cow::Borrowed(entry),
        // INTERSECT. May be empty, which is CORRECT: the scope asked for tools the
        // agent never declared, so under Enforce nothing is callable.
        Some(entry) => Cow::Owned(bundle.declared_tools.intersection(entry).cloned().collect()),
        None => match crate::proxy::McpScopeMode::parse(&bundle.tool_fence_mode) {
            // STRICT: a scope with no entry — or a request that resolved no scope
            // at all — gets NOTHING. This is the whole point of strict mode: on a
            // shared gateway, falling back to the agent-level set means falling
            // back to the UNION of every tenant's tools.
            crate::proxy::McpScopeMode::Strict => Cow::Owned(std::collections::HashSet::new()),
            // OFF (default): keep the agent-level set. Never locks out a scope
            // central has not backfilled yet.
            crate::proxy::McpScopeMode::Off => Cow::Borrowed(&bundle.declared_tools),
        },
    }
}

pub(crate) fn resolve_effective_posture(
    bundle: &EnforcementBundle,
    context: &serde_json::Value,
) -> Option<agentum_core::models::agent::GovernancePosture> {
    let scope_val = bundle
        .identity_model_primary_key
        .as_deref()
        .and_then(|pk| context.get(pk).and_then(|v| v.as_str()));
    match scope_val.and_then(|s| bundle.effective_posture_by_scope.get(s)) {
        Some(p) => Some(*p),
        None => bundle.governance_posture,
    }
}

fn build_uid(type_name: EntityTypeName, id: &str) -> anyhow::Result<EntityUid> {
    let eid = EntityId::from_str(id)
        .map_err(|e| anyhow::anyhow!("invalid Cedar entity id '{id}': {e}"))?;
    Ok(EntityUid::from_type_name_and_id(type_name, eid))
}

fn deny_with_reason(policy_hash: &str, reason: String) -> AuthzResult {
    AuthzResult {
        decision: "deny".to_string(),
        rule_id: None,
        reason: Some(reason),
        policy_hash: policy_hash.to_string(),
        evaluated_locally: true,
        advice: Vec::new(),
        deny_code: None,
        note: None,
        hitl_pending: false,
        eval_errors: false,
    }
}

/// Human reason of a Cedar deny (ENG-2: never empty). R21: a deny caused by an
/// erroring `forbid` is `forbid_error:<policy_id>` — a fixed, machine-readable
/// form so the audit and the agent's notice name the broken policy.
fn cedar_deny_reason(rule_id: Option<&str>, forbid_error: bool) -> String {
    match (rule_id, forbid_error) {
        (Some(id), true) => format!("forbid_error:{id}"),
        (Some(id), false) => format!("denied by Cedar policy '{id}'"),
        (None, _) => "denied by Cedar policy".to_string(),
    }
}

/// Build the Cedar `Entities` set used for evaluation.
///
/// The underlying construction logic was lifted to
/// `agentum_authz_core::entities::build_entities` so the central simulate path
/// and the PDP share one implementation and cannot drift on attribute
/// semantics (`capabilities`, `declared_tools`, `status`, `mcp_server`).
/// This wrapper projects the PDP's `EnforcementBundle` fields into the
/// shared signature.
///
/// Principal entity carries `capabilities` (record), `declared_tools` (set),
/// and `status` (string) drawn from the bundle. Resource entity carries
/// `mcp_server` (record) when `bundle.mcp_server_for(action_uid)` returns
/// `Some`, and is left without the attribute otherwise — Cedar treats
/// access to a missing attribute as an evaluation error so policies that
/// gate on `resource.mcp_server.*` simply don't match.
///
/// The MCP server view DROPS the `credential` field. The bundle's
/// `McpCredentialManifest` carries the *reference* (ARN / vault path / KV
/// name) — no secret material, but still reconnaissance material a policy
/// author could accidentally key on. The shared entity view exposes only
/// the stable, policy-relevant fields of the manifest.
///
/// Errors fail-CLOSED at the call site (caller maps to `deny_with_reason`).
fn build_entities_from_bundle(
    principal_uid: &EntityUid,
    resource_uid: &EntityUid,
    action_uid: &EntityUid,
    action_resource: &str,
    bundle: &EnforcementBundle,
    context: &serde_json::Value,
) -> Result<Entities, anyhow::Error> {
    // Project `McpServerManifest` rows into the shared
    // `OwnedMcpServerView` subset. The view drops `credential` (see above);
    // every other policy-relevant field round-trips unchanged.
    let mcp_servers: std::collections::HashMap<String, agentum_authz_core::OwnedMcpServerView> =
        bundle
            .mcp_servers
            .iter()
            .map(|(name, m)| {
                (
                    name.clone(),
                    agentum_authz_core::OwnedMcpServerView {
                        name: m.name.clone(),
                        url: m.url.clone(),
                        description: m.description.clone(),
                        auth_type: m.auth_type.clone(),
                        auth_header_name: m.auth_header_name.clone(),
                        status: m.status.clone(),
                    },
                )
            })
            .collect();

    // ── S3-15b: scope-aware capability projection ─────────────────────────
    //
    // The shared `agentum_authz_core::build_entities` projects every true-valued
    // key of its `capabilities` argument into the Cedar
    // `principal.capabilities` `Set<String>` (HYG-05 contract preserved
    // from S3-15 v2). We don't change that shape — we just pick *which*
    // map to feed it.
    //
    // The per-scope path activates only when all three conditions hold:
    //
    //   1. `bundle.scoping_dimension` is `Some(dim)` (the agent declares a
    //      scope in `agent_schemas`).
    //   2. The merged context JSON carries `dim` as a top-level string —
    //      `merge_dimensions_into_context` in `server.rs` writes
    //      `AuthorizeRequest.dimensions` keys directly into the top level of
    //      the context object, so `context.get(dim)` is the lookup site.
    //   3. `bundle.effective_capabilities_by_scope` has an entry for that
    //      scope value.
    //
    // Any miss (no dim, no value, non-string value, or scope not in map)
    // falls back to the static `bundle.capabilities`. This matches the Z1
    // fallback the spec defines and keeps "new customer before backfill"
    // serving the agent defaults.
    //
    // The temporary `HashMap<String, serde_json::Value>` we build for the
    // per-scope path is fed to `agentum_authz_core::build_entities` so the
    // emitted Cedar shape is byte-identical to the static path: every cap
    // ID maps to `Value::Bool(true)` and the existing filter keeps them
    // all in the resulting Set<String>.
    let per_scope_caps = per_scope_capabilities(bundle, context);

    let capabilities_for_cedar = per_scope_caps.as_ref().unwrap_or(&bundle.capabilities);

    // ── R39 part B: per-customer Cedar attribute ──────────────────────────
    //
    // When central marked the agent's identity model `cedar`-on with a
    // primary key, the bundle carries `identity_model_primary_key`. Read that
    // dimension's value out of the merged request context (same lookup site
    // as the scoping dimension above — `merge_dimensions_into_context` writes
    // request dimensions as top-level context keys) and expose it as
    // `principal.customer_id`. Absent dim / non-string / no primary key →
    // `None`, and the attribute is omitted.
    //
    // Cache note: `customer_id` derives from `context`, which already feeds
    // the decision-cache key hash, so cached decisions stay correct. A
    // high-cardinality primary key lowers the cache hit rate; that is
    // accepted and expected.
    let customer_id: Option<&str> = bundle
        .identity_model_primary_key
        .as_deref()
        .and_then(|pk| context.get(pk).and_then(|v| v.as_str()));

    // W5: thread the bundle's posture into Cedar as
    // `principal.governance_posture` (string) for cross-plane consistency.
    // `None` (inherit / NULL) omits the attribute — exact legacy.
    let governance_posture = bundle.governance_posture.map(|p| p.to_string());

    // Seam #4: the merged request context carries the identity dimensions
    // as top-level string keys (`merge_dimensions_into_context` in
    // server.rs). Project those same entries onto `principal.<dim>` so a
    // policy authored as `principal.<dim>` resolves the same value as
    // `context.<dim>` — matching the central plane. Reserved principal
    // attributes are never overwritten (handled inside `build_entities`).
    let principal_dims = agentum_authz_core::principal_dims_from_context(context);

    let scoped_declared_for_cedar =
        effective_declared_tools(bundle, tool_scope_value(bundle, context));

    // R23 §1.2: `context.mcp.{server,tool}` puts an MCP tool call under its
    // canonical chain (`tool:mcp:<server>:<tool>` → `tool:mcp:<server>:*` →
    // `tool:mcp:*`). The context feeds the decision-cache key, so cached
    // decisions stay correct. Only the MCP identity is read from it, and a
    // server the context does not mark `registered` is the `~` segment
    // whatever name it carries (see [`mcp_identity_context`]).
    let identity_context = mcp_identity_context(context);
    agentum_authz_core::build_entities_for(
        principal_uid,
        resource_uid,
        action_uid,
        action_resource,
        capabilities_for_cedar,
        // SCOPE-1: project the SCOPE-narrowed allowlist into
        // `principal.declared_tools`, resolved from the same `scoping_dimension`
        // as `capabilities_for_cedar` above so the two never disagree.
        &scoped_declared_for_cedar,
        &bundle.agent_status,
        &mcp_servers,
        &bundle.tool_to_server,
        customer_id,
        governance_posture.as_deref(),
        &principal_dims,
        &identity_context,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// The Cedar requests of one caller-described SDK request
/// ([`LocalEngine::untrusted_requests`]).
#[derive(Debug, Clone)]
pub struct UntrustedRequests {
    /// The context v3 of the request itself.
    pub base: serde_json::Value,
    /// `(action, context)` of the program and `@unanalyzable` requests of a
    /// shell-kind tool call, checked FORBID-ONLY on the SDK plane.
    pub programs: Vec<(String, serde_json::Value)>,
}

/// `mcp/<server id>/<tool>` → `(server id, tool)`, both non-empty.
fn mcp_resource(resource: &str) -> Option<(&str, &str)> {
    let (sid, tool) = resource.strip_prefix("mcp/")?.split_once('/')?;
    (!sid.is_empty() && !tool.is_empty()).then_some((sid, tool))
}

/// Write a resolved MCP identity into `context.mcp`.
fn set_mcp_identity(
    context: &mut serde_json::Value,
    resolved: &agentum_policy_model::mcp::McpResolved,
) {
    let Some(mcp) = context
        .get_mut("mcp")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    mcp.insert(
        "server".to_string(),
        serde_json::json!(resolved.identity.server),
    );
    mcp.insert(
        "tool".to_string(),
        serde_json::json!(resolved.identity.tool),
    );
    mcp.insert(
        "server_id".to_string(),
        serde_json::json!(resolved.server_id),
    );
    mcp.insert(
        "client_name".to_string(),
        serde_json::json!(resolved.client_name),
    );
    mcp.insert(
        "registered".to_string(),
        serde_json::json!(resolved.registered),
    );
}

/// The part of a request context the action graph reads (R23 §1.1–1.2):
/// `{"mcp": {"server", "tool"}}`, or `null` when the context names no MCP
/// tool.
///
/// The server is the canonical segment only when the context says the
/// plane resolved it to a REGISTERED server (`mcp.registered == true`).
/// Any other name — a context built without the registry (the legacy
/// `tool_call_context` sets the client's name with `registered: false`), or
/// one without the flag — is a name a client gave its server and becomes
/// `~<name>`, so `tool:mcp:github:*` can never be satisfied by a client that
/// merely calls its server "github". Defence in depth: every R23 builder
/// already writes the `~` segment itself.
fn mcp_identity_context(context: &serde_json::Value) -> serde_json::Value {
    let Some(mcp) = context.get("mcp").and_then(serde_json::Value::as_object) else {
        return serde_json::Value::Null;
    };
    let text = |k: &str| mcp.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
    let (server, tool) = (text("server"), text("tool"));
    if server.is_empty() || tool.is_empty() {
        return serde_json::Value::Null;
    }
    let registered = mcp.get("registered").and_then(serde_json::Value::as_bool) == Some(true);
    let server =
        if registered || server.starts_with(agentum_policy_model::action::UNREGISTERED_PREFIX) {
            server.to_string()
        } else {
            format!(
                "{}{}",
                agentum_policy_model::action::UNREGISTERED_PREFIX,
                server.to_ascii_lowercase()
            )
        };
    serde_json::json!({ "mcp": { "server": server, "tool": tool } })
}

impl Default for LocalEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// The DLP detector in `agentum_mitm_core::body_filter` is process-global.
    /// `load()` only writes it for bundles that carry `custom_regex` patterns
    /// (see `LocalEngine::dlp_patterns_installed`), so the few tests that DO
    /// install patterns and then read the global back must not interleave
    /// with each other. Every such test holds this lock for its whole body.
    static DLP_GLOBAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_dlp_global() -> std::sync::MutexGuard<'static, ()> {
        DLP_GLOBAL_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    const PERMIT_HTTP_GET: &str = r#"permit(principal == Agentum::Agent::"test-agent", action == Agentum::Action::"http.get", resource);"#;
    const PERMIT_ALL: &str = r#"permit(principal, action, resource);"#;
    const MIXED_POLICY: &str = r#"permit(principal == Agentum::Agent::"alice", action == Agentum::Action::"read", resource); forbid(principal == Agentum::Agent::"alice", action == Agentum::Action::"delete", resource);"#;

    /// Test-only convenience wrapper: load a policy with an empty bundle.
    /// Tests that don't exercise capability/declared_tools/mcp_server entity
    /// attributes pass `EnforcementBundle::default()`.
    fn load_text(engine: &LocalEngine, policy_text: &str) -> anyhow::Result<bool> {
        engine.load(policy_text, EnforcementBundle::default())
    }

    /// Test-only action UID for entity-builder tests that do not exercise
    /// the N8 action hierarchy (`invoke` has no umbrella).
    fn test_action_uid() -> EntityUid {
        build_uid(action_type(), "invoke").expect("static id")
    }

    /// ENG-2: a Cedar `forbid` deny must carry a human `reason` (naming the
    /// matched rule) AND `deny_code = deny_cedar_policy` — on BOTH the cold
    /// path and a cache hit. Previously the cold path left `reason` None and a
    /// cache hit left BOTH None, so the R22 preflight surfaced only the generic
    /// "denied by local policy" fallback to the chat client.
    #[test]
    fn cedar_forbid_deny_carries_reason_and_code_cold_and_cached() {
        let engine = LocalEngine::new();
        load_text(&engine, MIXED_POLICY).unwrap();
        let ctx = serde_json::json!({});
        for label in ["cold", "cached"] {
            let r = engine.authorize_with_context("alice", "delete", "some-resource", &ctx);
            assert_eq!(r.decision, "deny", "{label}");
            assert_eq!(
                r.deny_code.as_deref(),
                Some("deny_cedar_policy"),
                "{label} deny_code"
            );
            assert!(
                r.reason.as_deref().unwrap_or("").contains("Cedar policy"),
                "{label} reason must be populated, got {:?}",
                r.reason
            );
        }
    }

    /// Task B: a deny is classified as a softenable DEFAULT deny only when
    /// Cedar ran and neither a permit nor a forbid matched; an explicit
    /// forbid (cold AND cached) and structural denies (no policy, suspended)
    /// are not default denies. Allows are never default denies.
    #[test]
    fn default_deny_vs_explicit_forbid_classification() {
        let engine = LocalEngine::new();
        // No policy loaded ⇒ fail-closed structural deny, not default deny.
        let r = engine.authorize("alice", "read", "r");
        assert_eq!(r.decision, "deny");
        assert!(!r.is_default_deny(), "no-policy deny is not softenable");

        load_text(&engine, MIXED_POLICY).unwrap();
        for label in ["cold", "cached"] {
            let allow = engine.authorize("alice", "read", "r");
            assert_eq!(allow.decision, "allow", "{label}");
            assert!(!allow.is_default_deny(), "{label}: allow");

            let forbid = engine.authorize("alice", "delete", "r");
            assert_eq!(forbid.decision, "deny", "{label}");
            assert!(!forbid.is_default_deny(), "{label}: explicit forbid");

            let default = engine.authorize("alice", "write", "r");
            assert_eq!(default.decision, "deny", "{label}");
            assert!(default.is_default_deny(), "{label}: no permit matched");
        }
    }

    /// Task B fix I1: an EMPTY policy set's deny is `deny_no_policy` (not a
    /// softenable default deny) on the cold path AND on a cache hit.
    #[test]
    fn empty_policy_set_deny_is_stable_across_cache_hit() {
        let engine = LocalEngine::new();
        load_text(&engine, "").expect("empty policy text loads");
        for label in ["cold", "cached"] {
            let r = engine.authorize("alice", "read", "r");
            assert_eq!(r.decision, "deny", "{label}");
            assert_eq!(r.deny_code.as_deref(), Some("deny_no_policy"), "{label}");
            assert!(
                !r.is_default_deny(),
                "{label}: no-policy deny is not softenable"
            );
            assert_eq!(
                r.reason.as_deref(),
                Some("no Cedar policy installed for agent — fail closed"),
                "{label}"
            );
        }
    }

    /// Task B fix I3 + R21: a `forbid` whose condition errors at evaluation
    /// denies and is named as the determining rule — it must NOT be
    /// classified as a default deny (cold AND cached).
    #[test]
    fn erroring_forbid_deny_is_not_default_deny() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"forbid(principal, action == Agentum::Action::"write", resource) when { context.missing.attr == "x" };"#,
        )
        .expect("policy loads");
        for label in ["cold", "cached"] {
            let r = engine.authorize("alice", "write", "r");
            assert_eq!(r.decision, "deny", "{label}");
            assert_eq!(
                r.rule_id.as_deref(),
                Some("policy0"),
                "{label}: the errored forbid is the determining rule"
            );
            assert_eq!(r.reason.as_deref(), Some("forbid_error:policy0"), "{label}");
            assert!(r.eval_errors, "{label}: evaluation errors recorded");
            assert!(
                !r.is_default_deny(),
                "{label}: errored deny is not softenable"
            );
        }
        // Control: an action the erroring policy does not cover is a clean
        // default deny.
        let r = engine.authorize("alice", "read", "r");
        assert!(!r.eval_errors);
        assert!(r.is_default_deny());
    }

    // ─── R21: an erroring forbid denies ──────────────────────────────────────

    /// `policy0` permits everything; `policy1` is a forbid that reads a
    /// context key without a `has` guard.
    const R21_PERMIT_ALL_AND_UNGUARDED_FORBID: &str = r#"
        permit(principal, action, resource);
        forbid(principal, action == Agentum::Action::"http.post", resource)
        when { context.target.env == "prod" };
    "#;

    /// R21: before this change Cedar skipped the erroring forbid and the
    /// permit-all allowed the call — a typo or a context key the plane does
    /// not send silently disabled the forbid. Now the call is denied with
    /// `forbid_error:<policy_id>`, on the cold path and on a cache hit.
    #[test]
    fn r21_erroring_forbid_denies_over_a_matching_permit_cold_and_cached() {
        let engine = LocalEngine::new();
        load_text(&engine, R21_PERMIT_ALL_AND_UNGUARDED_FORBID).expect("policy loads");
        // `context.target` is absent ⇒ the forbid's condition errors.
        let ctx = serde_json::json!({ "other": "x" });
        for label in ["cold", "cached"] {
            let r = engine.authorize_with_context("alice", "http.post", "r", &ctx);
            assert_eq!(r.decision, "deny", "{label}");
            assert_eq!(r.reason.as_deref(), Some("forbid_error:policy1"), "{label}");
            assert_eq!(r.rule_id.as_deref(), Some("policy1"), "{label}");
            assert_eq!(r.deny_code.as_deref(), Some("deny_cedar_policy"), "{label}");
            assert!(r.eval_errors, "{label}");
            assert!(!r.is_default_deny(), "{label}: never a softenable deny");
        }
        // The null context (no context at all) errors the same way.
        let r = engine.authorize("alice", "http.post", "r");
        assert_eq!(r.decision, "deny");
        assert_eq!(r.reason.as_deref(), Some("forbid_error:policy1"));
    }

    /// R21 guard against false denies: the rule only fires when a forbid
    /// actually errors — not for actions outside its scope, and not when its
    /// condition evaluates cleanly (to false or to true).
    #[test]
    fn r21_forbid_that_evaluates_cleanly_is_unchanged() {
        let engine = LocalEngine::new();
        load_text(&engine, R21_PERMIT_ALL_AND_UNGUARDED_FORBID).expect("policy loads");
        let no_target = serde_json::json!({ "other": "x" });
        let r = engine.authorize_with_context("alice", "http.get", "r", &no_target);
        assert_eq!(r.decision, "allow", "forbid scope does not cover http.get");
        assert!(!r.eval_errors);

        let staging = serde_json::json!({ "target": { "env": "staging" } });
        let r = engine.authorize_with_context("alice", "http.post", "r", &staging);
        assert_eq!(r.decision, "allow", "condition is false");
        assert!(!r.eval_errors);

        let prod = serde_json::json!({ "target": { "env": "prod" } });
        let r = engine.authorize_with_context("alice", "http.post", "r", &prod);
        assert_eq!(r.decision, "deny", "condition is true");
        assert_eq!(
            r.reason.as_deref(),
            Some("denied by Cedar policy 'policy1'"),
            "an ordinary forbid keeps its reason"
        );
        assert!(!r.eval_errors);
    }

    /// R21: an erroring `permit` stays skipped (already fail closed) and
    /// never turns another permit's allow into a deny.
    #[test]
    fn r21_erroring_permit_is_skipped_not_denied() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"
            permit(principal, action == Agentum::Action::"http.get", resource)
            when { context.missing.attr == "x" };
            permit(principal, action == Agentum::Action::"http.put", resource)
            when { context.missing.attr == "x" };
            permit(principal, action == Agentum::Action::"http.put", resource);
            "#,
        )
        .expect("policy loads");
        let r = engine.authorize("alice", "http.get", "r");
        assert_eq!(r.decision, "deny");
        assert!(r.rule_id.is_none(), "no forbid is involved");
        assert_eq!(r.reason.as_deref(), Some("denied by Cedar policy"));
        assert!(r.eval_errors);

        let r = engine.authorize("alice", "http.put", "r");
        assert_eq!(r.decision, "allow", "the clean permit still allows");
        assert_eq!(r.rule_id.as_deref(), Some("policy2"));
    }

    /// R21: the deny for an erroring forbid is a HARD deny. Without the
    /// erroring forbid this request is a `require_hitl` deny an approver can
    /// grant; a broken forbid next to it must not be approvable away.
    #[test]
    fn r21_erroring_forbid_deny_carries_no_hitl_advice() {
        const HITL_FORBID: &str = r#"
            permit(principal, action, resource);
            @advice("require_hitl")
            forbid(principal, action == Agentum::Action::"http.post", resource);
        "#;
        let engine = LocalEngine::new();
        load_text(&engine, HITL_FORBID).expect("policy loads");
        let r = engine.authorize("alice", "http.post", "r");
        assert!(r.hitl_pending, "control: a plain require_hitl deny");

        let with_broken = format!(
            "{HITL_FORBID}\nforbid(principal, action, resource) when {{ context.missing.attr == 1 }};"
        );
        let engine = LocalEngine::new();
        load_text(&engine, &with_broken).expect("policy loads");
        for label in ["cold", "cached"] {
            let r = engine.authorize("alice", "http.post", "r");
            assert_eq!(r.decision, "deny", "{label}");
            assert_eq!(r.reason.as_deref(), Some("forbid_error:policy2"), "{label}");
            assert!(r.advice.is_empty(), "{label}: no advice on a hard deny");
            assert!(!r.hitl_pending, "{label}: not approvable");
        }
    }

    // ─── R21: complete `mcp.tool.call` context ───────────────────────────────

    /// A bundle with one canonical server (`jira` / `sid-jira`) and one that
    /// predates canonical ids (`legacy`, no `server_id`); grant fence off.
    fn r21_mcp_bundle() -> EnforcementBundle {
        use agentum_policy_bundle::McpServerManifest;
        let manifest = |name: &str, server_id: Option<&str>| McpServerManifest {
            name: name.to_string(),
            url: format!("https://{name}.example/mcp"),
            server_id: server_id.map(str::to_string),
            description: None,
            auth_type: None,
            auth_header_name: None,
            status: None,
            credential: None,
        };
        let mut bundle = EnforcementBundle {
            agent_status: "active".to_string(),
            mcp_fence_enabled: false,
            ..EnforcementBundle::default()
        };
        bundle
            .mcp_servers
            .insert("jira".to_string(), manifest("jira", Some("sid-jira")));
        bundle
            .mcp_servers
            .insert("legacy".to_string(), manifest("legacy", None));
        bundle
    }

    /// The helper: the bundle's facts for a canonical resource — replacing
    /// whatever the caller sent — and empty strings, never absent keys, for
    /// a server the bundle does not describe.
    #[test]
    fn r21_mcp_call_context_names_the_server_from_the_bundle() {
        let bundle = r21_mcp_bundle();
        let jira = serde_json::json!({
            "mcp_server_name": "jira",
            "mcp_server_url": "https://jira.example/mcp"
        });

        // Null and empty contexts are completed.
        for ctx in [serde_json::Value::Null, serde_json::json!({})] {
            assert_eq!(
                *mcp_call_context(&bundle, "mcp/sid-jira/create_issue", &ctx),
                jira
            );
        }
        // Other keys stay; a caller-supplied server name is REPLACED.
        assert_eq!(
            *mcp_call_context(
                &bundle,
                "mcp/sid-jira/create_issue",
                &serde_json::json!({
                    "account": "acme",
                    "mcp_server_name": "github",
                    "mcp_server_url": 7
                })
            ),
            serde_json::json!({
                "account": "acme",
                "mcp_server_name": "jira",
                "mcp_server_url": "https://jira.example/mcp"
            })
        );
        // A bundle without canonical ids: the registered name identifies it.
        assert_eq!(
            *mcp_call_context(&bundle, "mcp/legacy/t", &serde_json::Value::Null),
            serde_json::json!({
                "mcp_server_name": "legacy",
                "mcp_server_url": "https://legacy.example/mcp"
            })
        );
        // A server the bundle does not describe: empty, and not the caller's.
        assert_eq!(
            *mcp_call_context(
                &bundle,
                "mcp/sid-unknown/t",
                &serde_json::json!({ "mcp_server_name": "jira" })
            ),
            serde_json::json!({ "mcp_server_name": "", "mcp_server_url": "" })
        );
        // No canonical resource: the caller's strings are all there is.
        assert_eq!(
            *mcp_call_context(
                &bundle,
                "create_issue",
                &serde_json::json!({ "mcp_server_name": "jira", "mcp_server_url": null })
            ),
            serde_json::json!({ "mcp_server_name": "jira", "mcp_server_url": "" })
        );
        // A malformed context is left for the context build to reject.
        let malformed = serde_json::json!(["not", "an", "object"]);
        assert!(matches!(
            mcp_call_context(&bundle, "mcp/sid-jira/t", &malformed),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    /// The engine evaluates `mcp.tool.call` on the completed context, cold
    /// and from the cache: a server-scoped forbid denies its server only,
    /// whatever the caller's context says the server is, and never by
    /// erroring. Other actions are not given the keys.
    #[test]
    fn r21_engine_evaluates_mcp_calls_on_the_server_facts() {
        const POLICY: &str = r#"
            forbid(principal, action == Agentum::Action::"mcp.tool.call", resource)
            when { context.mcp_server_name == "jira" };
            permit(principal, action, resource);
        "#;
        let engine = LocalEngine::new();
        engine.load(POLICY, r21_mcp_bundle()).expect("policy loads");
        let spoof = serde_json::json!({ "mcp_server_name": "github" });
        let none = serde_json::Value::Null;

        for pass in ["cold", "cached"] {
            for ctx in [&none, &spoof] {
                let jira =
                    engine.authorize_with_context("a", "mcp.tool.call", "mcp/sid-jira/t", ctx);
                assert_eq!(jira.decision, "deny", "{pass} ctx={ctx}");
                assert_eq!(jira.rule_id.as_deref(), Some("policy0"), "{pass} ctx={ctx}");
                assert!(!jira.eval_errors, "{pass} ctx={ctx}: nothing errors");

                for other in ["mcp/legacy/t", "mcp/sid-unknown/t"] {
                    let r = engine.authorize_with_context("a", "mcp.tool.call", other, ctx);
                    assert_eq!(
                        r.decision, "allow",
                        "{pass} {other} ctx={ctx}: {:?}",
                        r.reason
                    );
                    assert!(!r.eval_errors, "{pass} {other} ctx={ctx}");
                }
            }
        }
        // Not an MCP call: the forbid's action does not match and the
        // context is left alone.
        let tool = engine.authorize_with_context("a", "tool:search", "*", &none);
        assert_eq!(tool.decision, "allow");
    }

    // ─── R21: null-safe context ──────────────────────────────────────────────

    /// R21: JSON `null` has no Cedar value. It used to fail the context
    /// construction and deny the whole request (the SDK sends
    /// `session_id: null`, tools have unset optional arguments). Nulls are
    /// now dropped: the key is simply absent for the policy.
    #[test]
    fn r21_null_context_values_are_dropped_not_denied() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"permit(principal, action == Agentum::Action::"http.get", resource)
            when {
                context.arguments.path == "/tmp/x" &&
                !(context has session_id) &&
                !(context.arguments has limit) &&
                context.arguments.tags == ["a"] &&
                !(context.arguments.items.contains({"k": "v"}))
            };"#,
        )
        .expect("policy loads");
        let ctx = serde_json::json!({
            "session_id": null,
            "user_id": null,
            "arguments": {
                "path": "/tmp/x",
                "limit": null,
                "tags": ["a", null],
                "items": [{ "k": null }]
            }
        });
        for label in ["cold", "cached"] {
            let r = engine.authorize_with_context("alice", "http.get", "r", &ctx);
            assert_eq!(r.decision, "allow", "{label}: {:?}", r.reason);
        }
        // A context made only of nulls is the empty context.
        load_text(&engine, PERMIT_ALL).expect("policy loads");
        let only_nulls = serde_json::json!({ "session_id": null });
        let r = engine.authorize_with_context("alice", "http.get", "r", &only_nulls);
        assert_eq!(r.decision, "allow", "{:?}", r.reason);
    }

    /// R21: dropping a null never opens a forbid. A forbid that reads the
    /// dropped key unguarded errors, and an erroring forbid denies.
    #[test]
    fn r21_forbid_reading_a_null_argument_fails_closed() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"
            permit(principal, action, resource);
            forbid(principal, action, resource)
            when { context.arguments.target == "prod" };
            "#,
        )
        .expect("policy loads");
        let ctx = serde_json::json!({ "arguments": { "target": null } });
        let r = engine.authorize_with_context("alice", "http.get", "r", &ctx);
        assert_eq!(r.decision, "deny");
        assert_eq!(r.reason.as_deref(), Some("forbid_error:policy1"));
    }

    /// Regression: `authorize` previously hard-coded
    /// `Context::empty()` so policies referencing `context.user.email` could
    /// never match. This test asserts a user-gated `permit` now allows when
    /// the context carries the matching email and denies otherwise.
    #[test]
    fn authorize_with_context_evaluates_user_email() {
        let engine = LocalEngine::new();
        let policy = r#"permit(
            principal == Agentum::Agent::"test-agent",
            action    == Agentum::Action::"http.get",
            resource  == Agentum::Resource::"api.example.com"
        ) when { context.user.email like "*@corp.example" };"#;
        load_text(&engine, policy).unwrap();

        let allow_ctx = serde_json::json!({
            "user": {
                "id": "u1",
                "email": "alice@corp.example",
                "trust": "verified",
                "attributes": {}
            }
        });
        let result =
            engine.authorize_with_context("test-agent", "http.get", "api.example.com", &allow_ctx);
        assert_eq!(result.decision, "allow", "matching email should permit");

        let deny_ctx = serde_json::json!({
            "user": {
                "id": "u2",
                "email": "eve@evil.example",
                "trust": "verified",
                "attributes": {}
            }
        });
        let result =
            engine.authorize_with_context("test-agent", "http.get", "api.example.com", &deny_ctx);
        assert_eq!(result.decision, "deny", "non-matching email should deny");
    }

    /// SUC-REWORK P4: per-tier Cedar enforcement is wired *today* through the
    /// request-context JSON path — no `principal.user_tier` projection is
    /// required. R22 merges the agent-forwarded `X-Agentum-User-Tier` header
    /// into `identity.dimensions["user_tier"]`, the server merges that into the
    /// top-level request context (`merge_dimensions_into_context`), and
    /// `authorize_with_context` feeds the context JSON into
    /// `Context::from_json_value` (engine.rs:847). A policy gated on
    /// `context.user_tier == "pro"` therefore evaluates correctly.
    ///
    /// This exercises the REAL `authorize_with_context` entry point (not a
    /// hand-built `Request`/`Context::empty` like the R39 test) so the
    /// end-to-end context-JSON path is locked in. `http.get` is used so the
    /// call reaches Cedar (no `tool:`/`llm:` HITL short-circuit, no suspend).
    #[test]
    fn p4_per_tier_cedar_enforced_via_context_user_tier() {
        let engine = LocalEngine::new();
        let policy = r#"permit(
            principal == Agentum::Agent::"test-agent",
            action    == Agentum::Action::"http.get",
            resource  == Agentum::Resource::"api.example.com"
        ) when { context.user_tier == "pro" };"#;
        load_text(&engine, policy).unwrap();

        // Pro-tier end-user → the tier-gated permit matches → allow.
        let pro_ctx = serde_json::json!({ "user_tier": "pro", "arguments": {} });
        let result =
            engine.authorize_with_context("test-agent", "http.get", "api.example.com", &pro_ctx);
        assert_eq!(
            result.decision, "allow",
            "context.user_tier == \"pro\" should permit"
        );
        assert!(
            result.evaluated_locally,
            "decision must come from Cedar eval, not a short-circuit"
        );

        // Free-tier end-user → tier guard fails → deny (Cedar default-deny).
        let free_ctx = serde_json::json!({ "user_tier": "free", "arguments": {} });
        let result =
            engine.authorize_with_context("test-agent", "http.get", "api.example.com", &free_ctx);
        assert_eq!(
            result.decision, "deny",
            "context.user_tier == \"free\" should deny against a pro-gated permit"
        );

        // Absent user_tier (anonymous / no-login end-user) → guard cannot match
        // → deny. Confirms the policy is genuinely tier-gated, not allow-all.
        let no_tier_ctx = serde_json::json!({ "arguments": {} });
        let result = engine.authorize_with_context(
            "test-agent",
            "http.get",
            "api.example.com",
            &no_tier_ctx,
        );
        assert_eq!(
            result.decision, "deny",
            "absent context.user_tier should deny against a pro-gated permit"
        );
    }

    #[test]
    fn no_policy_loaded_denies() {
        let engine = LocalEngine::new();
        let result = engine.authorize("test-agent", "http.get", "anything");
        assert_eq!(result.decision, "deny");
        assert_eq!(result.reason.as_deref(), Some("no policy loaded"));
        assert!(result.evaluated_locally);
        // OPEN-36: the no-bundle early exit must emit NoPolicy so callers can
        // distinguish "nothing pushed yet" from a Cedar forbid deny.
        assert_eq!(result.deny_code.as_deref(), Some("deny_no_policy"));
    }

    #[test]
    fn empty_policy_set_emits_no_policy_deny_code() {
        // OPEN-36: a loaded-but-empty PolicySet (a policy-less tenant that
        // pushed an empty bundle) reaches the Cedar deny path with no matching
        // rule. The discriminant must classify this as NoPolicy, not
        // CedarPolicy.
        let engine = LocalEngine::new();
        load_text(&engine, "").expect("empty policy text loads");
        let result = engine.authorize("test-agent", "http.get", "anything");
        assert_eq!(result.decision, "deny");
        assert_eq!(result.deny_code.as_deref(), Some("deny_no_policy"));
        assert!(result.evaluated_locally);
    }

    #[test]
    fn permit_http_get_allows_matching() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_HTTP_GET).unwrap();
        let result = engine.authorize("test-agent", "http.get", "anything");
        assert_eq!(result.decision, "allow");
    }

    #[test]
    fn permit_http_get_denies_wrong_action() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_HTTP_GET).unwrap();
        let result = engine.authorize("test-agent", "http.post", "anything");
        assert_eq!(result.decision, "deny");
    }

    #[test]
    fn permit_http_get_denies_wrong_principal() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_HTTP_GET).unwrap();
        let result = engine.authorize("other-agent", "http.get", "anything");
        assert_eq!(result.decision, "deny");
    }

    #[test]
    fn permit_all_allows_any() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let result = engine.authorize("x", "y", "z");
        assert_eq!(result.decision, "allow");
    }

    #[test]
    fn mixed_policy_forbid_wins() {
        let engine = LocalEngine::new();
        load_text(&engine, MIXED_POLICY).unwrap();
        let result = engine.authorize("alice", "delete", "doc");
        assert_eq!(result.decision, "deny");
        // The forbid rule ID must be populated so callers can identify which
        // forbid policy caused the denial.
        assert!(
            result.rule_id.is_some(),
            "deny from forbid() must include the rule_id"
        );
    }

    #[test]
    fn load_returns_true_on_new_policy() {
        let engine = LocalEngine::new();
        let result = load_text(&engine, PERMIT_ALL);
        assert!(matches!(result, Ok(true)));
    }

    #[test]
    fn load_returns_false_on_same_policy() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let result = load_text(&engine, PERMIT_ALL);
        assert!(matches!(result, Ok(false)));
    }

    #[test]
    fn load_returns_true_on_changed_policy() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let result = load_text(&engine, PERMIT_HTTP_GET);
        assert!(matches!(result, Ok(true)));
    }

    #[test]
    fn load_rejects_invalid_cedar() {
        let engine = LocalEngine::new();
        let result = load_text(&engine, "not valid cedar");
        assert!(result.is_err());
    }

    #[test]
    fn status_none_before_load() {
        let engine = LocalEngine::new();
        assert!(engine.status().is_none());
    }

    #[test]
    fn status_some_after_load() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let status = engine.status();
        assert!(status.is_some());
        let (hash, _ts) = status.unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sha256_hex_is_64_chars() {
        assert_eq!(sha256_hex("test").len(), 64);
    }

    #[test]
    fn sha256_hex_is_deterministic() {
        assert_eq!(sha256_hex("a"), sha256_hex("a"));
    }

    #[test]
    fn sha256_hex_differs_for_different_input() {
        assert_ne!(sha256_hex("a"), sha256_hex("b"));
    }

    #[test]
    fn evaluated_locally_always_true() {
        let engine = LocalEngine::new();
        // Before load
        let result = engine.authorize("test-agent", "http.get", "anything");
        assert!(result.evaluated_locally);
        // After load
        load_text(&engine, PERMIT_ALL).unwrap();
        let result = engine.authorize("test-agent", "http.get", "anything");
        assert!(result.evaluated_locally);
    }

    #[test]
    fn policy_hash_in_result_matches_status() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let (status_hash, _) = engine.status().unwrap();
        let result = engine.authorize("x", "y", "z");
        assert_eq!(result.policy_hash, status_hash);
    }

    // ── Cache-specific tests ──────────────────────────────────────────────────

    #[test]
    fn cache_populated_after_first_authorize() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        assert_eq!(engine.cache_len(), 0);
        engine.authorize("x", "y", "z");
        assert_eq!(engine.cache_len(), 1);
    }

    #[test]
    fn cache_hit_returns_same_decision() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let first = engine.authorize("x", "y", "z");
        let second = engine.authorize("x", "y", "z");
        assert_eq!(first.decision, second.decision);
        assert_eq!(engine.cache_len(), 1); // still one entry
    }

    #[test]
    fn cache_invalidated_on_policy_change() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        let gen_before = engine.generation();
        engine.authorize("test-agent", "http.get", "res");
        load_text(&engine, PERMIT_HTTP_GET).unwrap();
        let gen_after = engine.generation();
        assert!(gen_after > gen_before);
        // Same request should now be re-evaluated against the stricter policy.
        // Cache still has one entry but it has the old generation — authorize()
        // will treat it as a miss and re-evaluate.
        let result = engine.authorize("other-agent", "http.get", "res");
        assert_eq!(result.decision, "deny");
    }

    #[test]
    fn generation_starts_at_zero() {
        let engine = LocalEngine::new();
        assert_eq!(engine.generation(), 0);
    }

    #[test]
    fn generation_increments_only_on_policy_change() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();
        assert_eq!(engine.generation(), 1);
        load_text(&engine, PERMIT_ALL).unwrap(); // same policy — no bump
        assert_eq!(engine.generation(), 1);
        load_text(&engine, PERMIT_HTTP_GET).unwrap(); // different — bump
        assert_eq!(engine.generation(), 2);
    }

    #[test]
    fn cache_key_differs_for_different_principals() {
        let k1 = cache_key("alice", "read", "doc");
        let k2 = cache_key("bob", "read", "doc");
        assert_ne!(k1, k2);
    }

    #[test]
    fn cache_key_differs_for_different_actions() {
        let k1 = cache_key("alice", "read", "doc");
        let k2 = cache_key("alice", "write", "doc");
        assert_ne!(k1, k2);
    }

    #[test]
    fn cache_key_differs_for_different_resources() {
        let k1 = cache_key("alice", "read", "doc1");
        let k2 = cache_key("alice", "read", "doc2");
        assert_ne!(k1, k2);
    }

    #[test]
    fn cache_key_no_length_extension_collision() {
        // ("ab", "c", "d") must differ from ("a", "bc", "d")
        let k1 = cache_key("ab", "c", "d");
        let k2 = cache_key("a", "bc", "d");
        assert_ne!(k1, k2);
    }

    #[test]
    fn cache_key_is_deterministic() {
        let k1 = cache_key("alice", "read", "doc");
        let k2 = cache_key("alice", "read", "doc");
        assert_eq!(k1, k2);
    }

    #[tokio::test]
    async fn concurrent_load_and_authorize() {
        use std::sync::Arc;

        let engine = Arc::new(LocalEngine::new());
        load_text(&engine, PERMIT_ALL).unwrap();

        let mut handles = vec![];

        // 4 authorize tasks
        for _ in 0..4 {
            let e = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                for _ in 0..50 {
                    let _ = e.authorize("x", "y", "z");
                }
            }));
        }

        // 2 load tasks alternating policies
        for i in 0..2 {
            let e = Arc::clone(&engine);
            let policy = if i % 2 == 0 {
                PERMIT_ALL
            } else {
                PERMIT_HTTP_GET
            };
            handles.push(tokio::spawn(async move {
                for _ in 0..10 {
                    let _ = e.load(policy, EnforcementBundle::default());
                }
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }
    }

    #[tokio::test]
    async fn concurrent_authorize_cache_consistency() {
        use std::sync::Arc;

        let engine = Arc::new(LocalEngine::new());
        load_text(&engine, PERMIT_ALL).unwrap();

        let mut handles = vec![];

        // 8 tasks all authorizing the same triple — all must see "allow"
        for _ in 0..8 {
            let e = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                for _ in 0..100 {
                    let result = e.authorize("x", "y", "z");
                    assert_eq!(result.decision, "allow");
                }
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }
    }

    // ── Advice + entity-projection tests ──────────────────────────────────────
    //
    // These tests exercise the `@advice` round-trip (tests 1-4), capability /
    // entity projection (tests 5-7), and cache-parity for advice (test 8).

    /// Build an `EnforcementBundle` carrying `capabilities`, `declared_tools`,
    /// and an MCP tool→server mapping. Tests pick which fields to populate.
    fn bundle_with_capabilities(
        agent_id: &str,
        capabilities: serde_json::Value,
    ) -> EnforcementBundle {
        let mut caps = std::collections::HashMap::new();
        if let serde_json::Value::Object(map) = capabilities {
            for (k, v) in map {
                caps.insert(k, v);
            }
        }
        EnforcementBundle {
            agent_id: agent_id.to_string(),
            capabilities: caps,
            ..EnforcementBundle::default()
        }
    }

    /// Test 1 — Advice round-trip: a `permit` policy annotated with
    /// `@advice("require_hitl:approvals=2,timeout=600")` surfaces the raw
    /// annotation value on the result. The PDP wire shape matches
    /// central — `advice: Vec<String>` — so the SDK re-parses verbatim.
    #[test]
    fn advice_round_trip_on_allow() {
        let engine = LocalEngine::new();
        let policy = r#"@advice("require_hitl:approvals=2,timeout=600")
            permit(principal, action, resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let result = engine.authorize("agent-a", "read", "doc");
        assert_eq!(result.decision, "allow");
        assert_eq!(result.advice.len(), 1, "advice must be populated");
        assert_eq!(result.advice[0], "require_hitl:approvals=2,timeout=600");
    }

    /// Test 2 — Advice on deny: a `forbid` policy annotated with bare
    /// `@advice("require_hitl")` surfaces the raw annotation value on the
    /// deny path. Cedar will only surface the `forbid` rule's annotation
    /// when the rule participates in the deny decision.
    #[test]
    fn advice_on_deny() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource);
            @advice("require_hitl")
            forbid(principal, action == Agentum::Action::"delete", resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let result = engine.authorize("agent-a", "delete", "doc");
        assert_eq!(result.decision, "deny");
        assert_eq!(result.advice.len(), 1, "deny path must surface advice");
        assert_eq!(result.advice[0], "require_hitl");
    }

    /// Test 3 — Multiple matching policies: every contributing policy's
    /// `@advice` annotation is surfaced verbatim. The PDP wire shape matches
    /// central — `collect_advice` returns one entry per
    /// contributing rule, in Cedar `Diagnostics::reason()` order. The SDK
    /// (and any other consumer) is responsible for dedup / first-match
    /// selection downstream. The PDP previously used `HitlAdvice::from_advice`
    /// which collapsed to first-match; that collapse no longer happens on
    /// the wire so PDP and central return byte-identical payloads.
    #[test]
    fn advice_all_matching_policies_surface() {
        let engine = LocalEngine::new();
        // Both rules permit; only the first is a literal `permit(principal,
        // action, resource)`, the second narrows to a specific action — both
        // match for `agent-a`/`read`/`doc`. Cedar's `Diagnostics::reason()`
        // returns both reasons.
        let policy = r#"@advice("require_hitl:approvals=1,timeout=300")
            permit(principal, action, resource);
            @advice("require_hitl:approvals=5,timeout=900")
            permit(principal, action == Agentum::Action::"read", resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let result = engine.authorize("agent-a", "read", "doc");
        assert_eq!(result.decision, "allow");
        assert_eq!(
            result.advice.len(),
            2,
            "every contributing policy's advice annotation must surface (L02a wire shape)"
        );
        // Cedar `Diagnostics::reason()` ordering is not guaranteed across
        // versions; assert set-equality rather than positional equality.
        let mut got = result.advice.clone();
        got.sort();
        let mut want = vec![
            "require_hitl:approvals=1,timeout=300".to_string(),
            "require_hitl:approvals=5,timeout=900".to_string(),
        ];
        want.sort();
        assert_eq!(got, want, "both advice strings must surface verbatim");
    }

    /// Test 4 — Malformed advice rejected at load: a typo in the advice
    /// directive causes `LocalEngine::load` to return an error; the
    /// previously-installed state is preserved ("fail-CLOSED at install,
    /// fail-SAFE for already-loaded" contract).
    #[test]
    fn malformed_advice_rejected_at_load_preserves_state() {
        let engine = LocalEngine::new();
        // Install a valid policy first.
        let good_policy = r#"@advice("require_hitl:approvals=2")
            permit(principal == Agentum::Agent::"agent-a", action, resource);"#;
        engine
            .load(good_policy, EnforcementBundle::default())
            .unwrap();

        // Now attempt to install a bad advice annotation.
        let bad_policy = r#"@advice("require_hitl:aprovals=2")
            permit(principal, action, resource);"#;
        let bad_load = engine.load(bad_policy, EnforcementBundle::default());
        assert!(bad_load.is_err(), "malformed advice must reject at load");
        let err_msg = format!("{}", bad_load.unwrap_err());
        assert!(
            err_msg.contains("invalid @advice"),
            "error must mention advice: {err_msg}"
        );

        // Previously-installed state still authorizes.
        let result = engine.authorize("agent-a", "read", "doc");
        assert_eq!(
            result.decision, "allow",
            "previously-installed policy must still serve"
        );
    }

    // ── DLP-1: bundle custom_regex reaches the live scanner ───────────
    /// END-TO-END regression guard for the "parsed but never compiled" bug: a
    /// pattern carried in `bundle.dlp.custom_regex[]` must, after `load()`,
    /// actually produce a finding from the SHARED detector the body filter uses.
    ///
    /// UNAMBIGUOUS BY CONSTRUCTION: the probe text contains no `@`, so the
    /// built-in EMAIL classifier can never fire on it — an `EMAIL` finding can
    /// therefore ONLY come from the operator pattern. (An earlier draft of this
    /// test used `generic_high_entropy`, which the builtins may also match on a
    /// 10-char token; that would have passed even with the fix reverted.)
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds a bundle field-by-field
    fn bundle_custom_regex_is_compiled_into_the_live_detector() {
        let _global = lock_dlp_global();
        const PROBE: &str = "ref ACME-1234 end";

        // Baseline: builtins only — the tag must be ABSENT.
        let engine0 = LocalEngine::new();
        engine0
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("empty bundle loads");
        let before = agentum_mitm_core::body_filter::dlp_scan_for_test(PROBE);
        assert!(
            !before.iter().any(|k| k == "email"),
            "builtins must NOT match the probe (test would be vacuous); got {before:?}"
        );

        // Operator pattern classified as an existing kind.
        let mut bundle = EnforcementBundle::default();
        bundle.dlp = Some(crate::state::DlpBundleConfig {
            per_kind: std::collections::BTreeMap::new(),
            min_severity: None,
            custom_regex: vec![crate::state::DlpCustomRegex {
                name: "acme_ticket".to_string(),
                pattern: r"ACME-[0-9]{4}".to_string(),
                kind: "email".to_string(),
            }],
        });
        let engine1 = LocalEngine::new();
        engine1
            .load("permit(principal, action, resource);", bundle)
            .expect("bundle with custom pattern loads");
        let after = agentum_mitm_core::body_filter::dlp_scan_for_test(PROBE);
        assert!(
            after.iter().any(|k| k == "email"),
            "bundle-supplied custom pattern must be LIVE in the shared detector; got {after:?}"
        );

        // Removing the pattern must deactivate it (reinstall = builtins only).
        // Deletion is modelled as the SAME engine receiving a bundle without the
        // pattern — the production path (one engine per process, bundles change
        // under it). A different engine that never installed anything must NOT
        // touch the process detector (`dlp_patterns_installed`), so this step
        // deliberately reuses `engine1`.
        engine1
            .load(
                "permit(principal, action, resource);",
                EnforcementBundle::default(),
            )
            .expect("empty bundle loads");
        let removed = agentum_mitm_core::body_filter::dlp_scan_for_test(PROBE);
        assert!(
            !removed.iter().any(|k| k == "email"),
            "removing the pattern must deactivate it; got {removed:?}"
        );
    }

    // ── HITL-1: `hitl_pending` derived flag ───────────────────────────────
    //
    // The flag is `true` IFF the decision is `deny` AND the collected advice
    // carries a `require_hitl` directive (parsed via the canonical
    // `agentum_authz_core::HitlAdvice::from_advice`). It is `false` on allow, on a
    // grant short-circuit, and on a bare deny with no `require_hitl` advice.

    /// HITL-1 (a) — deny via a `forbid` annotated with `@advice("require_hitl")`
    /// sets `hitl_pending == true` while keeping `decision == "deny"` and the
    /// raw `advice` string intact (no third decision value).
    #[test]
    fn hitl_pending_true_on_deny_with_require_hitl_advice() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource);
            @advice("require_hitl")
            forbid(principal, action == Agentum::Action::"delete", resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let result = engine.authorize("agent-a", "delete", "doc");
        assert_eq!(result.decision, "deny", "must stay a `deny` decision");
        assert!(
            result.hitl_pending,
            "deny + require_hitl advice must set hitl_pending"
        );
        assert_eq!(
            result.advice,
            vec!["require_hitl".to_string()],
            "advice stays the canonical signal"
        );
    }

    /// HITL-1 (b) — a deny with NO `require_hitl` advice leaves
    /// `hitl_pending == false`. A bare `forbid` (no annotation) denies without
    /// the pending flag.
    #[test]
    fn hitl_pending_false_on_deny_without_advice() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource);
            forbid(principal, action == Agentum::Action::"delete", resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let result = engine.authorize("agent-a", "delete", "doc");
        assert_eq!(result.decision, "deny");
        assert!(
            result.advice.is_empty(),
            "no annotated policy contributed advice"
        );
        assert!(
            !result.hitl_pending,
            "deny without require_hitl advice must not set hitl_pending"
        );
    }

    /// HITL-1 (c) — a recorded grant for the same `(agent, tool, args_hash)`
    /// short-circuits to `allow` BEFORE Cedar, so even when the underlying
    /// policy would deny-with-`require_hitl`, the granted call yields
    /// `decision == "allow"` and `hitl_pending == false`.
    #[test]
    fn hitl_pending_false_on_recorded_grant() {
        let engine = LocalEngine::new();
        // Policy that would deny the tool call with a require_hitl advice
        // absent a grant.
        let policy = r#"@advice("require_hitl")
            forbid(principal, action == Agentum::Action::"tool:bash", resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let args = serde_json::json!({"cmd": "ls"});
        let ctx = serde_json::json!({"arguments": args});

        // Baseline (no grant): deny + pending.
        let baseline = engine.authorize_with_context("agent-c", "tool:bash", "bash", &ctx);
        assert_eq!(baseline.decision, "deny", "baseline must deny");
        assert!(
            baseline.hitl_pending,
            "baseline deny carries require_hitl ⇒ pending"
        );

        // Record a matching grant keyed on the arguments only.
        let key = HitlGrantKey {
            agent_id: "agent-c".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));

        // Same tuple now allows via the W02 short-circuit (before Cedar),
        // so the pending flag is cleared.
        let after = engine.authorize_with_context("agent-c", "tool:bash", "bash", &ctx);
        assert_eq!(after.decision, "allow", "grant must short-circuit to allow");
        assert!(!after.hitl_pending, "granted call is never HITL-pending");
    }

    /// HITL-1 (d) — serde round-trip: a payload that omits `hitl_pending`
    /// deserializes to `false` (the `#[serde(default)]` contract), so old
    /// producers and stored payloads remain compatible.
    #[test]
    fn hitl_pending_absent_field_deserializes_false() {
        // A minimal JSON body for `AuthzResult` omitting `hitl_pending`
        // entirely. `decision`/`policy_hash`/`evaluated_locally` are required;
        // the `#[serde(default)]` fields (advice, deny_code, note,
        // hitl_pending) may be absent.
        let json = r#"{
            "decision": "deny",
            "rule_id": null,
            "reason": null,
            "policy_hash": "abc",
            "evaluated_locally": true
        }"#;
        let parsed: AuthzResult = serde_json::from_str(json).expect("deserialize");
        assert!(
            !parsed.hitl_pending,
            "absent hitl_pending must default to false"
        );
    }

    /// Test 5 — Capability-gated permit:
    /// `principal.capabilities.contains("web_search")` matches when the
    /// bundle's `capabilities` carries that flag as `true`, and denies
    /// otherwise. Validates that the principal entity is actually being
    /// projected from the bundle into the Cedar evaluation. Per ADR-0015 /
    /// S3-15 the capabilities attribute is a Cedar `Set<String>` of
    /// true-valued capability names.
    #[test]
    fn capability_gated_permit_uses_bundle() {
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("web_search") };"#;

        // With capability set true → allow
        let engine_a = LocalEngine::new();
        let bundle_a = bundle_with_capabilities("agent-a", serde_json::json!({"web_search": true}));
        engine_a.load(policy, bundle_a).unwrap();
        let result_a = engine_a.authorize("agent-a", "read", "doc");
        assert_eq!(
            result_a.decision, "allow",
            "capability=true must permit: {result_a:?}"
        );

        // With capability absent → deny (Cedar treats missing attribute
        // access as an evaluation error → policy doesn't match).
        let engine_b = LocalEngine::new();
        let bundle_b = bundle_with_capabilities("agent-a", serde_json::json!({}));
        engine_b.load(policy, bundle_b).unwrap();
        let result_b = engine_b.authorize("agent-a", "read", "doc");
        assert_eq!(
            result_b.decision, "deny",
            "capability absent must deny: {result_b:?}"
        );
    }

    /// Test 6 — Caller cannot override bundle entity attributes. Even when the
    /// caller passes `{"principal": {"capabilities": {"web_search": true}}}`,
    /// the policy's `principal.capabilities.contains("web_search")` reads the
    /// *entity attribute* (sourced from the bundle), not the context. With
    /// the bundle saying `web_search: false`, the projected set is empty and
    /// the request denies.
    #[test]
    fn caller_cannot_override_bundle_entity_attributes() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("web_search") };"#;
        let bundle = bundle_with_capabilities("agent-a", serde_json::json!({"web_search": false}));
        engine.load(policy, bundle).unwrap();

        // Attempt to over-attest via context — must NOT bypass the bundle.
        let malicious_ctx = serde_json::json!({
            "principal": {
                "capabilities": { "web_search": true }
            },
        });
        let result = engine.authorize_with_context("agent-a", "read", "doc", &malicious_ctx);
        assert_eq!(
            result.decision, "deny",
            "caller-supplied principal.capabilities must not bypass the bundle"
        );
    }

    /// Test 7 — MCP server resource projection: `resource.mcp_server.name ==
    /// "github"` matches when the bundle's `mcp_server_for(resource)` returns
    /// `Some(McpServerManifest { name: "github", ... })`, and denies when no
    /// mapping exists (Cedar treats attribute access on a missing attribute
    /// as an evaluation error → policy doesn't match).
    #[test]
    fn mcp_server_resource_projection() {
        use agentum_policy_bundle::McpServerManifest;
        use std::collections::HashMap;

        let policy = r#"permit(principal, action, resource)
            when { resource.mcp_server.name == "github" };"#;

        // With tool→server mapping configured for the action UID
        // `read_issue` (matching the resource string passed to authorize).
        let mut mcp_servers = HashMap::new();
        mcp_servers.insert(
            "github".to_string(),
            McpServerManifest {
                name: "github".to_string(),
                url: "https://example.com/github".to_string(),
                server_id: None,
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        let mut tool_to_server = HashMap::new();
        tool_to_server.insert("read_issue".to_string(), "github".to_string());
        let bundle_a = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            mcp_servers,
            tool_to_server,
            ..EnforcementBundle::default()
        };
        let engine_a = LocalEngine::new();
        engine_a.load(policy, bundle_a).unwrap();
        let result_a = engine_a.authorize("agent-a", "mcp.tool.call", "read_issue");
        assert_eq!(
            result_a.decision, "allow",
            "mcp_server projection must permit when mapping exists: {result_a:?}"
        );

        // With no mapping → deny (resource entity has no `mcp_server` attr).
        let bundle_b = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            // Intentionally leave tool_to_server empty.
            ..EnforcementBundle::default()
        };
        let engine_b = LocalEngine::new();
        engine_b.load(policy, bundle_b).unwrap();
        let result_b = engine_b.authorize("agent-a", "mcp.tool.call", "read_issue");
        assert_eq!(
            result_b.decision, "deny",
            "missing mcp_server attribute must deny: {result_b:?}"
        );
    }

    /// Regression for Finding 1 — `authorize_with_context` must not
    /// pollute the cache with a decision tagged at `current_gen` if a
    /// concurrent reload bumped the generation while we were evaluating.
    /// The `gen_after` re-check before `cache.insert` skips the insert
    /// when the generation moved. Mirrors `policy.rs::check_cached`.
    ///
    /// We drive the race deterministically via a `#[cfg(test)]` one-shot
    /// hook (`arm_race_bump()`) that bumps the generation between Cedar
    /// evaluation and the `gen_after` read inside a single
    /// `authorize_with_context` call.
    #[test]
    fn cache_insert_skipped_when_generation_changes_mid_evaluation() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).unwrap();

        // Sanity: clean cache.
        assert_eq!(engine.cache_len(), 0, "cache must start empty");

        // Arm the one-shot race injection. The next authorize call will
        // fetch_add(1) on `generation` between eval and the gen_after
        // re-check.
        engine.arm_race_bump();
        let result = engine.authorize_with_context("x", "y", "z", &serde_json::Value::Null);
        // The decision itself is still served — only the cache insert is
        // suppressed.
        assert_eq!(result.decision, "allow");

        // The race injection must have skipped the cache insert.
        assert_eq!(
            engine.cache_len(),
            0,
            "cache_insert must be skipped when generation changes mid-evaluation"
        );

        // Subsequent call (no race) must succeed in caching, proving the
        // skip was scoped to the armed run only.
        let _ = engine.authorize_with_context("x", "y", "z", &serde_json::Value::Null);
        assert_eq!(
            engine.cache_len(),
            1,
            "cache must populate when no race is injected"
        );
    }

    /// Regression — bundle-only changes must not silently no-op.
    ///
    /// `LocalEngine::load` previously short-circuited on policy-text hash
    /// equality alone. Once the bundle starts populating `tool_to_server` /
    /// `capabilities`, re-loading with identical Cedar text but a different
    /// bundle would have returned `Ok(false)` and the new entity attributes
    /// would have been silently discarded. The fix combines the policy hash
    /// and `bundle.content_hash()` so a bundle-only change still triggers
    /// a swap and a generation bump.
    #[test]
    fn load_bundle_only_change_triggers_swap() {
        use agentum_policy_bundle::McpServerManifest;
        use std::collections::HashMap;

        let engine = LocalEngine::new();

        let policy = r#"permit(principal, action, resource)
            when { resource.mcp_server.name == "github" };"#;

        // Initial load — no MCP mapping. Cedar evaluation has no
        // `resource.mcp_server` attribute, policy doesn't match, decision
        // denies.
        let bundle_a = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            ..EnforcementBundle::default()
        };
        let first = engine.load(policy, bundle_a).unwrap();
        assert!(first, "first load installs the policy");
        let gen_after_first = engine.generation();
        let result_a = engine.authorize("agent-a", "mcp.tool.call", "read_issue");
        assert_eq!(
            result_a.decision, "deny",
            "no mapping → PE-4 fail-closed fence (unmapped non-canonical mcp.tool.call resource) → deny"
        );
        // PE-4: the unmapped `read_issue` under `mcp.tool.call` now denies at the
        // fail-closed fence (fence-on default) BEFORE Cedar — like the other
        // grant-fence denies, this is intentionally NOT cached (a grant/mapping
        // change must re-evaluate). Pre-PE-4 this denied via Cedar and cached (==1).
        // The behaviour this test guards — a bundle-only change (adding the
        // `read_issue → github` mapping below) triggers a swap so the next call
        // ALLOWS via the `resource.mcp_server` projection — is preserved.
        assert_eq!(engine.cache_len(), 0);

        // Bundle-only change — same Cedar text, but `tool_to_server` now
        // maps `read_issue` → `github`. Without the combined-hash fix, the
        // engine would short-circuit and the next authorize would hit the
        // (stale) cached deny.
        let mut mcp_servers = HashMap::new();
        mcp_servers.insert(
            "github".to_string(),
            McpServerManifest {
                name: "github".to_string(),
                url: "https://example.com/github".to_string(),
                server_id: None,
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        let mut tool_to_server = HashMap::new();
        tool_to_server.insert("read_issue".to_string(), "github".to_string());
        let bundle_b = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            mcp_servers,
            tool_to_server,
            ..EnforcementBundle::default()
        };
        let second = engine.load(policy, bundle_b).unwrap();
        assert!(
            second,
            "bundle-only change must trigger swap (load returns true)"
        );
        let gen_after_second = engine.generation();
        assert!(
            gen_after_second > gen_after_first,
            "bundle-only change must bump the generation: \
             before={gen_after_first}, after={gen_after_second}"
        );

        // Same authorize should now allow — the new bundle's mapping is in
        // effect, and the prior cache entry's stale generation forces a
        // re-evaluation.
        let result_b = engine.authorize("agent-a", "mcp.tool.call", "read_issue");
        assert_eq!(
            result_b.decision, "allow",
            "fresh bundle must apply: {result_b:?}"
        );

        // And a third load with byte-identical bundle returns Ok(false).
        let mut mcp_servers_dup = HashMap::new();
        mcp_servers_dup.insert(
            "github".to_string(),
            McpServerManifest {
                name: "github".to_string(),
                url: "https://example.com/github".to_string(),
                server_id: None,
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        let mut tool_to_server_dup = HashMap::new();
        tool_to_server_dup.insert("read_issue".to_string(), "github".to_string());
        let bundle_c = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            mcp_servers: mcp_servers_dup,
            tool_to_server: tool_to_server_dup,
            ..EnforcementBundle::default()
        };
        let third = engine.load(policy, bundle_c).unwrap();
        assert!(
            !third,
            "identical bundle must short-circuit (load returns false)"
        );
        assert_eq!(
            engine.generation(),
            gen_after_second,
            "identical bundle must NOT bump the generation"
        );
    }

    /// `EnforcementBundle::content_hash` must be deterministic across
    /// HashMap insertion orders. Two bundles with identical contents
    /// constructed via different insertion sequences must produce the same
    /// hash, otherwise the `LocalEngine::load` short-circuit becomes
    /// non-deterministic.
    #[test]
    fn bundle_content_hash_is_insertion_order_independent() {
        use std::collections::HashMap;

        let mut a_caps = HashMap::new();
        a_caps.insert("alpha".to_string(), serde_json::json!(true));
        a_caps.insert("beta".to_string(), serde_json::json!({ "n": 1, "m": 2 }));

        let mut b_caps = HashMap::new();
        b_caps.insert("beta".to_string(), serde_json::json!({ "m": 2, "n": 1 }));
        b_caps.insert("alpha".to_string(), serde_json::json!(true));

        let bundle_a = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            capabilities: a_caps,
            ..EnforcementBundle::default()
        };
        let bundle_b = EnforcementBundle {
            // Different agent_id — must NOT affect content_hash.
            agent_id: "agent-b".to_string(),
            capabilities: b_caps,
            ..EnforcementBundle::default()
        };
        assert_eq!(
            bundle_a.content_hash(),
            bundle_b.content_hash(),
            "content_hash must be insertion-order and agent_id independent"
        );
    }

    /// Regression — bundle-only churn (capability flip) must
    /// reach enforcement even when the Cedar text is byte-identical between
    /// loads.
    ///
    /// The syncer used to dedup on `policy_hash` (SHA-256 of Cedar text only)
    /// before calling `engine.load`; that silently dropped capability /
    /// declared_tools / mcp_server changes whenever the policy text didn't
    /// move. The fix relocated dedup to the engine's
    /// `combined_hash = "{policy_hash}:{bundle_hash}"` guard. This test
    /// proves the engine path itself is correct: same policy text + flipped
    /// capability → fresh decision, observable from `authorize`.
    ///
    /// If `LocalEngine::load` ever started keying its short-circuit on
    /// `policy_hash` alone, the second `load` would return `Ok(false)`, the
    /// stale cache entry would survive, and the second `authorize` would
    /// still deny — re-introducing the bug at the engine layer.
    #[test]
    fn same_policy_text_different_bundle_reloads_and_observable() {
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("web_search") };"#;

        let engine = LocalEngine::new();

        // First load: capabilities.web_search = false → deny.
        let bundle_no =
            bundle_with_capabilities("agent-a", serde_json::json!({ "web_search": false }));
        let first = engine
            .load(policy, bundle_no)
            .expect("first load must succeed");
        assert!(first, "first load installs the policy and returns true");
        let result_no = engine.authorize("agent-a", "read", "doc");
        assert_eq!(
            result_no.decision, "deny",
            "web_search=false must deny: {result_no:?}"
        );
        let gen_after_first = engine.generation();

        // Second load: SAME Cedar text, capabilities.web_search = true. The
        // engine's combined_hash differs because bundle_hash differs even
        // though policy_hash is unchanged — so `load` must return Ok(true)
        // and bump the generation.
        let bundle_yes =
            bundle_with_capabilities("agent-a", serde_json::json!({ "web_search": true }));
        let second = engine
            .load(policy, bundle_yes)
            .expect("second load must succeed");
        assert!(
            second,
            "bundle-only capability flip must reload (load returns true), \
             not Ok(false) — that would re-introduce the L03 review bug"
        );
        assert!(
            engine.generation() > gen_after_first,
            "bundle-only change must bump the generation"
        );

        // Same authorize must now allow — proving the bundle-only change is
        // observable at the enforcement surface, not just at `load`'s return
        // value.
        let result_yes = engine.authorize("agent-a", "read", "doc");
        assert_eq!(
            result_yes.decision, "allow",
            "web_search=true must allow after the bundle-only reload: {result_yes:?}"
        );
    }

    /// Regression — the credential reference on `McpServerManifest` must NOT
    /// land in Cedar entity attrs. Earlier code did
    /// `serde_json::to_value(server)` and the full manifest (including
    /// `credential.reference`, e.g. an ARN) flowed into
    /// `resource.mcp_server.*` where any policy author could accidentally
    /// key on it. The view was lifted to
    /// `agentum_authz_core::OwnedMcpServerView`; the field set is identical and
    /// `credential` is still dropped at the projection boundary.
    #[test]
    fn mcp_server_entity_view_omits_credential() {
        use agentum_policy_bundle::{McpCredentialManifest, McpServerManifest};
        use std::collections::HashMap;

        let mut mcp_servers = HashMap::new();
        mcp_servers.insert(
            "github".to_string(),
            McpServerManifest {
                name: "github".to_string(),
                url: "https://example.com/github".to_string(),
                server_id: None,
                description: Some("GitHub MCP".to_string()),
                auth_type: Some("bearer".to_string()),
                auth_header_name: None,
                status: None,
                credential: Some(McpCredentialManifest {
                    source: "aws_sm".to_string(),
                    reference: "arn:aws:secretsmanager:us-east-1:123:secret:gh-token-AbCdEf"
                        .to_string(),
                    cache_ttl_seconds: Some(300),
                }),
            },
        );
        let mut tool_to_server = HashMap::new();
        tool_to_server.insert("read_issue".to_string(), "github".to_string());
        let bundle = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            mcp_servers,
            tool_to_server,
            ..EnforcementBundle::default()
        };

        let server = bundle
            .mcp_server_for("read_issue")
            .expect("server lookup must succeed");
        // Mirror the production projection in `build_entities_from_bundle`:
        // map the manifest into `OwnedMcpServerView`, which structurally
        // omits the `credential` field.
        let view = agentum_authz_core::OwnedMcpServerView {
            name: server.name.clone(),
            url: server.url.clone(),
            description: server.description.clone(),
            auth_type: server.auth_type.clone(),
            auth_header_name: server.auth_header_name.clone(),
            status: server.status.clone(),
        };
        let value = serde_json::to_value(&view).expect("entity view serializes");

        // Sanity: stable, policy-relevant fields are present.
        assert_eq!(value.get("name").and_then(|v| v.as_str()), Some("github"));
        assert_eq!(
            value.get("url").and_then(|v| v.as_str()),
            Some("https://example.com/github")
        );
        // The credential reference (and the credential record entirely) must
        // not appear in the entity-attr surface.
        assert!(
            value.get("credential").is_none(),
            "credential must not surface in entity attrs: {value}"
        );
        let serialized = value.to_string();
        assert!(
            !serialized.contains("credential"),
            "no `credential` substring anywhere in entity JSON: {serialized}"
        );
        assert!(
            !serialized.contains("arn:aws:secretsmanager"),
            "credential reference must not leak into entity JSON: {serialized}"
        );
    }

    /// Test 8 — Cache parity for advice: two identical calls return identical
    /// `advice`. Confirms the cache key is correct and advice is cached
    /// alongside `(allow, rule_id)`.
    #[test]
    fn cache_parity_advice_round_trips_on_hit() {
        let engine = LocalEngine::new();
        let policy = r#"@advice("require_hitl:approvals=3,timeout=120")
            permit(principal, action, resource);"#;
        engine.load(policy, EnforcementBundle::default()).unwrap();

        let first = engine.authorize("agent-a", "read", "doc");
        let second = engine.authorize("agent-a", "read", "doc");
        assert_eq!(first.advice, second.advice, "advice must be cache-stable");
        assert_eq!(first.advice.len(), 1);
        assert_eq!(first.advice[0], "require_hitl:approvals=3,timeout=120");
        // Cache stayed at one entry.
        assert_eq!(engine.cache_len(), 1);
    }

    // ─── Early-deny on non-active agent_status ──────────────────────────

    /// A bundle whose `agent_status` is `"suspended"` must short-circuit to
    /// `decision: "deny"` with `deny_code: "deny_agent_inactive"` BEFORE the
    /// Cedar engine is consulted — proven here by loading a `PERMIT_ALL`
    /// policy that would otherwise allow every request.
    #[test]
    fn suspended_bundle_short_circuits_before_cedar() {
        let engine = LocalEngine::new();
        let bundle = EnforcementBundle {
            agent_status: "suspended".to_string(),
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "read", "doc");
        assert_eq!(
            res.decision, "deny",
            "suspended agent_status must deny even with permit-all policy"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_agent_inactive"),
            "deny_code must be the B6 wire string"
        );
        assert!(
            res.reason.as_deref().unwrap_or("").contains("suspended"),
            "reason should surface the status — got {:?}",
            res.reason
        );
        // No Cedar evaluation happened → no `rule_id` and no advice.
        assert!(res.rule_id.is_none(), "early-deny must not name a rule");
        assert!(res.advice.is_empty(), "early-deny must not carry advice");
        assert!(res.evaluated_locally);
    }

    /// Quarantined, killed, and any future unknown lifecycle string also
    /// short-circuits. Fail-CLOSED is the rule: only the exact literal
    /// `"active"` passes through.
    #[test]
    fn non_active_status_strings_all_short_circuit() {
        for status in &["quarantined", "decommissioned", "inactive", "frozen-by-ops"] {
            let engine = LocalEngine::new();
            let bundle = EnforcementBundle {
                agent_status: (*status).to_string(),
                ..EnforcementBundle::default()
            };
            engine
                .load(PERMIT_ALL, bundle)
                .expect("policy + bundle load");

            let res = engine.authorize("agent-a", "read", "doc");
            assert_eq!(
                res.decision, "deny",
                "agent_status={status} must deny even with permit-all"
            );
            assert_eq!(res.deny_code.as_deref(), Some("deny_agent_inactive"));
        }
    }

    /// Sanity check: the default bundle (`agent_status = "active"`) must NOT
    /// trip the early-deny. Without this assertion a regression that flips
    /// the default to anything else would silently break every existing
    /// test that uses `EnforcementBundle::default()`.
    #[test]
    fn active_status_does_not_trigger_early_deny() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "read", "doc");
        assert_eq!(res.decision, "allow");
        assert!(res.deny_code.is_none(), "allow must never carry deny_code");
    }

    // ─── declared_tools early-deny ────────────────────────────────────

    /// A bundle whose `declared_tools` does not include the requested tool
    /// must short-circuit to `decision: "deny"` with
    /// `deny_code: "deny_declared_tools_mismatch"` BEFORE Cedar is consulted —
    /// proven by loading a `PERMIT_ALL` policy that would otherwise allow.
    #[test]
    fn declared_tools_mismatch_short_circuits_before_cedar() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut declared = HashSet::new();
        declared.insert("read_file".to_string());
        let bundle = EnforcementBundle {
            declared_tools: declared,
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:write_file", "*");
        assert_eq!(
            res.decision, "deny",
            "tool not in declared_tools must deny even with permit-all policy"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch"),
            "deny_code must be the B7 wire string"
        );
        assert!(
            res.reason
                .as_deref()
                .unwrap_or("")
                .contains("declared_tools"),
            "reason should mention declared_tools — got {:?}",
            res.reason
        );
        // No Cedar evaluation happened → no `rule_id` and no advice.
        assert!(res.rule_id.is_none(), "early-deny must not name a rule");
        assert!(res.advice.is_empty(), "early-deny must not carry advice");
        assert!(res.evaluated_locally);
    }

    /// A tool that *is* in `declared_tools` must pass the fence and reach
    /// Cedar — `PERMIT_ALL` then allows.
    #[test]
    fn declared_tools_match_passes_to_cedar() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut declared = HashSet::new();
        declared.insert("read_file".to_string());
        let bundle = EnforcementBundle {
            declared_tools: declared,
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:read_file", "*");
        assert_eq!(res.decision, "allow");
        assert!(res.deny_code.is_none());
    }

    /// Empty `declared_tools` is the "unconstrained" sentinel (legacy
    /// agents). Every tool name must reach Cedar; `PERMIT_ALL` then
    /// allows.
    #[test]
    fn empty_declared_tools_unconstrained() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, EnforcementBundle::default())
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:anything", "*");
        assert_eq!(
            res.decision, "allow",
            "empty declared_tools = no fence; PERMIT_ALL applies"
        );
    }

    /// Non-tool actions (HTTP, resource access without the `tool:` prefix)
    /// bypass the declared_tools fence entirely — the action namespace is not "MCP tool
    /// call", so `declared_tools` is irrelevant.
    #[test]
    fn non_tool_actions_bypass_declared_tools_fence() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut declared = HashSet::new();
        // Empty out the relevant tool — proves the fence only fires for
        // `tool:*` actions, not arbitrary action strings.
        declared.insert("read_file".to_string());
        let bundle = EnforcementBundle {
            declared_tools: declared,
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "http.get", "api.example.com");
        assert_eq!(
            res.decision, "allow",
            "http.get is not a tool action; declared_tools must not gate it"
        );
    }

    // ─── F-7: MCP wire-forms bypass the declared_tools (Gate-1) fence ──────
    //
    // An MCP tool arrives as `{ident}____{tool}____mcp`. MCP tools are granted
    // (not declared), so Gate-1 must NOT `DeclaredToolsMismatch`-deny a granted
    // MCP wire-form before the MCP fences run. These tests load `PERMIT_ALL`
    // and an Enforce posture with a non-empty declared set that does NOT contain
    // the wire-form — under the pre-fix logic Gate-1 would deny.

    /// A GRANTED MCP wire-form that is NOT in `declared_tools` must NOT be denied
    /// with `DeclaredToolsMismatch` — it bypasses Gate-1 and is governed by the
    /// MCP server-access fence, which (the server being granted) passes it to
    /// permit-all Cedar.
    #[test]
    fn mcp_wire_form_granted_bypasses_declared_tools_fence() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut tool_to_server = HashMap::new();
        // The MCP fence keys `tool_to_server` by the full wire-form string.
        tool_to_server.insert(
            "github____read_issue____mcp".to_string(),
            "github".to_string(),
        );
        // A non-empty declared set that deliberately EXCLUDES the wire-form, so
        // a live Gate-1 check (pre-fix) would `DeclaredToolsMismatch`-deny it.
        let mut declared = HashSet::new();
        declared.insert("some_other_declared_tool".to_string());
        let bundle = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            declared_tools: declared,
            tool_to_server,
            // Server IS granted → MCP fence passes the wire-form to Cedar.
            mcp_server_access: vec!["github".to_string()],
            // Enforce makes the declared fence default-deny if it ran at all.
            governance_posture: Some(GovernancePosture::Enforce),
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:github____read_issue____mcp", "*");
        assert_ne!(
            res.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch"),
            "a granted MCP wire-form must NOT be denied by the declared_tools fence"
        );
        assert_eq!(
            res.decision, "allow",
            "granted MCP wire-form bypasses Gate-1 and reaches permit-all Cedar"
        );
        assert!(res.deny_code.is_none());
    }

    /// An UNGRANTED MCP wire-form bypasses Gate-1 but is then denied by the MCP
    /// server-access fence (`deny_mcp_server_not_granted`) — proving the grant
    /// allowlist is the authoritative check for `____mcp` tools, not the
    /// declared-tools fence.
    #[test]
    fn mcp_wire_form_ungranted_denied_by_mcp_fence_not_declared() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut tool_to_server = HashMap::new();
        tool_to_server.insert(
            "github____read_issue____mcp".to_string(),
            "github".to_string(),
        );
        let mut declared = HashSet::new();
        declared.insert("some_other_declared_tool".to_string());
        let bundle = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            declared_tools: declared,
            tool_to_server,
            // Active allowlist that does NOT include "github" → MCP fence denies.
            mcp_server_access: vec!["filesystem".to_string()],
            governance_posture: Some(GovernancePosture::Enforce),
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:github____read_issue____mcp", "*");
        assert_eq!(res.decision, "deny");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted"),
            "ungranted MCP wire-form must deny via the MCP fence, not the declared fence"
        );
    }

    // ─── GOVERNED-CAPABILITY-LIFECYCLE Phase A: posture-aware fence ────────
    //
    // The absolute requirement: posture=None (inherit) is IDENTICAL to the
    // pre-posture fence. These tests load `PERMIT_ALL` so any deny proves the
    // pre-Cedar fence fired (Cedar alone would allow).

    use agentum_core::models::agent::GovernancePosture;

    /// Build a `PERMIT_ALL`-loaded engine whose bundle carries the given
    /// declared tools + posture. Returns the loaded engine.
    fn engine_with_posture(declared: &[&str], posture: Option<GovernancePosture>) -> LocalEngine {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let bundle = EnforcementBundle {
            agent_id: "agent-a".to_string(),
            declared_tools: declared
                .iter()
                .map(|s| s.to_string())
                .collect::<HashSet<_>>(),
            governance_posture: posture,
            ..EnforcementBundle::default()
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        engine
    }

    #[test]
    fn posture_none_empty_declared_allows_through_legacy() {
        // Inherit + empty declared = unconstrained (no fence) — EXACT legacy.
        let engine = engine_with_posture(&[], None);
        let res = engine.authorize("agent-a", "tool:anything", "anything");
        assert_eq!(res.decision, "allow");
        assert!(res.note.is_none(), "no would-block note under inherit");
    }

    #[test]
    fn posture_none_nonempty_blocks_undeclared_legacy() {
        // Inherit + non-empty declared = fence blocks undeclared — EXACT legacy.
        let engine = engine_with_posture(&["read_file"], None);
        let res = engine.authorize("agent-a", "tool:write_file", "write_file");
        assert_eq!(res.decision, "deny");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch")
        );
        // A declared tool still passes (and Cedar permit-all allows).
        let ok = engine.authorize("agent-a", "tool:read_file", "read_file");
        assert_eq!(ok.decision, "allow");
    }

    #[test]
    fn posture_observe_undeclared_allows_with_would_block_note() {
        // Observe + non-empty declared + undeclared → ALLOW (never block) with
        // the would-block note for the audit pipeline (learning mode).
        let engine = engine_with_posture(&["read_file"], Some(GovernancePosture::Observe));
        let res = engine.authorize("agent-a", "tool:write_file", "write_file");
        assert_eq!(
            res.decision, "allow",
            "observe must NOT block undeclared tools"
        );
        assert_eq!(
            res.note.as_deref(),
            Some("would_block_declared_tools"),
            "observe must surface the would-deny signal"
        );
    }

    #[test]
    fn posture_observe_declared_allows_no_note() {
        let engine = engine_with_posture(&["read_file"], Some(GovernancePosture::Observe));
        let res = engine.authorize("agent-a", "tool:read_file", "read_file");
        assert_eq!(res.decision, "allow");
        assert!(
            res.note.is_none(),
            "a declared tool under observe carries no would-block note"
        );
    }

    #[test]
    fn posture_enforce_blocks_undeclared() {
        let engine = engine_with_posture(&["read_file"], Some(GovernancePosture::Enforce));
        let res = engine.authorize("agent-a", "tool:write_file", "write_file");
        assert_eq!(res.decision, "deny");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch")
        );
    }

    #[test]
    fn posture_enforce_empty_declared_denies_all_tools() {
        // The default-deny core: enforce + EMPTY declared = deny ALL tools
        // (NOT unconstrained), even though Cedar is PERMIT_ALL.
        let engine = engine_with_posture(&[], Some(GovernancePosture::Enforce));
        let res = engine.authorize("agent-a", "tool:anything", "anything");
        assert_eq!(
            res.decision, "deny",
            "enforce + empty declared = deny-all-tools"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_declared_tools_mismatch")
        );
    }

    #[test]
    fn posture_enforce_empty_declared_still_allows_non_tool_actions() {
        // Chat/LLM and other non-`tool:` actions still flow under enforce — the
        // deny-all applies only to tool calls, not the whole agent.
        let engine = engine_with_posture(&[], Some(GovernancePosture::Enforce));
        let res = engine.authorize("agent-a", "http.get", "api.example.com");
        assert_eq!(
            res.decision, "allow",
            "enforce deny-all is tool-scoped; non-tool actions still flow"
        );
    }

    // ─── PASS2-MCP-01: MCP server-access fence ─────────────────────────

    /// Build a bundle whose `read_issue` tool maps to the `github` MCP
    /// server, with `declared_tools` populated so the call passes the
    /// declared_tools fence and reaches the MCP fence. `granted` controls
    /// the `mcp_server_access` allowlist.
    fn bundle_with_mcp_access(granted: Vec<String>) -> EnforcementBundle {
        use agentum_policy_bundle::McpServerManifest;
        use std::collections::{HashMap, HashSet};

        let mut mcp_servers = HashMap::new();
        mcp_servers.insert(
            "github".to_string(),
            McpServerManifest {
                name: "github".to_string(),
                url: "https://example.com/github".to_string(),
                server_id: None,
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        let mut tool_to_server = HashMap::new();
        tool_to_server.insert("read_issue".to_string(), "github".to_string());

        let mut declared = HashSet::new();
        declared.insert("read_issue".to_string());

        EnforcementBundle {
            agent_id: "agent-a".to_string(),
            declared_tools: declared,
            mcp_servers,
            tool_to_server,
            mcp_server_access: granted,
            ..EnforcementBundle::default()
        }
    }

    /// An agent WITHOUT a grant for the tool's owning MCP server is denied
    /// at the PDP fence with `deny_code: "deny_mcp_server_not_granted"`
    /// BEFORE Cedar — proven by loading `PERMIT_ALL` which would otherwise
    /// allow. Mirrors the cloud gateway's `AccessCheck::AgentNotAuthorized`.
    #[test]
    fn mcp_server_not_granted_short_circuits_before_cedar() {
        let engine = LocalEngine::new();
        // Active allowlist that does NOT include "github".
        let bundle = bundle_with_mcp_access(vec!["filesystem".to_string()]);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "deny",
            "tool to an ungranted MCP server must deny even with permit-all policy"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted"),
            "deny_code must be the PASS2-MCP-01 wire string"
        );
        assert!(
            res.reason.as_deref().unwrap_or("").contains("github"),
            "reason should name the ungranted server — got {:?}",
            res.reason
        );
        // Pre-Cedar fence → no rule, no advice.
        assert!(res.rule_id.is_none(), "early-deny must not name a rule");
        assert!(res.advice.is_empty(), "early-deny must not carry advice");
        assert!(res.evaluated_locally);
    }

    /// An agent WITH a grant for the tool's owning MCP server passes the
    /// fence and reaches Cedar; `PERMIT_ALL` then allows.
    #[test]
    fn mcp_server_granted_passes_to_cedar() {
        let engine = LocalEngine::new();
        let bundle = bundle_with_mcp_access(vec!["github".to_string()]);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "allow",
            "granted MCP server must pass the fence and reach permit-all Cedar"
        );
        assert!(res.deny_code.is_none());
    }

    /// An empty `mcp_server_access` allowlist is the "unconstrained"
    /// sentinel (older central / no resolved grants): the fence is inactive
    /// and the MCP tool call reaches Cedar. Guards back-compat — a central
    /// that omits the field must not lock the agent out of every server.
    #[test]
    fn empty_mcp_server_access_unconstrained() {
        let engine = LocalEngine::new();
        // Empty allowlist; tool still maps to "github".
        let bundle = bundle_with_mcp_access(Vec::new());
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "allow",
            "empty mcp_server_access = no fence; PERMIT_ALL applies"
        );
        assert!(res.deny_code.is_none());
    }

    /// A tool that does NOT resolve to any MCP server (absent from
    /// `tool_to_server`) is out of the MCP fence's scope even when the
    /// allowlist is active — the declared_tools fence + Cedar still govern
    /// it. Proves the fence only gates MCP-mapped tools.
    #[test]
    fn non_mcp_tool_bypasses_mcp_fence() {
        use std::collections::HashSet;
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_mcp_access(vec!["github".to_string()]);
        // Declare a non-MCP tool that has no tool_to_server mapping.
        let mut declared = HashSet::new();
        declared.insert("local_echo".to_string());
        bundle.declared_tools = declared;
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "tool:local_echo", "*");
        assert_eq!(
            res.decision, "allow",
            "a tool with no MCP server mapping must bypass the MCP fence"
        );
        assert!(res.deny_code.is_none());
    }

    // ─── W4: posture unification across the MCP fences ─────────────────────
    //
    // The MCP fences (server-access, tool-access, canonical-grant) must follow
    // the SAME posture rule as the declared-tools fence:
    //   * None (inherit) → block on grant miss (EXACT legacy behavior).
    //   * Enforce        → block on grant miss.
    //   * Observe        → would-deny note, never block (learning mode).

    /// Server-access fence: Inherit (None) keeps legacy blocking — proven by an
    /// ungranted server denying. (Companion to the Observe/Enforce cases below;
    /// pins that a `None`-posture agent is byte-for-byte unchanged.)
    #[test]
    fn mcp_server_access_inherit_blocks_legacy() {
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_mcp_access(vec!["filesystem".to_string()]);
        bundle.governance_posture = None;
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "deny",
            "inherit must block an ungranted server"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
        assert!(res.note.is_none(), "inherit carries no would-block note");
    }

    /// Server-access fence: Enforce blocks an ungranted server (same as inherit,
    /// but driven by the explicit posture rather than the legacy default).
    #[test]
    fn mcp_server_access_enforce_blocks() {
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_mcp_access(vec!["filesystem".to_string()]);
        bundle.governance_posture = Some(GovernancePosture::Enforce);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "deny",
            "enforce must block an ungranted server"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
    }

    /// Server-access fence: Observe NEVER blocks — an ungranted server is
    /// allowed through with the `would_block_mcp_server_access` note so the
    /// audit pipeline can record the gap (learning mode).
    #[test]
    fn mcp_server_access_observe_would_deny_never_blocks() {
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_mcp_access(vec!["filesystem".to_string()]);
        bundle.governance_posture = Some(GovernancePosture::Observe);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            res.decision, "allow",
            "observe must NOT block an ungranted MCP server"
        );
        assert_eq!(
            res.note.as_deref(),
            Some("would_block_mcp_server_access"),
            "observe must surface the MCP server-access would-deny signal"
        );
        assert!(res.deny_code.is_none());
    }

    /// Canonical-grant fence: Observe converts an ungranted server/tool deny
    /// into a would-deny note (never blocks), while Enforce blocks and Inherit
    /// keeps legacy blocking (the fence-on default).
    #[test]
    fn mcp_canonical_grant_observe_would_deny_never_blocks() {
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_canonical_grant(true);
        bundle.governance_posture = Some(GovernancePosture::Observe);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            res.decision, "allow",
            "observe must NOT block an ungranted canonical MCP tool call"
        );
        assert_eq!(
            res.note.as_deref(),
            Some("would_block_mcp_canonical_grant"),
            "observe must surface the canonical-grant would-deny signal"
        );
    }

    #[test]
    fn mcp_canonical_grant_enforce_blocks() {
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_canonical_grant(true);
        bundle.governance_posture = Some(GovernancePosture::Enforce);
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(res.decision, "deny", "enforce must block an ungranted tool");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
    }

    #[test]
    fn mcp_canonical_grant_inherit_blocks_legacy() {
        // None posture + fence ON = EXACT legacy: ungranted denies.
        let engine = LocalEngine::new();
        let mut bundle = bundle_with_canonical_grant(true);
        bundle.governance_posture = None;
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");
        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(res.decision, "deny", "inherit must block (legacy)");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
        assert!(res.note.is_none());
    }

    #[test]
    fn mcp_fence_observe_only_helper() {
        assert!(!mcp_fence_observe_only(None));
        assert!(!mcp_fence_observe_only(Some(GovernancePosture::Enforce)));
        assert!(mcp_fence_observe_only(Some(GovernancePosture::Observe)));
    }

    /// B3 Slice 2 — a scope present in `effective_posture_by_scope` uses its
    /// override; a scope absent from the map (or an empty map) falls back to
    /// the bundle's global `governance_posture`.
    #[test]
    fn resolve_effective_posture_per_scope_and_fallback() {
        use serde_json::json;
        // Agent global posture = Observe; customer "acme" overridden to Enforce.
        let bundle = EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            governance_posture: Some(GovernancePosture::Observe),
            effective_posture_by_scope: [("acme".to_string(), GovernancePosture::Enforce)]
                .into_iter()
                .collect(),
            ..Default::default()
        };

        // In-map scope → the override wins.
        let ctx_acme = json!({ "account_id": "acme" });
        assert_eq!(
            resolve_effective_posture(&bundle, &ctx_acme),
            Some(GovernancePosture::Enforce)
        );

        // Out-of-map scope → falls back to the global posture.
        let ctx_globex = json!({ "account_id": "globex" });
        assert_eq!(
            resolve_effective_posture(&bundle, &ctx_globex),
            Some(GovernancePosture::Observe)
        );

        // Context with no scope value → falls back to the global posture.
        let ctx_none = json!({ "other": "x" });
        assert_eq!(
            resolve_effective_posture(&bundle, &ctx_none),
            Some(GovernancePosture::Observe)
        );
    }

    /// B3 Slice 2 — an empty override map yields exactly the pre-slice-2
    /// behavior: every scope resolves to the global `governance_posture`
    /// (including `None`/inherit).
    #[test]
    fn resolve_effective_posture_empty_map_is_global_posture() {
        use serde_json::json;
        let mut bundle = EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        assert!(bundle.effective_posture_by_scope.is_empty());

        // None global posture → None regardless of scope.
        let ctx = json!({ "account_id": "acme" });
        assert_eq!(resolve_effective_posture(&bundle, &ctx), None);

        // Some global posture → that posture for every scope.
        bundle.governance_posture = Some(GovernancePosture::Enforce);
        assert_eq!(
            resolve_effective_posture(&bundle, &ctx),
            Some(GovernancePosture::Enforce)
        );

        // No identity_model_primary_key at all → global posture (no scope key
        // to read from context).
        bundle.identity_model_primary_key = None;
        assert_eq!(
            resolve_effective_posture(&bundle, &ctx),
            Some(GovernancePosture::Enforce)
        );
    }

    /// Build a bundle for the canonical `mcp.tool.call` plane: canonical
    /// `mcp_granted_server_ids` + per-server `mcp_granted_tools`, with the
    /// fence flag explicit. Server id `sid-1` is granted only `read_text_file`;
    /// the fence flag is the caller's choice so the regression and no-regression
    /// cases share one fixture.
    fn bundle_with_canonical_grant(fence_on: bool) -> EnforcementBundle {
        use std::collections::HashMap;
        let mut mcp_granted_tools = HashMap::new();
        mcp_granted_tools.insert("sid-1".to_string(), vec!["read_text_file".to_string()]);
        EnforcementBundle {
            agent_id: "agent-a".to_string(),
            mcp_granted_server_ids: vec!["sid-1".to_string()],
            mcp_granted_tools,
            mcp_fence_enabled: fence_on,
            ..EnforcementBundle::default()
        }
    }

    /// THE BUG (SDK-plane bypass): the canonical `mcp.tool.call` action with an
    /// UNGRANTED server/tool and the fence ON must DENY at the PDP fence even
    /// under a permit-all Cedar policy — parity with the R22 plane. Before the
    /// fix the fence was nested under the `tool:` branch, so this returned
    /// `allow` (Cedar permit-all) on `/v1/authorize`.
    #[test]
    fn canonical_mcp_tool_call_ungranted_server_denies_with_fence_on() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(true))
            .expect("policy + bundle load");

        // Unregistered server id — not in mcp_granted_server_ids.
        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            res.decision, "deny",
            "ungranted MCP server on the canonical action must deny under permit-all"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
        assert!(
            res.rule_id.is_none(),
            "pre-Cedar fence must not name a rule"
        );

        // Granted server but UNGRANTED tool — tool-level fence still denies.
        let res_tool = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-1/write_file");
        assert_eq!(
            res_tool.decision, "deny",
            "ungranted tool on a granted server must deny under permit-all"
        );
        assert_eq!(
            res_tool.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
    }

    /// A GRANTED server + tool on the canonical action passes the fence and
    /// reaches Cedar; permit-all then allows. Proves the fence does not
    /// over-deny.
    #[test]
    fn canonical_mcp_tool_call_granted_tool_allows() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(true))
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-1/read_text_file");
        assert_eq!(
            res.decision, "allow",
            "granted server + tool must pass the fence and reach permit-all Cedar"
        );
        assert!(res.deny_code.is_none());
    }

    /// Fence OFF (`mcp_fence_enabled == false`, endpoint/legacy posture): the
    /// canonical action falls through to ordinary Cedar and is NOT denied by
    /// the grant fence — no new denials for bundles that never opted in. Uses an
    /// ungranted server/tool to prove the fence truly does not run.
    #[test]
    fn canonical_mcp_tool_call_fence_off_no_regression() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(false))
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            res.decision, "allow",
            "fence OFF must let the canonical action fall through to Cedar (no regression)"
        );
        assert!(res.deny_code.is_none());
    }

    /// GAP-1 (stale/cold-bundle fail-OPEN window closed): a bundle that OMITS
    /// `mcp_fence_enabled` — the uncertain state a stale or partially-synced
    /// central produces — must deserialise with the fence ON (fail-CLOSED), so
    /// an ungranted canonical `mcp.tool.call` DENIES under permit-all Cedar
    /// rather than falling through to allow. Before the fix the bare
    /// `#[serde(default)]` yielded `false`, making the fence a silent no-op for
    /// the duration of the stale window.
    #[test]
    fn omitted_mcp_fence_flag_defaults_closed_and_denies_ungranted() {
        // Simulate a bundle the syncer would build from a central that omits
        // `mcp_fence_enabled` (and ships no grants yet): deserialise the wire
        // JSON so the `#[serde(default = ...)]` path is the one under test.
        let bundle: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "agent-a",
            "policy": PERMIT_ALL,
            "policy_hash": "deadbeef",
        }))
        .expect("bundle deserialises");
        assert!(
            bundle.mcp_fence_enabled,
            "an omitted mcp_fence_enabled must default to ON (fail-CLOSED)"
        );

        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        // Ungranted server on the canonical action: fence ON + empty grant maps
        // ⇒ DENY (the closed fail-OPEN window).
        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            res.decision, "deny",
            "ungranted mcp.tool.call must fail CLOSED when the fence flag was omitted"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
        assert!(
            res.rule_id.is_none(),
            "pre-Cedar fence must not name a rule"
        );
    }

    /// No-regression companion to the GAP-1 test: a loaded bundle that
    /// EXPLICITLY ships `mcp_fence_enabled: false` is a deliberate fence-off
    /// config (endpoint / legacy posture) and must still ALLOW an ungranted
    /// canonical tool call (fall through to permit-all Cedar). The fail-CLOSED
    /// default applies ONLY to the uncertain omitted case, never to an explicit
    /// off.
    #[test]
    fn explicit_fence_off_still_allows_ungranted() {
        let bundle: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "agent-a",
            "policy": PERMIT_ALL,
            "policy_hash": "deadbeef",
            "mcp_fence_enabled": false,
        }))
        .expect("bundle deserialises");
        assert!(
            !bundle.mcp_fence_enabled,
            "an explicit false must be honoured verbatim"
        );

        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            res.decision, "allow",
            "explicit fence-off must let the canonical action fall through to Cedar"
        );
        assert!(res.deny_code.is_none());
    }

    /// The legacy `tool:<name>` path is UNCHANGED by the canonical fence: an
    /// ungranted MCP server still short-circuits via the `mcp_server_access`
    /// fence (the R22 path's existing behavior), and a granted server still
    /// reaches Cedar. Guards against regressing the legacy plane.
    #[test]
    fn legacy_tool_path_unchanged_by_canonical_fence() {
        // Ungranted → deny (existing PASS2-MCP-01 behavior).
        let engine_deny = LocalEngine::new();
        engine_deny
            .load(
                PERMIT_ALL,
                bundle_with_mcp_access(vec!["filesystem".to_string()]),
            )
            .expect("policy + bundle load");
        let denied = engine_deny.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            denied.decision, "deny",
            "legacy tool: fence must still deny"
        );
        assert_eq!(
            denied.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );

        // Granted → reaches permit-all Cedar and allows.
        let engine_allow = LocalEngine::new();
        engine_allow
            .load(
                PERMIT_ALL,
                bundle_with_mcp_access(vec!["github".to_string()]),
            )
            .expect("policy + bundle load");
        let allowed = engine_allow.authorize("agent-a", "tool:read_issue", "*");
        assert_eq!(
            allowed.decision, "allow",
            "legacy granted tool: must still allow"
        );
        assert!(allowed.deny_code.is_none());
    }

    /// PE-4 (bypass closed): the canonical `mcp.tool.call` action with a
    /// NON-canonical resource (wire-form / garbage that
    /// `parse_canonical_mcp_resource` returns `None` for) MUST fail-closed and
    /// DENY when the fence is ON — before the fix this skipped the grant fence
    /// entirely and fell through to a permissive `permit(mcp.tool.call)` Cedar
    /// policy, allowing an ungranted tool.
    #[test]
    fn noncanonical_mcp_resource_denies_with_fence_on_enforce() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(true))
            .expect("policy + bundle load");

        for resource in ["agentum-fs____read____mcp", "garbage"] {
            let res = engine.authorize("agent-a", "mcp.tool.call", resource);
            assert_eq!(
                res.decision, "deny",
                "non-canonical resource '{resource}' must fail-closed under the active fence"
            );
            assert_eq!(
                res.deny_code.as_deref(),
                Some("deny_mcp_server_not_granted"),
                "PE-4 deny must carry the MCP not-granted deny code"
            );
            assert!(
                res.rule_id.is_none(),
                "pre-Cedar fence must not name a rule"
            );
        }
    }

    /// PE-4 in OBSERVE: fence ON but observe posture → the non-canonical
    /// resource does NOT hard-deny; it falls through to permit-all Cedar
    /// (allow) with a `would_block_mcp_noncanonical_resource` learning note.
    #[test]
    fn noncanonical_mcp_resource_would_block_in_observe() {
        let engine = LocalEngine::new();
        let bundle = EnforcementBundle {
            governance_posture: Some(GovernancePosture::Observe),
            ..bundle_with_canonical_grant(true)
        };
        engine
            .load(PERMIT_ALL, bundle)
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "mcp.tool.call", "garbage");
        assert_eq!(
            res.decision, "allow",
            "observe posture must not hard-deny a non-canonical resource"
        );
        assert!(res.deny_code.is_none());
        assert_eq!(
            res.note.as_deref(),
            Some("would_block_mcp_noncanonical_resource"),
            "observe must surface the would-block learning note"
        );
    }

    /// PE-4 no-regression: fence OFF (`mcp_fence_enabled == false`) leaves the
    /// non-canonical `mcp.tool.call` resource untouched by the new branch — it
    /// falls through to Cedar unchanged (permit-all allows). Endpoint/legacy
    /// bundles that never opted into the fence gain no new denials.
    #[test]
    fn noncanonical_mcp_resource_fence_off_falls_through() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(false))
            .expect("policy + bundle load");

        let res = engine.authorize("agent-a", "mcp.tool.call", "garbage");
        assert_eq!(
            res.decision, "allow",
            "fence OFF must let a non-canonical resource fall through to Cedar"
        );
        assert!(res.deny_code.is_none());
        assert!(res.note.is_none());
    }

    /// PE-4 regression guard: the canonical-resource path still behaves as
    /// before under the fence — a granted tool passes to Cedar (allow) and an
    /// ungranted server denies. The new `else` must not perturb canonical calls.
    #[test]
    fn canonical_resource_still_works_alongside_pe4_branch() {
        let engine = LocalEngine::new();
        engine
            .load(PERMIT_ALL, bundle_with_canonical_grant(true))
            .expect("policy + bundle load");

        let granted = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-1/read_text_file");
        assert_eq!(
            granted.decision, "allow",
            "granted canonical resource must still reach permit-all Cedar"
        );
        assert!(granted.deny_code.is_none());

        let ungranted = engine.authorize("agent-a", "mcp.tool.call", "mcp/sid-ghost/write_file");
        assert_eq!(
            ungranted.decision, "deny",
            "ungranted canonical resource must still deny at the fence"
        );
        assert_eq!(
            ungranted.deny_code.as_deref(),
            Some("deny_mcp_server_not_granted")
        );
    }

    /// `parse_canonical_mcp_resource` accepts the canonical
    /// `mcp/{server_id}/{tool}` shape and rejects malformed resources (so a bad
    /// resource skips the fence and falls through to Cedar rather than denying).
    #[test]
    fn parse_canonical_mcp_resource_shapes() {
        assert_eq!(
            parse_canonical_mcp_resource("mcp/sid-1/read_text_file"),
            Some(("sid-1", "read_text_file"))
        );
        // tool with a slash is preserved verbatim (split once).
        assert_eq!(
            parse_canonical_mcp_resource("mcp/sid-1/group/tool"),
            Some(("sid-1", "group/tool"))
        );
        assert_eq!(parse_canonical_mcp_resource("mcp/sid-1/"), None);
        assert_eq!(parse_canonical_mcp_resource("mcp//tool"), None);
        assert_eq!(parse_canonical_mcp_resource("mcp/sid-1"), None);
        assert_eq!(parse_canonical_mcp_resource("read_issue"), None);
        assert_eq!(parse_canonical_mcp_resource("*"), None);
    }

    /// The MCP allowlist participates in `content_hash` so a grant/revoke
    /// (which changes `mcp_server_access`) bumps the engine generation and
    /// lands a fresh `LoadedState` — making the central
    /// `nudge_pdp_bundle_refetch` after a grant/revoke a real refresh, not a
    /// no-op. Two bundles differing ONLY in `mcp_server_access` must hash
    /// differently.
    #[test]
    fn mcp_server_access_changes_content_hash() {
        let granted = bundle_with_mcp_access(vec!["github".to_string()]);
        let revoked = bundle_with_mcp_access(Vec::new());
        assert_ne!(
            granted.content_hash(),
            revoked.content_hash(),
            "an allowlist change must change content_hash so the PDP reloads"
        );
    }

    /// `mcp_server_access` is additive + `#[serde(default)]`: a bundle
    /// carrying it round-trips, and one omitting it deserialises into an
    /// empty vec (fence inactive).
    #[test]
    fn mcp_server_access_serde_default() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "mcp_server_access": ["github", "filesystem"],
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(
            b.mcp_server_access,
            vec!["github".to_string(), "filesystem".to_string()]
        );

        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b2: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert!(b2.mcp_server_access.is_empty());
    }

    /// Structural-equality parity check between the central
    /// builder (`agentum_authz_core::entities::build_entities`) and the PDP's
    /// `build_entities_from_bundle` projection wrapper. If a future change
    /// adds a field on one side but not the other, this test fails before
    /// the planes drift back to the `Entities::empty()` bug.
    ///
    /// Uses `Entities::deep_eq` (Cedar 4.10 documented API) — compares the
    /// full hierarchy by UID + attribute deep-equality, independent of
    /// insertion order.
    #[test]
    fn l02c_builder_parity_authz_vs_pdp() {
        use agentum_policy_bundle::McpServerManifest;
        use std::collections::{HashMap, HashSet};
        use std::str::FromStr;

        // ── Fixed input — non-trivial values on every relevant field. ──
        let principal_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Agent").expect("static type"),
            EntityId::from_str("agent-parity").expect("static id"),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Resource").expect("static type"),
            EntityId::from_str("web_search").expect("static id"),
        );
        let action_resource = "web_search";
        // N8: a `tool:` child so the parity check also covers the action
        // hierarchy records both builders must emit identically.
        let action_uid_parity = build_uid(action_type(), "tool:web_search").expect("static id");

        let mut capabilities = HashMap::new();
        capabilities.insert("web_search".to_string(), serde_json::json!(true));
        capabilities.insert("code_exec".to_string(), serde_json::json!(false));

        let mut declared_tools = HashSet::new();
        declared_tools.insert("web_search".to_string());
        declared_tools.insert("github_search".to_string());

        let status_active = "active";

        let mut tool_to_server = HashMap::new();
        tool_to_server.insert("web_search".to_string(), "search".to_string());

        // ── PDP-side: build via `build_entities_from_bundle` over a bundle. ──
        let mut bundle_mcp_servers = HashMap::new();
        bundle_mcp_servers.insert(
            "search".to_string(),
            McpServerManifest {
                name: "search".to_string(),
                url: "https://example.com/search".to_string(),
                server_id: None,
                description: Some("Search MCP".to_string()),
                auth_type: Some("bearer".to_string()),
                auth_header_name: None,
                status: Some("active".to_string()),
                credential: None,
            },
        );
        let bundle = EnforcementBundle {
            agent_id: "agent-parity".to_string(),
            capabilities: capabilities.clone(),
            declared_tools: declared_tools.clone(),
            mcp_servers: bundle_mcp_servers,
            tool_to_server: tool_to_server.clone(),
            agent_status: status_active.to_string(),
            ..EnforcementBundle::default()
        };
        let pdp_entities = build_entities_from_bundle(
            &principal_uid,
            &resource_uid,
            &action_uid_parity,
            action_resource,
            &bundle,
            &serde_json::Value::Null,
        )
        .expect("PDP build_entities_from_bundle must succeed");

        // ── Authz-side: build via the lifted shared `build_entities`. ──
        let mut central_mcp_servers = HashMap::new();
        central_mcp_servers.insert(
            "search".to_string(),
            agentum_authz_core::OwnedMcpServerView {
                name: "search".to_string(),
                url: "https://example.com/search".to_string(),
                description: Some("Search MCP".to_string()),
                auth_type: Some("bearer".to_string()),
                auth_header_name: None,
                status: Some("active".to_string()),
            },
        );
        let central_entities = agentum_authz_core::build_entities(
            &principal_uid,
            &resource_uid,
            &action_uid_parity,
            action_resource,
            &capabilities,
            &declared_tools,
            status_active,
            &central_mcp_servers,
            &tool_to_server,
            None,
            None,
            &std::collections::BTreeMap::new(),
        )
        .expect("shared build_entities must succeed");

        assert!(
            pdp_entities.deep_eq(&central_entities),
            "PDP and central builders must produce structurally equal Entities — \
             L02c parity invariant"
        );

        // ── Status-suspended case: both planes propagate `status=suspended` ──
        let bundle_suspended = EnforcementBundle {
            agent_status: "suspended".to_string(),
            ..bundle.clone()
        };
        let pdp_suspended = build_entities_from_bundle(
            &principal_uid,
            &resource_uid,
            &action_uid_parity,
            action_resource,
            &bundle_suspended,
            &serde_json::Value::Null,
        )
        .expect("PDP suspended-case build must succeed");
        let central_suspended = agentum_authz_core::build_entities(
            &principal_uid,
            &resource_uid,
            &action_uid_parity,
            action_resource,
            &capabilities,
            &declared_tools,
            "suspended",
            &central_mcp_servers,
            &tool_to_server,
            None,
            None,
            &std::collections::BTreeMap::new(),
        )
        .expect("central suspended-case build must succeed");
        assert!(
            pdp_suspended.deep_eq(&central_suspended),
            "status=suspended parity must hold across both builders"
        );
        // And the suspended hierarchy must NOT equal the active one (sanity
        // check that `status` is genuinely a discriminating attribute, not
        // dropped on the floor).
        assert!(
            !pdp_suspended.deep_eq(&pdp_entities),
            "status=suspended entities must differ from status=active entities"
        );
    }

    // ─── N8: Cedar action hierarchy (tool:* ∈ tool, mcp.* ∈ mcp, llm:* ∈ prompt) ──

    /// Render the real endpoint default template for a fresh agent id. The
    /// template permits `action in [Action::"prompt", Action::"tool",
    /// Action::"mcp"]` — the umbrella ids — while every live evaluation path
    /// asks about a *child* id (`tool:<Name>`, `mcp.tool.call`,
    /// `llm:chat.completion`).
    fn rendered_endpoint_default(agent_id: &str) -> String {
        agentum_policy_bundle::templates::render_endpoint_default_policy(agent_id)
            .expect("endpoint default template renders for a valid UUID")
    }

    /// N8 (1): the untouched endpoint default policy must allow tool calls.
    /// Before the action hierarchy landed, `action in [Action::"tool"]` never
    /// matched `Action::"tool:Read"` and the fail-closed engine denied every
    /// tool on a fresh endpoint.
    #[test]
    fn n8_endpoint_default_template_allows_tool_children() {
        let agent_id = uuid::Uuid::new_v4().to_string();
        let engine = LocalEngine::new();
        load_text(&engine, &rendered_endpoint_default(&agent_id)).unwrap();
        for (action, resource) in [
            ("tool:Read", "*"),
            ("tool:Bash", "*"),
            // `mcp.tool.call` goes through the pre-Cedar MCP grant fence
            // (canonical `mcp/<sid>/<tool>` resource + explicit grant), which
            // is a separate control not under test here; use a non-fenced
            // mcp-prefixed id to exercise the umbrella membership.
            ("mcp.tools.list", "list_files"),
            ("llm:chat.completion", "deepseek"),
        ] {
            let r = engine.authorize(&agent_id, action, resource);
            assert_eq!(
                r.decision, "allow",
                "endpoint default must allow {action}; got {:?}",
                r.reason
            );
        }
    }

    /// N8 (2): an explicit `forbid` on one child still wins over the umbrella
    /// permit (Cedar forbid-overrides-permit). Bash denied, Read allowed.
    #[test]
    fn n8_forbid_tool_bash_wins_over_umbrella_permit() {
        let agent_id = uuid::Uuid::new_v4().to_string();
        let policy = format!(
            "{}\nforbid(principal, action == Agentum::Action::\"tool:Bash\", resource);",
            rendered_endpoint_default(&agent_id)
        );
        let engine = LocalEngine::new();
        load_text(&engine, &policy).unwrap();
        let bash = engine.authorize(&agent_id, "tool:Bash", "*");
        assert_eq!(bash.decision, "deny", "explicit forbid must deny tool:Bash");
        assert_eq!(bash.deny_code.as_deref(), Some("deny_cedar_policy"));
        let read = engine.authorize(&agent_id, "tool:Read", "*");
        assert_eq!(read.decision, "allow", "tool:Read stays allowed");
    }

    /// N8 (3): MCP-shaped action ids (`mcp.tool.call`, `mcp.tools.list`,
    /// `mcp.resource.read`, `mcp.<custom>`) are members of `Action::"mcp"`
    /// and NOT of `Action::"tool"`.
    #[test]
    fn n8_mcp_actions_are_children_of_mcp_umbrella_only() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"permit(principal, action in [Agentum::Action::"mcp"], resource);"#,
        )
        .unwrap();
        // `mcp.tool.call` is additionally gated by the MCP grant fence
        // (canonical resource + explicit grant) and is covered by the fence
        // tests; the umbrella membership is exercised on the other mcp ids.
        for action in ["mcp.tools.list", "mcp.resource.read", "mcp.custom.method"] {
            let r = engine.authorize("agent-m", action, "list_files");
            assert_eq!(r.decision, "allow", "{action} must be in Action::\"mcp\"");
        }
        // A tool child is not an mcp child.
        let r = engine.authorize("agent-m", "tool:Read", "*");
        assert_eq!(r.decision, "deny", "tool:Read is not in Action::\"mcp\"");

        // And the reverse: a tool-only umbrella does not admit mcp children.
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"permit(principal, action in [Agentum::Action::"tool"], resource);"#,
        )
        .unwrap();
        let r = engine.authorize("agent-m", "mcp.tool.call", "list_files");
        assert_eq!(
            r.decision, "deny",
            "mcp.tool.call is not in Action::\"tool\""
        );
    }

    /// N8 (4): unrelated action ids are not children of any umbrella — the
    /// hierarchy is prefix-driven, not a blanket allow.
    #[test]
    fn n8_unrelated_actions_are_not_umbrella_children() {
        let engine = LocalEngine::new();
        load_text(
            &engine,
            r#"permit(principal, action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"], resource);"#,
        )
        .unwrap();
        for action in [
            "http.get",
            "ws.connect",
            "read",
            "delete",
            "toolbox:Read",
            "mcpx.tool.call",
            "process_exec",
        ] {
            let r = engine.authorize("agent-u", action, "*");
            assert_eq!(
                r.decision, "deny",
                "{action} must NOT be a child of prompt/tool/mcp"
            );
        }
        // Prompt-class ids (`llm:` per the R22 proxy) are children of "prompt".
        let r = engine.authorize("agent-u", "llm:chat.completion", "deepseek");
        assert_eq!(r.decision, "allow");
    }

    // ─── R39: identity-model primary key → principal.customer_id ────────────

    /// The bundle round-trips `identity_model_primary_key` through serde, and
    /// `build_entities_from_bundle` projects the request context's value for
    /// that dimension into `principal.customer_id` — so a per-customer Cedar
    /// rule (`when { principal.customer_id == "acme" }`) Allows for the
    /// matching scope and Denies otherwise.
    #[test]
    fn r39_bundle_round_trips_primary_key_and_injects_customer_id() {
        use cedar_policy::{Authorizer, Context, PolicySet, Request};
        use std::str::FromStr;

        // serde round-trip of the additive field.
        let wire = serde_json::json!({
            "agent_id": "agent-r39",
            "policy": "",
            "policy_hash": "",
            "identity_model_primary_key": "merchant_id",
        });
        let bundle: EnforcementBundle =
            serde_json::from_value(wire).expect("bundle deserialises with the new field");
        assert_eq!(
            bundle.identity_model_primary_key.as_deref(),
            Some("merchant_id")
        );

        let principal_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Agent").expect("static type"),
            EntityId::from_str("agent-r39").expect("static id"),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Resource").expect("static type"),
            EntityId::from_str("*").expect("static id"),
        );

        let policy_src =
            r#"permit(principal, action, resource) when { principal.customer_id == "acme" };"#;
        let policy_set = PolicySet::from_str(policy_src).expect("policy parses");
        let authorizer = Authorizer::new();

        for (scope_value, want_allow) in [("acme", true), ("other", false)] {
            // The merged request context carries the primary-key dimension as
            // a top-level string (mirrors `merge_dimensions_into_context`).
            let context = serde_json::json!({ "merchant_id": scope_value });
            let entities = build_entities_from_bundle(
                &principal_uid,
                &resource_uid,
                &test_action_uid(),
                "*",
                &bundle,
                &context,
            )
            .expect("entities build");
            let req = Request::new(
                principal_uid.clone(),
                EntityUid::from_type_name_and_id(
                    EntityTypeName::from_str("Agentum::Action").expect("static type"),
                    EntityId::from_str("http.get").expect("static id"),
                ),
                resource_uid.clone(),
                Context::empty(),
                None,
            )
            .expect("request builds");
            let resp = authorizer.is_authorized(&req, &policy_set, &entities);
            let got_allow = resp.decision() == cedar_policy::Decision::Allow;
            assert_eq!(
                got_allow, want_allow,
                "merchant_id={scope_value} expected allow={want_allow}"
            );
        }

        // Absent dimension in context → no customer_id attribute → Deny.
        let entities = build_entities_from_bundle(
            &principal_uid,
            &resource_uid,
            &test_action_uid(),
            "*",
            &bundle,
            &serde_json::json!({}),
        )
        .expect("entities build");
        let req = Request::new(
            principal_uid.clone(),
            EntityUid::from_type_name_and_id(
                EntityTypeName::from_str("Agentum::Action").expect("static type"),
                EntityId::from_str("http.get").expect("static id"),
            ),
            resource_uid.clone(),
            Context::empty(),
            None,
        )
        .expect("request builds");
        let resp = authorizer.is_authorized(&req, &policy_set, &entities);
        assert_eq!(
            resp.decision(),
            cedar_policy::Decision::Deny,
            "absent primary-key dimension must Deny a per-customer rule"
        );
    }

    /// Seam #4: an identity dimension injected into the request context is
    /// projected onto BOTH `context.<dim>` (as before) AND `principal.<dim>`
    /// (new) on the PDP plane, so a policy authored in either form matches.
    /// A `free` user is denied and an `enterprise` user allowed.
    #[test]
    fn seam4_dimension_binds_to_both_principal_and_context() {
        use cedar_policy::{Authorizer, Context, PolicySet, Request};
        use std::str::FromStr;

        let bundle = EnforcementBundle::default();
        let principal_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Agent").expect("static type"),
            EntityId::from_str("agent-seam4").expect("static id"),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            EntityTypeName::from_str("Agentum::Resource").expect("static type"),
            EntityId::from_str("*").expect("static id"),
        );
        let authorizer = Authorizer::new();

        // Both authoring forms must produce the same allow/deny outcome.
        for policy_src in [
            r#"permit(principal, action, resource) when { principal.user_tier == "enterprise" };"#,
            r#"permit(principal, action, resource) when { context.user_tier == "enterprise" };"#,
        ] {
            let policy_set = PolicySet::from_str(policy_src).expect("policy parses");
            for (tier, want_allow) in [("free", false), ("enterprise", true)] {
                // Merged request context carries the dimension as a top-level
                // string (mirrors `merge_dimensions_into_context`).
                let context_json = serde_json::json!({ "user_tier": tier });
                let entities = build_entities_from_bundle(
                    &principal_uid,
                    &resource_uid,
                    &test_action_uid(),
                    "*",
                    &bundle,
                    &context_json,
                )
                .expect("entities build");
                // The Cedar Request context must also carry the dimension so
                // the `context.user_tier` form resolves (this is what
                // `authorize_with_context` feeds Cedar).
                let cedar_ctx =
                    Context::from_json_value(context_json.clone(), None).expect("context builds");
                let req = Request::new(
                    principal_uid.clone(),
                    EntityUid::from_type_name_and_id(
                        EntityTypeName::from_str("Agentum::Action").expect("static type"),
                        EntityId::from_str("http.get").expect("static id"),
                    ),
                    resource_uid.clone(),
                    cedar_ctx,
                    None,
                )
                .expect("request builds");
                let resp = authorizer.is_authorized(&req, &policy_set, &entities);
                let got_allow = resp.decision() == cedar_policy::Decision::Allow;
                assert_eq!(
                    got_allow, want_allow,
                    "policy={policy_src} user_tier={tier} expected allow={want_allow}"
                );
            }
        }
    }

    // ─── W01: SSE-driven suspend short-circuit ──────────────────────────

    /// `suspend_agent` followed by `authorize_with_context` must short-circuit
    /// to deny with `deny_code = "agent_suspended"` regardless of what the
    /// loaded policy says. The deny path is taken BEFORE Cedar evaluation
    /// (no rule_id, no advice — same shape as the agent_status early-deny).
    #[test]
    fn suspend_short_circuits_authorize_before_cedar() {
        let engine = LocalEngine::new();
        // Permit-all so any other path would allow — proves the suspend
        // gate fires before policy evaluation.
        load_text(&engine, PERMIT_ALL).expect("load permit-all");

        // Sanity: a baseline call allows.
        let baseline = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(baseline.decision, "allow", "permit-all must baseline allow");

        // Now suspend.
        engine.suspend_agent("agent-w01");
        assert!(
            engine.is_suspended("agent-w01"),
            "is_suspended must reflect the write"
        );

        let res = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(
            res.decision, "deny",
            "suspended agent must deny even under permit-all"
        );
        assert_eq!(
            res.deny_code.as_deref(),
            Some("agent_suspended"),
            "deny_code must be the W01 wire string"
        );
        assert!(
            res.rule_id.is_none(),
            "suspend short-circuit must not consult Cedar (no rule_id)"
        );
        assert!(
            res.advice.is_empty(),
            "suspend short-circuit must not surface advice"
        );
        assert!(
            res.reason.as_deref().unwrap_or("").contains("suspended"),
            "reason should mention the suspend — got {:?}",
            res.reason
        );
        assert!(res.evaluated_locally);
    }

    /// A different agent on the same engine remains unaffected. Verifies
    /// the blocklist is scoped per-principal, not engine-wide.
    #[test]
    fn suspend_is_scoped_per_agent() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).expect("load permit-all");
        engine.suspend_agent("agent-w01");

        let other = engine.authorize("agent-other", "read", "doc");
        assert_eq!(
            other.decision, "allow",
            "non-suspended agent must still allow"
        );
        assert!(other.deny_code.is_none());
    }

    /// Suspending an agent invalidates any cached allow. The first
    /// authorize warms the cache with allow; the suspend that follows
    /// must guarantee the next authorize denies (i.e. the stale cached
    /// allow does not survive). This is the W01 cache-invalidation
    /// contract.
    #[test]
    fn suspend_invalidates_cached_allow() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).expect("load permit-all");

        // Prime the cache with an allow decision.
        let first = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(first.decision, "allow");
        assert_eq!(
            engine.cache_len(),
            1,
            "first authorize must populate the cache"
        );

        // Suspend → invalidates cache + arms the short-circuit.
        engine.suspend_agent("agent-w01");
        assert_eq!(
            engine.cache_len(),
            0,
            "suspend must invalidate cached decisions"
        );

        // Next call denies via the suspend gate, NOT via a stale cache hit.
        let second = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(second.decision, "deny", "post-suspend authorize must deny");
        assert_eq!(second.deny_code.as_deref(), Some("agent_suspended"));
    }

    /// Suspend is idempotent: re-suspending an already-suspended agent
    /// keeps the blocklist state and continues to deny. No panic, no
    /// state corruption.
    #[test]
    fn suspend_is_idempotent() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).expect("load permit-all");

        engine.suspend_agent("agent-w01");
        engine.suspend_agent("agent-w01");
        engine.suspend_agent("agent-w01");

        let res = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(res.decision, "deny");
        assert_eq!(res.deny_code.as_deref(), Some("agent_suspended"));
    }

    /// Suspend gate fires even when no policy is loaded. The no-policy
    /// branch already denies, but the deny_code must be the W01 string
    /// (not the default `"no policy loaded"` reason) so audit dashboards
    /// can distinguish "suspended" from "unconfigured".
    #[test]
    fn suspend_fires_before_no_policy_guard() {
        let engine = LocalEngine::new();
        engine.suspend_agent("agent-w01");

        let res = engine.authorize("agent-w01", "read", "doc");
        assert_eq!(res.decision, "deny");
        assert_eq!(
            res.deny_code.as_deref(),
            Some("agent_suspended"),
            "suspend must win over the no-policy-loaded deny"
        );
    }

    /// `is_suspended` returns `false` for an agent that was never
    /// suspended — the default state of a fresh engine is empty.
    #[test]
    fn is_suspended_false_by_default() {
        let engine = LocalEngine::new();
        assert!(!engine.is_suspended("agent-w01"));
    }

    // ── W02: HITL grant cache short-circuit ───────────────────────────────

    fn make_grant_value(ttl_seconds: i64) -> HitlGrantValue {
        let now = Utc::now();
        HitlGrantValue {
            granted_by: "operator@example.com".to_string(),
            granted_at: now,
            expires_at: now + chrono::Duration::seconds(ttl_seconds),
        }
    }

    /// W02 — record a grant via the engine API, then evaluate the matching
    /// `(agent, tool, args)` and assert `Allow` WITHOUT policy consultation.
    /// "Without policy consultation" is observable two ways: (1) the engine
    /// has no policy loaded so the Cedar path would have denied, and (2) the
    /// returned note is `"hitl_grant_consumed"`.
    #[test]
    fn hitl_grant_short_circuits_to_allow_without_policy() {
        let engine = LocalEngine::new();
        // GR-07: the engine keys on `context["arguments"]`, so the request
        // context wraps the tool args under `arguments` (plus an irrelevant
        // `session_id` to prove only `arguments` is hashed).
        let args = serde_json::json!({"cmd": "ls"});
        let ctx = serde_json::json!({"arguments": args, "session_id": "s1"});
        // No policy installed — without a grant, the no-policy guard denies.
        let baseline = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            baseline.decision, "deny",
            "no-policy-loaded baseline must deny"
        );

        // Record a matching grant keyed on the arguments only.
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key.clone(), make_grant_value(300));

        // Same tuple now allows, with the grant note set.
        let after_grant = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            after_grant.decision, "allow",
            "grant must short-circuit to allow"
        );
        assert_eq!(
            after_grant.note.as_deref(),
            Some("hitl_grant_consumed"),
            "grant short-circuit must surface the audit note"
        );
    }

    /// W02 — TTL expiry. Record a grant with a -1s TTL (already expired)
    /// and assert the lookup misses and the no-policy guard fires instead.
    /// Using a negative TTL avoids a real sleep while exercising the
    /// expiry branch deterministically.
    #[test]
    fn hitl_grant_expired_does_not_short_circuit() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        // Expired-on-arrival grant: expires_at is well past the clock-skew
        // grace window so the lookup must still treat it as expired.
        engine.record_hitl_grant(key.clone(), make_grant_value(-(CLOCK_SKEW_GRACE_SECS + 60)));

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            result.decision, "deny",
            "expired grant must NOT short-circuit"
        );
        assert!(
            result.note.is_none(),
            "expired grant must not emit hitl_grant_consumed"
        );
        // The expired slot was invalidated by the lookup.
        assert_eq!(engine.hitl_grant_count(), 0);
    }

    /// W02 — TTL expiry against a live policy. Record a grant whose TTL is
    /// already past the clock-skew grace window, then assert the next call is
    /// consulted by policy normally (Cedar permits since `PERMIT_ALL`) and
    /// carries no grant note. Recording an expired-beyond-grace grant avoids a
    /// >30s real sleep while still exercising the post-expiry path.
    #[tokio::test(flavor = "multi_thread")]
    async fn hitl_grant_ttl_expires_and_policy_is_consulted() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).expect("load permit-all");
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        // Past the grace window → treated as expired on the next lookup.
        engine.record_hitl_grant(key, make_grant_value(-(CLOCK_SKEW_GRACE_SECS + 60)));

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            result.decision, "allow",
            "post-expiry call is allowed via PERMIT_ALL Cedar policy"
        );
        assert!(
            result.note.is_none(),
            "post-expiry allow must NOT carry the grant note (policy was consulted)"
        );
    }

    /// W02 — wrong tool: grant recorded for `(A, bash, ls)`; an evaluate
    /// against `(A, python, ls)` must NOT short-circuit.
    #[test]
    fn hitl_grant_wrong_tool_does_not_match() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-w02", "tool:python", "python", &ctx);
        assert_eq!(result.decision, "deny", "no-policy baseline still denies");
        assert!(
            result.note.is_none(),
            "wrong-tool path must not consume the grant"
        );
    }

    /// W02 — wrong args: grant recorded for `(A, bash, args1)`; an evaluate
    /// against `(A, bash, args2)` must NOT short-circuit. This is the
    /// per-args scoping that the W02 args-hash key shape buys us beyond
    /// L02b's `(agent_id, tool_name)` SDK-side cache.
    #[test]
    fn hitl_grant_wrong_args_does_not_match() {
        let engine = LocalEngine::new();
        let safe_args = serde_json::json!({"cmd": "ls"});
        let dangerous_args = serde_json::json!({"cmd": "rm -rf /"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&safe_args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));

        let ctx = serde_json::json!({"arguments": dangerous_args});
        let result = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            result.decision, "deny",
            "approval for safe args must NOT auto-allow dangerous args"
        );
        assert!(result.note.is_none());
    }

    /// W02 — wrong agent_id: a grant for `agent-A` must not let `agent-B`
    /// through.
    #[test]
    fn hitl_grant_wrong_agent_does_not_match() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-A".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-B", "tool:bash", "bash", &ctx);
        assert_eq!(result.decision, "deny");
        assert!(result.note.is_none());
    }

    /// W02 — revoke clears the grant. After `revoke_hitl_grant` the next
    /// authorize call must follow the normal path.
    #[test]
    fn hitl_grant_revoke_clears_slot() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key.clone(), make_grant_value(300));
        assert!(engine.lookup_hitl_grant(&key).is_some());
        let revoked = engine.revoke_hitl_grant(&key);
        assert!(revoked, "revoke must report the prior slot existed");
        assert!(engine.lookup_hitl_grant(&key).is_none());

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(
            result.decision, "deny",
            "post-revoke must not short-circuit"
        );
        assert!(result.note.is_none());
    }

    /// W02 — suspend wins over grant. Even if a valid grant exists, the W01
    /// suspend gate denies first. This preserves the fail-CLOSED contract:
    /// a suspended agent never authorizes for any reason.
    #[test]
    fn hitl_grant_does_not_override_suspend() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({"cmd": "ls"});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "bash".to_string(),
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));
        engine.suspend_agent("agent-w02");

        let ctx = serde_json::json!({"arguments": args});
        let result = engine.authorize_with_context("agent-w02", "tool:bash", "bash", &ctx);
        assert_eq!(result.decision, "deny", "suspend must win over grant");
        assert_eq!(result.deny_code.as_deref(), Some("agent_suspended"));
    }

    /// W02 — non-tool actions (no `tool:` prefix) do not consult the grant
    /// cache at all. A grant recorded for `("agent", "bash", …)` must not
    /// accidentally short-circuit a `read`/`http.get`/etc. action that
    /// happens to use the same agent.
    #[test]
    fn hitl_grant_only_applies_to_tool_actions() {
        let engine = LocalEngine::new();
        let args = serde_json::json!({});
        let key = HitlGrantKey {
            agent_id: "agent-w02".to_string(),
            tool: "read".to_string(), // not a tool: action
            args_hash: crate::hitl::hash_args(&args),
        };
        engine.record_hitl_grant(key, make_grant_value(300));

        // Action `read` (no `tool:` prefix) bypasses the grant cache and
        // falls through to the no-policy guard.
        let result = engine.authorize_with_context("agent-w02", "read", "doc", &args);
        assert_eq!(result.decision, "deny");
        assert!(
            result.note.is_none(),
            "non-tool action must not consume a grant"
        );
    }

    // ─── GR-09: activate_agent (unsuspend) ────────────────────────────────

    /// `activate_agent` clears the SSE-driven suspend so authorize allows
    /// again (permit-all policy).
    #[test]
    fn activate_agent_clears_suspend() {
        let engine = LocalEngine::new();
        load_text(&engine, PERMIT_ALL).expect("load permit-all");

        engine.suspend_agent("agent-x");
        let denied = engine.authorize("agent-x", "read", "doc");
        assert_eq!(denied.decision, "deny");
        assert_eq!(denied.deny_code.as_deref(), Some("agent_suspended"));

        engine.activate_agent("agent-x");
        let allowed = engine.authorize("agent-x", "read", "doc");
        assert_eq!(allowed.decision, "allow", "activate must clear the suspend");
    }

    /// `activate_agent` is idempotent — calling it on a non-suspended agent
    /// is a no-op and never panics.
    #[test]
    fn activate_agent_idempotent_on_unsuspended() {
        let engine = LocalEngine::new();
        engine.activate_agent("never-suspended");
        assert!(!engine.is_suspended("never-suspended"));
    }

    // ─── GR-09: load() reconciles unsuspend BEFORE the short-circuit ──────

    /// A byte-identical bundle (returns `Ok(false)` from `load`) whose
    /// `agent_status == "active"` STILL clears an out-of-band suspend. This
    /// is the before-the-short-circuit property: a suspend→activate flip-flop
    /// produces a bundle identical to the pre-suspend one.
    #[test]
    fn load_active_bundle_clears_suspend_even_when_unchanged() {
        let engine = LocalEngine::new();
        let bundle = EnforcementBundle {
            agent_id: "agent-flip".to_string(),
            agent_status: "active".to_string(),
            ..EnforcementBundle::default()
        };

        // First load installs the bundle.
        assert!(engine.load(PERMIT_ALL, bundle.clone()).expect("first load"));

        // Out-of-band suspend via the SSE fast-path.
        engine.suspend_agent("agent-flip");
        assert!(engine.is_suspended("agent-flip"));

        // Re-load the byte-identical bundle: returns Ok(false) (unchanged),
        // but reconciliation runs BEFORE the short-circuit and clears suspend.
        let changed = engine
            .load(PERMIT_ALL, bundle)
            .expect("byte-identical reload");
        assert!(!changed, "byte-identical bundle must short-circuit");
        assert!(
            !engine.is_suspended("agent-flip"),
            "active bundle must clear suspend even when content is unchanged"
        );
    }

    // ─── GR-07: load() reconciles grants from the bundle ──────────────────

    /// A bundle carrying one live + one expired + one malformed-expiry grant
    /// records only the live one; a subsequent authorize for that tool with
    /// the matching arguments (and an irrelevant session_id) short-circuits to
    /// allow with the grant note.
    #[test]
    fn load_reconciles_bundle_grants_arguments_only_key() {
        use crate::state::BundleHitlGrant;
        let engine = LocalEngine::new();

        let args = serde_json::json!({"cmd": "ls"});
        let live_hash = crate::hitl::hash_args(&args);
        let now = Utc::now();

        let bundle = EnforcementBundle {
            agent_id: "agent-g".to_string(),
            agent_status: "active".to_string(),
            hitl_grants: vec![
                BundleHitlGrant {
                    tool: "bash".to_string(),
                    args_hash: live_hash.clone(),
                    granted_by: "op".to_string(),
                    request_id: Some("r1".to_string()),
                    expires_at: (now + chrono::Duration::seconds(300)).to_rfc3339(),
                },
                BundleHitlGrant {
                    tool: "bash".to_string(),
                    args_hash: "expired".to_string(),
                    granted_by: "op".to_string(),
                    request_id: Some("r2".to_string()),
                    // Past the clock-skew grace window so it is dropped.
                    expires_at: (now - chrono::Duration::seconds(CLOCK_SKEW_GRACE_SECS + 60))
                        .to_rfc3339(),
                },
                BundleHitlGrant {
                    tool: "bash".to_string(),
                    args_hash: "malformed".to_string(),
                    granted_by: "op".to_string(),
                    request_id: Some("r3".to_string()),
                    expires_at: "not-a-timestamp".to_string(),
                },
            ],
            ..EnforcementBundle::default()
        };

        engine.load("", bundle).expect("load with grants");

        // Only the live grant recorded.
        assert_eq!(engine.hitl_grant_count(), 1);

        // authorize with arguments-wrapping context + irrelevant session_id
        // hits the live grant (proves arguments-only keying).
        let ctx = serde_json::json!({"arguments": args, "session_id": "s1"});
        let res = engine.authorize_with_context("agent-g", "tool:bash", "bash", &ctx);
        assert_eq!(res.decision, "allow");
        assert_eq!(res.note.as_deref(), Some("hitl_grant_consumed"));
    }

    // ─── HITL-4: bundle catch-up fires pre-flight hold waiters ────────────

    /// A grant delivered via bundle catch-up (not SSE) must fire any pre-flight
    /// hold waiter registered for the same key — otherwise an R22-held request
    /// hangs until timeout even though the grant is present. Register a waiter,
    /// call `load()` with a matching bundle grant, assert the oneshot fires.
    #[tokio::test]
    async fn load_bundle_grant_fires_registered_waiter() {
        use crate::state::BundleHitlGrant;
        let engine = LocalEngine::new();

        let args = serde_json::json!({"cmd": "ls"});
        let live_hash = crate::hitl::hash_args(&args);
        let now = Utc::now();

        // Register a waiter for the exact key the bundle grant will produce
        // (agent_id = bundle.agent_id, tool = g.tool, args_hash = g.args_hash).
        let key = HitlGrantKey {
            agent_id: "agent-w".to_string(),
            tool: "bash".to_string(),
            args_hash: live_hash.clone(),
        };
        let rx = engine.register_hitl_waiter(key);

        let bundle = EnforcementBundle {
            agent_id: "agent-w".to_string(),
            agent_status: "active".to_string(),
            hitl_grants: vec![BundleHitlGrant {
                tool: "bash".to_string(),
                args_hash: live_hash.clone(),
                granted_by: "op".to_string(),
                request_id: Some("r1".to_string()),
                expires_at: (now + chrono::Duration::seconds(300)).to_rfc3339(),
            }],
            ..EnforcementBundle::default()
        };

        engine.load("", bundle).expect("load with grant");

        // The waiter's receiver must resolve (the grant fired it). Without the
        // HITL-4 fix the loop called `hitl_grants.record` directly and the
        // receiver would stay pending until dropped.
        assert!(
            rx.await.is_ok(),
            "bundle catch-up grant must fire the registered waiter"
        );
        // Grant is also present for the post-wake fast re-check.
        assert!(engine
            .lookup_hitl_grant(&HitlGrantKey {
                agent_id: "agent-w".to_string(),
                tool: "bash".to_string(),
                args_hash: live_hash,
            })
            .is_some());
    }

    // ─── HITL-GAP-01: llm: actions fast-path on an existing grant ─────────

    /// An `llm:`-prefixed action (R22 `llm:chat.completion`) must short-circuit
    /// to Allow on an existing grant keyed by the bare action name — the same
    /// way `tool:` actions do — rather than re-running Cedar every retry.
    #[test]
    fn llm_action_short_circuits_on_existing_grant() {
        let engine = LocalEngine::new();

        let args = serde_json::json!({"model": "gpt-4"});
        let args_hash = crate::hitl::hash_args(&args);
        engine.record_hitl_grant(
            HitlGrantKey {
                agent_id: "agent-l".to_string(),
                tool: "chat.completion".to_string(),
                args_hash,
            },
            HitlGrantValue {
                granted_by: "op".to_string(),
                granted_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::seconds(300),
            },
        );

        let ctx = serde_json::json!({"arguments": args});
        let res = engine.authorize_with_context("agent-l", "llm:chat.completion", "deepseek", &ctx);
        assert_eq!(res.decision, "allow");
        assert_eq!(res.note.as_deref(), Some("hitl_grant_consumed"));
    }

    // ─── S3-15b: per-scope effective-set delivery ────────────────────────

    /// Build a bundle that declares a scoping dimension AND publishes a
    /// per-scope effective set for `("account_id", "acme")` carrying a
    /// single capability `cap.A`. Static `capabilities` map is empty so the
    /// scope-aware path is the only way a Cedar policy gating on
    /// `principal.capabilities.contains("cap.A")` can match.
    fn s3_15b_bundle_with_scope_set(
        scoping_dimension: Option<&str>,
        scope_value: Option<&str>,
        caps: Vec<&str>,
    ) -> EnforcementBundle {
        let mut map: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        if let Some(sv) = scope_value {
            map.insert(
                sv.to_string(),
                caps.iter().map(|s| (*s).to_string()).collect(),
            );
        }
        EnforcementBundle {
            agent_id: "agent-s3-15b".to_string(),
            scoping_dimension: scoping_dimension.map(str::to_string),
            effective_capabilities_by_scope: map,
            ..EnforcementBundle::default()
        }
    }

    /// Path 1 — Per-scope HIT: bundle has scoping_dimension, request
    /// supplies a matching scope value, and the map carries an effective
    /// set for that value. The Cedar `principal.capabilities` Set<String>
    /// must contain the per-scope caps so a `contains("cap.A")` policy
    /// allows.
    #[test]
    fn s3_15b_per_scope_hit_uses_scope_set() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("cap.A") };"#;
        let bundle = s3_15b_bundle_with_scope_set(Some("account_id"), Some("acme"), vec!["cap.A"]);
        engine.load(policy, bundle).unwrap();

        let ctx = serde_json::json!({ "account_id": "acme" });
        let result = engine.authorize_with_context("agent-s3-15b", "read", "doc", &ctx);
        assert_eq!(
            result.decision, "allow",
            "per-scope effective set must project cap.A into Cedar — got {result:?}"
        );
    }

    /// Path 2 — Per-scope MISS (scope value not in map): bundle declares a
    /// scoping_dimension, request supplies a scope value that has no entry
    /// in `effective_capabilities_by_scope`. Projection falls back to the
    /// static `capabilities` map (empty here) → policy denies.
    #[test]
    fn s3_15b_per_scope_miss_falls_back_to_static() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("cap.A") };"#;
        // Bundle has a per-scope set for "acme" only; request supplies
        // "different_customer".
        let bundle = s3_15b_bundle_with_scope_set(Some("account_id"), Some("acme"), vec!["cap.A"]);
        engine.load(policy, bundle).unwrap();

        let ctx = serde_json::json!({ "account_id": "different_customer" });
        let result = engine.authorize_with_context("agent-s3-15b", "read", "doc", &ctx);
        assert_eq!(
            result.decision, "deny",
            "scope value absent from map must fall back to static (empty) capabilities — \
             got {result:?}"
        );
    }

    /// Path 3 — No scoping_dimension declared: per-scope path inactive,
    /// projection always uses the static `capabilities` map. Verifies the
    /// existing S3-15 v2 path is preserved byte-for-byte.
    #[test]
    fn s3_15b_no_scoping_dimension_uses_static() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("cap.A") };"#;
        // No scoping_dimension; static capabilities carries cap.A=true.
        let mut bundle =
            bundle_with_capabilities("agent-s3-15b", serde_json::json!({ "cap.A": true }));
        // Even with a populated map, scoping_dimension=None must keep us
        // on the static path.
        bundle
            .effective_capabilities_by_scope
            .insert("acme".to_string(), vec!["cap.B".to_string()]);
        assert!(bundle.scoping_dimension.is_none());
        engine.load(policy, bundle).unwrap();

        // Request supplies a context that LOOKS like a dimension, but with
        // no scoping_dimension declared the per-scope path is unreachable.
        let ctx = serde_json::json!({ "account_id": "acme" });
        let result = engine.authorize_with_context("agent-s3-15b", "read", "doc", &ctx);
        assert_eq!(
            result.decision, "allow",
            "no scoping_dimension → static capabilities (cap.A=true) must allow — \
             got {result:?}"
        );
    }

    /// Path 4 — scoping_dimension declared but request omits the dimension:
    /// falls back to static `capabilities`. Verifies the per-scope code
    /// path does not trigger on missing dim AND that the static fallback
    /// is the result.
    #[test]
    fn s3_15b_no_dimension_in_request_falls_back_to_static() {
        let engine = LocalEngine::new();
        let policy = r#"permit(principal, action, resource)
            when { principal.capabilities.contains("cap.A") };"#;
        // scoping_dimension=Some(...), but static capabilities ALSO has
        // cap.A=true so a fallback yields allow. (If the per-scope path
        // had wrongly fired, the resulting per-scope set would be the
        // bundle's, not the static one, and we'd still allow — so to
        // disambiguate the test we make the static `capabilities` differ
        // from the per-scope set.)
        let mut bundle =
            bundle_with_capabilities("agent-s3-15b", serde_json::json!({ "cap.A": true }));
        bundle.scoping_dimension = Some("account_id".to_string());
        // Per-scope map carries a DIFFERENT cap. If the per-scope path
        // wrongly triggers without a dim in the request, cap.A would NOT
        // project and the policy would deny.
        bundle
            .effective_capabilities_by_scope
            .insert("acme".to_string(), vec!["cap.B".to_string()]);
        engine.load(policy, bundle).unwrap();

        // Request has no `account_id` field → per-scope path inactive,
        // static fallback projects cap.A=true, policy allows.
        let ctx = serde_json::json!({ "other_field": "ignored" });
        let result = engine.authorize_with_context("agent-s3-15b", "read", "doc", &ctx);
        assert_eq!(
            result.decision, "allow",
            "missing dim in request → static fallback (cap.A=true) must allow — \
             got {result:?}"
        );
    }

    /// Wire-shape regression: an older central that does NOT emit
    /// `scoping_dimension` / `effective_capabilities_by_scope` must
    /// deserialise cleanly via `#[serde(default)]` — verifying the
    /// backward-compat claim in the spec.
    #[test]
    fn s3_15b_bundle_response_back_compat_missing_fields() {
        let json = serde_json::json!({
            "agent_id": "agent-legacy",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
        });
        let bundle: EnforcementBundle = serde_json::from_value(json).expect(
            "bundle without the S3-15b fields must still deserialise via #[serde(default)]",
        );
        assert!(
            bundle.scoping_dimension.is_none(),
            "missing scoping_dimension → None"
        );
        assert!(
            bundle.effective_capabilities_by_scope.is_empty(),
            "missing effective_capabilities_by_scope → empty map"
        );
    }

    // ── HITL-4: pre-flight hold waiter registry ──────────────────────────────

    fn hold_key() -> HitlGrantKey {
        HitlGrantKey {
            agent_id: "agent-hitl4".to_string(),
            tool: "chat.completion".to_string(),
            args_hash: crate::hitl::hash_args(&serde_json::json!({"model": "gpt-4"})),
        }
    }

    /// `record_hitl_grant` must fire a registered waiter AFTER inserting the
    /// grant, so the woken task's fast re-check hits the populated cache.
    #[tokio::test]
    async fn record_hitl_grant_fires_registered_waiter() {
        let engine = LocalEngine::new();
        let key = hold_key();
        let rx = engine.register_hitl_waiter(key.clone());

        // Grant not yet present.
        assert!(engine.lookup_hitl_grant(&key).is_none());

        // Recording the grant fires the waiter.
        engine.record_hitl_grant(key.clone(), make_grant_value(300));
        assert!(
            rx.await.is_ok(),
            "waiter must be fired by record_hitl_grant"
        );

        // And the grant is in the cache for the woken task's fast re-check.
        assert!(
            engine.lookup_hitl_grant(&key).is_some(),
            "grant must be present after the waiter is fired"
        );
    }

    /// The register-before-POST fast-exit: a grant present before the waiter is
    /// awaited is observable via `lookup_hitl_grant` (no spurious wait).
    #[tokio::test]
    async fn fast_exit_when_grant_already_present() {
        let engine = LocalEngine::new();
        let key = hold_key();

        // Grant recorded first (no waiter registered yet → send is a no-op).
        engine.record_hitl_grant(key.clone(), make_grant_value(300));

        // Proxy registers the waiter, then immediately fast-exit-checks.
        let _rx = engine.register_hitl_waiter(key.clone());
        assert!(
            engine.lookup_hitl_grant(&key).is_some(),
            "fast-exit re-check must see the already-present grant"
        );
    }

    /// A waiter with no grant times out (the proxy's bounded await denies).
    #[tokio::test]
    async fn waiter_times_out_without_grant() {
        let engine = LocalEngine::new();
        let key = hold_key();
        let rx = engine.register_hitl_waiter(key.clone());

        let res = tokio::time::timeout(std::time::Duration::from_millis(50), rx).await;
        assert!(res.is_err(), "no grant arrives → timeout elapses → deny");

        // Cancelling the stale waiter is idempotent.
        engine.cancel_hitl_waiter(&key);
        engine.cancel_hitl_waiter(&key);
    }

    /// A cancelled waiter is not fired by a later `record_hitl_grant` (the
    /// sender was removed), but the grant is still recorded for the cache.
    #[tokio::test]
    async fn cancelled_waiter_not_fired_but_grant_recorded() {
        let engine = LocalEngine::new();
        let key = hold_key();
        let rx = engine.register_hitl_waiter(key.clone());
        engine.cancel_hitl_waiter(&key);

        engine.record_hitl_grant(key.clone(), make_grant_value(300));
        // The receiver resolves with an error (sender dropped on cancel), not a
        // value — proving the cancelled waiter was not fired.
        assert!(
            rx.await.is_err(),
            "cancelled waiter must not receive a grant signal"
        );
        assert!(
            engine.lookup_hitl_grant(&key).is_some(),
            "grant is still recorded in the cache even with no live waiter"
        );
    }

    /// SSE-path parity: `record_hitl_grant` (the function the SSE subscriber
    /// calls) both records and fires — the proxy and SSE share the same engine
    /// Arc, so no extra wiring is needed.
    #[tokio::test]
    async fn sse_record_path_wakes_concurrent_waiter() {
        let engine = std::sync::Arc::new(LocalEngine::new());
        let key = hold_key();
        let rx = engine.register_hitl_waiter(key.clone());

        // Simulate the SSE subscriber recording the grant on the shared Arc
        // from another task while the "proxy" awaits.
        let engine2 = std::sync::Arc::clone(&engine);
        let key2 = key.clone();
        tokio::spawn(async move {
            engine2.record_hitl_grant(key2, make_grant_value(300));
        });

        let res = tokio::time::timeout(std::time::Duration::from_secs(2), rx).await;
        assert!(
            matches!(res, Ok(Ok(HitlSignal::Granted))),
            "SSE-driven record_hitl_grant must wake the awaiting waiter with Granted"
        );
    }

    /// C3-01: `signal_hitl_deny` must fire a registered waiter with
    /// `HitlSignal::Denied` (releasing the held R22 request immediately) WITHOUT
    /// recording a grant. This is the explicit-deny release path that avoids
    /// waiting out the full hold-window timeout.
    #[tokio::test]
    async fn signal_hitl_deny_fires_waiter_with_denied_and_no_grant() {
        let engine = LocalEngine::new();
        let key = hold_key();
        let rx = engine.register_hitl_waiter(key.clone());

        engine.signal_hitl_deny(&key);

        let res = tokio::time::timeout(std::time::Duration::from_millis(50), rx).await;
        assert!(
            matches!(res, Ok(Ok(HitlSignal::Denied))),
            "signal_hitl_deny must wake the waiter promptly with Denied"
        );
        // Deny records NO grant — a denied request must not become allowable.
        assert!(
            engine.lookup_hitl_grant(&key).is_none(),
            "deny must not record a grant"
        );
    }

    /// C3-01: `signal_hitl_deny` for an unknown / already-consumed key is a
    /// no-op (no panic) — the proxy's timeout fallback still denies fail-CLOSED.
    #[test]
    fn signal_hitl_deny_unknown_key_is_noop() {
        let engine = LocalEngine::new();
        engine.signal_hitl_deny(&hold_key());
    }

    // ── SCOPE-1: per-scope tool surface ──────────────────────────────
    fn scope_bundle(flat: &[&str], scoped: &[(&str, &[&str])], mode: &str) -> EnforcementBundle {
        let mut b = EnforcementBundle {
            scoping_dimension: Some("bot".to_string()),
            tool_fence_mode: mode.to_string(),
            ..EnforcementBundle::default()
        };
        b.declared_tools = flat.iter().map(|t| t.to_string()).collect();
        for (scope, tools) in scoped {
            b.declared_tools_by_scope.insert(
                (*scope).to_string(),
                tools.iter().map(|t| t.to_string()).collect(),
            );
        }
        b
    }

    #[test]
    fn yel_scope1_empty_map_is_byte_identical_legacy() {
        let b = scope_bundle(&["a", "b"], &[], "");
        let got = effective_declared_tools(&b, Some("acme"));
        assert_eq!(&*got, &b.declared_tools);
        // Must BORROW: this runs on every tool decision, so an unused feature
        // may not cost an allocation.
        assert!(matches!(got, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn yel_scope1_scope_entry_intersects_and_cannot_widen() {
        // The scope asks for `b` (declared) AND `zzz` (never declared by the agent).
        let b = scope_bundle(&["a", "b"], &[("acme", &["b", "zzz"])], "");
        let got = effective_declared_tools(&b, Some("acme"));
        assert!(got.contains("b"));
        assert!(!got.contains("a"), "the scope narrowed `a` away");
        assert!(
            !got.contains("zzz"),
            "NEGATIVE CONTROL: a scope entry must never make a tool callable that \
             the agent never declared"
        );
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn yel_scope1_flat_unconstrained_gets_constrained_by_the_scope() {
        // Agent-level empty = unconstrained; a scope entry should still constrain
        // (rather than intersecting to nothing).
        let b = scope_bundle(&[], &[("acme", &["b"])], "");
        let got = effective_declared_tools(&b, Some("acme"));
        assert_eq!(got.len(), 1);
        assert!(got.contains("b"));
    }

    #[test]
    fn yel_scope1_scope_miss_off_keeps_agent_set_but_strict_denies_all() {
        let off = scope_bundle(&["a", "b"], &[("acme", &["a"])], "");
        assert_eq!(effective_declared_tools(&off, Some("other")).len(), 2);
        assert_eq!(effective_declared_tools(&off, None).len(), 2);

        // THE fail-open closure. On a shared gateway the agent-level set is the
        // UNION of every tenant's tools, so falling back to it for an unknown
        // scope hands tenant B's tools to whoever missed.
        let strict = scope_bundle(&["a", "b"], &[("acme", &["a"])], "strict");
        assert!(effective_declared_tools(&strict, Some("other")).is_empty());
        assert!(
            effective_declared_tools(&strict, None).is_empty(),
            "a request that resolves NO scope at all must also deny under strict"
        );
        // A hit still resolves normally under strict.
        assert_eq!(effective_declared_tools(&strict, Some("acme")).len(), 1);
    }

    #[test]
    fn yel_scope1_tool_scope_uses_the_same_key_as_capabilities() {
        // Mis-keying guard. TWO scope keys exist on the bundle:
        // `scoping_dimension` (capabilities + tools) and
        // `identity_model_primary_key` (posture). Tools MUST follow capabilities,
        // otherwise one request could carry tenant A's capabilities alongside
        // tenant B's tool allowlist.
        let mut b = scope_bundle(&["a"], &[], "");
        b.identity_model_primary_key = Some("cust".to_string());
        let ctx = serde_json::json!({ "bot": "bot-1", "cust": "cust-9" });
        assert_eq!(tool_scope_value(&b, &ctx), Some("bot-1"));
    }

    // ── SCOPE-2: per-scope capabilities ──────────────────────────────
    fn cap_bundle(scoped: &[(&str, &[&str])], mode: &str) -> EnforcementBundle {
        let mut b = EnforcementBundle {
            scoping_dimension: Some("bot".to_string()),
            capability_fence_mode: mode.to_string(),
            ..EnforcementBundle::default()
        };
        b.capabilities.insert(
            "cap.agent_default".to_string(),
            serde_json::Value::Bool(true),
        );
        for (scope, caps) in scoped {
            b.effective_capabilities_by_scope.insert(
                (*scope).to_string(),
                caps.iter().map(|c| (*c).to_string()).collect(),
            );
        }
        b
    }

    #[test]
    fn yel_scope2_no_map_is_legacy_static_path() {
        let b = cap_bundle(&[], "");
        let ctx = serde_json::json!({ "bot": "bot1" });
        assert!(
            per_scope_capabilities(&b, &ctx).is_none(),
            "no per-scope map => agent-level capabilities, unchanged"
        );
    }

    #[test]
    fn yel_scope2_scope_hit_overrides_agent_capabilities() {
        let b = cap_bundle(&[("bot1", &["cap.x"])], "");
        let ctx = serde_json::json!({ "bot": "bot1" });
        let got = per_scope_capabilities(&b, &ctx).expect("scope hit");
        assert!(got.contains_key("cap.x"));
        assert!(
            !got.contains_key("cap.agent_default"),
            "the scope override REPLACES the agent set, it does not merge"
        );
    }

    #[test]
    fn yel_scope2_scope_miss_off_falls_back_but_strict_denies_all() {
        // OFF (default): unknown scope inherits the agent-level union. This is the
        // documented legacy behaviour and the fail-open strict mode exists to close.
        let off = cap_bundle(&[("bot1", &["cap.x"])], "");
        let unknown = serde_json::json!({ "bot": "bot-unknown" });
        assert!(per_scope_capabilities(&off, &unknown).is_none());
        assert!(per_scope_capabilities(&off, &serde_json::json!({})).is_none());

        // STRICT: a miss — or no scope on the request at all — yields an EMPTY map,
        // so `principal.capabilities` is an empty Set and nothing capability-gated
        // can match.
        let strict = cap_bundle(&[("bot1", &["cap.x"])], "strict");
        let miss = per_scope_capabilities(&strict, &unknown).expect("strict returns Some");
        assert!(miss.is_empty(), "unknown scope must get NO capabilities");
        let none = per_scope_capabilities(&strict, &serde_json::json!({}))
            .expect("strict returns Some even with no scope");
        assert!(
            none.is_empty(),
            "no resolved scope must also deny under strict"
        );

        // A hit still resolves normally under strict — not a blanket kill switch.
        let hit =
            per_scope_capabilities(&strict, &serde_json::json!({ "bot": "bot1" })).expect("hit");
        assert!(hit.contains_key("cap.x"));
    }

    #[test]
    fn yel_scope2_capabilities_and_tools_resolve_from_the_same_key() {
        // Both surfaces go into `build_entities` for one principal; keying them on
        // different dimensions would let a request hold tenant A's capabilities
        // with tenant B's tools.
        let mut b = cap_bundle(&[("bot1", &["cap.x"])], "");
        b.identity_model_primary_key = Some("cust".to_string());
        b.declared_tools_by_scope
            .insert("bot1".to_string(), ["t".to_string()].into_iter().collect());
        let ctx = serde_json::json!({ "bot": "bot1", "cust": "cust-9" });
        assert_eq!(tool_scope_value(&b, &ctx), Some("bot1"));
        assert!(per_scope_capabilities(&b, &ctx).is_some_and(|c| c.contains_key("cap.x")));
    }

    /// DLP-2 — per-tenant DLP isolation, end to end from a bundle.
    ///
    /// ONE sequential test on purpose: the detectors are process-global, so split
    /// tests would race each other (the same trap that bit the
    /// `PDP_FENCE_DEFAULT_POSTURE` tests).
    #[test]
    fn yel_dlp2_scope_patterns_do_not_leak_across_tenants() {
        let _global = lock_dlp_global();
        use crate::state::{DlpBundleConfig, DlpCustomRegex};
        let rx = |name: &str, pattern: &str| DlpCustomRegex {
            name: name.to_string(),
            pattern: pattern.to_string(),
            kind: "email".to_string(),
        };
        let cfg = |patterns: Vec<DlpCustomRegex>| DlpBundleConfig {
            custom_regex: patterns,
            ..DlpBundleConfig::default()
        };

        // Agent baseline: every tenant gets this.
        let mut bundle = EnforcementBundle {
            dlp: Some(cfg(vec![rx("baseline", r"BASE-\d{4}")])),
            ..EnforcementBundle::default()
        };
        // Two tenants, each with a private pattern.
        bundle.dlp_by_scope.insert(
            "acme".to_string(),
            cfg(vec![rx("acme_acct", r"ACME-\d{4}")]),
        );
        bundle.dlp_by_scope.insert(
            "globex".to_string(),
            cfg(vec![rx("globex_acct", r"GBX-\d{4}")]),
        );

        LocalEngine::install_bundle_dlp_patterns(&bundle);
        let scan = agentum_mitm_core::body_filter::dlp_scan_for_test_scoped;

        // Each tenant detects its OWN pattern...
        assert!(
            !scan("id ACME-1234", Some("acme")).is_empty(),
            "acme must detect its own pattern"
        );
        assert!(
            !scan("id GBX-1234", Some("globex")).is_empty(),
            "globex must detect its own pattern"
        );

        // ...and NOT the sibling's. This is the whole point: before DLP-2 the
        // process detector was the UNION, so acme's regex masked globex's traffic.
        assert!(
            scan("id GBX-1234", Some("acme")).is_empty(),
            "CROSS-TENANT DLP LEAK: acme's detector matched globex's pattern"
        );
        assert!(
            scan("id ACME-1234", Some("globex")).is_empty(),
            "CROSS-TENANT DLP LEAK: globex's detector matched acme's pattern"
        );

        // The agent baseline reaches every scope, and the unscoped detector.
        for scope in [Some("acme"), Some("globex"), None] {
            assert!(
                !scan("id BASE-1234", scope).is_empty(),
                "agent-level baseline must apply to {scope:?}"
            );
        }
        // An unknown scope falls back to the agent baseline, and gets NO tenant
        // pattern (fewer detections is the only safe fallback direction).
        assert!(!scan("id BASE-1234", Some("unknown")).is_empty());
        assert!(scan("id ACME-1234", Some("unknown")).is_empty());
        // The unscoped detector must NOT carry any tenant's pattern.
        assert!(
            scan("id ACME-1234", None).is_empty(),
            "the process detector must be the agent baseline, not the union"
        );

        // Removing all per-scope config must take effect (always-reinstall).
        let cleared = EnforcementBundle {
            dlp: Some(cfg(vec![rx("baseline", r"BASE-\d{4}")])),
            ..EnforcementBundle::default()
        };
        LocalEngine::install_bundle_dlp_patterns(&cleared);
        assert!(
            scan("id ACME-1234", Some("acme")).is_empty(),
            "deleting a scope's DLP config must take effect"
        );

        // Restore builtins-only so later tests in this process are unaffected.
        LocalEngine::install_bundle_dlp_patterns(&EnforcementBundle::default());
    }
}

/// Task 2b — per-command shell sub-actions (`tool:bash:kubectl:get`) are
/// dynamically named Cedar actions. There is no schema, so an action no
/// policy names must evaluate to an implicit DENY (never an error that some
/// caller could mistake for "no decision"), a permitted one must ALLOW, and
/// the declared_tools fence must judge a sub-action by its BASE tool
/// (`bash`) — otherwise a non-empty `declared_tools` would deny every
/// permitted sub-action (and an empty one under Enforce still denies all).
#[cfg(test)]
mod shell_sub_action_tests {
    use super::LocalEngine;
    use crate::state::EnforcementBundle;
    use agentum_core::models::agent::GovernancePosture;
    use std::collections::HashSet;

    const POLICY: &str = r#"
        permit(principal, action == Agentum::Action::"tool:bash", resource);
        permit(principal, action == Agentum::Action::"tool:bash:kubectl:get", resource);
        permit(principal, action == Agentum::Action::"tool:a:b", resource);
    "#;

    fn engine(declared: &[&str], posture: Option<GovernancePosture>) -> LocalEngine {
        let engine = LocalEngine::new();
        let bundle = EnforcementBundle {
            declared_tools: declared
                .iter()
                .map(|s| s.to_string())
                .collect::<HashSet<_>>(),
            governance_posture: posture,
            ..EnforcementBundle::default()
        };
        engine.load(POLICY, bundle).expect("policy + bundle load");
        engine
    }

    #[test]
    fn unknown_dynamic_sub_action_is_implicit_deny() {
        let e = engine(&[], None);
        for action in [
            "tool:bash:curl",
            "tool:bash:kubectl:delete",
            "tool:bash:kubectl",
            "tool:bash:x.y_z-1",
        ] {
            let r = e.authorize("agent-1", action, "api.deepseek.com");
            assert_eq!(r.decision, "deny", "{action} must deny");
        }
    }

    #[test]
    fn permitted_sub_action_allows() {
        let e = engine(&[], None);
        let r = e.authorize("agent-1", "tool:bash:kubectl:get", "api.deepseek.com");
        assert_eq!(r.decision, "allow");
    }

    #[test]
    fn declared_tools_fence_uses_base_tool_for_sub_actions() {
        for posture in [None, Some(GovernancePosture::Enforce)] {
            let e = engine(&["bash"], posture);
            assert_eq!(
                e.authorize("agent-1", "tool:bash", "h").decision,
                "allow",
                "{posture:?}"
            );
            assert_eq!(
                e.authorize("agent-1", "tool:bash:kubectl:get", "h")
                    .decision,
                "allow",
                "declared base tool must let its permitted sub-action reach Cedar ({posture:?})"
            );
            let r = e.authorize("agent-1", "tool:bash:curl", "h");
            assert_eq!(r.decision, "deny", "{posture:?}");
            assert_ne!(
                r.deny_code.as_deref(),
                Some("deny_declared_tools_mismatch"),
                "an unpermitted sub-action of a declared tool is a Cedar deny, not a fence deny"
            );
        }
    }

    #[test]
    fn declared_tools_fence_still_denies_undeclared_base_tool() {
        let e = engine(&["read"], Some(GovernancePosture::Enforce));
        let r = e.authorize("agent-1", "tool:bash:kubectl:get", "h");
        assert_eq!(r.decision, "deny");
        assert_eq!(r.deny_code.as_deref(), Some("deny_declared_tools_mismatch"));
    }

    #[test]
    fn literally_declared_colon_tool_still_matches() {
        let e = engine(&["a:b"], Some(GovernancePosture::Enforce));
        assert_eq!(e.authorize("agent-1", "tool:a:b", "h").decision, "allow");
    }
}

// ─── R23 §6.4 / §1.3 / §3: schema validation at load, canonical `==`,
//     grant hash over the raw arguments ─────────────────────────────────────
#[cfg(test)]
mod r23_tests {
    use super::*;

    const AGENT: &str = "agent-a";
    /// Valid against the generated schema.
    const GOOD: &str = r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { context.verb == "delete" };"#;
    /// `targts` is a typo for `targets`: the forbid could never work.
    const TYPO: &str = "permit (principal, action, resource);\nforbid (principal, action, resource)\nwhen { context.remote.targts.contains(\"i-1\") };";

    fn bundle(mode: Option<&str>) -> EnforcementBundle {
        EnforcementBundle {
            agent_id: AGENT.to_string(),
            policy_model_version: agentum_policy_model::SCHEMA_VERSION,
            policy_validation: mode.map(str::to_string),
            ..EnforcementBundle::default()
        }
    }

    #[test]
    fn validation_mode_env_wins_then_bundle_then_warn() {
        assert_eq!(resolve_validation_mode(None, None), ValidationMode::Warn);
        assert_eq!(
            resolve_validation_mode(None, Some("enforce")),
            ValidationMode::Enforce
        );
        assert_eq!(
            resolve_validation_mode(Some("off"), Some("enforce")),
            ValidationMode::Off
        );
        assert_eq!(
            resolve_validation_mode(Some("bogus"), Some("ENFORCE")),
            ValidationMode::Enforce
        );
        assert_eq!(
            resolve_validation_mode(None, Some("strict-ish")),
            ValidationMode::Warn
        );
    }

    /// `enforce`: a schema-invalid policy is refused, the engine keeps the
    /// policy it had, and the report names the first error with its line.
    #[test]
    fn load_enforce_rejects_schema_invalid_and_preserves_state() {
        let engine = LocalEngine::new();
        assert!(engine
            .load(GOOD, bundle(Some("enforce")))
            .expect("valid loads"));
        let good_hash = engine.policy_hash().expect("loaded");

        let err = engine
            .load(TYPO, bundle(Some("enforce")))
            .expect_err("enforce refuses a schema-invalid policy");
        assert!(err.to_string().contains("schema validation"), "{err}");
        assert_eq!(engine.policy_hash().as_deref(), Some(good_hash.as_str()));
        // The previous policy still decides.
        assert_eq!(engine.authorize(AGENT, "tool:Read", "*").decision, "allow");

        let report = engine.policy_validation_report().expect("reported");
        assert!(report.rejected);
        assert_eq!(report.mode, "enforce");
        assert!(report.errors >= 1);
        assert_ne!(report.policy_hash, good_hash);
        let first = report.first.expect("first finding");
        assert_eq!(first.line, Some(3), "{first:?}");
        assert!(first.column.is_some());

        // Re-presented (the syncer polls), it is refused again.
        assert!(engine.load(TYPO, bundle(Some("enforce"))).is_err());
        assert_eq!(engine.policy_hash().as_deref(), Some(good_hash.as_str()));
    }

    /// `enforce` with nothing loaded yet: the refused policy leaves the
    /// engine deny-all.
    #[test]
    fn load_enforce_cold_start_stays_deny_all() {
        let engine = LocalEngine::new();
        assert!(engine.load(TYPO, bundle(Some("enforce"))).is_err());
        assert!(engine.status().is_none());
        let r = engine.authorize(AGENT, "tool:Read", "*");
        assert_eq!(r.decision, "deny");
        assert_eq!(r.deny_code.as_deref(), Some("deny_no_policy"));
    }

    /// `warn` (the default, and what an absent mode means): the policy loads
    /// and the findings are reported.
    #[test]
    fn load_warn_accepts_and_reports() {
        for mode in [Some("warn"), None] {
            let engine = LocalEngine::new();
            assert!(engine.load(TYPO, bundle(mode)).expect("warn loads"));
            // The loaded policy decides: its broken forbid errors, and an
            // erroring forbid denies (R21).
            let r = engine.authorize(AGENT, "tool:Read", "*");
            assert_eq!(r.decision, "deny");
            assert_eq!(r.reason.as_deref(), Some("forbid_error:policy1"), "{r:?}");
            let report = engine.policy_validation_report().expect("reported");
            assert_eq!(report.mode, "warn");
            assert!(!report.rejected);
            assert!(report.errors >= 1, "{report:?}");
        }
        // A clean policy reports no findings.
        let engine = LocalEngine::new();
        engine.load(GOOD, bundle(None)).expect("loads");
        let report = engine.policy_validation_report().expect("reported");
        assert_eq!((report.errors, report.rejected), (0, false), "{report:?}");
        assert!(report.first.is_none(), "{report:?}");
    }

    /// An identity dimension named like a context v3 key (`env`) is reported
    /// at load (`reserved_dimension`, a warning: never refuses the policy).
    #[test]
    fn load_reports_reserved_dimension() {
        let mut b = bundle(Some("enforce"));
        b.schema_overlay = serde_json::from_value(serde_json::json!({
            "dimensions": [ { "attribute": "env" }, { "attribute": "region" } ]
        }))
        .expect("overlay");
        let engine = LocalEngine::new();
        assert!(
            engine.load(GOOD, b).expect("loads"),
            "a warning never refuses"
        );
        let report = engine.policy_validation_report().expect("reported");
        assert_eq!(
            (report.errors, report.warnings, report.rejected),
            (0, 1, false),
            "{report:?}"
        );
        let first = report.first.expect("finding");
        assert_eq!(first.code, "reserved_dimension");
        assert!(first.message.contains("`env`"), "{}", first.message);
    }

    /// `off`: nothing is validated, the policy loads.
    #[test]
    fn load_off_skips_validation() {
        let engine = LocalEngine::new();
        assert!(engine.load(TYPO, bundle(Some("off"))).expect("off loads"));
        let report = engine.policy_validation_report().expect("reported");
        assert_eq!((report.mode.as_str(), report.errors), ("off", 0));
    }

    /// A bundle descriptor that breaks the descriptor rules is an error.
    #[test]
    fn load_enforce_rejects_invalid_bundle_descriptor() {
        let mut b = bundle(Some("enforce"));
        let mut d: agentum_policy_model::descriptor::ToolDescriptor =
            serde_json::from_value(serde_json::json!({
                "id": "operator:mcp",
                "source": "operator",
                "match": { "names": ["mcp"] },
                "kind": "shell",
                "roles": [{ "arg": "/command", "role": "shell_command" }],
                "roles_confirmed": true
            }))
            .expect("parses");
        d.roles_confirmed = true;
        assert!(
            !agentum_policy_model::descriptor::validate_set(std::slice::from_ref(&d)).is_empty(),
            "a shell tool named `mcp` is reserved"
        );
        b.tool_descriptors = vec![d];
        let engine = LocalEngine::new();
        assert!(engine.load(GOOD, b).is_err());
        let report = engine.policy_validation_report().expect("reported");
        assert_eq!(
            report.first.map(|f| f.code).as_deref(),
            Some("invalid_descriptor")
        );
    }

    /// R23 §1.3: `action == <canonical MCP id>` matches the wire request
    /// whose context names that MCP tool (it would never match unrewritten:
    /// the canonical id is never the request action).
    #[test]
    fn load_normalizes_canonical_eq() {
        let engine = LocalEngine::new();
        engine
            .load(
                r#"permit (principal, action == Agentum::Action::"tool:mcp:github:create_issue", resource);"#,
                EnforcementBundle {
                    mcp_fence_enabled: false,
                    ..bundle(None)
                },
            )
            .expect("loads");
        // The plane resolved `github` to a registered server.
        let ctx = |server: &str| serde_json::json!({ "mcp": { "server": server, "tool": "create_issue", "registered": true } });
        let r = engine.authorize_with_context(
            AGENT,
            "tool:mcp__github__create_issue",
            "*",
            &ctx("github"),
        );
        assert_eq!(r.decision, "allow", "{r:?}");
        // A server the client merely names is `~github`: not that tool.
        let r = engine.authorize_with_context(
            AGENT,
            "tool:mcp__github__create_issue",
            "*",
            &ctx("~github"),
        );
        assert_eq!(r.decision, "deny");
        // `mcp.tool.call` likewise.
        let r = engine.authorize_with_context(
            AGENT,
            "mcp.tool.call",
            "mcp/sid-1/create_issue",
            &ctx("github"),
        );
        assert_eq!(r.decision, "allow", "{r:?}");
    }

    /// R23 §1.1: the canonical chain trusts `context.mcp.server` only when the
    /// context marks the server `registered`. The legacy
    /// `tool_call_context` writes the name the CLIENT gave its server with
    /// `registered: false`; that name must not satisfy `tool:mcp:github:*`.
    #[test]
    fn canonical_chain_requires_registered_server() {
        let engine = LocalEngine::new();
        engine
            .load(
                r#"permit (principal, action in Agentum::Action::"tool:mcp:github:*", resource);"#,
                EnforcementBundle {
                    mcp_fence_enabled: false,
                    ..bundle(None)
                },
            )
            .expect("loads");
        let legacy = agentum_llm_filter::tool_call_context("mcp__github__create_issue", "{}");
        assert_eq!(legacy["mcp"]["server"], "github", "{legacy}");
        assert_eq!(legacy["mcp"]["registered"], false, "{legacy}");
        let r =
            engine.authorize_with_context(AGENT, "tool:mcp__github__create_issue", "*", &legacy);
        assert_eq!(
            r.decision, "deny",
            "a client-given name is not a registered server: {r:?}"
        );
        // No `registered` flag at all (a pre-R23 context shape): not trusted.
        let bare = serde_json::json!({ "mcp": { "server": "github", "tool": "create_issue" } });
        let r = engine.authorize_with_context(AGENT, "tool:mcp__github__create_issue", "*", &bare);
        assert_eq!(r.decision, "deny", "{r:?}");
        // Marked registered by the plane: a member.
        let resolved = serde_json::json!({
            "mcp": { "server": "github", "tool": "create_issue", "registered": true }
        });
        let r =
            engine.authorize_with_context(AGENT, "tool:mcp__github__create_issue", "*", &resolved);
        assert_eq!(r.decision, "allow", "{r:?}");
    }

    /// R23 §3: a context built from the caller's raw arguments carries their
    /// hash; the grant the SDK computed over the raw arguments matches even
    /// though `context.arguments` is the projection (strings cut to 512
    /// bytes, nested objects, nulls dropped).
    #[test]
    fn grant_lookup_uses_the_raw_arguments_hash() {
        let engine = LocalEngine::new();
        engine
            .load("forbid (principal, action, resource);", bundle(None))
            .expect("loads");
        let raw = serde_json::json!({
            "file_path": format!("/tmp/{}", "x".repeat(700)),
            "opts": { "nested": { "deep": [1, 2, { "k": null }] }, "gone": null },
        });
        engine.record_hitl_grant(
            HitlGrantKey {
                agent_id: AGENT.to_string(),
                tool: "Write".to_string(),
                args_hash: crate::hitl::hash_args(&raw),
            },
            HitlGrantValue {
                granted_by: "ops".to_string(),
                granted_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::minutes(5),
            },
        );
        let ctx = engine.untrusted_context(
            agentum_policy_model::context::Plane::Sdk,
            "tool:Write",
            serde_json::json!({ "arguments": raw }),
        );
        assert_ne!(ctx["arguments"], raw, "the context carries the projection");
        let r = engine.authorize_with_context(AGENT, "tool:Write", "*", &ctx);
        assert_eq!(r.decision, "allow", "{r:?}");
        assert_eq!(r.note.as_deref(), Some("hitl_grant_consumed"));
    }
}
