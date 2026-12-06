use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use crossbeam_queue::ArrayQueue;

use arc_swap::ArcSwap;
use cedar_policy::{
    Authorizer, Context, Decision, EntityId, EntityTypeName, EntityUid, PolicySet, Request,
};
use sha2::{Digest, Sha256};

use agentum_core::{AgentumError, UsageEmitter, SYSTEM_TENANT_ID_STR};

use crate::entities::{action_hierarchy_entities_for, build_entities_for, AgentCedarContext};
use crate::storage::SchemaOverlayProvider;
use agentum_authz_core::schema::{
    has_errors, normalize_action_scopes, validate_with, PolicyDiagnostic, SchemaOverlay,
    ValidateOptions, ValidationMode,
};
// ENG-4 — the sqlx-free advice machinery + deny codes now live in
// `agentum-authz-core`; pull in the ones the engine body uses by their original
// bare names so the code below is unchanged. (`HitlAdvice` / `parse_require_hitl`
// are test-only here and imported in the `tests` module.)
use crate::{collect_advice, validate_advice_annotations, DenyCode};
use agentum_authz_core::{erroring_forbid, strip_json_nulls};

// ─── Policy content hash ──────────────────────────────────────────────────
//
// SHA-256 over the canonicalised text of every policy in a `PolicySet`.
// Computed once at install (never on the hot path) and round-tripped through
// every `AuthzDecision` and audit event so a reviewer can correlate any
// decision back to a specific policy version. Distinct from the per-file
// FNV-1a `hash_policy_tree` used for the reload short-circuit — that one is
// for the engine's internal "did anything change?" check; this one is the
// auditor-trusted content hash that crosses process boundaries.

/// Content hash of a `PolicySet`. SHA-256 → 32 bytes.
pub type PolicyHash = [u8; 32];

/// A `PolicySet` bundled with its content hash. Stored under `ArcSwap` so
/// readers see the set + hash atomically and writers swap them together —
/// there is no window where the cached decision's `policy_hash` could refer
/// to a `PolicySet` that is no longer the active one.
pub struct LoadedPolicy {
    pub set: PolicySet,
    pub hash: PolicyHash,
}

/// Compute the SHA-256 content hash over the canonicalised text of every
/// policy in `set`. Policies are sorted by ID before hashing so the result
/// is deterministic regardless of insertion order. Annotations are
/// preserved in `Policy::to_string()` output so a change to `@advice(...)`
/// produces a fresh hash.
///
/// # Test-only / legacy
///
/// Production reload paths use `compute_policy_hash_from_source(&str)`
/// to hash the RAW source bytes instead of Cedar's formatted output. The
/// source-bytes function is invariant to Cedar formatter changes. This
/// function remains for test helpers and edge cases that already hold a
/// parsed `PolicySet` without the underlying source string. **Do not mix
/// the two hash forms in comparison** — a `compute_policy_hash` output
/// will not equal a `compute_policy_hash_from_source` output for the same
/// logical policy.
pub fn compute_policy_hash(set: &PolicySet) -> PolicyHash {
    let mut hasher = Sha256::new();
    let mut policies: Vec<_> = set.policies().collect();
    policies.sort_by_key(|p| p.id().to_string());
    for p in policies {
        hasher.update(p.id().to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(p.to_string().as_bytes());
        hasher.update(b"\n---\n");
    }
    hasher.finalize().into()
}

/// Compute the SHA-256 content hash over RAW Cedar source bytes.
///
/// Where `compute_policy_hash(&PolicySet)` hashes the Cedar-formatted
/// representation of each policy (sensitive to whitespace/escaping
/// changes in Cedar's formatter across minor versions),
/// `compute_policy_hash_from_source` hashes the bytes the operator
/// actually wrote on disk. The hash is therefore:
///
///   - INVARIANT to Cedar formatter changes — a cedar 4.10 → 4.11 bump
///     that retouches whitespace will NOT silently invalidate every
///     cached decision across the fleet.
///   - SENSITIVE to source-level edits — `permit(p, a, r);` and
///     `permit(p,a,r);` hash differently, which is fine: an auditor wants
///     "did this exact text run?", not "did equivalent text run?".
///
/// Production reload paths (`reload`, `reload_tenant`, `load_inline`)
/// thread the source string through and call this function. The legacy
/// `compute_policy_hash(&PolicySet)` is kept for backward compatibility
/// (test helpers, edge cases) but emits a hash that's a stable function
/// of the parsed-and-reformatted text — not the source bytes.
pub fn compute_policy_hash_from_source(source: &str) -> PolicyHash {
    let mut hasher = Sha256::new();
    hasher.update(source.as_bytes());
    // `GenericArray<u8, U32>` → `[u8; 32]` via `Into`; cleaner than a
    // manual `copy_from_slice` and avoids the throwaway `let mut out`.
    hasher.finalize().into()
}

/// Hex-encode a `PolicyHash` for serialization (audit JSON, API responses,
/// metric labels). Always 64 lowercase hex characters.
#[inline]
pub fn policy_hash_hex(hash: &PolicyHash) -> String {
    hex::encode(hash)
}

/// All-zero `PolicyHash` — used for synthetic decisions emitted before the
/// engine has any loaded policies (e.g. fail-CLOSED short-circuits in
/// `evaluate_inline` parse-error branches). Auditors interpret an all-zero
/// hash as "no policy version was associated with this decision".
pub const POLICY_HASH_NONE: PolicyHash = [0u8; 32];

/// Length (in hex chars) of the truncated `policy_hash_prefix` used for
/// Prometheus label cardinality control and the dashboard's "active
/// version" stat. 8 hex chars = 32 bits = 4 billion distinct prefixes,
/// far more than any single tenant accumulates over Prometheus' default
/// retention window — but small enough to keep the gauge's label
/// cardinality bounded. Single source of truth: changing this in one
/// place automatically updates the gauge labels, the dashboard joins,
/// and the audit JSON.
pub const POLICY_HASH_PREFIX_LEN: usize = 8;

/// Truncate a hex-encoded `PolicyHash` to its first `POLICY_HASH_PREFIX_LEN`
/// characters. Used for Prometheus label values and dashboard joins.
/// Safe to call on any string — SHA-256 hex output is always 64 chars,
/// well above the prefix length, but the slice is bounds-checked so a
/// short input simply returns itself rather than panicking.
#[inline]
pub fn policy_hash_prefix(hex: &str) -> &str {
    // SHA-256 hex is always 64 chars; `policy_hash_hex` is the only
    // producer of these strings. The `min` is a belt-and-suspenders
    // guard against future callers or tests that pass shorter values.
    let end = hex.len().min(POLICY_HASH_PREFIX_LEN);
    &hex[..end]
}

// ─── Reload notification callback ─────────────────────────────────────────
//
// Every successful reload (`reload`, `reload_tenant`, `load_inline`) — no
// matter which caller triggered it (route handler, FS watcher, PG
// LISTEN/NOTIFY peer, bundle puller, default-policy writer) — fires the
// engine's optional reload callback so downstream concerns (audit emit,
// metrics, cache invalidation outside the engine) cannot drift from
// the engine's own state. The callback is invoked SYNCHRONOUSLY from the
// reload path so semantic ordering ("audit row written → state visible
// to next reader") holds; callbacks must therefore be cheap (enqueue
// to a bounded queue, no blocking I/O).

/// Structured payload handed to the reload callback.
#[derive(Debug, Clone)]
pub struct PolicyReloadNotice {
    /// Tenant whose PolicySet changed. The system tenant id is used for
    /// global reloads triggered via `reload(&policies_dir)`.
    pub tenant_id: String,
    /// SHA-256 of the previously-active set. `None` when no prior set
    /// existed (first install after process start with an empty engine).
    pub old_hash: Option<PolicyHash>,
    /// SHA-256 of the newly-installed set.
    pub new_hash: PolicyHash,
    /// Engine generation counter after the reload bumped it. Lets the
    /// callback correlate the notice with the next observed decision.
    pub generation: u64,
    /// Number of policies in the new set.
    pub policy_count: usize,
}

/// Callback invoked by `PolicyEngine` on every successful reload.
/// Stored as `Arc<dyn Fn(PolicyReloadNotice) + Send + Sync>` so the engine
/// can be cloned across threads and the callback can outlive any single
/// reload call. Set once at startup via `set_reload_callback`.
///
/// # Re-entrancy contract
///
/// The callback fires SYNCHRONOUSLY from the reload path, so it MUST NOT
/// call back into `PolicyEngine::reload*` / `load_inline` on the same
/// engine instance — that would recurse and deadlock on the per-shard
/// `DashMap` write guard. The intended use case is to enqueue a record
/// onto a non-blocking sink (`FlightRecorder::emit_blocking`) and return
/// immediately. If the caller needs to do heavier work (sign, persist,
/// network call), it must spawn a task and process the notice off-thread.
pub type ReloadCallback = dyn Fn(PolicyReloadNotice) + Send + Sync;

/// Snapshot of the engine state for a tenant. Returned by
/// `PolicyEngine::policy_info`; surfaced by `GET /policies/active/{tenant_id}`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PolicyInfo {
    /// SHA-256 hex of the active PolicySet for this tenant. Same value
    /// the engine stamps on every `AuthzDecision`.
    pub policy_hash: String,
    /// Engine-wide generation counter at read time. Lets operators
    /// correlate observed hash changes with reload events (the counter
    /// monotonically bumps on every successful reload).
    pub generation: u64,
    /// Number of policies currently installed for this tenant.
    pub policy_count: usize,
    /// `true` when this tenant has its own `PolicySet` installed;
    /// `false` when the response represents the system-tenant fallback
    /// (the engine inherits the system policies for tenants with no
    /// per-tenant overrides). Operators use this to distinguish
    /// "this tenant uploaded custom policies" from "this tenant is
    /// running on the default ruleset".
    pub is_tenant_specific: bool,
}

// ─── Decision source ──────────────────────────────────────────────────────
//
// Where in the request-path stack did this decision come from? Threaded
// through `AuthzDecision` and the audit event so dashboards can answer
// "what fraction of decisions are served from cache?" and "did failover to
// local-PDP fire correctly during the 14:32 outage?".

/// Origin of an `AuthzDecision` in the ADR-0010 plane taxonomy.
///
/// Per ADR-0014, the audit `decision_source` vocabulary is the canonical set
/// of plane IDs (`inproc`, `proxy`, `mcp_gateway`, …). The central Cedar
/// engine — whether it served a cache hit or a fresh evaluation — is the
/// **in-process** plane, so both collapse to [`DecisionSource::Inproc`].
/// Cache-hit-vs-miss is no longer smeared into this field; it lives in the
/// dedicated [`AuthzDecision::cache_hit`] boolean (mirrored to the audit
/// event's `cache_hit` column, ADR-0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionSource {
    /// Decision produced by the in-process central Cedar engine (cache hit or
    /// full evaluation — distinguished by [`AuthzDecision::cache_hit`]).
    Inproc,
}

impl DecisionSource {
    /// Stable lowercase string used in audit rows, Prometheus labels, and
    /// SDK API responses. Match the value verbatim — the `LowCardinality`
    /// ClickHouse column relies on the constant set being small and stable.
    /// One of ADR-0010's seven canonical plane IDs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inproc => "inproc",
        }
    }
}

/// PG LISTEN/NOTIFY channel for cross-process Cedar policy reload fanout.
///
/// The API process emits `pg_notify('agentum_policy_reload', '<payload>')`
/// after a successful in-process reload; gateway replicas `LISTEN` on this
/// channel and call the matching reload variant locally. Payload is either a
/// JSON-encoded [`PolicyReloadPayload`] or the wildcard string `"*"` (global
/// reload). For backward compatibility consumers also accept a bare tenant_id
/// UUID string during rolling deploys.
///
/// **Single source of truth.** Both the API NOTIFY emit sites and the gateway
/// LISTEN handler import this constant — never use a string literal at the
/// call site.
pub const POLICY_RELOAD_CHANNEL: &str = "agentum_policy_reload";

/// Structured JSON payload for `pg_notify(POLICY_RELOAD_CHANNEL, ...)`.
///
/// Known `reason` values (see [`KNOWN_REASONS`]):
/// - `tenant_policy_update` — Cedar policy upsert/delete via `routes/policies.rs`.
/// - `agent_status_change` — lifecycle transitions (suspend/quarantine/kill/update_status).
/// - `session_revoked` — session revocation.
/// - `vendor_rail_update` — vendor rails.
/// - `bundle_signing_key_rotated` — bundle key rotation.
///
/// Consumers must treat unknown reasons as `tenant_policy_update` (fail-safe:
/// still refresh) and emit `warn!` so misspelled reasons surface in logs.
///
/// The struct is intentionally backward-compatible: producers may emit only
/// `tenant_id` (other fields default); consumers tolerate trailing/unknown
/// fields via `serde`'s default lenient deserialization.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PolicyReloadPayload {
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default = "default_policy_reload_reason")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
}

fn default_policy_reload_reason() -> String {
    "tenant_policy_update".to_string()
}

/// Allowlist of `reason` values understood by consumers.
///
/// New producers must add their reason here in the same change that adds the
/// emit site, so consumers warn rather than silently drop. The string-not-enum
/// choice is deliberate: producers land independently and
/// we don't want to gate them on a coordinated enum extension.
pub const KNOWN_REASONS: &[&str] = &[
    "tenant_policy_update",
    "agent_status_change",
    "session_revoked",
    "vendor_rail_update",
    "bundle_signing_key_rotated",
];

// ── Schema-reload + capability-reload channels ─────────────────────────────
//
// Sibling channels to `POLICY_RELOAD_CHANNEL`. The API process's bridges
// (`policy_reload_bridge::run_schema_reload_bridge` /
// `run_capability_reload_bridge`) LISTEN here and fan each notification into
// `PolicyStore.live` as a typed `UrgentEvent` variant. Payloads are JSON-only
// — no bare-`"*"` fallback (these channels are always tenant-scoped).

/// PG LISTEN/NOTIFY channel for schema swaps (identity_schema +
/// entity_types). Producers fire after a successful schema apply step; the
/// API process bridges this into an `UrgentEvent::SchemaChanged` on the
/// process-local SSE `live` channel.
pub const SCHEMA_RELOAD_CHANNEL: &str = "agentum_schema_reload";

/// JSON payload for `pg_notify(SCHEMA_RELOAD_CHANNEL, ...)`.
/// Mirrors the shape and lenient deserialization of [`PolicyReloadPayload`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SchemaReloadPayload {
    pub tenant_id: String,
    pub schema_version: i64,
    pub schema_hash: String,
    #[serde(default = "default_schema_reload_reason")]
    pub reason: String,
}

fn default_schema_reload_reason() -> String {
    "schema_changed".to_string()
}

/// PG LISTEN/NOTIFY channel for per-scope capability-set
/// invalidation. Producers fire after a toggle write; the API process
/// bridges this into an `UrgentEvent::CapabilityEffectiveSetChanged` on
/// the SSE `live` channel.
pub const CAPABILITY_RELOAD_CHANNEL: &str = "agentum_capability_reload";

/// PG LISTEN/NOTIFY channel for `role_grants` invalidations.
/// Producers (routes that mutate `role_grants`) fire
/// `pg_notify('agentum_role_grants_reload', '')` inside the same
/// transaction that wrote the row; the API process bridges this into
/// a coarse `EffectiveActionsCache::invalidate_all()`. Payload is
/// intentionally empty — per-key invalidation is not worth the
/// payload-parsing cost at v1 write rates.
pub const ROLE_GRANTS_RELOAD_CHANNEL: &str = "agentum_role_grants_reload";

/// PG LISTEN/NOTIFY channel for add-on enable/disable toggles. Producers
/// (the addon HTTP routes in `crates/agentum-api/src/routes/addons.rs`) fire
/// `pg_notify('agentum_addon_state_reload', '<addon_id>:<scope>:<scope_id>')`
/// after a successful state write. The API process bridges this into a
/// targeted refresh of the process-local `AddonStateCache` so enforcement
/// consumers (rule engine, SIEM dispatcher, enforcement-bundle builder) pick
/// up toggle changes within the notify-fanout latency window (~ms in
/// practice). Payload is the colon-delimited `addon_id:scope:scope_id` form
/// the routes already emit (NOT JSON) — the bridge parses it positionally.
pub const ADDON_STATE_RELOAD_CHANNEL: &str = "agentum_addon_state_reload";

/// PG LISTEN/NOTIFY channel for cross-replica `RouteCache` invalidation
/// (OPEN-13). Producers (the agent/project write paths in
/// `crates/agentum-api/src/routes/agents.rs` + `routes/projects.rs`) fire
/// `pg_notify('agentum_route_cache_bust', '<tenant_id>')` alongside their
/// local `RouteCache::bump_tenant`. Every API replica LISTENs here and calls
/// `bump_tenant` so peers' L2 (Redis) route entries become unreachable within
/// the notify-fanout window rather than serving stale data for up to
/// `L2_TTL_SECS` (60s). Payload is the bare `tenant_id` string (no JSON); an
/// empty payload triggers a blunt global `invalidate_all`. Best-effort, same
/// posture as the five sibling reload bridges.
pub const ROUTE_CACHE_BUST_CHANNEL: &str = "agentum_route_cache_bust";

/// JSON payload for `pg_notify(CAPABILITY_RELOAD_CHANNEL, ...)`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CapabilityReloadPayload {
    pub tenant_id: String,
    pub scope_value: String,
    pub capability_set_hash: String,
    #[serde(default = "default_capability_reload_reason")]
    pub reason: String,
}

fn default_capability_reload_reason() -> String {
    "capability_effective_set_changed".to_string()
}

/// PG LISTEN/NOTIFY channel for agent lifecycle transitions
/// (`AgentSuspended` / `AgentActivated`). Producers: every
/// `publish_urgent(AgentSuspended/AgentActivated{..})` call site in
/// `crates/agentum-api/src/routes/agents.rs`. The API bridge
/// (`run_agent_lifecycle_bridge`) LISTENs here and fans each notification
/// into the process-local `PolicyStore.live` broadcast channel as the
/// corresponding typed `UrgentEvent` variant. JSON-only; no bare-string
/// fallback (net-new channel, always tenant-scoped).
pub const AGENT_LIFECYCLE_CHANNEL: &str = "agentum_agent_lifecycle";

/// JSON payload for `pg_notify(AGENT_LIFECYCLE_CHANNEL, ...)`.
/// `event_kind` is either `"agent_suspended"` or `"agent_activated"`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AgentLifecyclePayload {
    pub tenant_id: String,
    pub agent_id: String,
    /// `"agent_suspended"` | `"agent_activated"`
    pub event_kind: String,
}

/// PG LISTEN/NOTIFY channel for HITL grant delivery across replicas.
/// Producer: `emit_hitl_grant_notify` in `routes/policy_distribution.rs`,
/// called from `routes/hitl.rs::decide_request` after a finalised
/// `tool:` approval. The API bridge (`run_hitl_grant_bridge`) LISTENs here
/// and fans each notification into `PolicyStore.live` as
/// `UrgentEvent::HitlGrant`. JSON-only; net-new channel.
pub const HITL_GRANT_CHANNEL: &str = "agentum_hitl_grant";

/// JSON payload for `pg_notify(HITL_GRANT_CHANNEL, ...)`.
/// Field names and types are a strict projection of `UrgentEvent::HitlGrant`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HitlGrantNotifyPayload {
    pub tenant_id: String,
    pub agent_id: String,
    pub tool: String,
    pub args_hash: String,
    pub granted_by: String,
    /// RFC3339.
    pub expires_at: String,
    pub request_id: String,
}

/// C3-01: PG LISTEN/NOTIFY channel for explicit HITL DENY delivery across
/// replicas. Producer: `emit_hitl_deny_notify` in
/// `routes/policy_distribution.rs`, called from `routes/hitl.rs::decide_request`
/// when an approval is DENIED. The API bridge (`run_hitl_deny_bridge`) LISTENs
/// here and fans each notification into `PolicyStore.live` as
/// `UrgentEvent::HitlDeny`, which a PDP consumes to release the held pre-flight
/// request immediately (instead of waiting out the hold-window timeout).
/// JSON-only; net-new channel.
pub const HITL_DENY_CHANNEL: &str = "agentum_hitl_deny";

/// JSON payload for `pg_notify(HITL_DENY_CHANNEL, ...)`.
/// Field names and types are a strict projection of `UrgentEvent::HitlDeny`.
/// Carries the same `(agent_id, tool, args_hash)` key the PDP registered for
/// the pre-flight hold so the deny releases the exact held request; no grant
/// fields (a deny grants nothing).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HitlDenyNotifyPayload {
    pub tenant_id: String,
    pub agent_id: String,
    pub tool: String,
    pub args_hash: String,
    pub request_id: String,
}

// ─── Cached EntityTypeNames ────────────────────────────────────────────────
// Parsed once at startup; cloned cheaply per request instead of re-parsing.

static AGENT_TYPE: OnceLock<EntityTypeName> = OnceLock::new();
static ACTION_TYPE: OnceLock<EntityTypeName> = OnceLock::new();
static RESOURCE_TYPE: OnceLock<EntityTypeName> = OnceLock::new();

#[inline]
fn agent_type() -> EntityTypeName {
    AGENT_TYPE
        .get_or_init(|| EntityTypeName::from_str("Agentum::Agent").expect("valid Cedar type"))
        .clone()
}

#[inline]
fn action_type() -> EntityTypeName {
    ACTION_TYPE
        .get_or_init(|| EntityTypeName::from_str("Agentum::Action").expect("valid Cedar type"))
        .clone()
}

#[inline]
fn resource_type() -> EntityTypeName {
    RESOURCE_TYPE
        .get_or_init(|| EntityTypeName::from_str("Agentum::Resource").expect("valid Cedar type"))
        .clone()
}

// ─── Thread-local cached timestamp ─────────────────────────────────────────
//
// `SystemTime::now()` makes a `clock_gettime` syscall (~20 ns).  On the Cedar
// cache-miss path this fires for every unique (agent, action, resource) triple.
// Caching the result per-thread avoids repeated stores when the same second is
// seen multiple times — keeping the cache line warm and avoiding redundant writes.
// The 1-second resolution is adequate for the coarse "last seen" accounting.

/// Returns the current Unix time in seconds, with per-thread caching.
///
/// Calls `SystemTime::now()` on every invocation but skips the thread-local
/// store when the second has not changed — keeping the TLS cache line warm
/// and avoiding unnecessary writes.  All call sites use 1-second granularity.
#[inline]
fn cached_unix_secs() -> u64 {
    use std::cell::Cell;
    thread_local! {
        static CACHED: Cell<u64> = const { Cell::new(0) };
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    CACHED.with(|c| {
        if c.get() != now {
            c.set(now);
        }
        now
    })
}

// ─── Context hasher ────────────────────────────────────────────────────────

/// Compute a stable u64 hash of the authz context fields using ahash (AES-NI).
///
/// Callers build this hash from the raw field values **before** constructing
/// `serde_json::json!({...})`, avoiding the JSON serialization that the old
/// `decision_cache_key` required on every `evaluate()` call.
///
/// # Usage
/// ```ignore
/// let context_hash = hash_authz_context(&[
///     ("path", &req.path),
///     ("session_id", &session_id),
///     ("trust_level", &trust_level_str),
/// ]);
/// ```
pub fn hash_authz_context(fields: &[(&str, &str)]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = ahash::AHasher::default();
    for (k, v) in fields {
        k.hash(&mut hasher);
        v.hash(&mut hasher);
    }
    hasher.finish()
}

/// Fold an [`AgentCedarContext::fingerprint`](crate::AgentCedarContext::fingerprint)
/// into an existing context hash so the decision-cache key covers the agent's
/// entity attributes (capabilities / status / declared_tools / MCP mapping).
///
/// Callers of [`PolicyEngine::evaluate_with_context_cached`] MUST mix the
/// fingerprint into `AuthzRequest.context_hash` — two requests that differ
/// only in agent attributes would otherwise collide in the cache and serve
/// each other's decision (policies.md §2). In-process determinism only (the
/// decision cache is per-process); not a stable on-the-wire hash.
pub fn mix_context_fingerprint(context_hash: u64, fingerprint: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    context_hash.hash(&mut h);
    // Disambiguator so a fingerprint folded in here can't shadow a legacy
    // `(attr, value)` pair (mirrors the "dim:" prefix in
    // hash_authz_context_with_dims).
    "agent_ctx_fp:".hash(&mut h);
    fingerprint.hash(&mut h);
    h.finish()
}

/// R23 §1.2: fold the request's MCP identity (`context.mcp.server`,
/// `context.mcp.tool`) into a context hash.
///
/// The identity decides whether the action is under a canonical MCP chain
/// (`tool:mcp:<server>:<tool>` → …), but callers compute `context_hash`
/// from the fields they choose, and none of them includes `mcp`. Two
/// requests with the same action and resource for different MCP tools
/// would otherwise share one cached decision. [`PolicyEngine::evaluate`]
/// and [`PolicyEngine::evaluate_with_context_cached`] apply it to every
/// request; a caller of [`PolicyEngine::check_cached`] passes
/// `mix_mcp_identity(context_hash, &context)` to find those entries.
/// Unchanged when the context names no identity, so every key computed
/// before R23 (and the warm-up keys) stays as it was.
pub fn mix_mcp_identity(context_hash: u64, context: &serde_json::Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mcp = context.get("mcp").and_then(serde_json::Value::as_object);
    let field = |name: &str| {
        mcp.and_then(|m| m.get(name))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let (server, tool) = (field("server"), field("tool"));
    if server.is_empty() && tool.is_empty() {
        return context_hash;
    }
    let mut h = ahash::AHasher::default();
    context_hash.hash(&mut h);
    "mcp_identity:".hash(&mut h);
    server.hash(&mut h);
    tool.hash(&mut h);
    h.finish()
}

/// The decision-cache key of a request: [`decision_cache_key`] with the
/// MCP identity of its context folded in ([`mix_mcp_identity`]).
fn decision_key_for(req: &AuthzRequest<'_>) -> DecisionKey {
    decision_cache_key(
        req.tenant_id,
        req.agent_id,
        req.action,
        req.resource,
        mix_mcp_identity(req.context_hash, &req.context),
    )
}

/// Fold tenant identity-schema dimensions into the context hash
/// alongside the legacy `(attr, value)` pairs.
///
/// Two `AuthzRequest`s identical except for their `dimensions` map MUST
/// produce different `context_hash` values, or the decision cache will
/// serve dimension-A's decision to a dimension-B request. The
/// `"dim:"` disambiguator prefix folded in before each `(attr, value)`
/// triple guarantees that a legacy pair `("account", "x")` does NOT
/// collide with `dimensions["account"] = "x"`.
///
/// **Cache parity invariant** — `hash_authz_context_with_dims(p, &BTreeMap::new())`
/// returns the same `u64` as `hash_authz_context(p)` for the same pair
/// slice `p`. Existing dimension-unaware callers can migrate to this
/// helper without invalidating any live cache entries.
pub fn hash_authz_context_with_dims(
    pairs: &[(&str, &str)],
    dimensions: &BTreeMap<String, String>,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = ahash::AHasher::default();
    for (k, v) in pairs {
        k.hash(&mut hasher);
        v.hash(&mut hasher);
    }
    // `BTreeMap` iterates in key order — deterministic, no sort needed.
    for (k, v) in dimensions {
        // Disambiguator prefix so a legacy pair `("account", X)` does not
        // collide with `dimensions["account"] = X`.
        "dim:".hash(&mut hasher);
        k.hash(&mut hasher);
        v.hash(&mut hasher);
    }
    hasher.finish()
}

// ─── Dimension-collision warning ─────────────────────────────────────────────

/// Tenant + attribute pairs we've already warned about. Bounded in practice
/// by `(tenant count × distinct colliding attrs per tenant)` — operators
/// don't accidentally collide with thousands of legacy keys, so the
/// unboundedness is theoretical. If it ever matters, the right fix is to
/// reject these collisions at policy/schema install time, not to
/// evict warnings here.
static DIMENSION_COLLISION_SEEN: once_cell::sync::Lazy<dashmap::DashMap<(String, String), ()>> =
    once_cell::sync::Lazy::new(dashmap::DashMap::new);

/// Emit a `WARN` log the FIRST time we observe a collision between a
/// dimension key and an existing `req.context` key for a given
/// `(tenant_id, attr)`. Subsequent calls with the same pair are silent —
/// these collisions are operator manifest bugs (the tenant schema's
/// `cedar.attribute` reuses a legacy reserved name) and we want one loud
/// warning per (tenant, attr), not one per request.
///
/// Dedup key is `(tenant_id, attr)`. Agent ID is logged for triage but is
/// NOT part of the dedup key — collisions are tenant-schema-level, not
/// agent-level.
///
/// A future change will move this check to policy/schema install time and
/// reject the collision outright; until then this is the runtime tripwire.
fn log_dimension_collision(tenant_id: &str, agent_id: &str, attr: &str) {
    let key = (tenant_id.to_owned(), attr.to_owned());
    // `DashMap::insert` returns the previous value (or `None` if absent).
    // We treat `None` (first insert) as "this is the first time we've seen
    // this collision" and emit. Subsequent identical inserts return
    // `Some(())` and we stay silent.
    if DIMENSION_COLLISION_SEEN.insert(key, ()).is_none() {
        tracing::warn!(
            tenant_id,
            attr,
            agent_id,
            "dimension key collides with existing context key; dropped from \
             Cedar context, still emitted to audit. Manifest bug — fix \
             cedar.attribute in tenant schema."
        );
    }
}

/// Test-only probe — has the `(tenant_id, attr)` pair already been logged?
///
/// Exposed so unit tests can assert dedup behaviour without capturing
/// `tracing` events (no `tracing-test` dev-dep in this crate today).
#[cfg(test)]
pub(crate) fn is_dimension_collision_seen(tenant_id: &str, attr: &str) -> bool {
    DIMENSION_COLLISION_SEEN.contains_key(&(tenant_id.to_owned(), attr.to_owned()))
}

/// Test-only reset — empties the dedup set so tests don't interfere with
/// each other through this process-global state.
#[cfg(test)]
pub(crate) fn reset_dimension_collision_seen() {
    DIMENSION_COLLISION_SEEN.clear();
}

// ─── Cache key ─────────────────────────────────────────────────────────────

/// Zero-allocation decision cache key.
///
/// Replaces the heap-allocated `String` key (which required a
/// `String::with_capacity` + 3 × `push_str` + `write!` on every `evaluate()`)
/// with a 32-byte struct of four independent u64 hashes living entirely on the
/// stack.  Key construction drops from ~100 ns to ~5 ns.
///
/// Collision risk: vanishingly small — two independent 64-bit hashes would both
/// need to collide simultaneously. In practice this is safer than SHA-256
/// for cache purposes (not a security boundary).
#[derive(Debug, Hash, Eq, PartialEq, Clone, Copy)]
struct DecisionKey {
    tenant_hash: u64,
    agent_hash: u64,
    action_hash: u64,
    resource_hash: u64,
    context_hash: u64,
}

#[inline]
fn hash_str(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = ahash::AHasher::default();
    s.hash(&mut h);
    h.finish()
}

#[inline]
fn decision_cache_key(
    tenant_id: &str,
    agent_id: &str,
    action: &str,
    resource: &str,
    context_hash: u64,
) -> DecisionKey {
    DecisionKey {
        tenant_hash: hash_str(tenant_id),
        agent_hash: hash_str(agent_id),
        action_hash: hash_str(action),
        resource_hash: hash_str(resource),
        context_hash,
    }
}

#[derive(Debug)]
pub struct AuthzRequest<'a> {
    pub tenant_id: &'a str,
    pub agent_id: &'a str,
    pub action: &'a str,   // e.g. "tool:stripe.charges.read" or "http.outbound"
    pub resource: &'a str, // e.g. "stripe-api" or hostname
    pub context: serde_json::Value,
    /// Pre-computed ahash of the context fields — avoids `serde_json::to_string`
    /// on every `evaluate()` call. Use `hash_authz_context()` to compute.
    /// Pass `0` for an empty context (e.g. in tests and pre-warming).
    pub context_hash: u64,
    /// Tenant identity-schema dimensions. Keys are
    /// Cedar-attribute names declared in the manifest (e.g. `"account"`,
    /// not `"account_id"`). Empty when the caller has no manifest-aware
    /// resolver in place. MUST be folded into `context_hash` by the
    /// constructing caller via `hash_authz_context_with_dims` or the
    /// decision cache will serve stale entries for requests that differ
    /// only in dimensions.
    pub dimensions: BTreeMap<String, String>,
}

// `DenyCode` was extracted to `agentum-authz-core` (ENG-4) and is re-exported
// from this crate's root (see `lib.rs`). It is imported below for use by
// `AuthzDecision` and the engine's deny sites.

#[derive(Debug, Clone)]
pub struct AuthzDecision {
    pub outcome: Outcome,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    /// Categorical machine-readable deny code. `None` on allow.
    /// Populated at every deny site so operator UX (synthetic notices,
    /// dashboard counters, support-ticket triage) can branch on category
    /// rather than parsing the free-text `reason`. The wire form is
    /// stable; see [`DenyCode::as_str`].
    pub deny_code: Option<DenyCode>,
    /// Values of `@advice("…")` annotations on every policy that contributed
    /// to the decision. Empty when no matching policy carried an `advice`
    /// annotation, or when the decision short-circuited (context parse error,
    /// malformed request).
    ///
    /// Primary use: SDK middleware checks for `require_hitl[:params]` and
    /// escalates to `session.requestApproval(...)` instead of returning 403.
    /// Order mirrors the `diagnostics().reason()` iteration order — stable
    /// across repeated evaluations of the same policy set.
    pub advice: Vec<String>,
    /// SHA-256 content hash of the `PolicySet` that produced this decision.
    /// Round-tripped from the `LoadedPolicy` resolved at evaluation time —
    /// always populated, never `Option`. For synthetic decisions emitted
    /// before any policy is loaded this is `POLICY_HASH_NONE` (all zeros).
    /// Surfaced via `policy_hash_hex(&decision.policy_hash)` at API and
    /// audit boundaries so reviewers can correlate any decision back to the
    /// exact policy version that produced it.
    pub policy_hash: PolicyHash,
    /// Which enforcement plane produced this decision. Always
    /// [`DecisionSource::Inproc`] for the central engine (ADR-0014); the
    /// cache-hit-vs-miss distinction lives in [`Self::cache_hit`], not here.
    pub decision_source: DecisionSource,
    /// `true` when this decision was served from the in-process decision
    /// cache rather than a fresh Cedar evaluation. Set by `evaluate` /
    /// `check_cached` on a cache hit; mirrored to the audit event's
    /// `cache_hit` column so dashboards can compute cache-effectiveness
    /// without parsing `decision_source` (ADR-0014).
    pub cache_hit: bool,
}

impl AuthzDecision {
    /// `true` iff this is a Cedar **default deny**: the policy set was
    /// evaluated and NO permit and NO forbid matched. The same
    /// classification as the PDP's `AuthzResult::is_default_deny`.
    ///
    /// R23 §7 uses it for program requests on the cloud planes (gateway,
    /// MCP gateway, SDK), which are evaluated forbid-only: such a request
    /// denies its tool call only when a `forbid` produced the deny, so an
    /// existing policy that permits `tool:bash` and has no permit for
    /// `tool:bash:kubectl:get` keeps working.
    ///
    /// Everything else that denies is NOT a default deny: a matching
    /// `forbid` (named in `rule_id`, cold and cached alike), an erroring
    /// `forbid` (`forbid_error:<id>`, also named in `rule_id`), a deny
    /// while a `permit` errored (`reason` holds the evaluation error), a
    /// tenant with no policy at all ([`DenyCode::NoPolicy`]) and every
    /// structural deny (invalid context or request). Pure classification
    /// of a decision already made.
    pub fn is_default_deny(&self) -> bool {
        self.outcome == Outcome::Deny
            && self.rule_id.is_none()
            && self.reason.is_none()
            && self.deny_code == Some(DenyCode::CedarPolicy)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Allow,
    Deny,
}

/// Thread-safe Cedar policy engine with lockless reads and a decision cache.
///
/// # Concurrency model
/// The active `PolicySet` is stored behind [`ArcSwap`], giving readers a
/// single atomic load with no lock.  Writers atomically swap in a new
/// `Arc<PolicySet>` and bump a generation counter.
///
/// # Decision cache
/// Cedar decisions are cached by `(principal, action, resource, context_hash)`.
/// Including the context hash ensures context-dependent policies (e.g. path-based
/// rules) are evaluated correctly rather than returning a stale cached decision.
/// Stale entries (generation mismatch) are silently re-run and overwritten.
/// Max number of (agent, action, resource) triples kept for speculative re-warm.
const RECENT_REQUESTS_CAP: usize = 512;
/// Top-K triples to pre-warm on session start (predictive warming).
const PRE_WARM_TOP_K: usize = 20;
/// Maximum number of (agent_id, action, resource) triples stored in `triple_freq`.
///
/// Without a cap this map grows as O(agents × actions × resources).  At 10 k
/// agents × 7 actions × 50 upstream hosts the map would consume ~500 MB.  When
/// this limit is hit, new triples are silently dropped (existing entries continue
/// to be updated), degrading predictive warm accuracy for rare triples while
/// preventing unbounded memory growth.
const MAX_TRIPLE_FREQ_ENTRIES: usize = 10_000;

pub struct PolicyEngine {
    /// The canonical storage backend for Cedar
    /// policies. Always set — constructed by `new(&Path)` as an
    /// `FsPolicyStore` for back-compat, or by `with_store(store)` with
    /// any `PolicyStore` impl (typically `PgPolicyStore` for
    /// `backend=postgres`).
    ///
    /// All reload paths (`reload`, `reload_tenant`) route through this
    /// store. The legacy filesystem-walking code in
    /// `load_policies_from_dir_with_source` is reachable only via
    /// `FsPolicyStore` now, preserving exact previous semantics for
    /// the default backend while letting `PgPolicyStore` substitute
    /// transparently.
    store: Arc<dyn crate::storage::PolicyStore>,
    authorizer: Authorizer,
    /// System-tenant `LoadedPolicy` (PolicySet + content hash). Hash is
    /// computed at install time and round-trips through every decision.
    policy_set: ArcSwap<LoadedPolicy>,
    /// Per-tenant `LoadedPolicy` overrides. When a tenant has policies stored
    /// here, they are used instead of the global `policy_set`. Lazy-loaded
    /// from the policies_dir/<tenant_id>/ subdirectory on first access. Each
    /// tenant carries its own content hash.
    tenant_policies: dashmap::DashMap<String, Arc<ArcSwap<LoadedPolicy>>>,
    /// Lock-free decision cache using papaya (epoch-based reclamation).
    /// Readers never block writers; no resize stalls under high concurrency.
    decision_cache: papaya::HashMap<DecisionKey, (AuthzDecision, u64)>,
    /// Bumped on every policy change; used to detect stale cache entries.
    generation: AtomicU64,
    /// Lock-free ring buffer of recently-seen (agent_id, action, resource) triples.
    /// After a policy reload, these are speculatively re-evaluated in the background
    /// to keep the decision cache warm before real traffic arrives.
    /// Uses ArrayQueue (MPMC, bounded, wait-free push/pop) instead of
    /// Mutex<VecDeque> — eliminates per-miss lock acquisition on the hot path.
    recent_requests: ArrayQueue<(String, String, String)>,
    /// Frequency counter for (agent_id, action, resource) triples.
    /// Value is `(count, last_seen_unix_secs, sample_context_hash)`.
    /// Uses DashMap (per-shard RwLock) instead of a single global Mutex<HashMap>
    /// — concurrent updates contend on at most one shard instead of the whole map.
    triple_freq: dashmap::DashMap<(String, String, String), (u64, u64, u64)>,
    /// Per-agent Unix timestamp (secs) of the last background speculative warm.
    /// Enforces a 30-second per-agent cooldown in `background_warm_after_miss`
    /// to prevent thundering-herd warm storms on policy reload or burst traffic.
    last_warm: dashmap::DashMap<String, u64>,
    /// Optional reload callback. Fires on every successful reload
    /// regardless of trigger (route handler, FS watcher, PG LISTEN peer,
    /// bundle puller, default-policy writer). Set once at startup via
    /// `set_reload_callback`; absent until then. `OnceLock` is the right
    /// shape — the callback is installed during `AppState::new` and never
    /// swapped at runtime; readers do a single non-blocking load.
    reload_callback: OnceLock<Arc<ReloadCallback>>,
    /// Per-tenant tracker of the last-seen `policy_hash_prefix` so
    /// `record_reload_metrics` can zero out the old gauge before pinning
    /// the new one to 1. Scoped to the engine instance (not a process
    /// global) so unit tests that share a process don't race on the
    /// same map.
    last_hash_prefix: dashmap::DashMap<String, String>,
    /// Optional `usage_events` emitter (`policy.evaluation`). Set
    /// post-construction via
    /// [`PolicyEngine::with_usage_emitter`] so existing tests that build
    /// engines without an emitter continue to compile unchanged. When
    /// `None`, `evaluate` is silent for billing — the decision-side
    /// behaviour is unaffected. When `Some`, `evaluate` calls
    /// `emit_best_effort` AFTER the decision is computed (fire-and-
    /// forget because `evaluate` returns `AuthzDecision`, not a
    /// `Result`).
    usage_emitter: Option<Arc<UsageEmitter>>,
    /// Has `emit_bootstrap_observation` already run on this engine?
    ///
    /// Without this guard, any code path that calls bootstrap_observation
    /// more than once produces a flood of duplicate `PoliciesReloaded`
    /// audit events — one per tenant per call. This can happen when an
    /// unrelated polling loop triggers many calls, flooding the audit log
    /// with `old_hash=None, new_hash=<empty SHA-256>` rows that all
    /// describe the same engine state.
    ///
    /// `AtomicBool` + compare_exchange gives us a strict "first caller
    /// wins, all others are no-ops" semantic. The flag is per-engine
    /// (not process-global), so a fresh engine in a test or alt-binary
    /// gets its own bootstrap window.
    bootstrap_emitted: std::sync::atomic::AtomicBool,
    /// OPEN-31 — optional dimension-aware warm-up provider. When `Some`,
    /// every cache warm-up site fans out over the agent's top-N active
    /// scope-value dimension maps so warmed entries are keyed to the same
    /// `context_hash` a live dimension-bearing request will produce. When
    /// `None`, warm-up falls back to the legacy single empty-dimension
    /// evaluation (preserving behaviour for tests + tenants without an S1
    /// schema). Installed in production via
    /// [`PolicyEngine::with_scope_value_provider`] from `AppState::new`.
    scope_value_provider: Option<Arc<dyn crate::cache_warmup::ScopeValueProvider>>,
    /// R23 §6.4 — where the schema overlay (identity dimensions, tool
    /// descriptors) and the validation mode of a tenant come from when a
    /// stored policy row is validated at load. `None` (unit tests, a
    /// process that has not installed one): rows are validated against the
    /// base schema in `warn` mode, and an unknown top-level attribute is a
    /// warning. Installed via [`PolicyEngine::with_schema_overlay_provider`].
    schema_overlay_provider: Option<Arc<dyn SchemaOverlayProvider>>,
    /// R23 §6.4 — per `(tenant, agent)` row: what the last schema
    /// validation of its source found. See [`RowSchemaState`].
    row_schema_state: dashmap::DashMap<(String, String), RowSchemaState>,
    /// R23 §6.4 — how many times a stored row was schema-validated (each
    /// one is CPU work on a blocking thread; tests check that unchanged
    /// rows are not validated again).
    schema_validations: AtomicU64,
}

/// What the engine remembers about the schema validation of one stored
/// policy row (R23 §6.4).
///
/// Only a validation against the agent's real overlay (or with no
/// provider installed at all) is remembered. When the provider fails, the
/// row is validated leniently for this reload only and validated again on
/// the next, so a transient overlay-store error never whitelists a row.
#[derive(Debug, Clone, Default)]
struct RowSchemaState {
    /// Hash of the row source that last validated without an error. A
    /// reload whose row still has this hash skips the validation (and the
    /// overlay lookup): a reload of a large tenant re-validates only what
    /// changed. (A later change of the agent's identity schema or tool
    /// descriptors is not noticed until the row changes or the process
    /// restarts; what the row then reads that no longer exists errors at
    /// evaluation, which denies.)
    valid_hash: Option<PolicyHash>,
    /// The row source that last validated, whatever the mode: it is what
    /// the engine loads in `enforce` mode in place of a row that no longer
    /// validates (also right after a tenant switched from `warn`).
    last_good: Option<String>,
    /// The row source and overlay whose validation last found an error:
    /// while neither changes, the row is not validated again.
    failed: Option<RowFailure>,
    /// Hash of the row source whose diagnostics were last logged, so a row
    /// is reported once and not on every reload.
    logged_hash: Option<PolicyHash>,
}

/// A validation of a row that found an error (see [`RowSchemaState`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowFailure {
    row_hash: PolicyHash,
    overlay_digest: PolicyHash,
    /// The source parses (the errors are schema errors, not syntax).
    parses: bool,
}

/// What one schema validation of a row found (R23 §6.4).
enum RowCheck {
    Clean,
    Errors {
        parses: bool,
        count: usize,
        code: String,
        message: String,
        line: Option<u32>,
        column: Option<u32>,
    },
}

impl PolicyEngine {
    /// Construct an engine backed by the provided [`PolicyStore`].
    ///
    /// Production: pass [`PgPolicyStore`](crate::storage::PgPolicyStore).
    /// Tests: pass [`MemoryPolicyStore`](crate::storage::MemoryPolicyStore).
    ///
    /// Performs an initial load of every tenant's policies from the
    /// store so the engine is "ready to serve" before any HTTP route
    /// hits it. Per-tenant load failures are logged and the offending
    /// tenant falls through to deny-all rather than aborting the whole
    /// init — same posture as the legacy FS reload path.
    ///
    /// # Failure modes
    ///
    /// - `AgentumError::Gateway` for store IO failures (system tenant only)
    /// - `AgentumError::PolicyParse` for system-tenant Cedar parse errors
    ///
    /// `PolicyEngine::with_memory_store()` is a thin convenience for
    /// tests that don't want to build the store themselves.
    pub async fn new(store: Arc<dyn crate::storage::PolicyStore>) -> Result<Self, AgentumError> {
        // Load system tenant (if any policies exist).
        let system_policies = store
            .list_tenant_policies(SYSTEM_TENANT_ID_STR)
            .await
            .map_err(|e| AgentumError::Gateway(format!("policy store: list system tenant: {e}")))?;
        let (policy_set, source) = build_policy_set_from_sources(
            &system_policies
                .iter()
                .map(|p| p.cedar_source.as_str())
                .collect::<Vec<_>>(),
        )?;
        validate_advice_annotations(&policy_set, SYSTEM_TENANT_ID_STR)?;
        let policy_hash = compute_policy_hash_from_source(&source);
        let loaded = LoadedPolicy {
            set: policy_set,
            hash: policy_hash,
        };

        // Load every other tenant. Per-tenant errors → deny-all empty
        // set, matching `new(&Path)` behaviour.
        let tenant_policies: dashmap::DashMap<String, Arc<ArcSwap<LoadedPolicy>>> =
            dashmap::DashMap::new();
        let tenants = store
            .list_tenants()
            .await
            .map_err(|e| AgentumError::Gateway(format!("policy store: list tenants: {e}")))?;
        for tenant_id in tenants {
            if tenant_id == SYSTEM_TENANT_ID_STR {
                continue; // Already loaded above.
            }
            let policies = match store.list_tenant_policies(&tenant_id).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        error = %e,
                        "tenant policy init failed via store; starting deny-all"
                    );
                    Vec::new()
                }
            };
            let sources: Vec<&str> = policies.iter().map(|p| p.cedar_source.as_str()).collect();
            let (set, src) = match build_policy_set_from_sources(&sources) {
                Ok((s, src)) => match validate_advice_annotations(&s, &tenant_id) {
                    Ok(()) => (s, src),
                    Err(e) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            error = %e,
                            "tenant advice validation failed; starting deny-all"
                        );
                        (PolicySet::new(), String::new())
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        error = %e,
                        "tenant policy parse failed; starting deny-all"
                    );
                    (PolicySet::new(), String::new())
                }
            };
            let hash = compute_policy_hash_from_source(&src);
            tenant_policies.insert(
                tenant_id,
                Arc::new(ArcSwap::from_pointee(LoadedPolicy { set, hash })),
            );
        }

        Ok(Self {
            store,
            authorizer: Authorizer::new(),
            policy_set: ArcSwap::from_pointee(loaded),
            tenant_policies,
            decision_cache: papaya::HashMap::new(),
            generation: AtomicU64::new(0),
            recent_requests: ArrayQueue::new(RECENT_REQUESTS_CAP),
            triple_freq: dashmap::DashMap::new(),
            last_warm: dashmap::DashMap::new(),
            reload_callback: OnceLock::new(),
            last_hash_prefix: dashmap::DashMap::new(),
            // Opt-in via [`with_usage_emitter`]. Existing tests
            // that construct via `PolicyEngine::new` or
            // `with_memory_store` keep their engines billing-silent.
            usage_emitter: None,
            bootstrap_emitted: std::sync::atomic::AtomicBool::new(false),
            // OPEN-31: opt-in via `with_scope_value_provider`. None →
            // legacy empty-dim warm-up at every site.
            scope_value_provider: None,
            // R23: opt-in via `with_schema_overlay_provider`.
            schema_overlay_provider: None,
            row_schema_state: dashmap::DashMap::new(),
            schema_validations: AtomicU64::new(0),
        })
    }

    /// Test convenience: construct an engine backed by an empty
    /// in-memory store. Production callers MUST use
    /// [`PolicyEngine::new`] with a `PgPolicyStore`.
    pub async fn with_memory_store() -> Result<Self, AgentumError> {
        Self::new(Arc::new(crate::storage::MemoryPolicyStore::new())).await
    }

    /// Opt-in builder that wires a `UsageEmitter` so every
    /// [`PolicyEngine::evaluate`] call emits one `policy.evaluation`
    /// row via `emit_best_effort` (fire-and-forget; the decision-side
    /// behaviour is unaffected on emitter failure).
    ///
    /// Why a builder instead of a `new` parameter: there are ~10 test
    /// construction sites across `agentum-authz`, `agentum-gateway`,
    /// and `agentum-integration-tests` (search `PolicyEngine::new` /
    /// `with_memory_store`); a required parameter would touch every
    /// one. The builder is the cleanest opt-in for the production
    /// `AppState::new` + gateway `main.rs` paths.
    #[must_use]
    pub fn with_usage_emitter(mut self, emitter: Arc<UsageEmitter>) -> Self {
        self.usage_emitter = Some(emitter);
        self
    }

    /// OPEN-31 — opt-in builder that wires a [`ScopeValueProvider`] so the
    /// four cache warm-up sites fan out over the agent's top-N active scope
    /// values instead of writing a single dimension-unaware entry. When the
    /// provider is absent (every test, plus tenants with no S1 schema) the
    /// warm-up sites fall back to the legacy empty-dimension evaluation.
    ///
    /// [`ScopeValueProvider`]: crate::cache_warmup::ScopeValueProvider
    #[must_use]
    pub fn with_scope_value_provider(
        mut self,
        provider: Arc<dyn crate::cache_warmup::ScopeValueProvider>,
    ) -> Self {
        self.scope_value_provider = Some(provider);
        self
    }

    /// R23 §6.4 — opt-in builder that wires a [`SchemaOverlayProvider`]:
    /// the source of each agent's schema overlay (identity dimensions and
    /// tool descriptors) and of the tenant's validation mode, used when
    /// [`PolicyEngine::reload_tenant`] validates the stored rows.
    ///
    /// The rows [`PolicyEngine::new`] loaded were read before a provider
    /// could be installed and are NOT validated. A process that installs
    /// a provider must call [`PolicyEngine::reload`] once afterwards, or a
    /// tenant in `enforce` mode serves an unvalidated set until its first
    /// reload.
    #[must_use]
    pub fn with_schema_overlay_provider(
        mut self,
        provider: Arc<dyn SchemaOverlayProvider>,
    ) -> Self {
        self.schema_overlay_provider = Some(provider);
        self
    }

    /// R23 §6.4 — the source to load for one stored row, after schema
    /// validation.
    ///
    /// | Mode | The row validates | The row has an error |
    /// |---|---|---|
    /// | `off` | the row | the row (skipped when it does not parse) |
    /// | `warn` | the row | the row (skipped when it does not parse); its diagnostics are logged once per row hash |
    /// | `enforce` | the row (remembered as last good) | the last source of this row that validated; with none (cold start), a rule that denies exactly this agent plus every forbid of the row that can bind another principal |
    ///
    /// `Ok(None)` = skip the row. `Err` = the tenant's reload fails and its
    /// previous set stays in force: in `enforce`, at a cold start, for a
    /// row that does not even parse (no forbid of it can be kept, so none
    /// may be silently dropped).
    ///
    /// When the overlay provider fails, the row is validated leniently
    /// (base schema; an unknown top-level attribute is a warning) and
    /// nothing about it is remembered. In `enforce` a changed row that only
    /// passed that way waits: the last good source stays until the row is
    /// validated against the real overlay.
    ///
    /// The validation itself is CPU work and runs on a blocking thread.
    async fn schema_checked_source(
        &self,
        tenant_id: &str,
        row: &crate::storage::TenantPolicy,
        mode: ValidationMode,
    ) -> Result<Option<String>, AgentumError> {
        let skip_unparseable = |error: &dyn std::fmt::Display| {
            tracing::warn!(
                tenant_id, agent_id = %row.agent_id, error = %error,
                "Cedar policy from store failed to parse — skipping"
            );
        };
        if mode == ValidationMode::Off {
            return Ok(match PolicySet::from_str(&row.cedar_source) {
                Ok(_) => Some(row.cedar_source.clone()),
                Err(e) => {
                    skip_unparseable(&e);
                    None
                }
            });
        }

        let key = (tenant_id.to_string(), row.agent_id.clone());
        let row_hash = compute_policy_hash_from_source(&row.cedar_source);
        let state = self
            .row_schema_state
            .get(&key)
            .map(|s| s.clone())
            .unwrap_or_default();
        if state.valid_hash == Some(row_hash) {
            // Unchanged since it last validated.
            return Ok(Some(row.cedar_source.clone()));
        }

        // The overlay of the agent. Without a provider the base schema is
        // used and an unknown top-level attribute (a possible identity
        // dimension) is only a warning; the same when the provider fails,
        // but then the result is not remembered (`verified = false`).
        let (overlay, verified, lenient) = match &self.schema_overlay_provider {
            Some(provider) => match provider.overlay(tenant_id, &row.agent_id).await {
                Ok(overlay) => (overlay, true, false),
                Err(e) => {
                    tracing::warn!(
                        tenant_id, agent_id = %row.agent_id, error = %e,
                        "policy schema: the agent's overlay could not be read — validating against the base schema for this reload only"
                    );
                    (SchemaOverlay::default(), false, true)
                }
            },
            None => (SchemaOverlay::default(), true, true),
        };
        let overlay_digest = serde_json::to_string(&overlay)
            .ok()
            .map(|json| compute_policy_hash_from_source(&json));
        let known_failure = match (&state.failed, overlay_digest) {
            (Some(failed), Some(digest)) if verified => (failed.row_hash == row_hash
                && failed.overlay_digest == digest)
                .then_some(failed.parses),
            _ => None,
        };

        let check = match known_failure {
            // Same row, same overlay, same errors: not validated again.
            Some(parses) => RowCheck::Errors {
                parses,
                count: 0,
                code: String::new(),
                message: String::new(),
                line: None,
                column: None,
            },
            None => {
                let options = ValidateOptions {
                    lenient_unknown_attributes: lenient,
                    ..ValidateOptions::default()
                };
                self.schema_validations.fetch_add(1, Ordering::Relaxed);
                let text = row.cedar_source.clone();
                let validation = match tokio::runtime::Handle::try_current() {
                    Ok(handle) => handle
                        .spawn_blocking(move || validate_with(&text, &overlay, &options))
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r.map_err(|e| e.to_string())),
                    Err(_) => validate_with(&text, &overlay, &options).map_err(|e| e.to_string()),
                };
                let diagnostics: Vec<PolicyDiagnostic> = match validation {
                    Ok(d) => d,
                    Err(e) => {
                        // The validator itself failed (a build defect in
                        // the schema, never the policy): do not take a
                        // tenant down for it.
                        tracing::error!(
                            tenant_id, agent_id = %row.agent_id, error = %e,
                            "policy schema: validation could not run — row loaded unvalidated"
                        );
                        return Ok(match PolicySet::from_str(&row.cedar_source) {
                            Ok(_) => Some(row.cedar_source.clone()),
                            Err(e) => {
                                skip_unparseable(&e);
                                None
                            }
                        });
                    }
                };
                if !has_errors(&diagnostics) {
                    let log_once = state.logged_hash != Some(row_hash);
                    if log_once && !diagnostics.is_empty() {
                        tracing::info!(
                            tenant_id, agent_id = %row.agent_id,
                            warnings = diagnostics.len(),
                            first_code = %diagnostics[0].code,
                            first = %diagnostics[0].message,
                            "policy schema: row validates with warnings"
                        );
                        self.row_schema_state
                            .entry(key.clone())
                            .or_default()
                            .logged_hash = Some(row_hash);
                    }
                    RowCheck::Clean
                } else {
                    let first = diagnostics.iter().find(|d| d.is_error());
                    RowCheck::Errors {
                        // `syntax` is reported exactly when the text does
                        // not parse.
                        parses: !diagnostics.iter().any(|d| d.code == "syntax"),
                        count: diagnostics.iter().filter(|d| d.is_error()).count(),
                        code: first.map(|d| d.code.clone()).unwrap_or_default(),
                        message: first.map(|d| d.message.clone()).unwrap_or_default(),
                        line: first.and_then(|d| d.line),
                        column: first.and_then(|d| d.column),
                    }
                }
            }
        };

        let (parses, errors, code, message, line, column) = match check {
            RowCheck::Clean => {
                if verified {
                    let mut entry = self.row_schema_state.entry(key).or_default();
                    entry.valid_hash = Some(row_hash);
                    entry.last_good = Some(row.cedar_source.clone());
                    entry.failed = None;
                    return Ok(Some(row.cedar_source.clone()));
                }
                // Passed only the lenient check of a failed overlay read.
                // In enforce a changed row waits for a real validation.
                if mode == ValidationMode::Enforce {
                    if let Some(last_good) = state.last_good {
                        tracing::warn!(
                            tenant_id, agent_id = %row.agent_id,
                            "policy schema: the row could not be validated against the agent's overlay (mode enforce) — its last good source stays loaded"
                        );
                        return Ok(Some(last_good));
                    }
                }
                return Ok(Some(row.cedar_source.clone()));
            }
            RowCheck::Errors {
                parses,
                count,
                code,
                message,
                line,
                column,
            } => (parses, count, code, message, line, column),
        };
        if verified {
            if let Some(overlay_digest) = overlay_digest {
                self.row_schema_state.entry(key.clone()).or_default().failed = Some(RowFailure {
                    row_hash,
                    overlay_digest,
                    parses,
                });
            }
        }
        let log_once = state.logged_hash != Some(row_hash);
        let logged = || {
            self.row_schema_state
                .entry(key.clone())
                .or_default()
                .logged_hash = Some(row_hash);
        };

        if mode == ValidationMode::Warn {
            if log_once {
                tracing::warn!(
                    tenant_id, agent_id = %row.agent_id, errors, code, line, column,
                    first = message,
                    "policy schema: row does not validate (mode warn: loaded anyway, or skipped when it does not parse)"
                );
                logged();
            }
            return Ok(parses.then(|| row.cedar_source.clone()));
        }

        // Enforce.
        metrics::counter!(
            "agentum_policy_schema_rejected_total",
            "tenant" => tenant_id.to_string(),
        )
        .increment(1);
        if log_once {
            tracing::error!(
                tenant_id, agent_id = %row.agent_id, errors, code, line, column,
                first = message,
                kept_last_good = state.last_good.is_some(),
                "policy schema: row rejected (mode enforce) — the last source that validated stays loaded; with none, the agent is denied and the row's forbids stay"
            );
            logged();
        }
        if let Some(last_good) = state.last_good {
            return Ok(Some(last_good));
        }
        // Cold start: nothing of this row ever validated.
        match cold_start_substitute(&row.agent_id, &row.cedar_source) {
            Some(substitute) => Ok(Some(substitute)),
            None => Err(AgentumError::PolicyParse(format!(
                "tenant {tenant_id}: the policy of agent {} does not parse and no earlier source of it validated (mode enforce); the tenant's previous policy set stays in force",
                row.agent_id
            ))),
        }
    }

    /// OPEN-31 — resolve the set of dimension maps to warm for a given
    /// `(tenant, agent)`. When a [`ScopeValueProvider`] is installed and it
    /// returns at least one map, those maps are used (each warmed entry is
    /// keyed to its dimension context). Otherwise — no provider, a provider
    /// error, or an agent with no live S1 schema / no `scope_index` rows —
    /// the legacy single empty-dimension map is returned so behaviour is
    /// unchanged for tenants that don't use scoping dimensions.
    ///
    /// [`ScopeValueProvider`]: crate::cache_warmup::ScopeValueProvider
    async fn dimension_maps_for_agent(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Vec<BTreeMap<String, String>> {
        let legacy = || vec![BTreeMap::new()];
        let provider = match &self.scope_value_provider {
            Some(p) => p,
            None => return legacy(),
        };
        match provider
            .top_scope_value_dimension_maps(
                tenant_id,
                agent_id,
                crate::cache_warmup::DEFAULT_WARMUP_TOP_N,
            )
            .await
        {
            Ok(maps) if !maps.is_empty() => maps,
            Ok(_) => legacy(),
            Err(e) => {
                tracing::warn!(
                    tenant_id,
                    agent_id,
                    error = %e,
                    "OPEN-31: scope-value provider failed during cache warm-up; \
                     falling back to empty-dimension warm-up"
                );
                legacy()
            }
        }
    }

    /// Expose the engine's storage backend so callers (route handlers,
    /// admin tooling) can talk to the same store the engine is using
    /// without holding a second `Arc` themselves. The returned `Arc` is
    /// cheap to clone.
    pub fn store(&self) -> &Arc<dyn crate::storage::PolicyStore> {
        &self.store
    }

    /// Test-only accessor for inspecting per-tenant `PolicySet` state.
    /// Used by the store-backed reload tests to assert that a
    /// `reload_tenant_from_store` call actually installed a non-empty
    /// PolicySet. NOT for production use — production callers go
    /// through `evaluate` which has the cache-and-generation contract.
    #[cfg(test)]
    pub fn tenant_policies_for_test(&self, tenant_id: &str) -> Option<PolicySet> {
        self.tenant_policies
            .get(tenant_id)
            .map(|entry| entry.load().set.clone())
    }

    /// Install the reload callback. Set-once — subsequent calls
    /// silently no-op (the original callback wins). Call exactly once
    /// during process startup (e.g. in `AppState::new`).
    pub fn set_reload_callback(&self, callback: Arc<ReloadCallback>) {
        // Ignore the Err — if the callback is already set, the first one
        // wins. Avoids panicking on hot-reload of the API server during
        // tests, where `PolicyEngine::new` may be called multiple times.
        let _ = self.reload_callback.set(callback);
    }

    /// Invoke the reload callback if installed. Synchronous — keep
    /// the callback cheap (enqueue to a bounded queue, no blocking I/O).
    /// `old_hash` is `None` when there is no prior set for this tenant
    /// (first install after an empty-engine boot).
    fn notify_reload(
        &self,
        tenant_id: &str,
        old_hash: Option<PolicyHash>,
        new_hash: PolicyHash,
        policy_count: usize,
    ) {
        if let Some(cb) = self.reload_callback.get() {
            let generation = self.generation.load(Ordering::Acquire);
            cb(PolicyReloadNotice {
                tenant_id: tenant_id.to_string(),
                old_hash,
                new_hash,
                generation,
                policy_count,
            });
        }
    }

    /// Emit the reload callback for every currently-loaded tenant as a
    /// one-shot reconciliation pass.
    ///
    /// The API binary constructs `PolicyEngine` and runs its pre-warm
    /// loop (loading every `policies_dir/<tenant_uuid>/` subdir) BEFORE
    /// the `FlightRecorder` is wired and the reload callback is
    /// installed — a startup ordering constraint that can't be inverted
    /// without making the audit pipeline depend on `PolicyEngine` (which
    /// would create a cycle).
    ///
    /// Without this method, the audit trail for boot-time tenant loads
    /// is silently dropped: every pre-warm `reload_tenant` fires
    /// `notify_reload` while `reload_callback.get()` returns `None`.
    /// Operators looking at the audit log see nothing for a freshly
    /// booted process until the first runtime PUT / `/policies/reload`.
    ///
    /// Calling this AFTER `set_reload_callback` emits exactly one
    /// synthetic `PoliciesReloaded` event per loaded tenant:
    ///   - `old_hash = None` (signals "bootstrap snapshot", not a delta)
    ///   - `new_hash` = the currently-loaded hash for that tenant
    ///   - `generation` = the live generation at emit time
    ///
    /// Metric counters are NOT re-emitted here — `record_reload_metrics`
    /// already ran for each tenant during pre-warm (the Prometheus
    /// recorder is now installed earlier in `AppState::from_config` to
    /// make those calls land). Re-emitting would double-count
    /// `agentum_authz_policy_reloads_total`.
    ///
    /// Safe to call when no callback is installed — becomes a no-op.
    /// Idempotent on the engine: subsequent calls also fire events for
    /// the current state. Callers should invoke it exactly once after
    /// `set_reload_callback` for correct audit semantics.
    pub fn emit_bootstrap_observation(&self) {
        if self.reload_callback.get().is_none() {
            return;
        }
        // Idempotency guard: bootstrap is a one-time thing per engine
        // lifetime. An unintended call site or a future refactor that
        // double-wires AppState::from_config could hit this in a loop,
        // producing a flood of duplicate `PoliciesReloaded` audit rows
        // that all describe the same boot state. compare_exchange returns
        // Ok exactly once — for the first caller. Every subsequent call
        // sees Err and returns without emitting.
        if self
            .bootstrap_emitted
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            tracing::debug!(
                "emit_bootstrap_observation: already fired for this engine; skipping \
                 redundant call. If this debug line is recurring, something is calling \
                 the function in a loop — look for retry / poll paths in the binary."
            );
            return;
        }

        // System tenant. Two distinct concerns merged here:
        //
        //   1. METRICS. `PolicyEngine::new` loads the system tenant's
        //      policies from the flat policies_dir but does NOT call
        //      `record_reload_metrics` — the helper is intentionally
        //      reload-path-only. That means on a fresh container with no
        //      tenant subdirs (so pre-warm does nothing), zero metric
        //      emissions happen anywhere and the `active_policy_info`
        //      gauge stays empty. We call `record_reload_metrics` here
        //      so the system tenant always shows up on the dashboard
        //      after boot. The counter increments 0→1 — semantically
        //      accurate: "the system tenant's policies were loaded once
        //      at boot."
        //   2. AUDIT. Fire `notify_reload` to enter the boot event into
        //      the audit log (`old_hash=None` marks it bootstrap).
        let system_loaded = self.policy_set.load();
        let system_count = system_loaded.set.policies().count();
        self.record_reload_metrics(SYSTEM_TENANT_ID_STR, &system_loaded.hash);
        self.notify_reload(SYSTEM_TENANT_ID_STR, None, system_loaded.hash, system_count);

        // Pre-warmed tenants. Pre-warm called `reload_tenant` for each
        // tenant subdir, which DID emit metrics — now that the
        // Prometheus recorder is installed earlier in
        // `AppState::from_config`, those emissions land properly. Only
        // the audit callback was missed (the recorder for FlightRecorder
        // wasn't constructed yet at pre-warm time). Backfill audit only;
        // do NOT call `record_reload_metrics` for these tenants or the
        // counter would double-count the boot.
        //
        // `DashMap::iter()` holds a shard-read-guard while iterating;
        // `notify_reload` only enqueues to the bounded FlightRecorder
        // queue (no blocking I/O), so the guard is released quickly.
        for entry in self.tenant_policies.iter() {
            let tenant_id = entry.key().clone();
            let loaded = entry.value().load();
            let count = loaded.set.policies().count();
            self.notify_reload(&tenant_id, None, loaded.hash, count);
        }
    }

    /// Run Cedar authorization with decision caching.
    ///
    /// Cache hit path (~300 ns): DashMap shard lookup, generation check, clone.
    /// Cache miss path (0.3–1 ms): lockless ArcSwap load → Cedar → store result.
    ///
    /// On every cache miss, records the (agent, action, resource) triple
    /// into the `recent_requests` ring buffer (bounded to 512 entries) so that
    /// `reload()` can speculatively re-evaluate them after a policy swap.
    ///
    /// **CAPABILITY-BLIND by design (GR-05 / POLR-6).** This entry point builds
    /// `Entities::empty()` for the principal — `principal.capabilities`,
    /// `principal.declared_tools`, `principal.status`, and
    /// `resource.mcp_server.*` are all *undefined* to Cedar. A
    /// capability-gated rule (`permit(...) when {
    /// principal.capabilities.contains("cap.X") }`) therefore **silently never
    /// fires** here, even though it does on the PDP / autopatch planes (which
    /// build real entities) — the exact cross-plane divergence GR-05 tracks.
    /// Use this ONLY for callers that provably reference no entity attributes.
    /// Any enforcement caller whose tenant might author capability/status/MCP
    /// rules MUST instead build an [`AgentCedarContext`] and call
    /// [`evaluate_with_context_cached`](Self::evaluate_with_context_cached)
    /// (hot path) or [`evaluate_with_context`](Self::evaluate_with_context)
    /// (simulate). The SDK central path was migrated off this method in
    /// POLR-6; do not regress it back to `evaluate()`.
    pub async fn evaluate(&self, req: &AuthzRequest<'_>) -> AuthzDecision {
        let gen = self.generation.load(Ordering::Acquire);
        let key = decision_key_for(req);

        // Fast path: lock-free read via pinned epoch guard.
        // Readers never block writers; no shard locks, no resize stalls.
        {
            let guard = self.decision_cache.pin();
            if let Some(entry) = guard.get(&key) {
                if entry.1 == gen {
                    // Cached value carries `cache_hit = false` (the state it
                    // was computed under). Mutate the clone so the caller sees
                    // `cache_hit = true` — the cached entry itself stays
                    // consistent with how the decision was made. `decision_source`
                    // stays `Inproc` either way (ADR-0014).
                    let mut hit = entry.0.clone();
                    hit.cache_hit = true;
                    // Per-decision counter labelled by outcome +
                    // source. Cardinality bounded at 2 × 1 = 2 series; the
                    // increment cost is one atomic add (≈10–20 ns) which
                    // is negligible on the slow path and barely noticeable
                    // (~30%) on the cache-hit path. Off the SDK
                    // `check_cached()` fast path so SDK middleware that
                    // probes without committing isn't taxed.
                    metrics::counter!(
                        "agentum_authz_decisions_total",
                        "outcome" => match hit.outcome { Outcome::Allow => "allow", Outcome::Deny => "deny" },
                        "source" => hit.decision_source.as_str(),
                    )
                    .increment(1);
                    // Emit `policy.evaluation` on the cache-hit path too. A
                    // cache hit still represents one billable
                    // evaluation decision returned to the caller; the
                    // cache layer is a latency optimization, not a
                    // semantic skip. See the cache-miss arm at the end
                    // of this function for the matching emit.
                    if let Some(emitter) = self.usage_emitter.as_ref() {
                        emitter.emit_best_effort(
                            req.tenant_id.to_string(),
                            None,
                            None,
                            "policy.evaluation",
                            1,
                            serde_json::json!({
                                "decision": match hit.outcome {
                                    Outcome::Allow => "allow",
                                    Outcome::Deny => "deny",
                                },
                                "rule_id": hit.rule_id.clone(),
                            }),
                        );
                    }
                    return hit;
                }
            }
        }

        // Slow path: lockless snapshot + Cedar authorization.
        // Record this (agent, action, resource) triple for speculative re-warm.
        {
            let triple = (
                req.agent_id.to_owned(),
                req.action.to_owned(),
                req.resource.to_owned(),
            );
            // Lock-free ring-buffer push. If full, evict one entry first so the
            // most recent triples are always represented (best-effort FIFO eviction).
            if self.recent_requests.is_full() {
                let _ = self.recent_requests.pop();
            }
            let _ = self.recent_requests.push(triple.clone());

            // Per-shard DashMap update — no global lock, contention is isolated to
            // the shard owning this triple's hash bucket.
            // Store (count, last_seen_unix_secs, sample_context_hash) so future warm
            // calls can use real context hashes that will actually hit the cache.
            //
            // Capacity guard: only insert NEW entries when under the cap.  Existing
            // entries are always updated (they already occupy memory and are worth
            // keeping fresh).  When at capacity, rare new triples are dropped while
            // high-frequency ones accumulate — this is the desired eviction policy
            // for a warm-cache heuristic.
            let now_secs = cached_unix_secs();
            if self.triple_freq.len() < MAX_TRIPLE_FREQ_ENTRIES
                || self.triple_freq.contains_key(&triple)
            {
                self.triple_freq
                    .entry(triple)
                    .and_modify(|(count, last_seen, ctx_hash)| {
                        *count += 1;
                        *last_seen = now_secs;
                        *ctx_hash = req.context_hash;
                    })
                    .or_insert((1, now_secs, req.context_hash));
            }
        }

        // `evaluate` is the hot SDK / gateway path that does not (yet)
        // thread `AgentCedarContext`. Falls through to `Entities::empty()`;
        // simulate uses `evaluate_with_context` to populate Cedar attributes.
        let decision = self.run_cedar(req, None);
        // Race guard: if a policy reload bumped the generation while we were
        // evaluating against a (potentially now-stale) ArcSwap snapshot, DO NOT
        // pollute the cache with a decision that may not reflect the new policy.
        // The next read will miss and re-evaluate against the fresh policy set.
        //
        // Why this matters: `policy_set.store(new)` and `generation.fetch_add`
        // in `reload()` / `reload_tenant()` are two separate operations. A
        // reader that loaded the policy_set *before* the store but reads the
        // generation *after* the bump would otherwise cache an old-policy
        // decision under the new generation number, making it look current.
        // Re-checking `generation` after evaluation closes this window.
        let gen_after = self.generation.load(Ordering::Acquire);
        if gen_after == gen {
            self.decision_cache
                .pin()
                .insert(key, (decision.clone(), gen));
        }
        // Per-decision counter on the cache-miss path too. Same
        // bounded cardinality as the cache-hit branch above; tracked
        // separately by `source` so dashboards can compute hit-ratio.
        metrics::counter!(
            "agentum_authz_decisions_total",
            "outcome" => match decision.outcome { Outcome::Allow => "allow", Outcome::Deny => "deny" },
            "source" => decision.decision_source.as_str(),
        )
        .increment(1);
        // Emit one `policy.evaluation` usage row per `evaluate` call.
        // Fire-and-forget because `evaluate` is infallible — a usage emit
        // failure must not mutate the returned `AuthzDecision`. Scope is
        // per-tenant only (workspace_id / project_id = None):
        // `AuthzRequest` does not carry workspace/project and threading
        // `AgentResolver` into agentum-authz is out of scope.
        //
        // Speculative cache-warm (`background_warm_after_miss` calls
        // `self.evaluate` from inside the engine) also emits here. We
        // accept the over-count for v1: speculative evals consume real
        // Cedar engine time and are arguably correct to bill.
        if let Some(emitter) = self.usage_emitter.as_ref() {
            emitter.emit_best_effort(
                req.tenant_id.to_string(),
                None,
                None,
                "policy.evaluation",
                1,
                serde_json::json!({
                    "decision": match decision.outcome {
                        Outcome::Allow => "allow",
                        Outcome::Deny => "deny",
                    },
                    "rule_id": decision.rule_id.clone(),
                }),
            );
        }
        decision
    }

    /// Context-aware companion to [`PolicyEngine::evaluate`]. Used by
    /// `POST /policies/simulate` so the dashboard / framework-guard plane
    /// evaluates the same way `run_cedar` does on the PDP / autopatch plane:
    /// `principal.capabilities.*`, `principal.declared_tools`,
    /// `principal.status`, and `resource.mcp_server.*` resolve to real
    /// values instead of `undefined`.
    ///
    /// **Bypasses the in-process decision cache.** The cache key is the
    /// existing 5-tuple `(tenant, agent, action, resource, context_hash)`
    /// and does NOT cover the `AgentCedarContext` (capabilities, declared
    /// tools, status, MCP mapping). A cached `evaluate` decision computed
    /// without context cannot satisfy a simulate request that does have
    /// context — and vice versa — without risking attribute-blind
    /// cross-contamination. Simulate is not on the hot path, so paying for
    /// a fresh Cedar evaluation is the safe choice. The non-context
    /// `evaluate()` retains its cache discipline.
    pub fn evaluate_with_context(
        &self,
        req: &AuthzRequest<'_>,
        agent_ctx: Option<&AgentCedarContext>,
    ) -> AuthzDecision {
        // Per-decision counter, matching the cache-miss branch in
        // `evaluate`. `cache_hit` stays `false` — this is always a fresh
        // Cedar eval; `decision_source` is `Inproc`.
        let decision = self.run_cedar(req, agent_ctx);
        metrics::counter!(
            "agentum_authz_decisions_total",
            "outcome" => match decision.outcome { Outcome::Allow => "allow", Outcome::Deny => "deny" },
            "source" => decision.decision_source.as_str(),
        )
        .increment(1);
        decision
    }

    /// Cache-aware companion to [`PolicyEngine::evaluate_with_context`]. Same
    /// body shape as [`PolicyEngine::evaluate`]: generation load → cache probe
    /// → `run_cedar(req, agent_ctx)` → generation re-check race guard → cache
    /// insert → decisions counter + usage emit.
    ///
    /// **DELIBERATELY SKIPS the `recent_requests` / `triple_freq` telemetry
    /// block** that `evaluate` records (`policy.rs` ~:1176-1212). The warm
    /// machinery (`pre_warm`, the reload re-warm, `background_warm_after_miss`)
    /// replays recorded triples through `run_cedar(.., None)` under the
    /// recorded `sample_context_hash` — if context-bearing requests recorded
    /// triples, the warm paths would insert context-BLIND decisions under
    /// fingerprint-bearing keys (cache poisoning). This is the exact
    /// "Forward-risk" hazard already documented at the reload-rewarm site.
    ///
    /// **CALLER CONTRACT:** `req.context_hash` MUST include
    /// `agent_ctx.fingerprint()` via [`mix_context_fingerprint`] — otherwise
    /// requests that differ only in agent attributes collide in the cache.
    /// `check_cached` needs no change: callers pass the mixed hash and the
    /// existing 5-tuple `DecisionKey` covers it. No second cache is added
    /// (policies.md §2).
    pub async fn evaluate_with_context_cached(
        &self,
        req: &AuthzRequest<'_>,
        agent_ctx: Option<&AgentCedarContext>,
    ) -> AuthzDecision {
        let gen = self.generation.load(Ordering::Acquire);
        let key = decision_key_for(req);

        // Fast path: lock-free read via pinned epoch guard.
        {
            let guard = self.decision_cache.pin();
            if let Some(entry) = guard.get(&key) {
                if entry.1 == gen {
                    let mut hit = entry.0.clone();
                    hit.cache_hit = true;
                    metrics::counter!(
                        "agentum_authz_decisions_total",
                        "outcome" => match hit.outcome { Outcome::Allow => "allow", Outcome::Deny => "deny" },
                        "source" => hit.decision_source.as_str(),
                    )
                    .increment(1);
                    if let Some(emitter) = self.usage_emitter.as_ref() {
                        emitter.emit_best_effort(
                            req.tenant_id.to_string(),
                            None,
                            None,
                            "policy.evaluation",
                            1,
                            serde_json::json!({
                                "decision": match hit.outcome {
                                    Outcome::Allow => "allow",
                                    Outcome::Deny => "deny",
                                },
                                "rule_id": hit.rule_id.clone(),
                            }),
                        );
                    }
                    return hit;
                }
            }
        }

        // Slow path: Cedar authorization WITH the supplied entity context.
        // NOTE: no `recent_requests` / `triple_freq` recording here — see the
        // doc comment for why (warm-machinery cache-poisoning hazard).
        let decision = self.run_cedar(req, agent_ctx);
        // Race guard mirrors `evaluate`: drop the insert if a reload bumped
        // the generation while we evaluated against a now-stale snapshot.
        let gen_after = self.generation.load(Ordering::Acquire);
        if gen_after == gen {
            self.decision_cache
                .pin()
                .insert(key, (decision.clone(), gen));
        }
        metrics::counter!(
            "agentum_authz_decisions_total",
            "outcome" => match decision.outcome { Outcome::Allow => "allow", Outcome::Deny => "deny" },
            "source" => decision.decision_source.as_str(),
        )
        .increment(1);
        if let Some(emitter) = self.usage_emitter.as_ref() {
            emitter.emit_best_effort(
                req.tenant_id.to_string(),
                None,
                None,
                "policy.evaluation",
                1,
                serde_json::json!({
                    "decision": match decision.outcome {
                        Outcome::Allow => "allow",
                        Outcome::Deny => "deny",
                    },
                    "rule_id": decision.rule_id.clone(),
                }),
            );
        }
        decision
    }

    /// Hot-reload Cedar policies from disk without restarting.
    ///
    /// Uses per-file content hashing to detect which files actually changed.
    /// If no file changed (e.g. the reload was triggered on a timer but nothing
    /// was modified), the generation counter is NOT bumped and the decision cache
    /// stays fully valid — eliminating spurious full-cache invalidations.
    ///
    /// When files do change, atomically swaps in the new PolicySet, increments
    /// the generation, and speculatively re-evaluates recently-seen triples.
    /// Reload one tenant's policies from the configured [`PolicyStore`].
    ///
    /// Hash computation: sources are concatenated in `agent_id` order
    /// (each followed by `\n`) and SHA-256'd. The order is stable across
    /// backends so the audit `policy_hash` stays consistent. System
    /// tenant updates the engine's flat `policy_set` field; every
    /// other tenant updates `tenant_policies`.
    pub async fn reload_tenant(&self, tenant_id: &str) -> Result<(), AgentumError> {
        let mut rows = self
            .store
            .list_tenant_policies(tenant_id)
            .await
            .map_err(|e| AgentumError::PolicyParse(format!("store read: {e}")))?;
        rows.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));

        // Per-file parse tolerance: skip individual rows that fail to
        // parse rather than denying the whole tenant. Matches the
        // tolerance the old FS loader had — operators rely on this when
        // staging a half-broken policy edit without taking down decisions
        // for the rest of the tenant's agents.
        // MCP-REDESIGN Phase 2b: warn (do NOT rewrite) on legacy MCP action
        // strings. The canonical vocabulary is `mcp.tool.call` +
        // `mcp/{server_id}/{tool}`; a load-time TEXT rewrite is unsafe — the
        // server_id is unavailable here, and an action-only rewrite would
        // over-permit by dropping the tool/server constraint. So we surface the
        // drift loudly and let operators migrate to the grant-driven fence (no
        // hand-written Cedar) or re-author canonically. A legacy `tool:*_mcp_*`
        // permit will NOT match the canonical MCP enforcement path.
        fn warn_legacy_mcp_action_vocab(tenant_id: &str, agent_id: &str, src: &str) {
            // Mirror of the canonical MCP wire delimiters (G8). The single
            // definition lives in `agentum_llm_filter::{MCP_SDK_INFIX,
            // MCP_LLM_PLANE_SUFFIX}`; this crate has no dependency on
            // agentum-llm-filter (it would be an unwanted edge for one cold-path
            // lint), so we keep a documented mirror. Keep these in lock-step.
            const MCP_SDK_INFIX: &str = "_mcp_";
            const MCP_LLM_PLANE_SUFFIX: &str = "____mcp";
            for seg in src.split("Agentum::Action::\"").skip(1) {
                let Some(end) = seg.find('"') else { continue };
                let action = &seg[..end];
                if action.starts_with("tool:")
                    && (action.contains(MCP_SDK_INFIX) || action.ends_with(MCP_LLM_PLANE_SUFFIX))
                {
                    tracing::warn!(
                        tenant_id, agent_id, action = %action,
                        "legacy MCP action string in Cedar policy — migrate to the \
                         grant-driven MCP fence (no hand-written Cedar) or canonical \
                         `mcp.tool.call`; this rule will not match canonical MCP enforcement"
                    );
                }
            }
        }

        // R23 §6.4: each row is validated against the policy schema with
        // the overlay of its agent. What is loaded for a row that does not
        // validate depends on the tenant's mode; see
        // `schema_checked_source`.
        let mode = match &self.schema_overlay_provider {
            Some(provider) => provider.mode(tenant_id).await,
            None => ValidationMode::Warn,
        };
        let mut combined = String::new();
        for row in &rows {
            warn_legacy_mcp_action_vocab(tenant_id, &row.agent_id, &row.cedar_source);
            if let Some(source) = self.schema_checked_source(tenant_id, row, mode).await? {
                combined.push_str(&source);
                combined.push('\n');
            }
        }
        // Forget rows that are gone.
        self.row_schema_state.retain(|(tenant, agent), _| {
            tenant != tenant_id || rows.iter().any(|row| &row.agent_id == agent)
        });
        let policy_set = if combined.is_empty() {
            PolicySet::new()
        } else {
            PolicySet::from_str(&combined).map_err(|e| AgentumError::PolicyParse(e.to_string()))?
        };
        // Validate @advice at the install boundary.
        validate_advice_annotations(&policy_set, tenant_id)?;
        // R23 §1.3: `action == <canonical id>` becomes `action in [<it>]`
        // on the loaded set (the stored text and its hash are untouched).
        // An error fails the load: the previous set stays.
        let policy_set = normalize_action_scopes(&policy_set)
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;

        let tenant_hash = compute_policy_hash_from_source(&combined);
        let policy_count = policy_set.policies().count();
        let loaded = LoadedPolicy {
            set: policy_set,
            hash: tenant_hash,
        };

        let old_hash = if tenant_id == SYSTEM_TENANT_ID_STR {
            let h = self.policy_set.load().hash;
            self.policy_set.store(Arc::new(loaded));
            Some(h)
        } else {
            let prior = self
                .tenant_policies
                .get(tenant_id)
                .map(|entry| entry.load().hash);
            match self.tenant_policies.get(tenant_id) {
                Some(entry) => entry.store(Arc::new(loaded)),
                None => {
                    self.tenant_policies.insert(
                        tenant_id.to_string(),
                        Arc::new(ArcSwap::from_pointee(loaded)),
                    );
                }
            }
            prior
        };

        self.generation.fetch_add(1, Ordering::Release);
        self.record_reload_metrics(tenant_id, &tenant_hash);
        self.notify_reload(tenant_id, old_hash, tenant_hash, policy_count);
        tracing::info!(
            tenant_id,
            policy_count,
            "Cedar policies reloaded for tenant"
        );
        Ok(())
    }

    /// Reload every tenant. Used by `POST /policies/reload` and by the
    /// engine's startup pre-warm path in `AppState::new`.
    ///
    /// System tenant is reloaded first so any tenant-scoped `evaluate`
    /// that runs concurrently sees a consistent global PolicySet. Per-
    /// tenant failures don't abort the rest — the offending tenant
    /// falls through to deny-all and the next tenant proceeds.
    pub async fn reload(&self) -> Result<(), AgentumError> {
        self.reload_tenant(SYSTEM_TENANT_ID_STR).await?;
        let tenants = self
            .store
            .list_tenants()
            .await
            .map_err(|e| AgentumError::PolicyParse(format!("store list_tenants: {e}")))?;
        for tenant_id in &tenants {
            if tenant_id == SYSTEM_TENANT_ID_STR {
                continue;
            }
            if let Err(e) = self.reload_tenant(tenant_id).await {
                tracing::warn!(
                    tenant_id, error = %e,
                    "tenant reload failed; tenant falls through to deny-all until fixed"
                );
            }
        }

        // Speculative re-warm — drain the recent-requests ring buffer
        // and re-evaluate each triple synchronously so the decision
        // cache is repopulated before live traffic arrives. Same
        // strategy the old FS reload used.
        //
        // OPEN-31: dimension-aware re-warm. For each recent triple we fan
        // out over the agent's top-N active scope-value dimension maps so a
        // warmed entry is keyed to the same `context_hash` a live
        // dimension-bearing request will hash to (via
        // `hash_authz_context_with_dims`). With no provider installed,
        // `dimension_maps_for_agent` yields a single empty-dim map —
        // identical to the legacy zero-`context_hash` behaviour.
        let snapshot: Vec<(String, String, String)> =
            std::iter::from_fn(|| self.recent_requests.pop()).collect();
        if !snapshot.is_empty() {
            for (agent_id, action, resource) in snapshot {
                let dim_maps = self
                    .dimension_maps_for_agent(SYSTEM_TENANT_ID_STR, &agent_id)
                    .await;
                for dims in dim_maps {
                    let ctx_hash = hash_authz_context_with_dims(&[], &dims);
                    let req = AuthzRequest {
                        tenant_id: SYSTEM_TENANT_ID_STR,
                        agent_id: &agent_id,
                        action: &action,
                        resource: &resource,
                        context: serde_json::json!({}),
                        context_hash: ctx_hash,
                        dimensions: dims,
                    };
                    let gen = self.generation.load(Ordering::Acquire);
                    let key = decision_cache_key(
                        SYSTEM_TENANT_ID_STR,
                        &agent_id,
                        &action,
                        &resource,
                        ctx_hash,
                    );
                    // Speculative re-warm has no per-agent context — passes
                    // `None` so the cache is filled with `Entities::empty()`
                    // decisions, identical to the original `evaluate` path.
                    let decision = self.run_cedar(&req, None);
                    self.decision_cache.pin().insert(key, (decision, gen));
                }
            }
            tracing::debug!("speculative Cedar re-warm complete after policy reload");
        }

        Ok(())
    }

    /// Stub kept for transitional callers; now tombstoned.
    /// Re-exports the in-memory store path under the production name
    /// so external test code that imported the old name keeps
    /// compiling without a rename.
    #[deprecated(note = "Use reload_tenant(tenant_id) — store is the source of truth.")]
    pub async fn reload_tenant_from_store(&self, tenant_id: &str) -> Result<(), AgentumError> {
        self.reload_tenant(tenant_id).await
    }

    /// See `reload_tenant_from_store` for the deprecation note.
    #[deprecated(note = "Use reload() — store is the source of truth.")]
    pub async fn reload_all_from_store(&self) -> Result<(), AgentumError> {
        self.reload().await
    }

    /// Current generation counter — bumped on every successful reload
    /// (`reload`, `reload_tenant`, `load_inline`).
    ///
    /// Exposed for observability and for tests asserting that an out-of-band
    /// trigger (FS watcher, LISTEN/NOTIFY peer reload) actually caused
    /// the engine to swap in a fresh `PolicySet`. Not part of the request hot
    /// path — request-side correctness is handled by the
    /// load → compute → re-check race guard inside [`evaluate`].
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Read-only snapshot of the currently-active `LoadedPolicy` for a
    /// tenant. Used by `GET /policies/active/{tenant_id}` to answer "what
    /// policies is this tenant running, by content hash, right now?". Falls
    /// back to the system-tenant set when the tenant has no per-tenant
    /// override; the returned `is_tenant_specific` flag tells callers which
    /// case they got.
    ///
    /// Semantics of `is_tenant_specific`:
    ///   - System tenant → `true` (the system policies *are* this tenant's
    ///     policies; the engine stores them in the top-level `policy_set`
    ///     rather than the `tenant_policies` DashMap).
    ///   - Non-system tenant with its own entry in `tenant_policies` → `true`.
    ///   - Non-system tenant inheriting system fallback → `false`.
    ///
    /// Hot-path safe: single DashMap probe + ArcSwap load + a tiny
    /// `iter().count()` over the PolicySet (typically <100 policies; ~tens
    /// of ns per element).
    pub fn policy_info(&self, tenant_id: &str) -> PolicyInfo {
        let is_tenant_specific =
            tenant_id == SYSTEM_TENANT_ID_STR || self.tenant_policies.contains_key(tenant_id);
        let loaded = self.get_loaded_policy(tenant_id);
        PolicyInfo {
            policy_hash: policy_hash_hex(&loaded.hash),
            generation: self.generation.load(Ordering::Acquire),
            policy_count: loaded.set.policies().count(),
            is_tenant_specific,
        }
    }

    /// Validate Cedar policy syntax in memory without persisting anything.
    /// Returns `Ok(())` if the policy parses correctly, or a `PolicyParse` error.
    /// Call this before writing a policy file to disk.
    pub fn validate_policy_syntax(&self, policy_str: &str) -> Result<(), AgentumError> {
        PolicySet::from_str(policy_str)
            .map(|_| ())
            .map_err(|e| AgentumError::PolicyParse(format!("invalid Cedar syntax: {e}")))
    }

    /// Load a single Cedar policy string (for simulation / testing).
    pub async fn load_inline(&self, policy_str: &str) -> Result<(), AgentumError> {
        let new_set = PolicySet::from_str(policy_str)
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
        // Validate `@advice` annotations on inline-loaded policies too.
        validate_advice_annotations(&new_set, SYSTEM_TENANT_ID_STR)?;
        // R23 §1.3: same action-scope rewrite as every other load.
        let new_set = normalize_action_scopes(&new_set)
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
        // Hash the RAW input string so the inline path matches
        // the file-load path's source-bytes hashing. Decisions evaluated
        // against this set carry a stable identifier that doesn't depend on
        // Cedar's `Policy::to_string()` format.
        let new_hash = compute_policy_hash_from_source(policy_str);
        let policy_count = new_set.policies().count();
        // Capture the previous hash before swapping so the reload
        // callback can describe the transition.
        let old_hash = self.policy_set.load().hash;
        self.policy_set.store(Arc::new(LoadedPolicy {
            set: new_set,
            hash: new_hash,
        }));
        self.generation.fetch_add(1, Ordering::Release);
        // Emit reload + active-hash metrics. Every other reload path emits
        // metrics (load_from_dir → record_reload_metrics, reload_tenant
        // → record_reload_metrics), so without this call inline loads
        // would silently fail to update the reloads_total counter and
        // the active_policy_info gauge. The metric emit must precede
        // the audit callback so any subscriber that joins audit rows
        // against the gauge sees a consistent state.
        self.record_reload_metrics(SYSTEM_TENANT_ID_STR, &new_hash);
        // Fire the reload callback. Synchronous — callback is cheap.
        // Old hash is `Some` here (we always have a `LoadedPolicy`, even if
        // it's the empty-set sentinel from `PolicyEngine::new`).
        self.notify_reload(SYSTEM_TENANT_ID_STR, Some(old_hash), new_hash, policy_count);
        Ok(())
    }

    /// Evaluate a request against an inline Cedar policy source string WITHOUT
    /// mutating the stored policy set or touching the decision cache.
    ///
    /// Used by `POST /policies/simulate` when a `policy_source` field is
    /// provided so CI pipelines can dry-run a proposed policy before
    /// deployment. The caller receives the same `AuthzDecision` shape as
    /// `evaluate()`.
    ///
    /// Preserves the existing signature for callers that don't
    /// thread an `AgentCedarContext`. New simulate code paths should call
    /// [`PolicyEngine::evaluate_inline_with_context`] so the inline-policy
    /// dry-run sees the same `principal.capabilities.*` /
    /// `principal.declared_tools` / `principal.status` /
    /// `resource.mcp_server.*` attributes the production evaluate path does.
    pub fn evaluate_inline(
        &self,
        req: &AuthzRequest<'_>,
        policy_source: &str,
    ) -> Result<AuthzDecision, AgentumError> {
        self.evaluate_inline_with_context(req, policy_source, None)
    }

    /// Context-aware variant of [`PolicyEngine::evaluate_inline`].
    /// Same semantics, but uses the supplied `AgentCedarContext` to build
    /// real Cedar entities so an inline policy that gates on per-agent
    /// attributes returns the same decision the production engine would.
    /// `agent_ctx == None` falls back to `Entities::empty()`.
    pub fn evaluate_inline_with_context(
        &self,
        req: &AuthzRequest<'_>,
        policy_source: &str,
        agent_ctx: Option<&AgentCedarContext>,
    ) -> Result<AuthzDecision, AgentumError> {
        let _span = tracing::info_span!(
            "cedar.evaluate_inline",
            "agentum.tenant_id" = req.tenant_id,
            "agentum.agent_id" = req.agent_id,
            "agentum.action" = req.action,
            "agentum.resource" = req.resource,
        )
        .entered();
        let policy_set = PolicySet::from_str(policy_source)
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
        // R23 §1.3: simulate must decide like the engines, which load the
        // set with canonical `==` scopes widened to `in`.
        let policy_set = normalize_action_scopes(&policy_set)
            .map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
        // Hash the inline source string directly so the returned
        // decision carries the same auditable identifier shape as a
        // production `evaluate()` decision, with the same formatter-
        // invariance guarantee.
        let policy_hash = compute_policy_hash_from_source(policy_source);

        let principal = EntityUid::from_type_name_and_id(agent_type(), EntityId::new(req.agent_id));
        let action = EntityUid::from_type_name_and_id(action_type(), EntityId::new(req.action));
        let resource =
            EntityUid::from_type_name_and_id(resource_type(), EntityId::new(req.resource));

        // R21: JSON nulls are dropped before the build (`strip_json_nulls`).
        let context = if req.context.as_object().is_none_or(|m| m.is_empty()) {
            Context::empty()
        } else {
            match Context::from_json_value(strip_json_nulls(&req.context).into_owned(), None) {
                Ok(ctx) => ctx,
                Err(e) => {
                    return Ok(AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid context: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidContext),
                    });
                }
            }
        };

        // Clone the entity UIDs into `Request::new` so the originals
        // remain available for `build_entities` below. EntityUid is a small
        // wrapper; the clone cost is negligible against a Cedar evaluation.
        let cedar_req = match Request::new(
            principal.clone(),
            action.clone(),
            resource.clone(),
            context,
            None,
        ) {
            Ok(r) => r,
            Err(e) => {
                return Ok(AuthzDecision {
                    outcome: Outcome::Deny,
                    rule_id: None,
                    reason: Some(format!("invalid request: {e}")),
                    advice: Vec::new(),
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: Some(DenyCode::InvalidRequest),
                });
            }
        };

        // Same `agent_ctx`-driven entity build as `run_cedar`. Inline
        // simulate (the dry-run path) must see the same `capabilities` /
        // `declared_tools` / `status` / `mcp_server` attributes as production
        // evaluate; otherwise dashboard simulate and gateway tool-call eval
        // disagree on the same policy.
        let entities = match agent_ctx {
            Some(ctx) => match build_entities_for(
                &principal,
                &resource,
                &action,
                req.resource,
                &ctx.capabilities,
                &ctx.declared_tools,
                &ctx.status,
                &ctx.mcp_servers,
                &ctx.tool_to_server,
                ctx.customer_id.as_deref(),
                ctx.governance_posture.map(|p| p.to_string()).as_deref(),
                // Seam #4: mirror `run_cedar` — project the request's
                // identity dimensions onto `principal.<dim>` so simulate
                // and production evaluate agree.
                &req.dimensions,
                // R23 §1.2: `context.mcp` places the action under its
                // canonical MCP chain.
                &req.context,
            ) {
                Ok(e) => e,
                Err(e) => {
                    return Ok(AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid entities: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidRequest),
                    });
                }
            },
            // N8: no per-agent context still carries the action hierarchy so
            // `action in [Action::"tool"]` matches `tool:<x>` on simulate too.
            None => match action_hierarchy_entities_for(&action, &req.context) {
                Ok(e) => e,
                Err(e) => {
                    return Ok(AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid entities: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidRequest),
                    });
                }
            },
        };
        let response = self
            .authorizer
            .is_authorized(&cedar_req, &policy_set, &entities);

        // R21: an erroring forbid denies — simulate must show the operator
        // the same answer production gives.
        if let Some(policy_id) = erroring_forbid(&response, &policy_set) {
            return Ok(forbid_error_decision(req, policy_id, policy_hash));
        }

        let advice = collect_advice(&response, &policy_set);

        Ok(match response.decision() {
            Decision::Allow => {
                let rule_id = response
                    .diagnostics()
                    .reason()
                    .next()
                    .map(|id| id.to_string());
                AuthzDecision {
                    outcome: Outcome::Allow,
                    rule_id,
                    reason: None,
                    advice,
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: None,
                }
            }
            Decision::Deny => {
                // Carry the matching forbid policy id (mirrors the PDP local
                // engine and the allow branch above). The previous code path
                // left `rule_id: None` on every deny, which made operator
                // dashboards unable to point at the rule that fired.
                let rule_id = response
                    .diagnostics()
                    .reason()
                    .next()
                    .map(|id| id.to_string());
                let reason = response
                    .diagnostics()
                    .errors()
                    .next()
                    .map(|e| e.to_string());
                AuthzDecision {
                    outcome: Outcome::Deny,
                    rule_id,
                    reason,
                    advice,
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: Some(DenyCode::CedarPolicy),
                }
            }
        })
    }

    /// Pre-warm the decision cache for an agent's declared tools.
    ///
    /// When historical frequency data is available for this agent, uses predictive
    /// warming: evaluates only the top-`PRE_WARM_TOP_K` most-frequently-seen triples
    /// for this agent (O(K) instead of O(tools × actions)).
    ///
    /// Falls back to exhaustive pre-warming of `common_actions × declared_tools` for
    /// agents with no history (new agents, first session after restart).
    pub async fn pre_warm(&self, tenant_id: &str, agent_id: &str, declared_tools: &[String]) {
        // Extract top-K triples synchronously (all strings cloned to owned values
        // inside the block so the MutexGuard is NEVER held across an await point).
        //
        // Triple format: (action, resource, sample_context_hash).
        // Using the real sample_context_hash means warmed cache entries will
        // match real-traffic `check_cached()` calls (same hash = same DecisionKey).
        let predictive_triples: Vec<(String, String, u64)> = {
            // Temporal-decay half-life: triples last seen > 24 h ago lose half their rank.
            // Score formula: count * HALF_LIFE / (age_secs + HALF_LIFE)
            // This is pure integer arithmetic — zero allocation, deterministic ordering.
            const HALF_LIFE_SECS: u64 = 86_400; // 24 hours
            let now_secs = cached_unix_secs();

            if self.triple_freq.is_empty() {
                vec![]
            } else {
                let mut heap: BinaryHeap<Reverse<(u64, String, String, u64)>> = BinaryHeap::new();
                // DashMap::iter() takes per-shard read locks, not a global lock,
                // so concurrent writes to other shards are never blocked.
                for entry in self.triple_freq.iter() {
                    let (aid, action, resource) = entry.key();
                    let &(count, last_seen, sample_hash) = entry.value();
                    if aid == agent_id {
                        let age_secs = now_secs.saturating_sub(last_seen);
                        let score =
                            count.saturating_mul(HALF_LIFE_SECS) / (age_secs + HALF_LIFE_SECS);
                        heap.push(Reverse((
                            score,
                            action.clone(),
                            resource.clone(),
                            sample_hash,
                        )));
                        if heap.len() > PRE_WARM_TOP_K {
                            heap.pop();
                        }
                    }
                }
                heap.into_iter()
                    .map(|Reverse((_, action, resource, hash))| (action, resource, hash))
                    .collect()
            }
            // All DashMap shard read-locks released at end of block, before any await.
        };

        if !predictive_triples.is_empty() {
            // Evaluate all predicted triples concurrently so warm time is
            // MAX(eval latencies) rather than SUM(eval latencies).
            //
            // OPEN-31: dimension-aware predictive warm. Fan each predicted
            // triple out over the agent's top-N active scope-value dimension
            // maps. The recorded `sample_hash` was captured WITHOUT
            // dimensions, so it is only valid for the empty-dim case; for a
            // populated dim map we recompute the `context_hash` via
            // `hash_authz_context_with_dims(&[], &dims)` so the warmed key
            // matches the live dimension-bearing request. With no provider,
            // `dimension_maps_for_agent` yields a single empty map and we
            // keep the original `sample_hash` — behaviour is unchanged.
            let dim_maps = self.dimension_maps_for_agent(tenant_id, agent_id).await;
            let futs: Vec<_> = predictive_triples
                .into_iter()
                .flat_map(|(action, resource, sample_hash)| {
                    dim_maps.clone().into_iter().map({
                        let action = action.clone();
                        let resource = resource.clone();
                        move |dims| {
                            let action = action.clone();
                            let resource = resource.clone();
                            async move {
                                let context_hash = if dims.is_empty() {
                                    sample_hash
                                } else {
                                    hash_authz_context_with_dims(&[], &dims)
                                };
                                let req = AuthzRequest {
                                    tenant_id,
                                    agent_id,
                                    action: &action,
                                    resource: &resource,
                                    context: serde_json::json!({}),
                                    context_hash,
                                    dimensions: dims,
                                };
                                self.evaluate(&req).await;
                            }
                        }
                    })
                })
                .collect();
            futures::future::join_all(futs).await;
            return;
        }

        // Fallback: exhaustive warm for agents with no history.
        const COMMON_ACTIONS: &[&str] = &[
            "http.get",
            "http.post",
            "http.put",
            "http.delete",
            "http.patch",
            "tool:read",
            "tool:write",
        ];
        // Build all (tool, action) pairs and evaluate concurrently.
        let pairs: Vec<_> = declared_tools
            .iter()
            .flat_map(|tool| {
                COMMON_ACTIONS
                    .iter()
                    .map(move |&action| (tool.as_str(), action))
            })
            .collect();
        // OPEN-31: dimension-aware exhaustive warm. Fan each
        // (action, resource) pair out over the agent's top-N dimension maps.
        // No provider → single empty-dim map → `context_hash = 0` (the
        // empty-dim hash collapses to the legacy zero key on the same
        // `evaluate` path via the parity invariant; we keep an explicit `0`
        // for the empty case so the no-provider key is byte-identical to the
        // pre-OPEN-31 behaviour).
        let dim_maps = self.dimension_maps_for_agent(tenant_id, agent_id).await;
        let futs: Vec<_> = pairs
            .iter()
            .flat_map(|&(resource, action)| {
                dim_maps.clone().into_iter().map(move |dims| async move {
                    let context_hash = if dims.is_empty() {
                        0
                    } else {
                        hash_authz_context_with_dims(&[], &dims)
                    };
                    let req = AuthzRequest {
                        tenant_id,
                        agent_id,
                        action,
                        resource,
                        context: serde_json::json!({}),
                        context_hash,
                        dimensions: dims,
                    };
                    self.evaluate(&req).await;
                })
            })
            .collect();
        futures::future::join_all(futs).await;
    }

    /// Fast-path cache-only lookup — no JSON construction, no Cedar evaluation.
    ///
    /// Returns `Some(AuthzDecision)` if a valid (non-stale) entry exists for
    /// the `(agent_id, action, resource, context_hash)` tuple.  Returns `None`
    /// on a cache miss or a stale entry (generation mismatch after policy reload).
    ///
    /// `context_hash` must be the hash the request's evaluation was keyed
    /// on: for a request whose context names an MCP identity, that is
    /// [`mix_mcp_identity`]`(context_hash, &context)`. A hash without it
    /// misses (safe: the caller evaluates).
    ///
    /// # Usage in hot path
    ///
    /// Call this **before** constructing the `serde_json::Value` context.  Only
    /// on `None` (miss) should the caller build the full `AuthzRequest` and call
    /// `evaluate()`.  This avoids the ~150-200 ns `serde_json::json!({...})`
    /// allocation on every cache-hit request.
    pub fn check_cached(
        &self,
        tenant_id: &str,
        agent_id: &str,
        action: &str,
        resource: &str,
        context_hash: u64,
    ) -> Option<AuthzDecision> {
        let gen = self.generation.load(Ordering::Acquire);
        let key = decision_cache_key(tenant_id, agent_id, action, resource, context_hash);
        let guard = self.decision_cache.pin();
        if let Some(entry) = guard.get(&key) {
            if entry.1 == gen {
                // Flag the cache hit on the returned clone (mirrors the
                // override in `evaluate`). The cached value stays at
                // `cache_hit = false` so the entry is internally consistent
                // with how the decision was originally produced.
                let mut hit = entry.0.clone();
                hit.cache_hit = true;
                return Some(hit);
            }
        }
        None
    }

    /// Explicitly clear all cached decisions.  Normally not needed —
    /// policy reloads invalidate entries via generation counter.
    pub fn invalidate_cache(&self) {
        self.decision_cache.pin().clear();
    }

    /// Number of entries in the decision cache (for metrics / tests).
    pub fn cache_len(&self) -> usize {
        self.decision_cache.pin().len()
    }

    /// Return the top-`limit` predicted `(action, resource, sample_context_hash)` tuples
    /// for `agent_id`, ranked by temporal-weighted frequency.
    ///
    /// Uses the same half-life decay as `pre_warm` (24 h) so recently-active triples
    /// score higher than older high-frequency ones.  Returns an empty `Vec` when no
    /// frequency data is available or the lock is held by another thread.
    ///
    /// The returned `sample_context_hash` is the most-recently-seen real context hash
    /// for that triple — callers should pass it to `evaluate()` so the resulting cache
    /// entry is keyed identically to future real-traffic `check_cached()` calls.
    pub fn predict_next_actions(&self, agent_id: &str, limit: usize) -> Vec<(String, String, u64)> {
        const HALF_LIFE_SECS: u64 = 86_400;
        let now_secs = cached_unix_secs();

        if self.triple_freq.is_empty() {
            return vec![];
        }
        let mut heap: BinaryHeap<Reverse<(u64, String, String, u64)>> = BinaryHeap::new();
        for entry in self.triple_freq.iter() {
            let (aid, action, resource) = entry.key();
            let &(count, last_seen, sample_hash) = entry.value();
            if aid == agent_id {
                let age_secs = now_secs.saturating_sub(last_seen);
                let score = count.saturating_mul(HALF_LIFE_SECS) / (age_secs + HALF_LIFE_SECS);
                heap.push(Reverse((
                    score,
                    action.clone(),
                    resource.clone(),
                    sample_hash,
                )));
                if heap.len() > limit {
                    heap.pop();
                }
            }
        }
        heap.into_iter()
            .map(|Reverse((_, action, resource, hash))| (action, resource, hash))
            .collect()
    }

    /// Trigger a background speculative warm for `agent_id` after a cache miss.
    ///
    /// Spawns a Tokio task that evaluates the top-[`PRE_WARM_TOP_K`] predicted
    /// triples using real context hashes recorded in `triple_freq`, so the resulting
    /// cache entries are keyed identically to future `check_cached()` calls.
    ///
    /// A per-agent 30-second cooldown prevents thundering-herd warm storms when
    /// many requests arrive simultaneously (e.g. after policy reload or agent restart).
    /// If the cooldown is active, the call returns immediately with no work scheduled.
    ///
    /// # Caller requirements
    /// The caller must hold an `Arc<PolicyEngine>` so the spawned task can outlive
    /// the request handler without the engine being dropped.
    pub fn background_warm_after_miss(self: &Arc<Self>, tenant_id: &str, agent_id: &str) {
        const WARM_COOLDOWN_SECS: u64 = 30;

        let now_secs = cached_unix_secs();

        // Per-agent cooldown — update timestamp atomically via DashMap entry API.
        match self.last_warm.entry(agent_id.to_owned()) {
            dashmap::mapref::entry::Entry::Occupied(mut e) => {
                if now_secs.saturating_sub(*e.get()) < WARM_COOLDOWN_SECS {
                    return; // still within cooldown window
                }
                *e.get_mut() = now_secs;
            }
            dashmap::mapref::entry::Entry::Vacant(e) => {
                e.insert(now_secs);
            }
        }

        let engine = Arc::clone(self);
        let agent_id = agent_id.to_owned();
        let tenant_id = tenant_id.to_owned();
        tokio::spawn(async move {
            let predictions = engine.predict_next_actions(&agent_id, PRE_WARM_TOP_K);
            // Evaluate all predicted (action, resource) triples concurrently.
            // Cedar eval is CPU-only after a cache miss (~1–50 µs each); running
            // them in parallel via join_all overlaps the evaluation work so the
            // total warm time is MAX(evals) instead of SUM(evals).
            //
            // OPEN-31: dimension-aware background warm. Fan each predicted
            // triple out over the agent's top-N active scope-value dimension
            // maps. The recorded `sample_hash` is the empty-dim hash, so it is
            // only valid when `dims` is empty; for a populated dim map we
            // recompute `context_hash` so the warmed key matches the live
            // dimension-bearing request. No provider → single empty map →
            // original `sample_hash` (behaviour unchanged).
            let dim_maps = engine.dimension_maps_for_agent(&tenant_id, &agent_id).await;
            let futs: Vec<_> = predictions
                .into_iter()
                .flat_map(|(action, resource, sample_hash)| {
                    dim_maps.clone().into_iter().map({
                        let engine = Arc::clone(&engine);
                        let agent_id = agent_id.clone();
                        let tenant_id = tenant_id.clone();
                        let action = action.clone();
                        let resource = resource.clone();
                        move |dims| {
                            let engine = Arc::clone(&engine);
                            let agent_id = agent_id.clone();
                            let tenant_id = tenant_id.clone();
                            let action = action.clone();
                            let resource = resource.clone();
                            async move {
                                let context_hash = if dims.is_empty() {
                                    sample_hash
                                } else {
                                    hash_authz_context_with_dims(&[], &dims)
                                };
                                let req = AuthzRequest {
                                    tenant_id: &tenant_id,
                                    agent_id: &agent_id,
                                    action: &action,
                                    resource: &resource,
                                    context: serde_json::json!({}),
                                    context_hash,
                                    dimensions: dims,
                                };
                                engine.evaluate(&req).await;
                            }
                        }
                    })
                })
                .collect();
            futures::future::join_all(futs).await;
        });
    }

    // ── Private ───────────────────────────────────────────────────────────

    /// Resolve the `LoadedPolicy` (set + content hash) for a given tenant.
    /// Checks per-tenant overrides first, falls back to the global policy set.
    /// Returns hash + set together so callers cannot accidentally pair
    /// a decision with a stale hash.
    fn get_loaded_policy(&self, tenant_id: &str) -> arc_swap::Guard<Arc<LoadedPolicy>> {
        if let Some(entry) = self.tenant_policies.get(tenant_id) {
            return entry.load();
        }
        self.policy_set.load()
    }

    /// Execute Cedar authorization against the current policy set snapshot.
    /// No lock taken — ArcSwap load is a single atomic pointer read.
    ///
    /// Wrapped in a `cedar.evaluate` tracing span so that
    /// when an operator installs a `tracing-opentelemetry` layer, every
    /// Cedar decision surfaces as a child span of the inbound request.
    /// Attributes follow semantic-conventions naming (`agentum.*`) so
    /// dashboards can filter without colliding with OTel core semantics.
    ///
    /// `agent_ctx` carries the per-agent Cedar attribute set
    /// (`capabilities`, `declared_tools`, `status`, `mcp_servers`,
    /// `tool_to_server`). When `Some`, the constructed `Entities` use
    /// `agentum_authz::build_entities` so simulate decisions match what
    /// the PDP would compute. When `None` (existing SDK / gateway / warm
    /// callers that don't yet thread context), the engine falls back to
    /// `Entities::empty()` — preserving prior behaviour exactly.
    fn run_cedar(
        &self,
        req: &AuthzRequest<'_>,
        agent_ctx: Option<&AgentCedarContext>,
    ) -> AuthzDecision {
        let _span = tracing::info_span!(
            "cedar.evaluate",
            "agentum.tenant_id" = req.tenant_id,
            "agentum.agent_id" = req.agent_id,
            "agentum.action" = req.action,
            "agentum.resource" = req.resource,
        )
        .entered();
        // Load the LoadedPolicy (set + hash) once. The hash is needed
        // even on the fail-CLOSED short-circuits below so auditors can
        // correlate context-parse-error denies back to a policy version.
        let loaded = self.get_loaded_policy(req.tenant_id);
        let policy_hash = loaded.hash;
        let policy_set = &loaded.set;

        let principal = EntityUid::from_type_name_and_id(agent_type(), EntityId::new(req.agent_id));
        let action = EntityUid::from_type_name_and_id(action_type(), EntityId::new(req.action));
        let resource =
            EntityUid::from_type_name_and_id(resource_type(), EntityId::new(req.resource));

        // Build the JSON context Cedar will see. Three shapes:
        //
        // 1. `req.context` is `Null`/`{}` AND `req.dimensions` empty → reuse
        //    the legacy `Context::empty()` fast path (no JSON allocation).
        // 2. `req.context` is an object → merge `req.dimensions` on top.
        //    Legacy keys win on collision (operator bug; a future install-time
        //    check will reject the policy).
        // 3. `req.context` is some other JSON shape (`json!(42)`,
        //    `json!("hi")`, …):
        //    - If dimensions empty: pass to `Context::from_json_value`,
        //      which surfaces the malformed shape as a Cedar parse error
        //      (existing behaviour — `InvalidContext` deny).
        //    - If dimensions non-empty: short-circuit deny with
        //      `InvalidContext` directly, since merging into a non-object
        //      is not well-defined.
        let context_is_object = req.context.is_object();
        let context_is_object_and_empty = req.context.as_object().is_some_and(|m| m.is_empty());
        let context_is_null = req.context.is_null();
        let context = if (context_is_null || context_is_object_and_empty)
            && req.dimensions.is_empty()
        {
            Context::empty()
        } else if context_is_object {
            // R21: JSON `null` has no Cedar value and used to fail the build
            // below (an `InvalidContext` deny for a call whose only fault was
            // an unset optional field). Nulls are dropped first; an object
            // stays an object, so the dimension merge is unaffected.
            let mut merged = strip_json_nulls(&req.context).into_owned();
            if !req.dimensions.is_empty() {
                // `context_is_object` was just checked above, so
                // `as_object_mut` is structurally guaranteed to return
                // `Some` here. We still match defensively rather than
                // `.expect()` — per `.claude/rules/rust.md §1`, the only
                // sanctioned `.expect()` sites are the `OnceLock` static and
                // the compile-time UUID literal. An impossible-branch
                // fail-CLOSED keeps the contract intact if `serde_json`'s
                // internal shape ever changes.
                match merged.as_object_mut() {
                    Some(obj) => {
                        for (attr, value) in &req.dimensions {
                            match obj.entry(attr.clone()) {
                                serde_json::map::Entry::Vacant(v) => {
                                    v.insert(serde_json::Value::String(value.clone()));
                                }
                                serde_json::map::Entry::Occupied(_) => {
                                    // Collision: legacy context key wins. Emit a
                                    // deduplicated warning so operators notice the
                                    // manifest bug without log-flooding the
                                    // request path. The dimension is still emitted
                                    // to AuditEvent.dimensions; only its visibility
                                    // to Cedar is dropped.
                                    log_dimension_collision(req.tenant_id, req.agent_id, attr);
                                }
                            }
                        }
                    }
                    None => {
                        tracing::error!(
                            tenant_id = req.tenant_id,
                            agent_id = req.agent_id,
                            action = req.action,
                            "context_is_object=true but as_object_mut=None; \
                             denying defensively (S1-06)"
                        );
                        return AuthzDecision {
                            outcome: Outcome::Deny,
                            rule_id: None,
                            reason: Some(
                                "internal invariant violated while merging dimensions".into(),
                            ),
                            advice: Vec::new(),
                            policy_hash,
                            decision_source: DecisionSource::Inproc,
                            cache_hit: false,
                            deny_code: Some(DenyCode::InvalidContext),
                        };
                    }
                }
            }
            match Context::from_json_value(merged, None) {
                Ok(ctx) => ctx,
                Err(e) => {
                    tracing::warn!(
                        agent_id = req.agent_id,
                        action = req.action,
                        "Cedar context parse failed, denying request: {e}"
                    );
                    return AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid context: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidContext),
                    };
                }
            }
        } else if !req.dimensions.is_empty() {
            // Non-object, non-null context with dimensions — can't merge.
            tracing::warn!(
                agent_id = req.agent_id,
                action = req.action,
                "AuthzRequest.context is not a JSON object; cannot merge dimensions"
            );
            return AuthzDecision {
                outcome: Outcome::Deny,
                rule_id: None,
                reason: Some("context must be a JSON object when dimensions are present".into()),
                advice: Vec::new(),
                policy_hash,
                decision_source: DecisionSource::Inproc,
                cache_hit: false,
                deny_code: Some(DenyCode::InvalidContext),
            };
        } else {
            // Non-object context with empty dimensions — preserve the
            // legacy behaviour: hand it to Cedar which will reject (R21:
            // nulls dropped first, like every other build site; what is
            // left is still not a record).
            match Context::from_json_value(strip_json_nulls(&req.context).into_owned(), None) {
                Ok(ctx) => ctx,
                Err(e) => {
                    tracing::warn!(
                        agent_id = req.agent_id,
                        action = req.action,
                        "Cedar context parse failed, denying request: {e}"
                    );
                    return AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid context: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidContext),
                    };
                }
            }
        };

        // Clone the entity UIDs into `Request::new` so the originals
        // remain available for `build_entities` below. `EntityUid` is a
        // thin wrapper; the clone is cheap against Cedar evaluation cost.
        let cedar_req = match Request::new(
            principal.clone(),
            action.clone(),
            resource.clone(),
            context,
            None,
        ) {
            Ok(r) => r,
            Err(e) => {
                return AuthzDecision {
                    outcome: Outcome::Deny,
                    rule_id: None,
                    reason: Some(format!("invalid request: {e}")),
                    advice: Vec::new(),
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: Some(DenyCode::InvalidRequest),
                };
            }
        };

        // Populate principal/resource entity attributes when the
        // caller supplied an `AgentCedarContext`. The shared
        // `agentum_authz::build_entities` is also used by the PDP, so the
        // central and PDP planes evaluate the same policy against the same
        // attribute set. Build failure is fail-CLOSED.
        let entities = match agent_ctx {
            Some(ctx) => {
                match build_entities_for(
                    &principal,
                    &resource,
                    &action,
                    req.resource,
                    &ctx.capabilities,
                    &ctx.declared_tools,
                    &ctx.status,
                    &ctx.mcp_servers,
                    &ctx.tool_to_server,
                    ctx.customer_id.as_deref(),
                    ctx.governance_posture.map(|p| p.to_string()).as_deref(),
                    // Seam #4: the request's identity dimensions are the
                    // same values merged into `context.<dim>` above; also
                    // project them onto `principal.<dim>` so both forms
                    // resolve.
                    &req.dimensions,
                    // R23 §1.2: `context.mcp.{server,tool}` names the MCP
                    // tool the request is about, which places the action
                    // under its canonical chain. The cached paths fold the
                    // identity into the decision-cache key themselves
                    // (`decision_key_for`): callers' `context_hash` does
                    // not cover it.
                    &req.context,
                ) {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::warn!(
                            agent_id = req.agent_id,
                            action = req.action,
                            "Cedar entity build failed, denying request: {e}"
                        );
                        return AuthzDecision {
                            outcome: Outcome::Deny,
                            rule_id: None,
                            reason: Some(format!("invalid entities: {e}")),
                            advice: Vec::new(),
                            policy_hash,
                            decision_source: DecisionSource::Inproc,
                            cache_hit: false,
                            deny_code: Some(DenyCode::InvalidRequest),
                        };
                    }
                }
            }
            // N8: no per-agent context still carries the action hierarchy so
            // `action in [Action::"tool"]` matches `tool:<x>` (fail-CLOSED).
            None => match action_hierarchy_entities_for(&action, &req.context) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(
                        agent_id = req.agent_id,
                        action = req.action,
                        "Cedar action hierarchy build failed, denying request: {e}"
                    );
                    return AuthzDecision {
                        outcome: Outcome::Deny,
                        rule_id: None,
                        reason: Some(format!("invalid entities: {e}")),
                        advice: Vec::new(),
                        policy_hash,
                        decision_source: DecisionSource::Inproc,
                        cache_hit: false,
                        deny_code: Some(DenyCode::InvalidRequest),
                    };
                }
            },
        };
        let response = self
            .authorizer
            .is_authorized(&cedar_req, policy_set, &entities);

        // R21: a `forbid` whose condition errored is skipped by Cedar, which
        // would silently disable it. Fail closed instead. Every caller of
        // `run_cedar` (cached and uncached, with or without an
        // `AgentCedarContext`) gets this answer, and the decision cache
        // stores it like any other.
        if let Some(policy_id) = erroring_forbid(&response, policy_set) {
            return forbid_error_decision(req, policy_id, policy_hash);
        }

        // Collect `@advice("…")` annotations from every contributing policy.
        // `reason()` returns PolicyIds for both Allow and Deny decisions —
        // on Allow these are the permit(s) that matched; on Deny they are
        // the forbid(s) that matched. The SDK uses this for HITL escalation
        // on a forbid rule carrying `@advice("require_hitl")`.
        let advice = collect_advice(&response, policy_set);

        match response.decision() {
            Decision::Allow => {
                let rule_id = response
                    .diagnostics()
                    .reason()
                    .next()
                    .map(|id| id.to_string());
                AuthzDecision {
                    outcome: Outcome::Allow,
                    rule_id,
                    reason: None,
                    advice,
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: None,
                }
            }
            Decision::Deny => {
                // Carry the matching forbid policy id (mirrors the PDP local
                // engine and the allow branch above).
                let rule_id = response
                    .diagnostics()
                    .reason()
                    .next()
                    .map(|id| id.to_string());
                // GR-60: distinguish a genuine forbid-match deny from the
                // implicit deny-by-default a policy-less tenant always hits.
                // No matching rule + an empty PolicySet ⇒ no policy is
                // installed; classify as `NoPolicy` so dashboards can branch
                // on the diagnostic the deny vocabulary previously never
                // emitted. Registered agents normally carry the
                // `DEFAULT_PERMIT_POLICY` seed row, so this fires only for
                // genuinely policy-less tenants.
                let no_policy = rule_id.is_none() && policy_set.policies().next().is_none();
                let reason = if no_policy {
                    Some("no Cedar policy installed for tenant — fail closed".to_string())
                } else {
                    response
                        .diagnostics()
                        .errors()
                        .next()
                        .map(|e| e.to_string())
                };
                AuthzDecision {
                    outcome: Outcome::Deny,
                    rule_id,
                    reason,
                    advice,
                    policy_hash,
                    decision_source: DecisionSource::Inproc,
                    cache_hit: false,
                    deny_code: Some(if no_policy {
                        DenyCode::NoPolicy
                    } else {
                        DenyCode::CedarPolicy
                    }),
                }
            }
        }
    }
}

/// R21: the deny for an erroring forbid. `reason` is the fixed form
/// `forbid_error:<policy_id>` and `rule_id` names the forbid. It is a hard
/// deny: no advice is attached, so a `require_hitl` on another matching
/// policy cannot make a call past a broken forbid approvable.
fn forbid_error_decision(
    req: &AuthzRequest<'_>,
    policy_id: String,
    policy_hash: PolicyHash,
) -> AuthzDecision {
    metrics::counter!("agentum_authz_forbid_eval_errors_total").increment(1);
    // Policy id only: an evaluation error message can quote values taken
    // from the request context.
    tracing::warn!(
        tenant_id = req.tenant_id,
        agent_id = req.agent_id,
        action = req.action,
        policy_id = %policy_id,
        "cedar: a forbid policy errored during evaluation — denying (fail closed)"
    );
    AuthzDecision {
        outcome: Outcome::Deny,
        reason: Some(format!("forbid_error:{policy_id}")),
        rule_id: Some(policy_id),
        advice: Vec::new(),
        policy_hash,
        decision_source: DecisionSource::Inproc,
        cache_hit: false,
        deny_code: Some(DenyCode::CedarPolicy),
    }
}

// `collect_advice`, `HitlAdvice`, `AdviceParseError`, `parse_require_hitl`, and
// `validate_advice_annotations` were extracted to `agentum-authz-core` (ENG-4)
// so the sqlx-free Cedar advice machinery can be linked by the engine binaries
// (PDP / shield) without the Postgres-backed policy store. They are re-exported
// from this crate's root (see `lib.rs`) and imported below for use by the
// engine's install boundaries and eval sites.

// Reload-metrics helper. Implemented as a method on `PolicyEngine` (not a free
// function with a static map) so per-engine state stays per-engine and
// tests that share a process don't race on a global prefix tracker.
impl PolicyEngine {
    /// Emit per-tenant reload + active-hash metrics.
    ///
    /// Three observable effects per call:
    ///
    ///   - `agentum_authz_policy_reloads_total{tenant}` increments.
    ///     Sustained growth indicates a tenant is editing policies
    ///     frequently; spikes flag a misbehaving upstream.
    ///
    ///   - `agentum_authz_active_policy_info{tenant, policy_hash_prefix}`
    ///     gauge pinned to 1 for the currently-active prefix. Info-metric
    ///     pattern: the value is meaningless; the label combination is
    ///     the payload.
    ///
    ///   - When the active prefix CHANGES for a tenant, the previous
    ///     prefix's gauge is set to 0 first so the Prometheus label set
    ///     stays bounded by tenant count, not by prefix-changes-over-time.
    ///     `DashMap::insert` returns the previous value atomically — no
    ///     read-then-write race.
    fn record_reload_metrics(&self, tenant_id: &str, hash: &PolicyHash) {
        metrics::counter!(
            "agentum_authz_policy_reloads_total",
            "tenant" => tenant_id.to_string(),
        )
        .increment(1);

        let hex = policy_hash_hex(hash);
        // SHA-256 hex output is always 64 chars; `policy_hash_prefix`
        // handles short inputs defensively so this slice cannot panic.
        let prefix_string = policy_hash_prefix(&hex).to_string();

        let prev_prefix = self
            .last_hash_prefix
            .insert(tenant_id.to_string(), prefix_string.clone());

        if let Some(prev) = prev_prefix {
            if prev != prefix_string {
                metrics::gauge!(
                    "agentum_authz_active_policy_info",
                    "tenant" => tenant_id.to_string(),
                    "policy_hash_prefix" => prev,
                )
                .set(0.0);
            }
        }

        metrics::gauge!(
            "agentum_authz_active_policy_info",
            "tenant" => tenant_id.to_string(),
            "policy_hash_prefix" => prefix_string,
        )
        .set(1.0);
    }
}

// ───────────────────────────────────────────────────────────────────────
// The filesystem helpers (`hash_policy_tree`,
// `hash_dir_into`, `list_tenant_subdirs`, `fnv1a_64`,
// `policy_filename_stem_is_uuid`, `load_policies_from_dir_with_source`,
// `load_policies_from_dir`, `PolicyWatcherHandle`,
// `tenant_id_from_event_path`, `spawn_fs_watcher`) used to live here.
// They are deleted because Postgres is now the only backend. Any
// remaining callers should go through `PolicyStore` or
// `PolicyEngine::reload[_tenant]`.
//
// `build_policy_set_from_sources` is kept below because the engine
// constructor still uses it to assemble a `PolicySet` from a list of
// source strings — the same primitive the FS loader used internally.
// ───────────────────────────────────────────────────────────────────────

pub fn build_policy_set_from_sources(
    sources: &[&str],
) -> Result<(PolicySet, String), AgentumError> {
    if sources.is_empty() {
        return Ok((PolicySet::new(), String::new()));
    }
    let combined = sources.join("\n");
    let set =
        PolicySet::from_str(&combined).map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
    // R23 §1.3: every way a set is built widens canonical `==` scopes, so
    // the constructor, simulate and reload agree.
    let set =
        normalize_action_scopes(&set).map_err(|e| AgentumError::PolicyParse(e.to_string()))?;
    Ok((set, combined))
}

/// R23 §6.4: what is loaded in place of a row that was rejected in
/// `enforce` mode and has no earlier source that validated:
/// [`deny_agent_policy`] for its agent, plus every static forbid of the
/// row whose principal scope is not that agent alone (an unscoped
/// `forbid (principal, action, resource) …` protects every agent of the
/// tenant, so dropping it would be fail-open for the others; a forbid on
/// the agent alone is subsumed by the deny). A kept forbid that errors at
/// evaluation denies (R21), as it would in `warn` mode.
///
/// `None` when the row does not parse: none of its forbids can be kept.
fn cold_start_substitute(agent_id: &str, cedar_source: &str) -> Option<String> {
    let set = PolicySet::from_str(cedar_source).ok()?;
    let agent = EntityUid::from_type_name_and_id(agent_type(), EntityId::new(agent_id));
    let mut out = deny_agent_policy(agent_id);
    for policy in set.policies() {
        let keep = policy.is_static()
            && policy.effect() == cedar_policy::Effect::Forbid
            && policy.principal_constraint()
                != cedar_policy::PrincipalConstraint::Eq(agent.clone());
        if keep {
            let text = policy.to_string();
            let text = text.trim_end();
            out.push('\n');
            out.push_str(text);
            if !text.ends_with(';') {
                out.push(';');
            }
        }
    }
    Some(out)
}

/// R23 §6.4: a rule that denies every request of exactly that agent: the
/// agent is not left running on whatever the rest of the tenant's set
/// permits, and no other agent is affected.
fn deny_agent_policy(agent_id: &str) -> String {
    let principal = EntityUid::from_type_name_and_id(agent_type(), EntityId::new(agent_id));
    // `EntityUid`'s `Display` escapes the id, so an id with a quote can
    // not break out of the literal.
    format!("forbid (principal == {principal}, action, resource);")
}

// ───────────────────────────────────────────────────────────────────────
// Cross-process Cedar policy reload fanout via PG LISTEN/NOTIFY.
//
// Background: `PolicyEngine` state is in-memory and per-process. When an
// API replica installs a new policy, only THAT replica's engine reloads.
// Peer API replicas and the gateway hold stale `PolicySet`s until they
// independently trigger `reload_tenant`. The earlier protocol required
// operators to manually POST `/policies/reload` on every replica, with
// drift in the seconds-to-minutes range.
//
// The fanout wires the existing `POLICY_RELOAD_CHANNEL` constant (defined
// above) into a real broadcast:
//
//   - Writer side: after every successful reload, emit
//     `pg_notify(POLICY_RELOAD_CHANNEL, <payload>)` where payload is the
//     tenant id (or `"*"` for a global reload). Best-effort; failures are
//     logged at warn and never block the reload itself.
//
//   - Reader side: every API/gateway process spawns `spawn_policy_notify_listener`
//     which opens a dedicated `PgListener` (LISTEN is per-connection state)
//     and calls `engine.reload_tenant(payload)` on every notification.
//     Idempotency is provided by the engine's existing hash check: a
//     reload that yields the same content hash is a no-op and the
//     callback suppresses its NOTIFY, so the self-notify ring terminates
//     in one round.
//
// Both halves are no-ops on non-Postgres backends (SQLite in tests) —
// single-node deployments are unaffected.

/// Best-effort PG NOTIFY of a Cedar policy reload to peer replicas.
///
/// `payload` is the tenant id whose `PolicySet` changed, or `"*"` for a
/// global reload. Failures are logged at warn but never propagated:
/// the row is already committed to Postgres so peers converge via
/// `reload_tenant` on the next manual trigger anyway — losing one
/// NOTIFY is a latency degradation, not a correctness regression.
///
/// Backend check (`is_pg_pool`) ensures SQLite test pools no-op cleanly.
pub async fn notify_policy_peers(pool: &sqlx::AnyPool, payload: &str) {
    if payload.is_empty() {
        return;
    }
    if !is_pg_pool(pool).await {
        return;
    }
    if let Err(e) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(payload)
        .execute(pool)
        .await
    {
        tracing::warn!(
            error = %e,
            channel = POLICY_RELOAD_CHANNEL,
            payload,
            "pg_notify for policy reload failed; peers will see drift until next manual reload"
        );
    } else {
        tracing::debug!(
            channel = POLICY_RELOAD_CHANNEL,
            payload,
            "policy reload NOTIFY broadcast to peers"
        );
    }
}

/// Normalize a `POLICY_RELOAD_CHANNEL` NOTIFY payload to the reload target
/// string (`tenant_id` or the `"*"` wildcard).
///
/// The channel carries three emitted shapes, all live in v1:
///   1. The L13a JSON envelope [`PolicyReloadPayload`]
///      (`routes/policies.rs::emit_policy_reload_notify` and
///      `emit_agent_status_reload`) — we extract its `tenant_id`.
///   2. A bare tenant-id string (`state.rs` reload-callback
///      `notify_policy_peers`).
///   3. The bare `"*"` wildcard for a global reload
///      (`routes/policies.rs::emit_global_policy_reload_notify`).
///
/// JSON parse is attempted first; on failure the raw payload is returned
/// verbatim, preserving the bare-string / wildcard semantics. The caller is
/// responsible for the empty / `"*"` / UUID interpretation downstream.
fn parse_policy_reload_payload(raw: &str) -> String {
    match serde_json::from_str::<PolicyReloadPayload>(raw) {
        Ok(parsed) => parsed.tenant_id,
        Err(_) => raw.to_string(),
    }
}

/// Spawn a Postgres `LISTEN agentum_policy_reload` task that triggers
/// `engine.reload_tenant(payload)` on every cross-process notification.
///
/// Each peer (API replica or gateway) calls this once at startup. The
/// returned `JoinHandle` keeps the listener alive for the process
/// lifetime; tests in `tests/integration.rs` exercise the full
/// emit→listen→reload cycle with a real Postgres instance.
///
/// Returns an Err if the initial `PgListener::connect` or `LISTEN`
/// statement fails. The caller should log-and-continue — the engine's
/// reload methods still work via direct calls, only cross-process
/// propagation is degraded. On non-Postgres backends (SQLite/in-mem)
/// this returns Ok with a no-op handle.
pub async fn spawn_policy_notify_listener(
    engine: Arc<PolicyEngine>,
    pool: sqlx::AnyPool,
    database_url: &str,
) -> Result<tokio::task::JoinHandle<()>, AgentumError> {
    if !is_pg_pool(&pool).await {
        tracing::debug!("policy NOTIFY listener: non-PG backend, skipping");
        return Ok(tokio::spawn(async {}));
    }

    use sqlx::postgres::PgListener;
    let mut listener = PgListener::connect(database_url)
        .await
        .map_err(AgentumError::Database)?;
    listener
        .listen(POLICY_RELOAD_CHANNEL)
        .await
        .map_err(AgentumError::Database)?;
    tracing::info!(
        channel = POLICY_RELOAD_CHANNEL,
        "policy reload NOTIFY listener active"
    );

    Ok(tokio::spawn(async move {
        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let raw = notification.payload().trim().to_string();
                    if raw.is_empty() {
                        continue;
                    }
                    // The channel carries three emitted shapes (all live):
                    //   1. L13a JSON envelope `PolicyReloadPayload`
                    //      (`routes/policies.rs::emit_policy_reload_notify` /
                    //      `emit_agent_status_reload`) — extract `tenant_id`.
                    //   2. Bare tenant-id string
                    //      (`state.rs` reload-callback `notify_policy_peers`).
                    //   3. Bare `"*"` wildcard for a global reload
                    //      (`routes/policies.rs::emit_global_policy_reload_notify`).
                    // Try JSON first; fall back to treating `raw` as a bare
                    // tenant-id / wildcard, preserving the legacy semantics.
                    let payload = parse_policy_reload_payload(&raw);
                    if payload.is_empty() {
                        continue;
                    }
                    let result = if payload == "*" {
                        engine.reload().await
                    } else {
                        engine.reload_tenant(&payload).await
                    };
                    match result {
                        Ok(()) => {
                            tracing::debug!(
                                payload,
                                "applied peer policy reload via LISTEN/NOTIFY"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                error = %e,
                                payload,
                                "policy reload via LISTEN/NOTIFY failed; will retry on next NOTIFY or manual trigger"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "policy NOTIFY listener recv failed; backing off before reconnect"
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }))
}

/// Detect whether `pool` is backed by Postgres (vs SQLite or the
/// in-memory test driver). Used by `notify_policy_peers` /
/// `spawn_policy_notify_listener` to no-op cleanly in test pools that
/// don't speak `pg_notify`.
async fn is_pg_pool(pool: &sqlx::AnyPool) -> bool {
    sqlx::query("SELECT version()")
        .fetch_optional(pool)
        .await
        .map(|opt| {
            opt.and_then(|row| {
                use sqlx::Row;
                row.try_get::<String, _>(0).ok()
            })
            .map(|v| v.to_lowercase().contains("postgresql"))
            .unwrap_or(false)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    // ENG-4 — these moved to `agentum-authz-core`; the re-exports at this
    // crate's root are exercised by the advice-parser tests below.
    use crate::storage::{MemoryPolicyStore, PolicyStore};
    use crate::{parse_require_hitl, AdviceParseError, HitlAdvice};

    #[test]
    fn parse_policy_reload_payload_l13a_json() {
        // The exact live payload that broke the bare-string parser (WD2):
        // agent_status_change envelope from `emit_agent_status_reload`.
        let raw = r#"{"tenant_id":"b0d99826-0000-0000-0000-000000000000","agent_id":"58b4bf61-0000-0000-0000-000000000000","reason":"agent_status_change"}"#;
        assert_eq!(
            parse_policy_reload_payload(raw),
            "b0d99826-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn parse_policy_reload_payload_l13a_json_with_policy_hash() {
        // tenant_policy_update envelope carries an optional policy_hash.
        let raw = r#"{"tenant_id":"b0d99826-0000-0000-0000-000000000000","reason":"tenant_policy_update","policy_hash":"abc123"}"#;
        assert_eq!(
            parse_policy_reload_payload(raw),
            "b0d99826-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn parse_policy_reload_payload_bare_uuid() {
        // Legacy bare tenant-id string from the state.rs reload callback.
        let raw = "99999999-0000-0000-0000-000000000000";
        assert_eq!(parse_policy_reload_payload(raw), raw);
    }

    #[test]
    fn parse_policy_reload_payload_wildcard() {
        // Global reload wildcard from `emit_global_policy_reload_notify`.
        assert_eq!(parse_policy_reload_payload("*"), "*");
    }

    async fn empty_engine() -> PolicyEngine {
        PolicyEngine::with_memory_store().await.unwrap()
    }

    /// Build an engine seeded with one tenant's worth of policies via
    /// the in-memory store, then re-construct the engine so the
    /// constructor's pre-load picks the policies up. Used by tests
    /// that previously dropped `.cedar` files in a tempdir and called
    /// `PolicyEngine::new(dir.path())`.
    #[allow(dead_code)]
    async fn engine_with_seeded_tenant(
        tenant_id: &str,
        agent_id: &str,
        cedar_source: &str,
    ) -> PolicyEngine {
        let store = Arc::new(MemoryPolicyStore::new());
        store
            .put_policy(crate::storage::PolicyPutRequest {
                tenant_id: tenant_id.to_string(),
                agent_id: agent_id.to_string(),
                cedar_source: cedar_source.to_string(),
                author_mode: "manual".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .unwrap();
        PolicyEngine::new(store).await.unwrap()
    }

    #[tokio::test]
    async fn empty_policy_set_denies_all() {
        let engine = empty_engine().await;
        let decision = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "some-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(decision.outcome, Outcome::Deny);
    }

    #[tokio::test]
    async fn permit_policy_allows() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(
              principal == Agentum::Agent::"test-agent",
              action == Agentum::Action::"tool:read",
              resource is Agentum::Resource
            );
        "#;
        engine.load_inline(policy).await.unwrap();

        let allow = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "test-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(allow.outcome, Outcome::Allow);

        let deny = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "other-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(deny.outcome, Outcome::Deny);
    }

    #[tokio::test]
    async fn forbid_wins_over_permit() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(
              principal == Agentum::Agent::"test-agent",
              action,
              resource is Agentum::Resource
            );
            forbid(
              principal == Agentum::Agent::"test-agent",
              action == Agentum::Action::"tool:write",
              resource is Agentum::Resource
            );
        "#;
        engine.load_inline(policy).await.unwrap();

        let read = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "test-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(read.outcome, Outcome::Allow);

        let write = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "test-agent",
                action: "tool:write",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(write.outcome, Outcome::Deny);
    }

    // ── Structured denial codes ───────────────────────────────────────────────

    #[tokio::test]
    async fn allow_carries_no_deny_code() {
        let engine = empty_engine().await;
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a1",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
        assert!(d.deny_code.is_none(), "allow must never carry deny_code");
    }

    #[tokio::test]
    async fn cedar_forbid_deny_carries_code_and_rule_id() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(
              principal,
              action == Agentum::Action::"tool:read",
              resource
            );
            forbid(
              principal,
              action == Agentum::Action::"tool:write",
              resource
            );
        "#;
        engine.load_inline(policy).await.unwrap();
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a1",
                action: "tool:write",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.deny_code, Some(DenyCode::CedarPolicy));
        // The previous deny path used `.diagnostics().errors()` instead of
        // `.diagnostics().reason()` and left rule_id as None on every deny.
        // Now the matching forbid id is surfaced (auto-assigned by Cedar
        // when the source has no explicit annotation — typically "policy1").
        assert!(
            d.rule_id.is_some(),
            "deny must surface the matching forbid policy id; previous code left this None",
        );
    }

    #[tokio::test]
    async fn invalid_context_short_circuits_with_deny_code() {
        let engine = empty_engine().await;
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        // Cedar's runtime value system has no representation for a
        // fractional number. Passing one forces `Context::from_json_value`
        // to fail and trips the fail-CLOSED branch. (JSON `null` used to be
        // the example here; since R21 nulls are dropped before the build —
        // see `r21_null_context_values_are_dropped_*`.)
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a1",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({ "bad": 1.5 }),
                context_hash: 1,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.deny_code, Some(DenyCode::InvalidContext));
        assert!(
            d.reason
                .as_deref()
                .unwrap_or("")
                .starts_with("invalid context"),
            "reason should describe the parse failure; got {:?}",
            d.reason,
        );
    }

    #[test]
    fn deny_code_wire_strings_are_stable() {
        // Locked: removing or renaming any of these wire strings breaks
        // every deployed SDK that branches on the code.
        assert_eq!(DenyCode::CedarPolicy.as_str(), "deny_cedar_policy");
        assert_eq!(DenyCode::NoPolicy.as_str(), "deny_no_policy");
        assert_eq!(DenyCode::InvalidContext.as_str(), "deny_invalid_context");
        assert_eq!(DenyCode::InvalidRequest.as_str(), "deny_invalid_request");
        assert_eq!(DenyCode::HitlPending.as_str(), "deny_hitl_pending");
        assert_eq!(
            DenyCode::DeclaredToolsMismatch.as_str(),
            "deny_declared_tools_mismatch",
        );
        assert_eq!(DenyCode::FailClosed.as_str(), "deny_fail_closed");
    }

    // ── Policy NOTIFY fanout ──────────────────────────────────────────────────
    //
    // The full LISTEN/NOTIFY cycle requires a real Postgres and lives in
    // the integration test under `tests/policy_notify.rs`. The workspace
    // sqlx feature set only enables the `postgres` driver, so we cannot
    // exercise the "non-pg backend → no-op" branch from a unit test
    // without standing up Postgres anyway. The integration test covers
    // both the happy path and the no-op fallback when the pool can't
    // reach Postgres.

    // ── Cache behaviour ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn first_evaluate_populates_cache() {
        let engine = empty_engine().await;
        assert_eq!(engine.cache_len(), 0);
        engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a",
                action: "http.get",
                resource: "r",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(engine.cache_len(), 1);
    }

    #[tokio::test]
    async fn repeated_evaluate_hits_cache() {
        let engine = empty_engine().await;
        let policy = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource);"#;
        engine.load_inline(policy).await.unwrap();

        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "a",
            action: "http.get",
            resource: "r",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let d1 = engine.evaluate(&req).await;
        let d2 = engine.evaluate(&req).await;

        assert_eq!(d1.outcome, Outcome::Allow);
        assert_eq!(d2.outcome, Outcome::Allow);
        assert_eq!(engine.cache_len(), 1); // still only one entry
    }

    #[tokio::test]
    async fn reload_invalidates_cached_allow() {
        let engine = empty_engine().await;
        let permit = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource);"#;
        engine.load_inline(permit).await.unwrap();

        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "a",
            action: "http.get",
            resource: "r",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        assert_eq!(engine.evaluate(&req).await.outcome, Outcome::Allow);

        // Replace with forbid-all — generation bumps, cache entry becomes stale.
        let forbid = r#"forbid(principal, action, resource);"#;
        engine.load_inline(forbid).await.unwrap();

        assert_eq!(engine.evaluate(&req).await.outcome, Outcome::Deny);
    }

    /// Every decision carries the SHA-256 content hash of the
    /// `PolicySet` it was evaluated against; the hash changes when policies
    /// change; cache hits surface the same hash as the original evaluation.
    #[tokio::test]
    async fn r10_policy_hash_round_trip() {
        let engine = empty_engine().await;
        let permit = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource);"#;
        engine.load_inline(permit).await.unwrap();

        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "a",
            action: "http.get",
            resource: "r",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let d1 = engine.evaluate(&req).await;
        assert_eq!(d1.outcome, Outcome::Allow);
        // Hash must NOT be the all-zeros sentinel — a real policy is loaded.
        assert_ne!(d1.policy_hash, POLICY_HASH_NONE);
        let hex1 = policy_hash_hex(&d1.policy_hash);
        assert_eq!(hex1.len(), 64, "hex hash must be 64 chars");

        // Cache hit — same request, same policy version, same hash.
        let d2 = engine.evaluate(&req).await;
        assert_eq!(d2.policy_hash, d1.policy_hash);
        assert_eq!(d2.decision_source, DecisionSource::Inproc);
        assert!(d2.cache_hit, "second call is a cache hit");
        // Original was the miss path.
        assert_eq!(d1.decision_source, DecisionSource::Inproc);
        assert!(!d1.cache_hit, "first call is a fresh eval");

        // Edit the policy — hash MUST change.
        let permit2 = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource) when { 1 == 1 };"#;
        engine.load_inline(permit2).await.unwrap();
        let d3 = engine.evaluate(&req).await;
        assert_ne!(d3.policy_hash, d1.policy_hash, "hash must reflect edit");
        assert_eq!(d3.decision_source, DecisionSource::Inproc);
        assert!(!d3.cache_hit, "post-reload eval is a fresh miss");
    }

    /// Identical PolicySets — even loaded from different sources —
    /// hash to the same value (deterministic by sorted policy ID + text).
    #[tokio::test]
    async fn r10_policy_hash_is_deterministic() {
        let src = r#"permit(principal == Agentum::Agent::"a", action == Agentum::Action::"http.get", resource is Agentum::Resource);"#;
        let set_a = PolicySet::from_str(src).unwrap();
        let set_b = PolicySet::from_str(src).unwrap();
        assert_eq!(compute_policy_hash(&set_a), compute_policy_hash(&set_b));

        // Empty PolicySet → canonical empty hash, also deterministic.
        let e1 = compute_policy_hash(&PolicySet::new());
        let e2 = compute_policy_hash(&PolicySet::new());
        assert_eq!(e1, e2);
        assert_ne!(e1, compute_policy_hash(&set_a));
    }

    /// `policy_info()` returns a stable shape; the reported hash and
    /// generation track the engine state across reloads. Also surfaces
    /// `is_tenant_specific` so operators can distinguish a tenant with its
    /// own policies from a tenant inheriting the system fallback.
    #[tokio::test]
    async fn r23_policy_info_reflects_engine_state() {
        let engine = empty_engine().await;
        let initial = engine.policy_info(SYSTEM_TENANT_ID_STR);
        // Empty engine → canonical empty-set hash + generation 0.
        assert_eq!(initial.generation, 0);
        assert_eq!(initial.policy_count, 0);
        // System tenant always reports tenant_specific=true since its
        // own policies live in the top-level policy_set field (it doesn't
        // "fall back" — it IS the source). Other tenants are non-specific
        // until they get their own entry in tenant_policies.
        assert!(
            initial.is_tenant_specific,
            "system tenant should always be flagged tenant_specific"
        );

        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let after_load = engine.policy_info(SYSTEM_TENANT_ID_STR);
        assert!(after_load.generation > initial.generation);
        assert_eq!(after_load.policy_count, 1);
        assert_ne!(after_load.policy_hash, initial.policy_hash);

        // PolicyInfo is serialisable as JSON for the GET endpoint.
        let body = serde_json::to_value(&after_load).unwrap();
        assert!(body.is_object());
        assert!(body["policy_hash"].is_string());
        assert!(body["generation"].is_number());
        assert!(body["policy_count"].is_number());
        assert!(body["is_tenant_specific"].is_boolean());

        // Querying a tenant that never had policies installed → not
        // tenant-specific (silent fallback no longer hides this). The
        // tenant id is generated fresh per test run so the assertion is
        // about the engine's behaviour for an UNKNOWN tenant — not
        // about any particular hardcoded uuid value.
        let unknown_tenant_id = uuid::Uuid::new_v4().to_string();
        assert_ne!(
            unknown_tenant_id, SYSTEM_TENANT_ID_STR,
            "v4 uuid collision with the system tenant constant is statistically impossible"
        );
        let unknown = engine.policy_info(&unknown_tenant_id);
        assert!(!unknown.is_tenant_specific);
    }

    /// Hashing the raw source bytes is invariant to Cedar formatter
    /// changes. Different source text → different hash. Identical source
    /// text → identical hash, regardless of Cedar version.
    #[test]
    fn g7_source_hash_is_formatter_invariant() {
        let src_a = r#"permit(principal == Agentum::Agent::"a", action, resource);"#;
        let src_a_extra_ws = "permit(principal == Agentum::Agent::\"a\", action, resource);"; // identical
        assert_eq!(
            compute_policy_hash_from_source(src_a),
            compute_policy_hash_from_source(src_a_extra_ws),
            "identical source must produce identical hash"
        );

        let src_b = r#"forbid(principal == Agentum::Agent::"b", action, resource);"#;
        assert_ne!(
            compute_policy_hash_from_source(src_a),
            compute_policy_hash_from_source(src_b),
            "different source must produce different hash"
        );

        let empty1 = compute_policy_hash_from_source("");
        let empty2 = compute_policy_hash_from_source("");
        assert_eq!(empty1, empty2, "empty source hash is deterministic");

        // Compute SHA-256("") directly so the assertion is self-documenting:
        // it says "this function is a SHA-256", not "this function happens to
        // produce the hardcoded magic constant 0xe3b0...". If a future refactor
        // ever switches to a different hash (Blake3, etc.), this test fails
        // loudly with a clear explanation rather than a magic-number mismatch.
        let expected_empty: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"");
            h.finalize().into()
        };
        assert_eq!(
            empty1, expected_empty,
            "compute_policy_hash_from_source(\"\") must equal SHA-256 of the empty byte string"
        );

        // Regression marker: if a future cedar update changes Policy::to_string
        // output, this test still passes (because it doesn't depend on Cedar).
        // The corresponding `compute_policy_hash(&PolicySet)` legacy path is
        // exercised by other tests and would catch formatter drift there.
    }

    /// Engineering invariant: the prefix helper is consistent with the
    /// length constant. Anyone changing `POLICY_HASH_PREFIX_LEN` must keep
    /// this true — including the dashboard JSON join in
    /// `dashboards/policy-engine-decisions.json`, which assumes the same
    /// prefix length on both sides of the `group_left(policy_hash_prefix)`.
    #[test]
    fn policy_hash_prefix_matches_constant() {
        let h: PolicyHash = [0xAB; 32];
        let hex = policy_hash_hex(&h);
        let prefix = policy_hash_prefix(&hex);
        assert_eq!(prefix.len(), POLICY_HASH_PREFIX_LEN);
        assert_eq!(prefix, &hex[..POLICY_HASH_PREFIX_LEN]);

        // Defensive: a too-short input must not panic; it returns the
        // input verbatim. SHA-256 hex is always 64 chars, but tests
        // and future callers might pass shorter values.
        assert_eq!(policy_hash_prefix("abc"), "abc");
        assert_eq!(policy_hash_prefix(""), "");
    }

    /// Reload callback fires on every install path — load_inline,
    /// reload_tenant (any reload trigger flows through these). The callback
    /// receives the old hash so callers can audit hash transitions.
    #[tokio::test]
    async fn g3_reload_callback_fires_on_every_install() {
        use std::sync::Mutex as StdMutex;
        let engine = Arc::new(empty_engine().await);
        let notices: Arc<StdMutex<Vec<PolicyReloadNotice>>> = Arc::new(StdMutex::new(Vec::new()));
        let n_clone = Arc::clone(&notices);
        engine.set_reload_callback(Arc::new(move |notice| {
            n_clone.lock().unwrap().push(notice);
        }));

        // load_inline → 1 notice for system tenant.
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        // Another inline load — different content → different hash → 1 more notice.
        engine
            .load_inline(r#"forbid(principal, action, resource);"#)
            .await
            .unwrap();

        let snap = notices.lock().unwrap().clone();
        assert_eq!(snap.len(), 2, "two installs → two notices");
        // First install: old_hash is the empty-set hash, new is the permit hash.
        assert_eq!(snap[0].tenant_id, SYSTEM_TENANT_ID_STR);
        assert!(
            snap[0].old_hash.is_some(),
            "old_hash always present after engine init"
        );
        assert_ne!(
            snap[0].new_hash, snap[1].new_hash,
            "hashes differ across installs"
        );
        // Second install: its old_hash should equal first install's new_hash.
        assert_eq!(
            snap[1].old_hash.expect("old_hash"),
            snap[0].new_hash,
            "old_hash on install N matches new_hash on install N-1"
        );
        // Generation monotonic.
        assert!(snap[1].generation > snap[0].generation);
        // policy_count populated.
        assert_eq!(snap[0].policy_count, 1);
        assert_eq!(snap[1].policy_count, 1);
    }

    /// `emit_bootstrap_observation` backfills the audit
    /// callback for every tenant that was pre-warmed before the callback
    /// got installed. Without this, the audit log misses every boot-time
    /// tenant load.
    ///
    /// Test setup mirrors the production ordering:
    ///   1. Construct an engine (system tenant only, empty policies)
    ///   2. Install some tenant state (simulates pre-warm)
    ///   3. ONLY NOW install the callback (capturing notices)
    ///   4. Call `emit_bootstrap_observation`
    ///   5. Assert one notice per tenant + system, all with old_hash=None
    #[tokio::test]
    async fn g3_bootstrap_emits_one_event_per_loaded_tenant() {
        use std::sync::Mutex as StdMutex;

        let engine = Arc::new(empty_engine().await);

        // Step 2: install system + simulate two pre-warmed tenants. These
        // notify_reload calls fire BEFORE the callback exists, so they
        // are silently dropped — same as boot-time pre-warm in production.
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let tenant_a = uuid::Uuid::new_v4().to_string();
        let tenant_b = uuid::Uuid::new_v4().to_string();
        {
            let permit_src = r#"permit(principal, action, resource);"#;
            let permit_set = cedar_policy::PolicySet::from_str(permit_src).unwrap();
            let permit_hash = compute_policy_hash_from_source(permit_src);
            for tenant_id in [&tenant_a, &tenant_b] {
                engine.tenant_policies.insert(
                    tenant_id.clone(),
                    Arc::new(arc_swap::ArcSwap::from_pointee(LoadedPolicy {
                        set: permit_set.clone(),
                        hash: permit_hash,
                    })),
                );
            }
        }

        // Step 3: install callback NOW.
        let notices: Arc<StdMutex<Vec<PolicyReloadNotice>>> = Arc::new(StdMutex::new(Vec::new()));
        let n_clone = Arc::clone(&notices);
        engine.set_reload_callback(Arc::new(move |notice| {
            n_clone.lock().unwrap().push(notice);
        }));

        // Step 4: backfill.
        engine.emit_bootstrap_observation();

        // Step 5: assert exactly system + tenant_a + tenant_b → 3 events,
        // every one with `old_hash=None` (bootstrap snapshot marker).
        let snap = notices.lock().unwrap().clone();
        assert_eq!(
            snap.len(),
            3,
            "expected 1 bootstrap event for system + 1 per pre-warmed tenant"
        );
        for n in &snap {
            assert!(
                n.old_hash.is_none(),
                "bootstrap events must have old_hash=None (sentinel for 'this is not a delta'); got {n:?}"
            );
            assert!(n.policy_count >= 1, "policy_count populated");
        }
        let mut tenant_ids: Vec<String> = snap.iter().map(|n| n.tenant_id.clone()).collect();
        tenant_ids.sort();
        let mut expected = vec![
            SYSTEM_TENANT_ID_STR.to_string(),
            tenant_a.clone(),
            tenant_b.clone(),
        ];
        expected.sort();
        assert_eq!(tenant_ids, expected);
    }

    /// `emit_bootstrap_observation` is a no-op if no callback is installed.
    /// Defensive check: callers (AppState::from_config) install the callback
    /// before invoking us, but the method must not panic if invoked in a
    /// test or alternative-binary context where the callback is absent.
    #[tokio::test]
    async fn g3_bootstrap_is_noop_without_callback() {
        let engine = empty_engine().await;
        // No set_reload_callback call. Should silently return.
        engine.emit_bootstrap_observation();
    }

    /// Idempotency: calling `emit_bootstrap_observation` more than once
    /// fires the callback only on the first call. Without this guard,
    /// any path that double-wires AppState::from_config (tests, hot-
    /// reload during dev) floods the audit log with duplicate
    /// `PoliciesReloaded` events for the same boot state.
    #[tokio::test]
    async fn g3_bootstrap_is_idempotent() {
        use std::sync::Mutex as StdMutex;

        let engine = Arc::new(empty_engine().await);
        let notices: Arc<StdMutex<Vec<PolicyReloadNotice>>> = Arc::new(StdMutex::new(Vec::new()));
        let n_clone = Arc::clone(&notices);
        engine.set_reload_callback(Arc::new(move |notice| {
            n_clone.lock().unwrap().push(notice);
        }));

        // Fire bootstrap 5 times.
        for _ in 0..5 {
            engine.emit_bootstrap_observation();
        }

        // Only the first call should have produced any notices.
        // The empty engine has only the system tenant loaded → 1 event.
        // Subsequent calls return early.
        let snap = notices.lock().unwrap().clone();
        assert_eq!(
            snap.len(),
            1,
            "expected exactly 1 bootstrap event (idempotent); got {} — \
             the idempotency guard is broken or never engaged",
            snap.len()
        );
        assert_eq!(snap[0].tenant_id, SYSTEM_TENANT_ID_STR);
    }

    /// Cache hit and miss are distinguished by the `cache_hit` flag, not by
    /// `decision_source` (which is always `Inproc` post-ADR-0014). The cached
    /// value still records `cache_hit = false`; only the returned clone is
    /// flagged.
    #[tokio::test]
    async fn r12_decision_source_distinguishes_hit_and_miss() {
        let engine = empty_engine().await;
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "a",
            action: "http.get",
            resource: "r",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let miss = engine.evaluate(&req).await;
        assert_eq!(miss.decision_source, DecisionSource::Inproc);
        assert!(!miss.cache_hit, "first eval is a miss");

        let hit = engine.evaluate(&req).await;
        assert_eq!(hit.decision_source, DecisionSource::Inproc);
        assert!(hit.cache_hit, "second eval is a cache hit");

        let cached = engine
            .check_cached(req.tenant_id, req.agent_id, req.action, req.resource, 0)
            .expect("cached entry exists");
        assert_eq!(cached.decision_source, DecisionSource::Inproc);
        assert!(cached.cache_hit, "check_cached flags the hit");
    }

    #[tokio::test]
    async fn pre_warm_fills_cache_for_all_tools() {
        let engine = empty_engine().await;
        let tools = vec!["api.openai.com".to_string(), "api.stripe.com".to_string()];
        engine
            .pre_warm(SYSTEM_TENANT_ID_STR, "agent-z", &tools)
            .await;
        // 2 tools × 7 common actions = 14
        assert_eq!(engine.cache_len(), 14);
    }

    /// OPEN-31 — with a provider returning two dim maps, the exhaustive
    /// `pre_warm` path fans every (tool, action) pair out over both maps:
    /// 2 tools × 7 actions × 2 dim maps = 28 entries, each keyed to the
    /// dimension context's `context_hash` (provable via `check_cached`).
    #[tokio::test]
    async fn warm_sites_use_provider_when_set() {
        use crate::cache_warmup::tests::MockScopeValueProvider;
        let mut acme = BTreeMap::new();
        acme.insert("account".to_string(), "acme".to_string());
        let mut beta = BTreeMap::new();
        beta.insert("account".to_string(), "beta".to_string());
        let provider = MockScopeValueProvider::new(vec![acme.clone(), beta.clone()]);

        let engine = PolicyEngine::with_memory_store()
            .await
            .unwrap()
            .with_scope_value_provider(provider);
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();

        let tools = vec!["api.openai.com".to_string(), "api.stripe.com".to_string()];
        engine
            .pre_warm(SYSTEM_TENANT_ID_STR, "agent-z", &tools)
            .await;
        // 2 tools × 7 actions × 2 dim maps = 28.
        assert_eq!(engine.cache_len(), 28);

        // The "acme" dimension entry must be reachable under its own hash.
        let acme_hash = hash_authz_context_with_dims(&[], &acme);
        assert!(
            engine
                .check_cached(
                    SYSTEM_TENANT_ID_STR,
                    "agent-z",
                    "http.get",
                    "api.openai.com",
                    acme_hash
                )
                .is_some(),
            "provider-driven warm entry keyed to the acme dimension hash must exist"
        );
        // The zero (empty-dim) key must NOT have been warmed — the provider
        // returned only populated maps.
        assert!(
            engine
                .check_cached(
                    SYSTEM_TENANT_ID_STR,
                    "agent-z",
                    "http.get",
                    "api.openai.com",
                    0
                )
                .is_none(),
            "no empty-dim entry should exist when the provider returns only populated maps"
        );
    }

    /// OPEN-31 — with no provider installed, the exhaustive `pre_warm` path
    /// keeps the legacy single empty-dim warm: 2 tools × 7 actions = 14
    /// entries, all keyed to `context_hash = 0`.
    #[tokio::test]
    async fn warm_sites_fall_back_to_empty_dims_when_no_provider() {
        let engine = empty_engine().await;
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let tools = vec!["api.openai.com".to_string(), "api.stripe.com".to_string()];
        engine
            .pre_warm(SYSTEM_TENANT_ID_STR, "agent-z", &tools)
            .await;
        assert_eq!(engine.cache_len(), 14);
        // Empty-dim key must be present; the parity invariant means the
        // empty-dim hash collapses to the legacy zero key on this path.
        assert!(
            engine
                .check_cached(
                    SYSTEM_TENANT_ID_STR,
                    "agent-z",
                    "http.get",
                    "api.openai.com",
                    0
                )
                .is_some(),
            "empty-dim warm entry (context_hash = 0) must exist with no provider"
        );
    }

    /// OPEN-31 — a dimension-aware warm entry and a dimension-unaware entry
    /// do not collide: a probe carrying the "acme" dimension hash must NOT
    /// be served the stale empty-dim warm entry.
    #[tokio::test]
    async fn dimension_unaware_and_aware_entries_do_not_collide() {
        let engine = empty_engine().await; // no provider → empty-dim warm
        engine
            .load_inline(r#"permit(principal, action, resource);"#)
            .await
            .unwrap();
        let tools = vec!["api.openai.com".to_string()];
        engine
            .pre_warm(SYSTEM_TENANT_ID_STR, "agent-z", &tools)
            .await;

        let mut acme = BTreeMap::new();
        acme.insert("account".to_string(), "acme".to_string());
        let acme_hash = hash_authz_context_with_dims(&[], &acme);
        assert_ne!(
            acme_hash, 0,
            "populated dim map must not hash to the zero key"
        );
        assert!(
            engine
                .check_cached(
                    SYSTEM_TENANT_ID_STR,
                    "agent-z",
                    "http.get",
                    "api.openai.com",
                    acme_hash
                )
                .is_none(),
            "an acme-dimension probe must miss the empty-dim warm entry, not collide"
        );
    }

    #[tokio::test]
    async fn invalidate_cache_empties_cache() {
        let engine = empty_engine().await;
        engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a",
                action: "http.get",
                resource: "r",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert!(engine.cache_len() > 0);
        engine.invalidate_cache();
        assert_eq!(engine.cache_len(), 0);
    }

    #[test]
    fn cache_key_no_collision_on_transposition() {
        let t = SYSTEM_TENANT_ID_STR;
        let k1 = decision_cache_key(t, "agent-a", "http.get", "resource-b", 0);
        let k2 = decision_cache_key(t, "resource-b", "http.get", "agent-a", 0);
        assert_ne!(k1, k2);

        // Separator prevents prefix ambiguity.
        let k3 = decision_cache_key(t, "ag", "en", "t", 0);
        let k4 = decision_cache_key(t, "a", "gen", "t", 0);
        assert_ne!(k3, k4);
    }

    #[test]
    fn cache_key_differs_on_context() {
        // Different context hashes must produce different keys to prevent a context bypass.
        use crate::hash_authz_context;
        let h1 = hash_authz_context(&[("path", "/api/chat")]);
        let h2 = hash_authz_context(&[("path", "/admin/keys")]);
        let t = SYSTEM_TENANT_ID_STR;
        let k1 = decision_cache_key(t, "agent-x", "http.post", "api.openai.com", h1);
        let k2 = decision_cache_key(t, "agent-x", "http.post", "api.openai.com", h2);
        assert_ne!(k1, k2, "different paths must yield different cache keys");

        // Same context must produce the same key (deterministic).
        let h3 = hash_authz_context(&[("path", "/api/chat")]);
        let k3 = decision_cache_key(t, "agent-x", "http.post", "api.openai.com", h3);
        assert_eq!(k1, k3);
    }

    // ── Advice annotations ──────────────────────────────────────────────────

    #[tokio::test]
    async fn advice_is_empty_when_no_annotation() {
        let engine = empty_engine().await;
        let policy = r#"permit(
            principal == Agentum::Agent::"a",
            action == Agentum::Action::"http.get",
            resource is Agentum::Resource
        );"#;
        engine.load_inline(policy).await.unwrap();
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a",
                action: "http.get",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
        assert!(d.advice.is_empty());
    }

    #[tokio::test]
    async fn deny_surfaces_advice_from_forbid() {
        let engine = empty_engine().await;
        let policy = r#"@advice("require_hitl:approvals=2,timeout=600")
forbid(
  principal == Agentum::Agent::"a",
  action == Agentum::Action::"http.post",
  resource is Agentum::Resource
);"#;
        engine.load_inline(policy).await.unwrap();
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a",
                action: "http.post",
                resource: "lab-api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.advice, vec!["require_hitl:approvals=2,timeout=600"]);
        let hitl = crate::HitlAdvice::from_advice(&d.advice).unwrap();
        assert_eq!(hitl.required_approvals, Some(2));
        assert_eq!(hitl.timeout_seconds, Some(600));
    }

    #[tokio::test]
    async fn allow_surfaces_advice_from_permit() {
        let engine = empty_engine().await;
        // OPEN-37: advice values must use a registered directive prefix
        // (`require_hitl`); arbitrary strings now reject at load. The point of
        // this test is that advice surfaces on an Allow decision, which a
        // bare `require_hitl` exercises just as well.
        let policy = r#"@advice("require_hitl")
permit(
  principal == Agentum::Agent::"a",
  action == Agentum::Action::"http.get",
  resource is Agentum::Resource
);"#;
        engine.load_inline(policy).await.unwrap();
        let d = engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "a",
                action: "http.get",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(d.advice, vec!["require_hitl"]);
    }

    #[test]
    fn hitl_advice_parses_bare_require_hitl() {
        let hitl = crate::HitlAdvice::from_advice(&["require_hitl".to_string()]).unwrap();
        assert_eq!(hitl.required_approvals, None);
        assert_eq!(hitl.timeout_seconds, None);
    }

    #[test]
    fn hitl_advice_parses_params() {
        let hitl =
            crate::HitlAdvice::from_advice(&["require_hitl:approvals=3,timeout=120".to_string()])
                .unwrap();
        assert_eq!(hitl.required_approvals, Some(3));
        assert_eq!(hitl.timeout_seconds, Some(120));
    }

    #[test]
    fn hitl_advice_returns_none_when_no_require_hitl() {
        let hitl = crate::HitlAdvice::from_advice(&[
            "log_reason".to_string(),
            "other_directive".to_string(),
        ]);
        assert!(hitl.is_none());
    }

    #[test]
    fn hitl_advice_skips_malformed_at_eval() {
        // Malformed advice (unknown keys, bad ints, empty pairs) is rejected
        // at LOAD, not silently merged at EVAL. The eval-time consumer
        // (`HitlAdvice::from_advice`) uses `parse_require_hitl(...).ok()` so a
        // malformed value yields `None` instead of
        // `Some(HitlAdvice { None, None })`. In production this case can't
        // occur because the install-boundary validator rejects the policy
        // before it's ever stored; the test is a safety net for "silent at
        // eval, loud at load".
        let only_bad = crate::HitlAdvice::from_advice(&[
            "require_hitl:approvals=1,unknown=x,timeout=60".to_string(),
        ]);
        assert!(
            only_bad.is_none(),
            "malformed-only advice list must yield None at eval"
        );

        // A list containing one bad value followed by a good one still picks
        // up the good one (loop continues past `Err` with `.ok()`).
        let mixed = crate::HitlAdvice::from_advice(&[
            "require_hitl:unknown=x".to_string(),
            "require_hitl:approvals=2,timeout=600".to_string(),
        ])
        .expect("mixed list with one valid value must yield Some");
        assert_eq!(mixed.required_approvals, Some(2));
        assert_eq!(mixed.timeout_seconds, Some(600));
    }

    #[tokio::test]
    async fn advice_cached_with_decision() {
        // Cache hit on the second evaluate() must return the same advice.
        let engine = empty_engine().await;
        let policy = r#"@advice("require_hitl")
forbid(
  principal == Agentum::Agent::"a",
  action == Agentum::Action::"http.delete",
  resource is Agentum::Resource
);"#;
        engine.load_inline(policy).await.unwrap();
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "a",
            action: "http.delete",
            resource: "prod-db",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let d1 = engine.evaluate(&req).await;
        let d2 = engine.evaluate(&req).await;
        assert_eq!(d1.advice, vec!["require_hitl"]);
        assert_eq!(d2.advice, vec!["require_hitl"]);
    }

    #[tokio::test]
    async fn different_contexts_evaluated_independently() {
        use crate::hash_authz_context;
        let engine = empty_engine().await;
        // Two requests with identical (agent, action, resource) but different context
        // must each produce their own cache entry.
        engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "agent-x",
                action: "http.post",
                resource: "api.openai.com",
                context: serde_json::json!({"path": "/api/chat"}),
                context_hash: hash_authz_context(&[("path", "/api/chat")]),
                dimensions: BTreeMap::new(),
            })
            .await;
        engine
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "agent-x",
                action: "http.post",
                resource: "api.openai.com",
                context: serde_json::json!({"path": "/admin/keys"}),
                context_hash: hash_authz_context(&[("path", "/admin/keys")]),
                dimensions: BTreeMap::new(),
            })
            .await;
        assert_eq!(
            engine.cache_len(),
            2,
            "distinct contexts must produce distinct cache entries"
        );
    }

    // ─── @advice load-time validation ───────────────────────────────────────

    #[test]
    fn parse_require_hitl_accepts_bare_form() {
        let parsed = parse_require_hitl("require_hitl").expect("bare form must parse");
        assert_eq!(
            parsed,
            HitlAdvice {
                required_approvals: None,
                timeout_seconds: None,
            }
        );
    }

    #[test]
    fn parse_require_hitl_accepts_full_form() {
        let parsed = parse_require_hitl("require_hitl:approvals=2,timeout=600")
            .expect("well-formed advice must parse");
        assert_eq!(
            parsed,
            HitlAdvice {
                required_approvals: Some(2),
                timeout_seconds: Some(600),
            }
        );
    }

    #[test]
    fn parse_require_hitl_rejects_unknown_key() {
        // The classic typo: `aprovals` instead of `approvals`. Previously this
        // silently parsed to HitlAdvice { None, None } — the gate vanished.
        let err = parse_require_hitl("require_hitl:aprovals=2").expect_err("unknown key must err");
        match err {
            AdviceParseError::UnknownKey { key, .. } => assert_eq!(key, "aprovals"),
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_require_hitl_rejects_non_integer_approvals() {
        let err = parse_require_hitl("require_hitl:approvals=two")
            .expect_err("non-integer approvals must err");
        match err {
            AdviceParseError::BadInt { key, value, .. } => {
                assert_eq!(key, "approvals");
                assert_eq!(value, "two");
            }
            other => panic!("expected BadInt, got {other:?}"),
        }
    }

    #[test]
    fn parse_require_hitl_rejects_trailing_comma() {
        let err =
            parse_require_hitl("require_hitl:approvals=2,").expect_err("trailing comma must err");
        assert!(
            matches!(err, AdviceParseError::Malformed { .. }),
            "expected Malformed, got {err:?}"
        );
    }

    #[tokio::test]
    async fn reload_tenant_rejects_policy_with_malformed_advice() {
        // Put a Cedar source with a typo'd @advice annotation into the
        // store, call `reload_tenant`, assert Err(PolicyParse), and
        // confirm the tenant's previously-installed PolicySet is
        // preserved (no silent install of bad advice).
        let tenant_id = "11111111-1111-1111-1111-111111111111";
        let bad_uuid = "22222222-2222-2222-2222-222222222222";
        let bad_cedar = r#"
            @advice("require_hitl:aprovals=2")
            permit(
              principal,
              action == Agentum::Action::"tool:write",
              resource is Agentum::Resource
            );
        "#;

        let engine = empty_engine().await;
        assert!(engine.tenant_policies.get(tenant_id).is_none());

        engine
            .store()
            .put_policy(crate::storage::PolicyPutRequest {
                tenant_id: tenant_id.to_string(),
                agent_id: bad_uuid.to_string(),
                cedar_source: bad_cedar.to_string(),
                author_mode: "manual".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("store put");

        let result = engine.reload_tenant(tenant_id).await;
        assert!(
            matches!(result, Err(AgentumError::PolicyParse(_))),
            "expected Err(PolicyParse), got {result:?}"
        );

        assert!(
            engine.tenant_policies.get(tenant_id).is_none(),
            "failing reload must not insert a tenant policy entry"
        );
    }

    #[test]
    fn validate_advice_annotations_passes_for_well_formed_policies() {
        let src = r#"
            @advice("require_hitl:approvals=1,timeout=300")
            permit(
              principal,
              action == Agentum::Action::"tool:write",
              resource is Agentum::Resource
            );
        "#;
        let ps = PolicySet::from_str(src).expect("cedar parses");
        validate_advice_annotations(&ps, SYSTEM_TENANT_ID_STR)
            .expect("well-formed @advice must pass validation");
    }

    #[test]
    fn unknown_advice_directive_rejected_at_load() {
        // OPEN-37: a directive whose prefix is not in KNOWN_ADVICE_PREFIXES
        // must be rejected at LOAD so a typo or an unregistered future
        // directive can't silently pass through to eval-time consumers.
        let src = r#"
            @advice("unknown_directive")
            permit(
              principal,
              action == Agentum::Action::"tool:read",
              resource is Agentum::Resource
            );
        "#;
        let ps = PolicySet::from_str(src).expect("cedar parses");
        let err = validate_advice_annotations(&ps, SYSTEM_TENANT_ID_STR)
            .expect_err("unknown @advice directive must be rejected at load");
        assert!(
            matches!(err, AgentumError::PolicyParse(_)),
            "expected PolicyParse, got {err:?}"
        );
    }

    #[test]
    fn empty_advice_annotation_skipped() {
        // OPEN-37: an empty `@advice("")` value is a no-op at eval
        // (collect_advice filters empties); the validator must skip it too
        // rather than treat it as an unknown directive.
        let src = r#"
            @advice("")
            permit(
              principal,
              action == Agentum::Action::"tool:read",
              resource is Agentum::Resource
            );
        "#;
        let ps = PolicySet::from_str(src).expect("cedar parses");
        validate_advice_annotations(&ps, SYSTEM_TENANT_ID_STR)
            .expect("empty @advice annotation must be skipped at load");
    }

    /// End-to-end loop through `reload_tenant` via the in-memory
    /// store. PgPolicyStore exercises the same trait — the engine
    /// swap, generation bump, and tenant_policies entry don't care
    /// which backend supplied the rows.
    #[tokio::test]
    async fn reload_tenant_installs_via_memory_store() {
        let tenant_id = "44444444-5555-6666-7777-888888888888";
        let agent_id = "99999999-aaaa-bbbb-cccc-dddddddddddd";
        let engine = empty_engine().await;
        let gen0 = engine.generation();

        engine
            .store()
            .put_policy(crate::storage::PolicyPutRequest {
                tenant_id: tenant_id.to_string(),
                agent_id: agent_id.to_string(),
                cedar_source: r#"permit(principal == Agentum::Agent::"a", action, resource);"#
                    .to_string(),
                author_mode: "manual".to_string(),
                source_version: None,
                last_editor: Some("test@local".to_string()),
            })
            .await
            .expect("store put");

        engine
            .reload_tenant(tenant_id)
            .await
            .expect("tenant reload");

        assert!(
            engine.generation() > gen0,
            "generation should bump after reload"
        );
        let entry = engine
            .tenant_policies_for_test(tenant_id)
            .expect("tenant_policies entry installed");
        assert_eq!(entry.policies().count(), 1);
    }

    #[tokio::test]
    async fn reload_seeds_every_tenant() {
        let engine = empty_engine().await;
        for (tenant, agent) in [
            (
                "11111111-aaaa-bbbb-cccc-dddddddddddd",
                "aaaaaaaa-1111-2222-3333-444444444444",
            ),
            (
                "22222222-aaaa-bbbb-cccc-dddddddddddd",
                "bbbbbbbb-1111-2222-3333-444444444444",
            ),
        ] {
            engine
                .store()
                .put_policy(crate::storage::PolicyPutRequest {
                    tenant_id: tenant.to_string(),
                    agent_id: agent.to_string(),
                    cedar_source: r#"permit(principal, action, resource);"#.to_string(),
                    author_mode: "manual".to_string(),
                    source_version: None,
                    last_editor: None,
                })
                .await
                .expect("store put");
        }
        engine.reload().await.expect("global reload");

        assert!(engine
            .tenant_policies_for_test("11111111-aaaa-bbbb-cccc-dddddddddddd")
            .is_some());
        assert!(engine
            .tenant_policies_for_test("22222222-aaaa-bbbb-cccc-dddddddddddd")
            .is_some());
    }

    // ── AuthzRequest.dimensions + Cedar context merge ────────────────────

    /// Cache parity: empty dimensions must produce the same `u64` as the
    /// legacy `hash_authz_context` so existing cache entries remain valid
    /// when dimension-unaware callers migrate to the new helper.
    #[test]
    fn hash_authz_context_with_dims_empty_dim_parity() {
        let pairs = &[("k", "v")];
        let legacy = hash_authz_context(pairs);
        let with_empty = hash_authz_context_with_dims(pairs, &BTreeMap::new());
        assert_eq!(
            legacy, with_empty,
            "empty dimensions must hash identically to legacy helper"
        );
    }

    /// Two calls with the same legacy pairs and different dimension values
    /// must produce different `u64`s, or the cache will fragment incorrectly.
    #[test]
    fn hash_authz_context_with_dims_differs_on_dim_value() {
        let pairs: &[(&str, &str)] = &[];
        let mut a = BTreeMap::new();
        a.insert("account".to_string(), "acme".to_string());
        let mut b = BTreeMap::new();
        b.insert("account".to_string(), "globex".to_string());
        assert_ne!(
            hash_authz_context_with_dims(pairs, &a),
            hash_authz_context_with_dims(pairs, &b),
        );
    }

    /// Disambiguator prefix prevents a legacy pair `("account", X)` from
    /// colliding with `dimensions["account"] = X`.
    #[test]
    fn hash_authz_context_with_dims_disambiguator_prevents_shadow() {
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "a".to_string());
        let as_pair = hash_authz_context_with_dims(&[("account", "a")], &BTreeMap::new());
        let as_dim = hash_authz_context_with_dims(&[], &dims);
        assert_ne!(as_pair, as_dim);
    }

    /// `run_cedar` merge happy path — dimension feeds the Cedar context so a
    /// `forbid when context.account == "acme"` policy fires.
    #[tokio::test]
    async fn run_cedar_merges_dimensions_into_context() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(principal, action, resource);
            forbid(
              principal,
              action,
              resource
            ) when { context.account == "acme" };
        "#;
        engine.load_inline(policy).await.unwrap();

        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "tool:read",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: hash_authz_context_with_dims(&[], &dims),
            dimensions: dims,
        };
        let decision = engine.evaluate(&req).await;
        assert_eq!(decision.outcome, Outcome::Deny);
    }

    /// N8 (central plane): `permit(action in [Action::"tool"])` must admit
    /// `tool:<x>` on `evaluate` (no `AgentCedarContext` ⇒ hierarchy-only
    /// entities) and an explicit `forbid(tool:Bash)` still wins.
    #[tokio::test]
    async fn run_cedar_action_hierarchy_admits_tool_children() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(principal, action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"], resource);
            forbid(principal, action == Agentum::Action::"tool:Bash", resource);
        "#;
        engine.load_inline(policy).await.unwrap();
        let make = |action: &'static str| AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action,
            resource: "*",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        assert_eq!(
            engine.evaluate(&make("tool:Read")).await.outcome,
            Outcome::Allow
        );
        assert_eq!(
            engine.evaluate(&make("tool:Bash")).await.outcome,
            Outcome::Deny
        );
        assert_eq!(
            engine.evaluate(&make("mcp.tool.call")).await.outcome,
            Outcome::Allow
        );
        assert_eq!(
            engine.evaluate(&make("llm:chat.completion")).await.outcome,
            Outcome::Allow
        );
        assert_eq!(
            engine.evaluate(&make("http.get")).await.outcome,
            Outcome::Deny
        );

        // Same on the inline (simulate) path with no agent context.
        let inline = engine.evaluate_inline(&make("tool:Read"), policy).unwrap();
        assert_eq!(inline.outcome, Outcome::Allow);
        let inline = engine.evaluate_inline(&make("tool:Bash"), policy).unwrap();
        assert_eq!(inline.outcome, Outcome::Deny);
    }

    /// Legacy `context` keys win over dimensions on collision (`or_insert_with`
    /// precedence). Operator's explicit value is preserved; a future install-time
    /// check will catch reserved-name clashes.
    #[tokio::test]
    async fn run_cedar_legacy_context_wins_over_dimensions() {
        let engine = empty_engine().await;
        let policy = r#"
            permit(
              principal,
              action,
              resource
            ) when { context.account == "globex" };
        "#;
        engine.load_inline(policy).await.unwrap();

        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let context = serde_json::json!({ "account": "globex" });
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "tool:read",
            resource: "api",
            context,
            context_hash: hash_authz_context_with_dims(&[("account", "globex")], &dims),
            dimensions: dims,
        };
        let decision = engine.evaluate(&req).await;
        // Cedar saw `account == "globex"` (the legacy key, not the dimension).
        assert_eq!(decision.outcome, Outcome::Allow);
    }

    /// Dedup — two separate `run_cedar` invocations with the same
    /// `(tenant_id, attr)` collision produce ONE entry in the dedup set, so
    /// only one warning fires regardless of traffic volume. We can't easily
    /// capture `tracing` events without a dev-dep, so we assert against the
    /// dedup set's membership directly via the test-only probe.
    #[tokio::test]
    async fn run_cedar_collision_warning_is_deduplicated() {
        // Process-global state — clear before asserting so other tests
        // can't have pre-seeded the entry under test.
        reset_dimension_collision_seen();

        let engine = empty_engine().await;
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();

        // Two distinct evaluations, same tenant + same colliding attr but
        // different agent_ids. Expected: dedup set holds exactly one entry
        // for `(SYSTEM_TENANT_ID_STR, "account")`.
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let context = serde_json::json!({ "account": "globex" });

        for agent_id in ["agent-A", "agent-B"] {
            let req = AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id,
                action: "tool:read",
                resource: "api",
                context: context.clone(),
                context_hash: hash_authz_context_with_dims(&[("account", "globex")], &dims),
                dimensions: dims.clone(),
            };
            let _ = engine.evaluate(&req).await;
        }

        assert!(
            is_dimension_collision_seen(SYSTEM_TENANT_ID_STR, "account"),
            "collision should be recorded after first evaluation"
        );
        // Sanity — a different attr that didn't collide is NOT in the set.
        assert!(
            !is_dimension_collision_seen(SYSTEM_TENANT_ID_STR, "region"),
            "non-colliding attr must not be recorded"
        );

        // Cleanup so subsequent tests don't observe lingering state.
        reset_dimension_collision_seen();
    }

    /// Non-object context + non-empty dimensions → fail-CLOSED with
    /// `DenyCode::InvalidContext`. Matches the central context-parse-error
    /// pattern.
    #[tokio::test]
    async fn run_cedar_non_object_context_with_dimensions_denies() {
        let engine = empty_engine().await;
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "tool:read",
            resource: "api",
            context: serde_json::json!(42),
            context_hash: hash_authz_context_with_dims(&[], &dims),
            dimensions: dims,
        };
        let decision = engine.evaluate(&req).await;
        assert_eq!(decision.outcome, Outcome::Deny);
        assert_eq!(decision.deny_code, Some(DenyCode::InvalidContext));
    }

    /// Empty context + empty dimensions → existing `Context::empty()` fast
    /// path. Validate by asserting the decision still works against a
    /// permit-all policy (no JSON parse error).
    #[tokio::test]
    async fn run_cedar_empty_empty_fast_path() {
        let engine = empty_engine().await;
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "tool:read",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let decision = engine.evaluate(&req).await;
        assert_eq!(decision.outcome, Outcome::Allow);
    }

    /// Cache key correctness: two requests differing only in `dimensions`
    /// must NOT share a cache slot. Use the `check_cached` fast probe to
    /// observe whether the second request hits the first request's slot.
    #[tokio::test]
    async fn run_cedar_cache_key_includes_dimensions() {
        let engine = empty_engine().await;
        // permit-all policy so both evaluate to Allow — the test asserts
        // they go through independent cache slots, not their outcomes.
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();
        let agent_id = "agent-1";
        let action = "tool:read";
        let resource = "api";

        let mut dims_a = BTreeMap::new();
        dims_a.insert("account".to_string(), "acme".to_string());
        let hash_a = hash_authz_context_with_dims(&[], &dims_a);
        let req_a = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id,
            action,
            resource,
            context: serde_json::json!({}),
            context_hash: hash_a,
            dimensions: dims_a,
        };
        engine.evaluate(&req_a).await;

        // Different dimension → different context_hash → cache MISS on the
        // probe under the second hash, even though A is cached.
        let mut dims_b = BTreeMap::new();
        dims_b.insert("account".to_string(), "globex".to_string());
        let hash_b = hash_authz_context_with_dims(&[], &dims_b);
        assert_ne!(hash_a, hash_b);
        let cached_a =
            engine.check_cached(SYSTEM_TENANT_ID_STR, agent_id, action, resource, hash_a);
        let cached_b =
            engine.check_cached(SYSTEM_TENANT_ID_STR, agent_id, action, resource, hash_b);
        assert!(
            cached_a.is_some(),
            "request A should be cached after evaluate"
        );
        assert!(
            cached_b.is_none(),
            "different dimensions must miss the cache (no fragmentation across dims)"
        );
    }

    // ── GR-05: evaluate_with_context_cached ─────────────────────────────────

    /// Capability-gated permit: ctx with `{web_search: true}` → Allow;
    /// `AgentCedarContext::empty()` → Deny (the set lacks the capability).
    #[tokio::test]
    async fn ctx_cached_capability_gate_allow_and_deny() {
        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"permit(principal, action, resource) when { principal.capabilities.contains("web_search") };"#,
            )
            .await
            .unwrap();

        let base_hash = hash_authz_context(&[("path", "/v1/x")]);

        // WITH the capability.
        let mut ctx = crate::AgentCedarContext::empty();
        ctx.capabilities
            .insert("web_search".into(), serde_json::Value::Bool(true));
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "http.get",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: mix_context_fingerprint(base_hash, ctx.fingerprint()),
            dimensions: BTreeMap::new(),
        };
        let d = engine.evaluate_with_context_cached(&req, Some(&ctx)).await;
        assert_eq!(d.outcome, Outcome::Allow);

        // WITHOUT the capability (empty context).
        let empty = crate::AgentCedarContext::empty();
        let req2 = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "http.get",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: mix_context_fingerprint(base_hash, empty.fingerprint()),
            dimensions: BTreeMap::new(),
        };
        let d2 = engine
            .evaluate_with_context_cached(&req2, Some(&empty))
            .await;
        assert_eq!(d2.outcome, Outcome::Deny);
    }

    /// Cache-key isolation: identical 5-tuple, two different fingerprints
    /// mixed into `context_hash` → independent decisions. A repeat call under
    /// the same mixed hash returns a decision flagged `cache_hit = true`.
    #[tokio::test]
    async fn ctx_cached_isolates_by_fingerprint_and_hits_on_repeat() {
        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"permit(principal, action, resource) when { principal.capabilities.contains("web_search") };"#,
            )
            .await
            .unwrap();

        let base_hash = hash_authz_context(&[("path", "/v1/x")]);

        let mut with_cap = crate::AgentCedarContext::empty();
        with_cap
            .capabilities
            .insert("web_search".into(), serde_json::Value::Bool(true));
        let without_cap = crate::AgentCedarContext::empty();

        let hash_with = mix_context_fingerprint(base_hash, with_cap.fingerprint());
        let hash_without = mix_context_fingerprint(base_hash, without_cap.fingerprint());
        assert_ne!(
            hash_with, hash_without,
            "distinct fingerprints must produce distinct cache keys"
        );

        let mk = |h: u64| AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "http.get",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: h,
            dimensions: BTreeMap::new(),
        };

        let d_with = engine
            .evaluate_with_context_cached(&mk(hash_with), Some(&with_cap))
            .await;
        let d_without = engine
            .evaluate_with_context_cached(&mk(hash_without), Some(&without_cap))
            .await;
        assert_eq!(d_with.outcome, Outcome::Allow);
        assert_eq!(d_without.outcome, Outcome::Deny);

        // Repeat the allow under the same mixed hash → cache hit.
        let cached = engine.check_cached(
            SYSTEM_TENANT_ID_STR,
            "agent-1",
            "http.get",
            "api",
            hash_with,
        );
        assert!(cached.is_some(), "second call must hit the decision cache");
        let cached = cached.unwrap();
        assert_eq!(cached.decision_source, DecisionSource::Inproc);
        assert!(cached.cache_hit, "repeat under same hash is a cache hit");
    }

    /// Context-bearing evals MUST NOT feed the warm machinery — otherwise
    /// `background_warm_after_miss` would replay triples through
    /// context-blind `run_cedar(.., None)` and poison fingerprint-bearing
    /// keys. `predict_next_actions` stays empty after N cached-ctx calls.
    #[tokio::test]
    async fn ctx_cached_does_not_record_triples() {
        let engine = empty_engine().await;
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();

        let ctx = crate::AgentCedarContext::empty();
        for i in 0..5 {
            let h = mix_context_fingerprint(hash_authz_context(&[("n", "x")]), ctx.fingerprint());
            let req = AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                agent_id: "agent-warm",
                action: "http.get",
                resource: &format!("api-{i}"),
                context: serde_json::json!({}),
                context_hash: h,
                dimensions: BTreeMap::new(),
            };
            engine.evaluate_with_context_cached(&req, Some(&ctx)).await;
        }
        assert!(
            engine.predict_next_actions("agent-warm", 10).is_empty(),
            "context-bearing evals must not record warm telemetry"
        );
    }

    /// GR-60: a tenant with zero policies denies with `NoPolicy`; a matching
    /// `forbid` denies with `CedarPolicy`.
    #[tokio::test]
    async fn no_policy_deny_code_vs_forbid_deny_code() {
        // Empty engine: nothing loaded → empty PolicySet → deny-by-default.
        let engine = empty_engine().await;
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "http.get",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let d = engine.evaluate(&req).await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(
            d.deny_code,
            Some(DenyCode::NoPolicy),
            "policy-less tenant must classify as NoPolicy"
        );

        // A matching forbid still yields CedarPolicy.
        let engine2 = empty_engine().await;
        engine2
            .load_inline("forbid(principal, action, resource);")
            .await
            .unwrap();
        let req2 = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "http.get",
            resource: "api",
            context: serde_json::json!({}),
            context_hash: 0,
            dimensions: BTreeMap::new(),
        };
        let d2 = engine2.evaluate(&req2).await;
        assert_eq!(d2.outcome, Outcome::Deny);
        assert_eq!(d2.deny_code, Some(DenyCode::CedarPolicy));
    }

    // ─── R21: an erroring forbid denies ──────────────────────────────────────

    /// `policy0` permits everything; `policy1` is a forbid that reads a
    /// context key without a `has` guard.
    const R21_PERMIT_ALL_AND_UNGUARDED_FORBID: &str = r#"
        permit(principal, action, resource);
        forbid(principal, action == Agentum::Action::"http.post", resource)
        when { context.target.env == "prod" };
    "#;

    fn r21_req<'a>(action: &'a str, context: serde_json::Value, hash: u64) -> AuthzRequest<'a> {
        AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action,
            resource: "api",
            context,
            context_hash: hash,
            dimensions: BTreeMap::new(),
        }
    }

    fn r21_assert_forbid_error(d: &AuthzDecision, policy_id: &str, label: &str) {
        assert_eq!(d.outcome, Outcome::Deny, "{label}");
        assert_eq!(
            d.reason.as_deref(),
            Some(format!("forbid_error:{policy_id}").as_str()),
            "{label}"
        );
        assert_eq!(d.rule_id.as_deref(), Some(policy_id), "{label}");
        assert_eq!(d.deny_code, Some(DenyCode::CedarPolicy), "{label}");
        assert!(
            d.advice.is_empty(),
            "{label}: a hard deny carries no advice"
        );
    }

    /// R21: before this change Cedar skipped the erroring forbid and the
    /// permit-all allowed the call. Now it is denied with
    /// `forbid_error:<policy_id>` on the uncached path and on a cache hit.
    #[tokio::test]
    async fn r21_erroring_forbid_denies_over_a_matching_permit_uncached_and_cached() {
        let engine = empty_engine().await;
        engine
            .load_inline(R21_PERMIT_ALL_AND_UNGUARDED_FORBID)
            .await
            .unwrap();
        // `context.target` is absent ⇒ the forbid's condition errors.
        let req = r21_req("http.post", serde_json::json!({ "other": "x" }), 7);
        let cold = engine.evaluate(&req).await;
        assert!(!cold.cache_hit);
        r21_assert_forbid_error(&cold, "policy1", "uncached");
        let hit = engine.evaluate(&req).await;
        assert!(hit.cache_hit, "second evaluate is served from the cache");
        r21_assert_forbid_error(&hit, "policy1", "cached");

        // The empty-context fast path errors the same way.
        let empty = r21_req("http.post", serde_json::json!({}), 0);
        r21_assert_forbid_error(&engine.evaluate(&empty).await, "policy1", "empty context");
    }

    /// R21: the context-aware entry points (gateway / MCP / simulate with an
    /// `AgentCedarContext`) share `run_cedar`, cached and uncached.
    #[tokio::test]
    async fn r21_erroring_forbid_denies_on_context_aware_paths() {
        let engine = empty_engine().await;
        engine
            .load_inline(R21_PERMIT_ALL_AND_UNGUARDED_FORBID)
            .await
            .unwrap();
        let req = r21_req("http.post", serde_json::json!({ "other": "x" }), 11);
        let d = engine.evaluate_with_context(&req, None);
        r21_assert_forbid_error(&d, "policy1", "evaluate_with_context");
        let cold = engine.evaluate_with_context_cached(&req, None).await;
        r21_assert_forbid_error(&cold, "policy1", "ctx-cached, uncached");
        let hit = engine.evaluate_with_context_cached(&req, None).await;
        assert!(hit.cache_hit);
        r21_assert_forbid_error(&hit, "policy1", "ctx-cached, cached");
    }

    /// R21: simulate (`evaluate_inline`) reports the same deny, so a dry run
    /// shows the operator the broken forbid before it is installed.
    #[tokio::test]
    async fn r21_erroring_forbid_denies_on_simulate() {
        let engine = empty_engine().await;
        let req = r21_req("http.post", serde_json::json!({ "other": "x" }), 0);
        let d = engine
            .evaluate_inline(&req, R21_PERMIT_ALL_AND_UNGUARDED_FORBID)
            .expect("policy parses");
        r21_assert_forbid_error(&d, "policy1", "simulate");
    }

    /// R21 guard against false denies: a forbid that evaluates cleanly (out
    /// of scope, false, or true) behaves exactly as before, and an erroring
    /// `permit` stays skipped without denying another permit's allow.
    #[tokio::test]
    async fn r21_clean_forbid_and_erroring_permit_are_unchanged() {
        let engine = empty_engine().await;
        engine
            .load_inline(R21_PERMIT_ALL_AND_UNGUARDED_FORBID)
            .await
            .unwrap();
        let out_of_scope = r21_req("http.get", serde_json::json!({ "other": "x" }), 1);
        assert_eq!(engine.evaluate(&out_of_scope).await.outcome, Outcome::Allow);
        let staging = r21_req(
            "http.post",
            serde_json::json!({ "target": { "env": "staging" } }),
            2,
        );
        assert_eq!(engine.evaluate(&staging).await.outcome, Outcome::Allow);
        let prod = r21_req(
            "http.post",
            serde_json::json!({ "target": { "env": "prod" } }),
            3,
        );
        let d = engine.evaluate(&prod).await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.rule_id.as_deref(), Some("policy1"));
        assert!(
            !d.reason
                .as_deref()
                .unwrap_or("")
                .starts_with("forbid_error"),
            "an ordinary forbid is not a forbid_error: {:?}",
            d.reason
        );

        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"
                permit(principal, action, resource) when { context.missing.attr == "x" };
                permit(principal, action == Agentum::Action::"http.put", resource);
                "#,
            )
            .await
            .unwrap();
        let get = r21_req("http.get", serde_json::json!({ "other": "x" }), 4);
        let d = engine.evaluate(&get).await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert!(d.rule_id.is_none(), "no forbid is involved");
        let put = r21_req("http.put", serde_json::json!({ "other": "x" }), 5);
        assert_eq!(engine.evaluate(&put).await.outcome, Outcome::Allow);
    }

    /// R21: the deny for an erroring forbid is a HARD deny — a `require_hitl`
    /// forbid matching next to it must not make the call approvable.
    #[tokio::test]
    async fn r21_erroring_forbid_deny_carries_no_hitl_advice() {
        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"
                permit(principal, action, resource);
                @advice("require_hitl")
                forbid(principal, action == Agentum::Action::"http.post", resource);
                forbid(principal, action, resource) when { context.missing.attr == 1 };
                "#,
            )
            .await
            .unwrap();
        let req = r21_req("http.post", serde_json::json!({ "other": "x" }), 9);
        let d = engine.evaluate(&req).await;
        r21_assert_forbid_error(&d, "policy2", "hitl");
        assert!(HitlAdvice::from_advice(&d.advice).is_none());
    }

    // ─── R21: null-safe context (one test per build site) ────────────────────

    const R21_NULL_AWARE_PERMIT: &str = r#"
        permit(principal, action, resource)
        when {
            context.arguments.path == "/tmp/x" &&
            !(context has session_id) &&
            !(context.arguments has limit) &&
            context.arguments.tags == ["a"]
        };
    "#;

    fn r21_context_with_nulls() -> serde_json::Value {
        serde_json::json!({
            "session_id": null,
            "user_id": null,
            "arguments": {
                "path": "/tmp/x",
                "limit": null,
                "tags": ["a", null],
                "items": [{ "k": null }]
            }
        })
    }

    /// Site 1 — `run_cedar`, object context: JSON `null` used to fail the
    /// context build and deny with `InvalidContext`. Nulls are dropped.
    #[tokio::test]
    async fn r21_null_context_values_are_dropped_on_evaluate() {
        let engine = empty_engine().await;
        engine.load_inline(R21_NULL_AWARE_PERMIT).await.unwrap();
        let req = r21_req("tool:read", r21_context_with_nulls(), 21);
        let d = engine.evaluate(&req).await;
        assert_eq!(d.outcome, Outcome::Allow, "{:?}", d.reason);
        assert!(d.deny_code.is_none());
    }

    /// Site 1 with identity dimensions merged in (same build call, the
    /// merge branch): nulls are dropped and the dimension still lands.
    #[tokio::test]
    async fn r21_null_context_values_are_dropped_with_dimensions() {
        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"permit(principal, action, resource)
                when { context.account == "acme" && !(context has session_id) };"#,
            )
            .await
            .unwrap();
        let mut dims = BTreeMap::new();
        dims.insert("account".to_string(), "acme".to_string());
        let req = AuthzRequest {
            tenant_id: SYSTEM_TENANT_ID_STR,
            agent_id: "agent-1",
            action: "tool:read",
            resource: "api",
            context: serde_json::json!({ "session_id": null, "arguments": { "x": null } }),
            context_hash: hash_authz_context_with_dims(&[], &dims),
            dimensions: dims,
        };
        let d = engine.evaluate(&req).await;
        assert_eq!(d.outcome, Outcome::Allow, "{:?}", d.reason);
    }

    /// Site 2 — `run_cedar`, non-object context: still fails closed. Nulls
    /// are dropped first, and what is left is not a record.
    #[tokio::test]
    async fn r21_non_object_context_still_denies_after_null_strip() {
        let engine = empty_engine().await;
        engine
            .load_inline("permit(principal, action, resource);")
            .await
            .unwrap();
        let req = r21_req("tool:read", serde_json::json!([null]), 22);
        let d = engine.evaluate(&req).await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert_eq!(d.deny_code, Some(DenyCode::InvalidContext));
    }

    /// Site 3 — `evaluate_inline_with_context` (simulate).
    #[tokio::test]
    async fn r21_null_context_values_are_dropped_on_simulate() {
        let engine = empty_engine().await;
        let req = r21_req("tool:read", r21_context_with_nulls(), 0);
        let d = engine
            .evaluate_inline(&req, R21_NULL_AWARE_PERMIT)
            .expect("policy parses");
        assert_eq!(d.outcome, Outcome::Allow, "{:?}", d.reason);
    }

    /// R21: dropping a null never opens a forbid — a forbid that reads the
    /// dropped key unguarded errors, and an erroring forbid denies.
    #[tokio::test]
    async fn r21_forbid_reading_a_null_argument_fails_closed() {
        let engine = empty_engine().await;
        engine
            .load_inline(
                r#"
                permit(principal, action, resource);
                forbid(principal, action, resource)
                when { context.arguments.target == "prod" };
                "#,
            )
            .await
            .unwrap();
        let req = r21_req(
            "tool:read",
            serde_json::json!({ "arguments": { "target": null } }),
            23,
        );
        r21_assert_forbid_error(&engine.evaluate(&req).await, "policy1", "null argument");
    }

    // ── R23: schema validation at load, action-scope rewrite, action DAG ──

    use agentum_authz_core::schema::{SchemaOverlay, ValidationMode};
    use std::sync::atomic::AtomicUsize;

    const R23_TENANT: &str = "aaaaaaaa-0000-4000-8000-000000000001";
    const R23_AGENT_A: &str = "aaaaaaaa-0000-4000-8000-00000000000a";
    const R23_AGENT_B: &str = "aaaaaaaa-0000-4000-8000-00000000000b";

    /// A provider with a fixed overlay and a mode a test can change.
    struct R23Overlays {
        mode: std::sync::Mutex<ValidationMode>,
        overlay: SchemaOverlay,
        overlay_calls: AtomicUsize,
        fail: std::sync::atomic::AtomicBool,
    }

    impl R23Overlays {
        fn new(mode: ValidationMode) -> Arc<Self> {
            Arc::new(Self {
                mode: std::sync::Mutex::new(mode),
                overlay: SchemaOverlay::default(),
                overlay_calls: AtomicUsize::new(0),
                fail: std::sync::atomic::AtomicBool::new(false),
            })
        }
        fn set_mode(&self, mode: ValidationMode) {
            *self.mode.lock().unwrap() = mode;
        }
    }

    #[async_trait::async_trait]
    impl crate::storage::SchemaOverlayProvider for R23Overlays {
        async fn overlay(
            &self,
            _tenant_id: &str,
            _agent_id: &str,
        ) -> Result<SchemaOverlay, crate::storage::PolicyStoreError> {
            self.overlay_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(crate::storage::PolicyStoreError::invalid(
                    "overlay store is down",
                ));
            }
            Ok(self.overlay.clone())
        }
        async fn mode(&self, _tenant_id: &str) -> ValidationMode {
            *self.mode.lock().unwrap()
        }
    }

    async fn r23_engine(mode: ValidationMode) -> (PolicyEngine, Arc<R23Overlays>) {
        let overlays = R23Overlays::new(mode);
        let engine = empty_engine()
            .await
            .with_schema_overlay_provider(overlays.clone());
        (engine, overlays)
    }

    async fn r23_put(engine: &PolicyEngine, agent_id: &str, cedar_source: &str) {
        engine
            .store()
            .put_policy(crate::storage::PolicyPutRequest {
                tenant_id: R23_TENANT.to_string(),
                agent_id: agent_id.to_string(),
                cedar_source: cedar_source.to_string(),
                author_mode: "manual".to_string(),
                source_version: None,
                last_editor: None,
            })
            .await
            .expect("store put");
    }

    fn r23_req<'a>(
        agent_id: &'a str,
        action: &'a str,
        context: serde_json::Value,
    ) -> AuthzRequest<'a> {
        let rendered = context.to_string();
        AuthzRequest {
            tenant_id: R23_TENANT,
            agent_id,
            action,
            resource: "*",
            context_hash: hash_authz_context(&[("context", rendered.as_str())]),
            context,
            dimensions: BTreeMap::new(),
        }
    }

    async fn r23_outcome(engine: &PolicyEngine, agent_id: &str, action: &str) -> Outcome {
        engine
            .evaluate(&r23_req(agent_id, action, serde_json::json!({})))
            .await
            .outcome
    }

    fn r23_good(agent_id: &str, tool: &str) -> String {
        format!(
            "permit (principal == Agentum::Agent::\"{agent_id}\", action == Agentum::Action::\"tool:{tool}\", resource);\n"
        )
    }

    /// A row with a typo (`context.remote.targts`): it parses, and before
    /// R23 it loaded.
    fn r23_typo(agent_id: &str, tool: &str) -> String {
        format!(
            "{}forbid (principal == Agentum::Agent::\"{agent_id}\", action, resource)\nwhen {{ context.remote.targts.contains(\"i-0\") }};\n",
            r23_good(agent_id, tool)
        )
    }

    /// Enforce: a row that stops validating is not loaded; the source of
    /// that row that last validated stays in force, and the other agents'
    /// rows are loaded as they are.
    #[tokio::test]
    async fn reload_enforce_keeps_last_good_row() {
        let (engine, _overlays) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
        let good_hash = engine.policy_info(R23_TENANT).policy_hash;

        // A's row now has a typo and permits Write instead of Read; B's
        // row changes too (validly).
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Write")).await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Write")).await;
        engine
            .reload_tenant(R23_TENANT)
            .await
            .expect("a rejected row does not fail the tenant's reload");
        // A: still the last good source (Read allowed, Write not).
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Deny
        );
        // B: its new row is live.
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Write").await,
            Outcome::Allow
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Read").await,
            Outcome::Deny
        );
        assert_ne!(engine.policy_info(R23_TENANT).policy_hash, good_hash);

        // The typo'd forbid was never loaded, so nothing ever answers
        // `forbid_error` (it would deny every request of A).
        let d = engine
            .evaluate(&r23_req(
                R23_AGENT_A,
                "tool:Read",
                serde_json::json!({ "remote": {} }),
            ))
            .await;
        assert_eq!(d.outcome, Outcome::Allow);

        // Still rejected on the next reload (a failed row is re-checked).
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Deny
        );

        // Fixed: the new row loads.
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Allow
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Deny
        );
    }

    /// Enforce, in a row that does not even parse: the same rule (the
    /// loader used to drop such a row, forbids included).
    #[tokio::test]
    async fn reload_enforce_unparseable_row_keeps_last_good() {
        let (engine, _overlays) = r23_engine(ValidationMode::Enforce).await;
        let guarded = format!(
            "{}forbid (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:Write\", resource);\npermit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action in Agentum::Action::\"tool\", resource);\n",
            r23_good(R23_AGENT_A, "Read")
        );
        r23_put(&engine, R23_AGENT_A, &guarded).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Deny
        );

        r23_put(&engine, R23_AGENT_A, "permit (principal, action, resource").await;
        r23_put(
            &engine,
            R23_AGENT_B,
            "permit (principal, action, resource);",
        )
        .await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        // The forbid of the last good source is still there, although B's
        // row now permits everything for everyone.
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Deny
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Write").await,
            Outcome::Allow
        );
    }

    /// Enforce, cold start (no source of the row ever validated): that
    /// agent is denied, every other agent of the tenant is unaffected.
    #[tokio::test]
    async fn reload_enforce_cold_start_denies_only_that_agent() {
        let (engine, _overlays) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Read")).await;
        // B's row permits everything for EVERY principal: without the
        // substitute rule A would simply run on it.
        r23_put(
            &engine,
            R23_AGENT_B,
            "permit (principal, action, resource);\n",
        )
        .await;
        engine.reload_tenant(R23_TENANT).await.unwrap();

        for action in [
            "tool:Read",
            "tool:Write",
            "mcp.tool.call",
            "http.get",
            "invoke",
        ] {
            let d = engine
                .evaluate(&r23_req(R23_AGENT_A, action, serde_json::json!({})))
                .await;
            assert_eq!(d.outcome, Outcome::Deny, "A {action}");
            assert!(
                d.rule_id.is_some(),
                "A {action}: denied by the substitute forbid"
            );
            assert_eq!(d.deny_code, Some(DenyCode::CedarPolicy));
            assert!(!d.is_default_deny());
            assert_eq!(
                r23_outcome(&engine, R23_AGENT_B, action).await,
                Outcome::Allow,
                "B {action}"
            );
        }
        // Exactly one policy stands in for A's row.
        assert_eq!(engine.policy_info(R23_TENANT).policy_count, 2);

        // Once A's row validates it replaces the substitute.
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
    }

    /// Enforce, cold start, a row with forbids that bind other agents
    /// (`forbid (principal, …)`, like the shipped sre-agent.cedar has): the
    /// agent is denied and those forbids stay. Dropping them would be
    /// fail-open for every other agent of the tenant.
    #[tokio::test]
    async fn reload_enforce_cold_start_keeps_forbids_that_bind_other_agents() {
        let a_row = format!(
            "{}forbid (principal, action == Agentum::Action::\"tool:Write\", resource);\n\
             @id(\"no-delete\")\nforbid (principal is Agentum::Agent, action == Agentum::Action::\"tool:Delete\", resource)\nunless {{ context.plane == \"none\" }};\n\
             forbid (principal == Agentum::Agent::\"{R23_AGENT_A}\", action, resource)\nwhen {{ context.remote.targts.contains(\"i-0\") }};\n",
            r23_good(R23_AGENT_A, "Read")
        );
        let b_row = format!(
            "permit (principal == Agentum::Agent::\"{R23_AGENT_B}\", action in Agentum::Action::\"tool\", resource);\n"
        );
        for mode in [ValidationMode::Warn, ValidationMode::Enforce] {
            let (engine, _) = r23_engine(mode).await;
            r23_put(&engine, R23_AGENT_A, &a_row).await;
            r23_put(&engine, R23_AGENT_B, &b_row).await;
            engine.reload_tenant(R23_TENANT).await.unwrap();
            let complete = agentum_policy_model::context::Ctx::new(
                agentum_policy_model::context::Plane::Sdk,
                agentum_policy_model::action::Family::Tool,
                &agentum_policy_model::context::CallMeta::default(),
            )
            .finish()
            .value;
            let decide = |agent: &'static str, action: &'static str| {
                let engine = &engine;
                let context = complete.clone();
                async move { engine.evaluate(&r23_req(agent, action, context)).await }
            };
            // B: the forbids of A's row bind it, in both modes.
            for action in ["tool:Write", "tool:Delete"] {
                let d = decide(R23_AGENT_B, action).await;
                assert_eq!(d.outcome, Outcome::Deny, "{mode:?} B {action}: {d:?}");
                assert!(d.rule_id.is_some(), "{mode:?} B {action}: {d:?}");
            }
            assert_eq!(
                decide(R23_AGENT_B, "tool:Read").await.outcome,
                Outcome::Allow,
                "{mode:?}"
            );
            // A: denied in enforce (warn loads its row: the typo'd forbid
            // errors, which denies too).
            assert_eq!(
                decide(R23_AGENT_A, "tool:Read").await.outcome,
                Outcome::Deny,
                "{mode:?}"
            );
            if mode == ValidationMode::Enforce {
                // The deny for A, and the two forbids that can bind
                // someone else (A's own forbid is subsumed); B's permit.
                assert_eq!(engine.policy_info(R23_TENANT).policy_count, 4);
            }
        }
    }

    /// Enforce, cold start, a row that does not parse: none of its forbids
    /// can be kept, so the tenant's reload fails and its previous set stays
    /// in force (as the PDP keeps its last bundle).
    #[tokio::test]
    async fn reload_enforce_cold_start_unparseable_row_keeps_the_previous_set() {
        let (engine, _) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let before = engine.policy_info(R23_TENANT).policy_hash;

        r23_put(&engine, R23_AGENT_A, "forbid (principal, action, resource").await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Write")).await;
        assert!(engine.reload_tenant(R23_TENANT).await.is_err());
        assert_eq!(engine.policy_info(R23_TENANT).policy_hash, before);
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Read").await,
            Outcome::Allow
        );

        // Warn keeps the old tolerance: the row is skipped.
        let (engine, _) = r23_engine(ValidationMode::Warn).await;
        r23_put(&engine, R23_AGENT_A, "forbid (principal, action, resource").await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Write").await,
            Outcome::Allow
        );
    }

    /// The source that last validated is remembered whatever the mode: a
    /// tenant that switches from warn to enforce while a row turns invalid
    /// keeps that source, it does not take the cold-start path.
    #[tokio::test]
    async fn reload_last_good_is_kept_in_warn_mode_too() {
        let (engine, overlays) = r23_engine(ValidationMode::Warn).await;
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        overlays.set_mode(ValidationMode::Enforce);
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Write").await,
            Outcome::Deny
        );
    }

    /// A failed overlay read is not remembered: the row that passed only
    /// the lenient check is validated again once the overlay is back, and
    /// in enforce a changed row that passed only that way does not replace
    /// the last good source.
    #[tokio::test]
    async fn reload_overlay_failure_is_not_remembered() {
        let dimension_rule = |tool: &str| {
            format!(
                "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:{tool}\", resource)\nwhen {{ context.account == \"acme\" }};\n"
            )
        };
        let acme = || serde_json::json!({ "account": "acme" });

        // Cold start with the overlay down: the row loads (it could not be
        // checked), but nothing about it is remembered.
        let (engine, overlays) = r23_engine(ValidationMode::Enforce).await;
        overlays.fail.store(true, Ordering::SeqCst);
        r23_put(&engine, R23_AGENT_A, &dimension_rule("Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Read", acme()))
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
        let state = engine
            .row_schema_state
            .get(&(R23_TENANT.to_string(), R23_AGENT_A.to_string()))
            .map(|s| s.clone())
            .unwrap_or_default();
        assert!(state.valid_hash.is_none() && state.last_good.is_none() && state.failed.is_none());

        // The overlay is back (and the agent has no `account` dimension):
        // the row is validated for real, and rejected.
        overlays.fail.store(false, Ordering::SeqCst);
        let calls = overlays.overlay_calls.load(Ordering::SeqCst);
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(overlays.overlay_calls.load(Ordering::SeqCst), calls + 1);
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Read", acme()))
            .await;
        assert_eq!(d.outcome, Outcome::Deny);

        // With a last good source: an edit made while the overlay is down
        // waits until it can be checked.
        let (engine, overlays) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        overlays.fail.store(true, Ordering::SeqCst);
        r23_put(&engine, R23_AGENT_A, &dimension_rule("Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Allow
        );
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Write", acme()))
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
    }

    /// R23 §1.2: the MCP identity in the context decides membership in the
    /// canonical chain, so it is part of the decision-cache key even when
    /// the caller's `context_hash` does not cover it.
    #[tokio::test]
    async fn decision_cache_keys_on_the_mcp_identity() {
        let (engine, _) = r23_engine(ValidationMode::Off).await;
        r23_put(
            &engine,
            R23_AGENT_A,
            &format!(
                "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action in Agentum::Action::\"tool:mcp:github:*\", resource);\n"
            ),
        )
        .await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let request = |server: &str| AuthzRequest {
            tenant_id: R23_TENANT,
            agent_id: R23_AGENT_A,
            action: "mcp.tool.call",
            resource: "mcp/s1/create_issue",
            // A caller that hashes only its arguments: the same for both.
            context_hash: 42,
            context: serde_json::json!({ "mcp": { "server": server, "tool": "create_issue" } }),
            dimensions: BTreeMap::new(),
        };
        for _ in 0..2 {
            let github = engine.evaluate(&request("github")).await;
            assert_eq!(github.outcome, Outcome::Allow);
            let gitlab = engine.evaluate(&request("gitlab")).await;
            assert_eq!(gitlab.outcome, Outcome::Deny, "{gitlab:?}");
            let cached = engine
                .evaluate_with_context_cached(&request("~github"), None)
                .await;
            assert_eq!(cached.outcome, Outcome::Deny, "{cached:?}");
        }
        // `check_cached` finds an entry with the mixed hash.
        let key_hash = mix_mcp_identity(42, &request("github").context);
        assert_ne!(key_hash, 42);
        assert!(engine
            .check_cached(
                R23_TENANT,
                R23_AGENT_A,
                "mcp.tool.call",
                "mcp/s1/create_issue",
                key_hash
            )
            .is_some_and(|d| d.outcome == Outcome::Allow));
        // No identity: the hash is unchanged (keys computed before R23 hold).
        assert_eq!(mix_mcp_identity(42, &serde_json::json!({})), 42);
        assert_eq!(
            mix_mcp_identity(
                42,
                &serde_json::json!({ "mcp": { "server": "", "tool": "" } })
            ),
            42
        );
    }

    #[test]
    fn deny_agent_policy_escapes_the_agent_id() {
        for agent_id in [
            R23_AGENT_A,
            "a\"b",
            "a\\",
            "x\"); permit (principal, action, resource); //",
        ] {
            let source = deny_agent_policy(agent_id);
            let set = PolicySet::from_str(&source).expect("the substitute policy parses");
            let policies: Vec<_> = set.policies().collect();
            assert_eq!(policies.len(), 1, "{agent_id:?}: {source}");
            assert_eq!(policies[0].effect(), cedar_policy::Effect::Forbid);
            let principal = EntityUid::from_type_name_and_id(agent_type(), EntityId::new(agent_id));
            assert_eq!(
                policies[0].principal_constraint(),
                cedar_policy::PrincipalConstraint::Eq(principal)
            );
        }
    }

    /// Counts the events whose message contains a needle.
    struct R23EventCounter {
        needle: &'static str,
        hits: Arc<AtomicUsize>,
    }

    struct R23MessageVisitor<'a> {
        needle: &'a str,
        matched: bool,
    }

    impl tracing::field::Visit for R23MessageVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" && format!("{value:?}").contains(self.needle) {
                self.matched = true;
            }
        }
    }

    impl tracing::Subscriber for R23EventCounter {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = R23MessageVisitor {
                needle: self.needle,
                matched: false,
            };
            event.record(&mut visitor);
            if visitor.matched {
                self.hits.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Warn: a row that does not validate is loaded as it is, and its
    /// diagnostics are logged once per row hash, not on every reload.
    #[tokio::test]
    async fn reload_warn_loads_and_logs_once() {
        let hits = Arc::new(AtomicUsize::new(0));
        let _guard = tracing::subscriber::set_default(R23EventCounter {
            needle: "row does not validate (mode warn",
            hits: hits.clone(),
        });

        let (engine, overlays) = r23_engine(ValidationMode::Warn).await;
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        // Loaded: both policies of the row are in the set, and the typo'd
        // forbid behaves as R21 says (it errors, so it denies).
        assert_eq!(engine.policy_info(R23_TENANT).policy_count, 2);
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Read", serde_json::json!({})))
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert!(
            d.reason
                .as_deref()
                .is_some_and(|r| r.starts_with("forbid_error:")),
            "{d:?}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1, "logged at the first load");

        // The same row again: not logged again, and not validated again
        // (its failure is remembered with the overlay it was checked
        // against; a failing row is never cached as valid).
        let calls = overlays.overlay_calls.load(Ordering::SeqCst);
        let validations = engine.schema_validations.load(Ordering::SeqCst);
        engine.reload_tenant(R23_TENANT).await.unwrap();
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1, "one log per row hash");
        // The overlay is read (it may have changed), but the same row
        // with the same overlay is not validated again.
        assert_eq!(overlays.overlay_calls.load(Ordering::SeqCst), calls + 2);
        assert_eq!(
            engine.schema_validations.load(Ordering::SeqCst),
            validations,
            "an unchanged failing row is not validated again"
        );
        assert_eq!(engine.policy_info(R23_TENANT).policy_count, 2);

        // A different (still invalid) source is a new row hash.
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Off: nothing is validated or logged.
        overlays.set_mode(ValidationMode::Off);
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Edit")).await;
        let calls = overlays.overlay_calls.load(Ordering::SeqCst);
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(overlays.overlay_calls.load(Ordering::SeqCst), calls);
        assert_eq!(engine.policy_info(R23_TENANT).policy_count, 2);
    }

    /// A row that validated is not validated again while its source is
    /// unchanged: a reload of a large tenant re-checks only what changed.
    #[tokio::test]
    async fn reload_validates_only_changed_rows() {
        let (engine, overlays) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(overlays.overlay_calls.load(Ordering::SeqCst), 2);
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            overlays.overlay_calls.load(Ordering::SeqCst),
            2,
            "nothing changed"
        );
        r23_put(&engine, R23_AGENT_B, &r23_good(R23_AGENT_B, "Write")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            overlays.overlay_calls.load(Ordering::SeqCst),
            3,
            "only B's row"
        );

        // A deleted row is forgotten: if it comes back invalid there is no
        // last good source to fall back to.
        engine
            .store()
            .delete_policy(R23_TENANT, R23_AGENT_A)
            .await
            .unwrap();
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert!(engine
            .row_schema_state
            .get(&(R23_TENANT.to_string(), R23_AGENT_A.to_string()))
            .is_none());
        r23_put(&engine, R23_AGENT_A, &r23_typo(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_A, "tool:Read").await,
            Outcome::Deny
        );
    }

    /// Without a provider (unit tests, a process that installed none), and
    /// when the overlay can not be read: the base schema, mode warn at
    /// most, and a possible identity dimension is not an error.
    #[tokio::test]
    async fn reload_without_an_overlay_is_lenient_about_dimensions() {
        let dimension_rule = format!(
            "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:Read\", resource)\nwhen {{ context.account == \"acme\" }};\n"
        );
        // No provider.
        let engine = empty_engine().await;
        r23_put(&engine, R23_AGENT_A, &dimension_rule).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let state = engine
            .row_schema_state
            .get(&(R23_TENANT.to_string(), R23_AGENT_A.to_string()))
            .map(|s| s.clone())
            .expect("the row was validated");
        assert!(
            state.valid_hash.is_some(),
            "a possible dimension is only a warning"
        );
        assert!(state.last_good.is_some(), "kept whatever the mode");

        // A provider in enforce mode whose overlay store is down: the row
        // is not rejected for a dimension nobody could look up…
        let (engine, overlays) = r23_engine(ValidationMode::Enforce).await;
        overlays.fail.store(true, Ordering::SeqCst);
        r23_put(&engine, R23_AGENT_A, &dimension_rule).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let d = engine
            .evaluate(&r23_req(
                R23_AGENT_A,
                "tool:Read",
                serde_json::json!({ "account": "acme" }),
            ))
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
        // …but a typo inside a record the base schema knows still is.
        r23_put(&engine, R23_AGENT_B, &r23_typo(R23_AGENT_B, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert_eq!(
            r23_outcome(&engine, R23_AGENT_B, "tool:Read").await,
            Outcome::Deny
        );
        assert_eq!(engine.policy_info(R23_TENANT).policy_count, 2);

        // With the overlay readable and no such dimension, enforce
        // rejects the rule (cold start: A is denied).
        let (engine, _overlays) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &dimension_rule).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let d = engine
            .evaluate(&r23_req(
                R23_AGENT_A,
                "tool:Read",
                serde_json::json!({ "account": "acme" }),
            ))
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
    }

    /// R21 made an erroring forbid deny. With enforce validation such a
    /// forbid is never loaded, and a set that validates never errors on a
    /// complete context: the deny-on-error path is unreachable.
    #[tokio::test]
    async fn erroring_forbid_cannot_be_saved_in_enforce() {
        // The forbid of R21's tests: it reads a key no plane sends.
        let erroring = format!(
            "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action, resource);\nforbid (principal, action, resource) when {{ context.no_such_key == \"x\" }};\n"
        );
        let diagnostics =
            agentum_authz_core::schema::validate(&erroring, &SchemaOverlay::default()).unwrap();
        assert!(has_errors(&diagnostics), "{diagnostics:?}");

        // Warn: loaded, and it denies by erroring (R21).
        let (engine, _) = r23_engine(ValidationMode::Warn).await;
        r23_put(&engine, R23_AGENT_A, &erroring).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Read", serde_json::json!({})))
            .await;
        assert!(
            d.reason
                .as_deref()
                .is_some_and(|r| r.starts_with("forbid_error:")),
            "{d:?}"
        );

        // Enforce: never loaded in place of a source that validated (at a
        // cold start its forbid is kept and denies by erroring; see
        // `reload_enforce_cold_start_keeps_forbids_that_bind_other_agents`).
        let (engine, _) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &r23_good(R23_AGENT_A, "Read")).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        r23_put(&engine, R23_AGENT_A, &erroring).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Read", serde_json::json!({})))
            .await;
        assert_eq!(d.outcome, Outcome::Allow, "the last good source: {d:?}");
        let d = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:Write", serde_json::json!({})))
            .await;
        assert_eq!(d.outcome, Outcome::Deny);
        assert!(
            !d.reason
                .as_deref()
                .unwrap_or("")
                .starts_with("forbid_error:"),
            "{d:?}"
        );

        // A set that validates, evaluated on the complete context of every
        // plane and family: no forbid ever errors.
        use agentum_policy_model::action::Family;
        use agentum_policy_model::context::{CallMeta, Ctx, Plane};
        let validated =
            include_str!("../../../deploy/onprem-single-tenant/policies/sre-agent.cedar")
                .replace("<AGENT_ID>", R23_AGENT_A);
        assert!(!has_errors(
            &agentum_authz_core::schema::validate(&validated, &SchemaOverlay::default()).unwrap()
        ));
        let (engine, _) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &validated).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        assert!(
            engine.policy_info(R23_TENANT).policy_count > 10,
            "the row was loaded"
        );
        for plane in Plane::ALL {
            for family in Family::ACTIVE {
                let context = Ctx::new(*plane, *family, &CallMeta::default())
                    .finish()
                    .value;
                for action in [
                    "tool:bash",
                    "tool:bash:kubectl:get",
                    "tool:bash:aws:ssm:send-command",
                    "tool:bash:@ssm:ls",
                    "tool:bash:@unanalyzable",
                    "tool:Read",
                    "mcp.tool.call",
                    "http.get",
                    "llm:chat.completion",
                    "ws.connect",
                    "invoke",
                ] {
                    let d = engine
                        .evaluate(&r23_req(R23_AGENT_A, action, context.clone()))
                        .await;
                    assert!(
                        !d.reason
                            .as_deref()
                            .unwrap_or("")
                            .starts_with("forbid_error:"),
                        "{plane:?} {family:?} {action}: {d:?}"
                    );
                }
            }
        }
    }

    /// R23 §7: only a deny that no policy produced is a default deny.
    #[tokio::test]
    async fn is_default_deny_classification() {
        let (engine, _) = r23_engine(ValidationMode::Off).await;
        // No policy for the tenant at all: structural, not a default deny.
        let none = engine
            .evaluate(&r23_req(R23_AGENT_A, "tool:bash:ls", serde_json::json!({})))
            .await;
        assert_eq!(none.outcome, Outcome::Deny);
        assert!(!none.is_default_deny(), "{none:?}");

        let policy = format!(
            "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:bash\", resource);\n\
             forbid (principal, action in Agentum::Action::\"tool:bash:kubectl:*\", resource) when {{ context has verb && context.verb == \"delete\" }};\n\
             permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:bash:curl\", resource) when {{ context.missing }};\n\
             forbid (principal, action == Agentum::Action::\"tool:bash:rm\", resource) when {{ context.missing }};\n"
        );
        r23_put(&engine, R23_AGENT_A, &policy).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();
        // Cold and cached answers classify the same.
        for label in ["cold", "cached"] {
            let allow = engine
                .evaluate(&r23_req(R23_AGENT_A, "tool:bash", serde_json::json!({})))
                .await;
            assert_eq!(allow.outcome, Outcome::Allow, "{label}");
            assert!(!allow.is_default_deny(), "{label}: allow");

            // No permit for the program request: a default deny (the cloud
            // planes do not deny the call for it).
            let unmatched = engine
                .evaluate(&r23_req(
                    R23_AGENT_A,
                    "tool:bash:kubectl:get",
                    serde_json::json!({ "verb": "get" }),
                ))
                .await;
            assert_eq!(unmatched.outcome, Outcome::Deny, "{label}");
            assert!(unmatched.is_default_deny(), "{label}: {unmatched:?}");

            // A matching forbid.
            let forbidden = engine
                .evaluate(&r23_req(
                    R23_AGENT_A,
                    "tool:bash:kubectl:delete",
                    serde_json::json!({ "verb": "delete" }),
                ))
                .await;
            assert_eq!(forbidden.outcome, Outcome::Deny, "{label}");
            assert!(!forbidden.is_default_deny(), "{label}: {forbidden:?}");

            // A permit that errored: not softened.
            let permit_error = engine
                .evaluate(&r23_req(
                    R23_AGENT_A,
                    "tool:bash:curl",
                    serde_json::json!({}),
                ))
                .await;
            assert_eq!(permit_error.outcome, Outcome::Deny, "{label}");
            assert!(!permit_error.is_default_deny(), "{label}: {permit_error:?}");

            // A forbid that errored.
            let forbid_error = engine
                .evaluate(&r23_req(R23_AGENT_A, "tool:bash:rm", serde_json::json!({})))
                .await;
            assert!(!forbid_error.is_default_deny(), "{label}: {forbid_error:?}");
        }
    }

    /// R23 §1.2 + §1.3 through the engine: a rule on a canonical MCP id,
    /// written with `==`, matches the wire requests whose context names
    /// the registered server, on every load path.
    #[tokio::test]
    async fn canonical_mcp_rule_matches_wire_requests() {
        let policy = format!(
            "permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action == Agentum::Action::\"tool:mcp:github:create_issue\", resource);\n\
             permit (principal == Agentum::Agent::\"{R23_AGENT_A}\", action in Agentum::Action::\"tool\", resource);\n\
             forbid (principal, action in Agentum::Action::\"tool:mcp:github:*\", resource) unless {{ context.mcp.tool == \"create_issue\" }};\n"
        );
        let registered =
            |tool: &str| serde_json::json!({ "mcp": { "server": "github", "tool": tool } });
        let unregistered =
            serde_json::json!({ "mcp": { "server": "~github", "tool": "create_issue" } });

        let (engine, _) = r23_engine(ValidationMode::Enforce).await;
        r23_put(&engine, R23_AGENT_A, &policy).await;
        engine.reload_tenant(R23_TENANT).await.unwrap();

        let decide = |action: &'static str, context: serde_json::Value| {
            let engine = &engine;
            async move {
                engine
                    .evaluate(&r23_req(R23_AGENT_A, action, context))
                    .await
                    .outcome
            }
        };
        // The MCP gateway's wire action: allowed only through the
        // canonical rule (it is not under `tool`).
        assert_eq!(
            decide("mcp.tool.call", registered("create_issue")).await,
            Outcome::Allow
        );
        assert_eq!(
            decide("mcp.tool.call", unregistered.clone()).await,
            Outcome::Deny
        );
        assert_eq!(
            decide("mcp.tool.call", serde_json::json!({})).await,
            Outcome::Deny
        );
        // Claude Code's wire name: under `tool`, and the canonical forbid
        // applies to the other tools of the registered server.
        assert_eq!(
            decide("tool:mcp__github__create_issue", registered("create_issue")).await,
            Outcome::Allow
        );
        assert_eq!(
            decide("tool:mcp__github__delete_repo", registered("delete_repo")).await,
            Outcome::Deny
        );
        // A server the client only calls "github" is not the registered one.
        assert_eq!(
            decide(
                "tool:mcp__github__delete_repo",
                serde_json::json!({ "mcp": { "server": "~github", "tool": "delete_repo" } })
            )
            .await,
            Outcome::Allow
        );

        // Simulate decides the same from the text.
        for (action, context, want) in [
            ("mcp.tool.call", registered("create_issue"), Outcome::Allow),
            ("mcp.tool.call", unregistered, Outcome::Deny),
            (
                "tool:mcp__github__delete_repo",
                registered("delete_repo"),
                Outcome::Deny,
            ),
        ] {
            let d = engine
                .evaluate_inline(&r23_req(R23_AGENT_A, action, context), &policy)
                .unwrap();
            assert_eq!(d.outcome, want, "simulate {action}");
        }

        // The constructor and `load_inline` rewrite too.
        let (set, _) = build_policy_set_from_sources(&[policy.as_str()]).unwrap();
        let canonical_eq = set.policies().any(|p| {
            matches!(p.action_constraint(), cedar_policy::ActionConstraint::Eq(uid)
                if uid.id().unescaped() == "tool:mcp:github:create_issue")
        });
        assert!(!canonical_eq, "`==` on a canonical id was widened");
        let system = empty_engine().await;
        system.load_inline(&policy).await.unwrap();
        let d = system
            .evaluate(&AuthzRequest {
                tenant_id: SYSTEM_TENANT_ID_STR,
                ..r23_req(R23_AGENT_A, "mcp.tool.call", registered("create_issue"))
            })
            .await;
        assert_eq!(d.outcome, Outcome::Allow);
    }
}
