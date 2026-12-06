//! Loaded engine state — the policy text plus the enforcement bundle that
//! provides Cedar entity attributes (capabilities, declared tools, MCP servers).
//!
//! `EnforcementBundle` is the per-agent metadata shipped from the central
//! gateway alongside the Cedar policy text. The PDP projects its fields into
//! the principal/resource entities Cedar evaluates against, so policies that
//! reference `principal.capabilities.*`, `principal.declared_tools`, or
//! `resource.mcp_server.*` resolve to real values instead of `undefined`.
//!
//! The syncer currently populates only `agent_id`, `policy`, and
//! `policy_hash`. The remaining fields default to empty collections — the
//! engine's bundle-aware code paths still run, they just can't gate on
//! capabilities until the extended `/policies` shape ships.
//!
//! ## Bundle hand-off
//!
//! When the bundle endpoint lands it will populate `capabilities`,
//! `declared_tools`, `mcp_servers`, and `tool_to_server`.
//! The PDP doesn't need to change — `EnforcementBundle::default()` is the
//! "no enrichment data" sentinel and behaves correctly today.

use std::collections::{BTreeMap, HashMap, HashSet};

use agentum_policy_bundle::McpServerManifest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// Re-exported through field types in `EnforcementBundle`. Imports kept above
// so the struct fields can use the bare `HashMap`/`HashSet` names.

use crate::engine::LoadedPolicy;

/// Default for [`EnforcementBundle::agent_status`] — used by `#[serde(default
/// = "default_active")]` on `BundleResponse` so a central without the
/// `agent_status` field still produces a bundle the engine treats as a fully
/// active agent. The PDP's `Default` impl returns the same string.
///
/// Fail-CLOSED behaviour kicks in only for non-`"active"` strings, so
/// the default keeps backward compat without weakening the early-deny.
pub fn default_active() -> String {
    "active".to_string()
}

/// `serde(default)` for [`EnforcementBundle::mcp_fence_enabled`] and the
/// syncer's `BundleResponse` — fail-CLOSED (fence ON) when a bundle omits the
/// field.
///
/// GAP-1 (stale/cold-bundle fail-OPEN window): a bare `#[serde(default)]`
/// yields `bool::default() == false`, which silently makes the canonical MCP
/// `mcp.tool.call` grant fence a no-op and lets an ungranted tool fall through
/// to permit-all Cedar. A bundle that *omits* the field is the UNCERTAIN state
/// (older/partial central, or a not-yet-wired tenant), distinct from a loaded
/// bundle that explicitly ships `mcp_fence_enabled: false` (a deliberate
/// endpoint/legacy posture that is still honoured verbatim). Defaulting the
/// uncertain case to ON matches central's authoritative
/// `effective_mcp_fence_enabled` (`tenant_settings.mcp_fence_enabled SMALLINT
/// DEFAULT 1`, `.unwrap_or(true)`) and the [`EnforcementBundle::default`] impl,
/// closing the transient fail-OPEN window without changing non-MCP
/// authorization (Cedar remains the gate for everything else).
pub fn default_mcp_fence_enabled() -> bool {
    true
}

/// MCP-REDESIGN Phase 2b: the single canonical tool-grant rule, shared by every
/// MCP fence (R22 `proxy.rs`, PDP `engine.rs` via [`EnforcementBundle::check_mcp_tool_access`]).
/// A grant's `allowed_tools` list permits `plain_tool` when it contains `"*"`
/// (all tools) or the exact tool name. One source of truth so the planes can't drift.
pub fn mcp_tool_in_grant(allowed_tools: &[String], plain_tool: &str) -> bool {
    allowed_tools.iter().any(|t| t == "*" || t == plain_tool)
}

/// MCP-REDESIGN Phase 2b: strip an MCP framework namespace from a tool name to
/// recover the bare protocol tool name. Handles the SDK form `{tool}_mcp_{server}`
/// and the LLM-plane form `{ident}____{tool}____mcp`. Returns the input unchanged
/// when no marker is present (already bare).
pub fn mcp_bare_tool(name: &str) -> String {
    use agentum_llm_filter::{MCP_LLM_PLANE_SEP, MCP_LLM_PLANE_SUFFIX, MCP_SDK_INFIX};
    if let Some(stripped) = name.strip_suffix(MCP_LLM_PLANE_SUFFIX) {
        if let Some((_, tool)) = stripped.split_once(MCP_LLM_PLANE_SEP) {
            return tool.to_string();
        }
    }
    if let Some(idx) = name.find(MCP_SDK_INFIX) {
        return name[..idx].to_string();
    }
    name.to_string()
}

/// US-7a (R5): one scope-generic MCP grant in the bundle — the allowed servers
/// and per-server tools for a single `(scope_dimension, scope_value)`. The
/// `scope_dimension` is generic (`customer_id` / `user_tier` / the identity_key
/// dim), so the same shape serves the customer / tier / individual-user grains
/// of the control hierarchy. `source` ∈ `operator|observed|user_self_select`.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct McpScopeAccessEntry {
    #[serde(default)]
    pub scope_dimension: String,
    #[serde(default)]
    pub scope_value: String,
    #[serde(default)]
    pub server_ids: Vec<String>,
    #[serde(default)]
    pub tools_by_server: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub source: String,
}

/// Per-agent enforcement bundle — Cedar policy text plus the metadata used to
/// build entity attributes when evaluating a request.
///
/// `policy` and `policy_hash` round-trip with the policy text. The other
/// fields are populated by the bundle endpoint; until it lands they remain
/// at their `Default` (empty) values.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EnforcementBundle {
    /// Stable agent identifier this bundle governs. Process-level identity;
    /// not folded into `content_hash` (not a policy input).
    pub agent_id: String,
    /// Workspace scope (audit-only; not in Cedar context). Populated by the
    /// API-side bundle handler from the `AgentResolver`. `Option` because a
    /// future tenant-scope-only bundle path may omit this; today's
    /// project-scoped path always sets it. `#[serde(default)]` keeps older
    /// bundle payloads (no field) deserialising — required for forward-compat
    /// with PDPs still warm from an older on-disk cache.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Project scope (audit-only; not in Cedar context). Same semantics as
    /// `workspace_id` above.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Cedar source text. Empty when no policy is configured for this agent.
    pub policy: String,
    /// SHA-256 hex of `policy`.
    pub policy_hash: String,

    // Server-side will populate the rest of these fields. Today the syncer
    // leaves them at their Default values, which the engine treats as
    // "no enrichment available" — capability-gated rules simply won't match.
    /// Capability flags exposed via `principal.capabilities.<name>`.
    #[serde(default)]
    pub capabilities: HashMap<String, serde_json::Value>,
    /// Tool names exposed via `principal.declared_tools`.
    #[serde(default)]
    pub declared_tools: HashSet<String>,
    // R23 §8: the Gate-3 `argument_blocklist` (regex over the serialised
    // arguments) is retired into Cedar. A central that still ships it is
    // fine: unknown bundle keys are ignored (no `deny_unknown_fields`).

    // ── SCOPE-1: per-scope tool surface ──────────────────────────────
    //
    // ONE principle: a scope may only be MORE restrictive than the agent. That
    // inverts per field, deliberately:
    //   * `declared_tools` is an ALLOW-list  ⇒ a scope INTERSECTS it.
    // It can never widen the agent-level surface, mirroring GATE-1's
    // "widening is the dangerous direction" asymmetry.
    //
    // Resolved against the [`Self::scoping_dimension`] value — the SAME key the
    // per-scope capability projection uses, because `declared_tools` and
    // `effective_capabilities_by_scope` are handed to `build_entities` in one
    // argument list and must not narrow on different dimensions for one request.
    //
    // Empty maps ⇒ byte-identical legacy behaviour (and a zero-alloc borrow on
    // the hot path).
    /// SCOPE-1: per-scope narrowing of [`Self::declared_tools`], keyed by
    /// the resolved scoping-dimension value. A shared LLM gateway declares the
    /// UNION of every tenant's tools at agent level and narrows here, which is
    /// what makes per-tenant least-privilege expressible at all.
    #[serde(default)]
    pub declared_tools_by_scope: BTreeMap<String, HashSet<String>>,
    /// SCOPE-1: fence mode for [`Self::declared_tools_by_scope`]. Same
    /// vocabulary as [`Self::mcp_fence_mode`], parsed by the same
    /// [`crate::proxy::McpScopeMode`]: `""`/`"off"` = additive-narrowing
    /// (a scope with no entry keeps the agent-level set — never locks out);
    /// `"strict"` = curated allowlist, where a scope with NO entry (or a request
    /// that resolves no scope at all) gets NOTHING. Strict is what closes the
    /// fail-open-to-agent-defaults hole on a shared gateway; it is per-agent
    /// opt-in because it can lock out a scope central has not yet backfilled.
    #[serde(default)]
    pub tool_fence_mode: String,
    /// SCOPE-2: fence mode for [`Self::effective_capabilities_by_scope`], the
    /// capability twin of [`Self::tool_fence_mode`] and parsed by the same
    /// [`crate::proxy::McpScopeMode`]. `""`/`"off"` = a scope with no entry keeps
    /// the agent-level [`Self::capabilities`] (legacy, never locks out);
    /// `"strict"` = a scope with no entry (or a request resolving no scope) gets
    /// NO capabilities, so capability-gated Cedar rules cannot match.
    ///
    /// Separate from `tool_fence_mode` on purpose: an operator may want a strict
    /// tool allowlist while capabilities still fall back, and the blast radius of
    /// strict capabilities is much larger (it denies every capability-gated rule).
    #[serde(default)]
    pub capability_fence_mode: String,
    /// MCP server manifests, keyed by server name. `mcp_server_for` walks
    /// `tool_to_server` to find the relevant entry.
    #[serde(default)]
    pub mcp_servers: HashMap<String, McpServerManifest>,
    /// Map from action UID (today: the MCP tool name resource) → MCP server name.
    /// Populated from the policy bundle. Empty here means
    /// `mcp_server_for` always returns `None` and `resource.mcp_server` is
    /// undefined to Cedar.
    #[serde(default)]
    pub tool_to_server: HashMap<String, String>,
    /// RFC 3339 timestamp of when the bundle was generated. Optional so the
    /// syncer can leave it blank.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Agent lifecycle status (one of `"active"`, `"provisioning"`,
    /// `"inactive"`, `"suspended"`, `"quarantined"`, `"decommissioned"`).
    /// Sourced from `agents.status` on the central side. Defaults to
    /// `"active"` so a central that omits the field keeps producing
    /// allowing bundles. The PDP's `authorize_with_context` short-circuits to
    /// `deny` with `deny_code = "deny_agent_inactive"` for any non-`"active"`
    /// value (fail-CLOSED on unknown strings).
    #[serde(default = "default_active")]
    pub agent_status: String,

    // ── S3-15b: per-scope effective-set delivery ──────────────────────────
    //
    // Two additive fields carry the tenant-declared scoping dimension and
    // per-scope effective capability sets so the PDP can pick the right set
    // at Cedar evaluation time without an extra round-trip. Both are
    // `#[serde(default)]` so old central versions (no field) still
    // deserialise into `None` / empty map, and old PDP versions ignore the
    // new fields entirely. No wire-version bump per the S3-15b spec.
    //
    // The PDP `build_entities_from_bundle` consumes these together: if
    // `scoping_dimension` is `Some(dim)` AND the request's merged context
    // carries `dim` as a string scope_value AND
    // `effective_capabilities_by_scope` has an entry for that value, the
    // per-scope set is projected into Cedar's `principal.capabilities`
    // Set<String> (S3-15 v2 wire-shape contract preserved). Otherwise the
    // static `capabilities` map above is used as the Z1 fallback per
    // HYG-05.
    /// Tenant-declared scoping dimension from `agent_schemas.scoping_dimension`.
    /// `None` = agent has no scoping_dimension; PDP uses the static
    /// `capabilities` map directly (Z1 fallback per HYG-05).
    #[serde(default)]
    pub scoping_dimension: Option<String>,

    /// Per-scope effective capability sets. Key: `scope_value`. Value: the
    /// list of capability IDs that are effective-ON for that scope. An
    /// empty map means no active scopes have toggle state yet (or the
    /// central plane that produced this bundle was older than S3-15b) — the
    /// PDP falls back to the static `capabilities` projection.
    ///
    /// A present key with an empty list means "this scope has no effective
    /// capabilities" and is distinct from "scope absent from map" (which
    /// triggers the static fallback).
    #[serde(default)]
    pub effective_capabilities_by_scope: HashMap<String, Vec<String>>,

    // ── R38: enabled add-on IDs ───────────────────────────────────────────
    //
    /// IDs of the add-ons that are effective-ON for this agent's project
    /// (resolved centrally via `addons::resolver::effective_all_for_project`).
    /// Lets the PDP / SDK gate enforcement features whose backend lives
    /// elsewhere — notably `addon.policy.hitl` (HITL escalation) and
    /// `addon.policy.pii-advanced` (the S5 PII pipeline, gated SDK-side by
    /// R40). Always-on add-ons (`addon.audit.core`, `addon.audit.retention`)
    /// are present when enabled but are never gated off.
    ///
    /// `#[serde(default)]` so older central versions (no field) deserialise
    /// into an empty vec and older PDPs ignore it. An empty vec means "no
    /// add-on enrichment available" — consumers MUST fail-OPEN on an empty
    /// list (treat as "addon enabled") to avoid silently disabling a feature
    /// before the bundle carries the data. Only a present, non-empty list
    /// whose membership excludes an addon gates that addon off.
    #[serde(default)]
    pub enabled_addons: Vec<String>,

    // ── R39: identity-model primary key ───────────────────────────────────
    //
    /// Dimension name whose request value is exposed to Cedar as
    /// `principal.customer_id` (R39 part B). `Some(dim)` only when the
    /// agent's identity model has its `cedar` thread on AND a non-null
    /// `primary_key`; the PDP then reads `context.get(dim)` and threads it as
    /// `customer_id` into `build_entities`. `None` ⇒ no per-customer Cedar
    /// attribute is emitted.
    ///
    /// `#[serde(default)]` so older central versions (no field) deserialise
    /// into `None` and older PDPs ignore it — additive, no wire-version bump.
    #[serde(default)]
    pub identity_model_primary_key: Option<String>,

    // ── US-2 (R4a/R1a): identity-schema dimension ROLES ───────────────────
    //
    /// US-2 (R4a): dimension name declared with `identity_key: true` — the ONE
    /// dimension whose resolved value canonically identifies the individual
    /// user (feeds R4 canonicalization). `None` ⇒ no identity-key role declared.
    ///
    /// Behavior-neutral at this slice: projected into the bundle only, NOT yet
    /// consumed by ingest/resolver (that is US-3). `#[serde(default)]` so older
    /// central versions (no field) deserialise into `None` and older PDPs
    /// ignore it — additive, no wire-version bump. Folded into `content_hash()`
    /// so a schema role change re-hashes the bundle.
    #[serde(default)]
    pub identity_key_dimension: Option<String>,

    /// US-2 (R1a): dimension name declared with `display: true` — the ONE
    /// human-readable display-name dimension (feeds R1). `None` ⇒ no display
    /// role declared.
    ///
    /// Behavior-neutral at this slice: projected into the bundle only, NOT yet
    /// consumed by ingest/resolver (that is US-3). `#[serde(default)]` so older
    /// central versions (no field) deserialise into `None` and older PDPs
    /// ignore it — additive, no wire-version bump. Folded into `content_hash()`
    /// so a schema role change re-hashes the bundle.
    #[serde(default)]
    pub display_dimension: Option<String>,

    /// SESSION-1: dimension name that carries the END-USER SESSION id.
    ///
    /// R22 fills `IdentityCtx.session_id` from the DIRECT `X-Agentum-Session-Id`
    /// header when present (agent-attested, explicit) and otherwise from
    /// `dimensions[<this>]` after schema resolution. That makes the session
    /// column work for ANY host whose own session header is mapped through
    /// `header_dimension_sources` (e.g. a platform sending `x-vendor-session-id`),
    /// instead of only for agents that speak Lupid's native header — the
    /// previous behaviour silently left Sessions EMPTY for every such host.
    ///
    /// `None` ⇒ no session role declared (exact legacy behaviour: header-only).
    /// `#[serde(default)]` so older centrals deserialise into `None`. Folded into
    /// `content_hash()` so a schema role change re-hashes the bundle.
    #[serde(default)]
    pub session_dimension: Option<String>,

    // ── SCHEMA-DIM-PII-R22: per-dimension PII masking config ──────────────
    /// Per-dimension Stage-A PII mode, projected from `agent_schemas.definition`
    /// (`dimensions[*].pii`). Key: dimension name; value: the lowercase wire
    /// mode (`"none" | "hash" | "tokenize" | "drop"`). The R22 emit path
    /// applies this to the resolved `X-Agentum-Dimensions` values BEFORE
    /// shipping audit (`apply_dimension_pii`), so a declared
    /// `pii: tokenize`/`hash`/`drop` dimension is never stored RAW in
    /// ClickHouse on the zero-code plane (the SDK's Stage-A masking does not
    /// run on the `withAgentumContext` raw-dimensions path, and central
    /// ingest deliberately never re-masks).
    ///
    /// Only `hash`/`tokenize`/`drop` entries are masked; `none` and any
    /// dimension absent from this map are passed through verbatim. An EMPTY
    /// map (no schema, or older central) means no masking — a no-schema agent
    /// is byte-for-byte unaffected.
    ///
    /// `#[serde(default)]` so older central versions (no field) deserialise
    /// into an empty map and older PDPs ignore it — additive, no wire-version
    /// bump.
    #[serde(default)]
    pub dimension_pii: HashMap<String, String>,

    // ── AGN-2: R22 identity-resolver carrier fields ──────────────────────
    /// AGN-2: dimension name → static fallback value. Central populates
    /// (AGN-2b); the R22 resolver consumes (AGN-2d). Empty = no defaults.
    #[serde(default)]
    pub dimension_defaults: HashMap<String, String>,
    /// AGN-2: dimension name → raw derived template text (`Source::Derived`;
    /// enrichment excluded upstream). Empty = no derived dimensions.
    #[serde(default)]
    pub derived_templates: HashMap<String, String>,
    /// AGN-2: dimension name → allowed enum values. Empty = no enum vocab.
    #[serde(default)]
    pub dimension_enum_vocab: HashMap<String, Vec<String>>,

    // ── VG-02: R22 request_header identity ingestion ──────────────────────
    /// VG-02: **lowercased** request-header name → dimension name for every
    /// schema dimension declared with a `Source::RequestHeader`. Central
    /// projects it (`policies.rs` AGN-2b loop); the R22 resolver ingests each
    /// declared header value into `identity.dimensions` BEFORE
    /// `resolve_dimensions` runs, so a documented per-header identity source
    /// (e.g. `x-agentum-customer-id` → `customer_id`) resolves on the zero-code
    /// plane instead of being silently dropped. Precedence is baked: an inline
    /// `x-agentum-dimensions` JSON value WINS; a header source only fills an
    /// absent slot. Empty map ⇒ no header ingestion (byte-for-byte pre-VG-02
    /// behavior). `#[serde(default)]` so older centrals (no field) deserialise
    /// into an empty map and older PDPs ignore it — additive, no wire-version
    /// bump. Included in `content_hash()` so a schema header-source change
    /// correctly triggers a resync.
    #[serde(default)]
    pub header_dimension_sources: HashMap<String, String>,

    // ── GR-07: HITL grant catch-up ────────────────────────────────────────
    /// Active post-approval grants known to central at bundle-assembly time.
    /// Reconciled additively into the engine's `HitlGrantCache` on every
    /// `LocalEngine::load` (expired entries skipped; existing SSE-delivered
    /// grants are never removed). `#[serde(default)]` for older centrals.
    /// EXCLUDED from `content_hash()` — grants live in the side cache, are
    /// reconciled before the unchanged short-circuit, and must not bump the
    /// generation counter (which would nuke the decision cache on every grant).
    #[serde(default)]
    pub hitl_grants: Vec<BundleHitlGrant>,

    // ── PASS2-MCP-01: MCP server-access allowlist ─────────────────────────
    /// MCP server *names* this agent is granted access to, pre-resolved
    /// centrally from the `mcp_server_access` table (the same source the
    /// cloud MCP gateway gates on at `agentum-mcp/src/gateway.rs:291`). The
    /// PDP enforces this as a pre-Cedar fence: an MCP tool call whose
    /// `tool_to_server`-resolved server name is NOT in this set is denied
    /// (`deny_code = "deny_mcp_server_not_granted"`) before Cedar runs, so
    /// MCP access control holds on the PDP-direct plane too — not just at the
    /// cloud gateway.
    ///
    /// **Empty = unconstrained** (mirrors the `declared_tools` fence): an
    /// agent shipped without any allowlist data (older central, no grants
    /// resolved) is treated as "no MCP fence" so the field is purely
    /// additive and a central that omits it can't accidentally lock an agent
    /// out of every MCP server. A present, non-empty list means the fence is
    /// active and only the listed servers are reachable.
    ///
    /// `#[serde(default)]` for back-compat with older PDPs / on-disk caches.
    #[serde(default)]
    pub mcp_server_access: Vec<String>,

    /// MCP-REDESIGN Phase 2b: canonical granted `server_id`s for this agent,
    /// pre-resolved centrally (`SELECT s.server_id FROM mcp_server_access JOIN
    /// mcp_servers`). The fence consumes these directly — no name→server_id
    /// resolution, and correct even when the agent never declared the server as
    /// inventory. `#[serde(default)]` so older centrals deserialise to empty and
    /// the fence falls back to the name-resolution path (back-compat).
    #[serde(default)]
    pub mcp_granted_server_ids: Vec<String>,

    /// MCP-REDESIGN Phase 2b: per-server allowed tools for this agent
    /// (`server_id` → granted tool names from `mcp_server_access.allowed_tools`).
    /// `["*"]` means all tools on that server. The fence enforces tool-level
    /// straight from the grant — granting tools in the MCP module IS the
    /// tool-level policy. `#[serde(default)]` → empty for older centrals, where
    /// the fence degrades to server-level only (all tools on a granted server).
    #[serde(default)]
    pub mcp_granted_tools: HashMap<String, Vec<String>>,

    // ── MCP-REDESIGN Phase 2a: the per-tenant MCP fence ───────────────────
    /// Per-tenant MCP authorization fence (from `tenant_settings.mcp_fence_enabled`).
    /// When `true`, an MCP tool call whose server cannot be resolved to a
    /// registered+granted `server_id` is DENIED (fail-closed = "only
    /// authorized MCPs work"). When `false` (default), MCP tool calls fall
    /// through to ordinary Cedar (legacy posture). `#[serde(default)]` so older
    /// centrals/PDPs deserialise to `false` — additive, no wire-version bump.
    /// Distinct from `mcp_server_access` being empty: the fence is gated by
    /// THIS flag, so an empty allowlist + fence ON = deny all MCP (vs. the
    /// legacy "empty = unconstrained").
    ///
    /// GAP-1: defaults to `true` (fence ON) when a bundle OMITS the field — the
    /// uncertain/stale-bundle case — so an ungranted `mcp.tool.call` fails
    /// CLOSED instead of falling through to permit-all Cedar. A bundle that
    /// explicitly ships `false` is honoured verbatim (deliberate endpoint/legacy
    /// fence-off posture). See [`default_mcp_fence_enabled`].
    #[serde(default = "default_mcp_fence_enabled")]
    pub mcp_fence_enabled: bool,

    /// Alias → canonical `server_id` map for the tenant (from
    /// `mcp_server_aliases`). The agnostic resolver join: a framework's
    /// self-reported plugin id / `serverInfo.name` (the identifier embedded in
    /// an LLM-plane tool name like `agentum-fs____read_file____mcp`) maps to
    /// the exact `server_id` an operator registered+authorized — without
    /// parsing framework-specific strings beyond marker detection.
    /// `#[serde(default)]` for back-compat.
    #[serde(default)]
    pub mcp_aliases: HashMap<String, String>,

    /// US-7a (R5): scope-generic MCP sub-control grants — one entry per
    /// `(scope_dimension, scope_value)` (customer / tier / individual-user)
    /// with its allowed servers + per-server tools. Delivered in the per-agent
    /// bundle (never a per-scope bundle); PDP resolves the live scope value.
    /// **Behavior-neutral until US-7b enforces** — the projection ships this
    /// empty for now. `#[serde(default)]` back-compat.
    #[serde(default)]
    pub mcp_scope_access: Vec<McpScopeAccessEntry>,

    /// US-7a (R5): MCP fence mode for the per-scope grants — `""`/`"off"`
    /// (additive-narrowing default) or `"strict"` (curated allowlist, per-agent
    /// opt-in). Empty = off (safe additive default; never locks out).
    #[serde(default)]
    pub mcp_fence_mode: String,

    // ── eP0c (ENGINE-TELEMETRY-REWORK): operator capture-control toggles ──
    /// Audit-floor capture level for REQUEST prompts (`tenant_settings.
    /// prompt_capture_mode`). Wire form is the lowercase
    /// [`agentum_core::tier_limits::PromptCaptureMode`] string (`"redacted"` |
    /// `"raw"`). Central tier-gates `raw`→`redacted` on non-enterprise tiers
    /// and clamps the floor so this is NEVER `"none"` for the request mode.
    /// R22 parses it via `PromptCaptureMode::from_wire` (unknown/empty falls
    /// back to the redacted floor). `#[serde(default)]` (→ `"redacted"`) so
    /// older centrals omitting the field still ship the always-on floor.
    #[serde(default = "default_prompt_capture_mode")]
    pub prompt_capture_mode: String,

    /// Per-tenant behavior-analytics opt-in (`tenant_settings.
    /// behavior_analytics`). eP1 consumes this to enable the richer
    /// governed-turn dataset (responses + tool sequences + enrichment).
    /// `#[serde(default)]` → `false` (opt-out) for older centrals; independent
    /// of the audit floor above.
    #[serde(default)]
    pub behavior_analytics: bool,

    /// Per-tenant prompt-capture sampling fraction (`tenant_settings.
    /// prompt_capture_sample_rate`), in `[0.0, 1.0]`. `1.0` = capture all
    /// (the default — owner decision 2026-06-19); high agent-user-volume
    /// tenants dial it down so R22 sheds prompt-capture cost. R22 draws one
    /// rng value in `[0,1)` per recognised request and SKIPS the prompt-CAPTURE
    /// attach when `draw >= sample_rate` (at `1.0` always captures; at `0.0`
    /// never). Only the prompt-CAPTURE is sampled — decisions/governance are
    /// UNAFFECTED. Central clamps the value to `[0.0, 1.0]`. `#[serde(default)]`
    /// (→ `1.0`) so older centrals omitting the field still capture all.
    #[serde(default = "default_prompt_capture_sample_rate")]
    pub prompt_capture_sample_rate: f64,

    // ── GOVERNED-CAPABILITY-LIFECYCLE Phase A: per-agent governance posture ──
    /// Per-agent governance posture sourced from `agents.governance_posture`.
    /// Governs how the Gate-1 declared-tools fence treats undeclared tools:
    ///
    /// * `None` ("inherit") → EXACT legacy fence behavior: empty
    ///   `declared_tools` is unconstrained (no fence), a non-empty set blocks
    ///   undeclared tools. This path is byte-for-byte the pre-posture logic.
    /// * `Some(Observe)` → learning mode: the fence evaluates but NEVER blocks;
    ///   an undeclared tool surfaces a would-deny signal so the caller can emit
    ///   a `would_block`/observed audit (even with a non-empty declared set).
    /// * `Some(Enforce)` → default-deny: undeclared tools are blocked, and an
    ///   EMPTY declared set means deny-ALL-tools (NOT unconstrained).
    ///
    /// `#[serde(default)]` → `None` so older centrals (no field) and on-disk
    /// caches deserialise to inherit — additive, no wire-version bump, no
    /// existing agent loosened or tightened.
    #[serde(default)]
    pub governance_posture: Option<agentum_core::models::agent::GovernancePosture>,

    // ── B3 Slice 2: per-customer governance posture ───────────────────────
    /// Per-scope governance posture override. Key = the resolved scope value
    /// (the `identity_model_primary_key` dimension's value in the request
    /// context, e.g. `"acme"`). An absent key → fall back to
    /// `governance_posture` (the per-agent global posture). The exact parallel
    /// to `effective_capabilities_by_scope`: central pre-resolves it from
    /// `customer_segment_posture` and ships it, and the PDP picks the live
    /// scope value in-process (`resolve_effective_posture`) so a customer can
    /// be Observe while the agent is globally Enforce (or vice-versa).
    ///
    /// `#[serde(default)]` so older centrals (no field) deserialise into an
    /// empty map and older PDPs ignore it — additive, no wire-version bump.
    /// An EMPTY map means every scope falls back to `governance_posture` →
    /// byte-for-byte the pre-slice-2 behavior.
    #[serde(default)]
    pub effective_posture_by_scope: HashMap<String, agentum_core::models::agent::GovernancePosture>,

    // ── B4: zero-code operator-declared customer→tier lookup ──────────────
    /// Per-scope `user_tier` override. Key = the resolved scope value (the
    /// `identity_model_primary_key` dimension's value in the request context,
    /// e.g. `"acme.com"`); value = the canonical `user_tier` (e.g.
    /// `"enterprise"`). Central pre-resolves it from the operator-declared
    /// `customer_tier_map` table and ships it; the R22 resolver
    /// (`proxy.rs::resolve_and_mask`) fills `dims["user_tier"]` from this map
    /// in-process ONLY when the turn did not already resolve a `user_tier` and
    /// the scope value is known — a zero-code, L01-safe tier fallback (no
    /// webhook, no network hop).
    ///
    /// `#[serde(default)]` so older centrals (no field) deserialise into an
    /// empty map and older PDPs ignore it — additive, no wire-version bump.
    /// An EMPTY map means the R22 fill never fires → byte-for-byte the
    /// pre-B4 behavior (`user_tier` only ever derived/attested).
    #[serde(default)]
    pub tier_by_scope: HashMap<String, String>,

    // ── VG-09b P2: per-scope DLP config delivery ──────────────────────────
    /// Per-agent/per-scope DLP configuration, shipped in the bundle so the
    /// R22 credential-class DLP scan can be governed centrally instead of by
    /// the P1 process-env action table. THIS slice (S2) only adds the
    /// carrier field; the R22 scan (`proxy.rs::run_request_dlp_scan`) still
    /// reads the env table — the resolve wiring is S3.
    ///
    /// `None` = no bundle-side DLP config (older central, or a not-yet-wired
    /// tenant) → the R22 scan reproduces the P1 env behavior EXACTLY. This is
    /// deliberately distinct from `Some(DlpBundleConfig::default())` (an empty
    /// but PRESENT config), which the `content_hash` folds in with a distinct
    /// sentinel so the two never collide.
    ///
    /// `#[serde(default)]` so older centrals (no field) deserialise into
    /// `None` and older PDPs ignore it — additive, no wire-version bump.
    #[serde(default)]
    pub dlp: Option<DlpBundleConfig>,

    /// VG-09b-P2-S3b: per-customer DLP configs keyed by scope_value (the
    /// `identity_model_primary_key` dimension, e.g. a `customer_id` value like
    /// `"acme"`). Central projects one entry per operator-declared per-customer
    /// `dlp_config` row (S1b). R22 composes the matching entry STRICTEST-WINS
    /// (tighten-only) with the agent-level [`dlp`] baseline and the hard
    /// credential floor at request time: a per-customer entry can only ADD
    /// blocks, never relax the baseline — so a spoofable `customer_id` is safe
    /// (it can only land the request in a STRICTER bucket). Empty = no
    /// per-customer overrides (agent-level `dlp` / env fallback applies).
    ///
    /// `BTreeMap` for a deterministic, insertion-order-independent
    /// `content_hash`. `#[serde(default)]` so older centrals/PDPs interop.
    #[serde(default)]
    pub dlp_by_scope: BTreeMap<String, DlpBundleConfig>,

    // ── SPEND: per-customer token/cost spend budget ───────────────────
    /// Agent-level fallback spend budget — applies to every scope value that
    /// has no explicit [`spend_budget_by_scope`] entry. `None` = no agent-level
    /// budget (older central, or none configured). Additive, `#[serde(default)]`
    /// so older centrals deserialise to `None` and older PDPs ignore it.
    #[serde(default)]
    pub spend_budget: Option<SpendBudgetConfig>,

    /// Per-customer spend budgets keyed by scope_value (the
    /// `identity_model_primary_key` dimension's value, e.g. a `customer_id`
    /// like `"acme"`). A per-scope entry OVERRIDES the agent-level [`spend_budget`]
    /// for that scope (it is a distinct customer's cap, not a strictest-wins
    /// composition like DLP). Enforced at R22 pre-flight against a process-local
    /// rolling counter (the PDP is DB-free — the counter resets on restart).
    /// `BTreeMap` for a deterministic, insertion-order-independent `content_hash`.
    #[serde(default)]
    pub spend_budget_by_scope: BTreeMap<String, SpendBudgetConfig>,

    // ── R23 §4.4: policy model, tool descriptors, schema overlay ──────────
    /// Version of the policy model central built this bundle for
    /// (`agentum_policy_model::SCHEMA_VERSION`, 3 since R23). `0` = a central
    /// older than R23: it ships no overlay, so a context key the base schema
    /// does not know may still be an identity dimension and is only warned
    /// about at load.
    #[serde(default)]
    pub policy_model_version: u32,
    /// Tool descriptors effective for this agent that are not built in
    /// (operator-written or imported from an MCP server). They win over the
    /// built-ins by `match`. Empty = built-ins only.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<serde_json::Value>"))]
    pub tool_descriptors: Vec<agentum_policy_model::descriptor::ToolDescriptor>,
    /// What this agent adds to the base Cedar schema: its identity
    /// dimensions (`{"dimensions": [{"attribute": "account", "type":
    /// "String"}]}`). The descriptors of the overlay are
    /// [`Self::tool_descriptors`]; any sent here are ignored.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(with = "serde_json::Value"))]
    pub schema_overlay: agentum_authz_core::SchemaOverlay,
    /// How a policy that fails schema validation is treated at load:
    /// `off` | `warn` | `enforce`. Absent (or not one of the three) = `warn`.
    /// The operator can override it with `AGENTUM_PDP_POLICY_VALIDATION`.
    #[serde(default)]
    pub policy_validation: Option<String>,
}

/// SPEND: per-customer token/cost spend budget carried in the
/// [`EnforcementBundle`]. A budget is a ceiling over a rolling window; R22
/// accumulates a process-local counter of tokens+cost per scope and denies a
/// NEW request once the window's accumulated spend has reached a configured cap
/// (enforcement is pre-flight, measurement is post-response — a streaming turn
/// cannot be halted mid-stream, so the request that crosses the cap completes
/// and the next one is denied). At least one of `max_tokens` / `max_cost_usd`
/// should be set; a config with neither is inert (never over budget).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SpendBudgetConfig {
    /// Max total tokens (prompt + completion) allowed within the window.
    /// `None` = no token ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    /// Max best-effort cost (USD) allowed within the window, using the same
    /// `(provider, model)` price table the telemetry path uses. `None` = no
    /// cost ceiling. Cost is only accrued when the price table knows the model;
    /// otherwise only `max_tokens` is meaningful.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_usd: Option<f64>,
    /// Rolling window length in seconds. `0` (default) = CUMULATIVE since the
    /// R22 process started (no reset until restart). A positive value resets the
    /// counter for a scope once `now - window_start >= window_secs`.
    #[serde(default)]
    pub window_secs: u64,
}

/// VG-09b P2: minimal, deterministic DLP configuration carried in the
/// [`EnforcementBundle`]. Model-agnostic — the per-customer KEYING is central
/// projection (S1) + R22 resolve (S3); this shape is only the wire carrier.
///
/// Deterministic by construction: `per_kind` is a `BTreeMap` (sorted keys) and
/// `custom_regex` is an ordered `Vec` (caller-defined order preserved). Mirrors
/// the P1 env action table — a DLP kind tag maps to an action string
/// (`block | warn | observe`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DlpBundleConfig {
    /// DLP kind tag → action (`"block" | "warn" | "observe"`). Sorted keys via
    /// `BTreeMap` so the `content_hash` fold is order-independent. Empty by
    /// default (no per-kind overrides).
    #[serde(default)]
    pub per_kind: BTreeMap<String, String>,
    /// Minimum severity that triggers an action (e.g. `"medium"`). `None` =
    /// no severity floor configured.
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Operator-defined custom patterns, applied in listed order. Empty by
    /// default.
    #[serde(default)]
    pub custom_regex: Vec<DlpCustomRegex>,
}

/// VG-09b P2: one operator-defined DLP pattern on the bundle wire.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DlpCustomRegex {
    /// Human-readable name for the pattern (audit label).
    pub name: String,
    /// The regex pattern text (compiled by the R22 scan in S3, not here).
    pub pattern: String,
    /// DLP kind tag this pattern classifies matches as.
    pub kind: String,
}

/// `serde(default)` for [`EnforcementBundle::prompt_capture_mode`]: the
/// always-on masked-request floor when a bundle omits the field.
fn default_prompt_capture_mode() -> String {
    "redacted".to_string()
}

/// `serde(default)` for [`EnforcementBundle::prompt_capture_sample_rate`]:
/// capture-all (`1.0`) when a bundle omits the field (eP0e).
fn default_prompt_capture_sample_rate() -> f64 {
    1.0
}

/// One grant entry on the bundle wire. `expires_at` is RFC3339.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BundleHitlGrant {
    /// Bare MCP/tool name the grant authorises.
    pub tool: String,
    /// SHA-256 hex of the canonicalised call arguments the grant is scoped to.
    pub args_hash: String,
    /// Operator/principal who issued the grant (informational; empty for older centrals).
    #[serde(default)]
    pub granted_by: String,
    /// Originating HITL request id, when the grant came from an approval flow.
    #[serde(default)]
    pub request_id: Option<String>,
    /// RFC3339 expiry; the engine skips expired entries on reconcile.
    pub expires_at: String,
}

impl Default for EnforcementBundle {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            workspace_id: None,
            project_id: None,
            policy: String::new(),
            policy_hash: String::new(),
            capabilities: HashMap::new(),
            declared_tools: HashSet::new(),
            declared_tools_by_scope: BTreeMap::new(),
            tool_fence_mode: String::new(),
            capability_fence_mode: String::new(),
            mcp_servers: HashMap::new(),
            tool_to_server: HashMap::new(),
            updated_at: None,
            agent_status: default_active(),
            scoping_dimension: None,
            effective_capabilities_by_scope: HashMap::new(),
            enabled_addons: Vec::new(),
            identity_model_primary_key: None,
            identity_key_dimension: None,
            display_dimension: None,
            session_dimension: None,
            dimension_pii: HashMap::new(),
            dimension_defaults: HashMap::new(),
            derived_templates: HashMap::new(),
            dimension_enum_vocab: HashMap::new(),
            // VG-02: empty map → no request_header ingestion (exact pre-VG-02
            // behavior; the R22 resolver only reads declared headers into dims
            // when central projects at least one `Source::RequestHeader`).
            header_dimension_sources: HashMap::new(),
            hitl_grants: Vec::new(),
            mcp_server_access: Vec::new(),
            mcp_granted_server_ids: Vec::new(),
            mcp_granted_tools: HashMap::new(),
            // Safe-by-default: when a bundle omits this field (older central),
            // the MCP fence defaults ON so only authorized servers/tools work.
            mcp_fence_enabled: true,
            mcp_aliases: HashMap::new(),
            mcp_scope_access: Vec::new(),
            mcp_fence_mode: String::new(),
            // eP0c: the masked-request floor is always-on; a bundle without an
            // explicit mode defaults to the redacted floor (never "none").
            prompt_capture_mode: default_prompt_capture_mode(),
            behavior_analytics: false,
            // eP0e: capture-all by default; high-volume tenants dial down.
            prompt_capture_sample_rate: default_prompt_capture_sample_rate(),
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A: default inherit (None) —
            // preserves the exact legacy declared-tools fence behavior.
            governance_posture: None,
            // B3 Slice 2: empty per-scope posture map → every scope falls back
            // to `governance_posture` (exact pre-slice-2 behavior).
            effective_posture_by_scope: HashMap::new(),
            // B4: empty tier map → the R22 fill never fires (exact pre-B4
            // behavior; `user_tier` is only ever derived/attested).
            tier_by_scope: HashMap::new(),
            // VG-09b P2: no bundle-side DLP config by default → the R22 scan
            // reproduces the P1 env behavior exactly (distinct from an empty
            // but present `Some(DlpBundleConfig::default())`).
            dlp: None,
            // VG-09b-P2-S3b: no per-customer DLP overrides by default.
            dlp_by_scope: BTreeMap::new(),
            spend_budget: None,
            spend_budget_by_scope: BTreeMap::new(),
            policy_model_version: 0,
            tool_descriptors: Vec::new(),
            schema_overlay: agentum_authz_core::SchemaOverlay::default(),
            policy_validation: None,
        }
    }
}

impl EnforcementBundle {
    /// Look up the MCP server descriptor for an action UID.
    ///
    /// Today `action_uid` is the MCP tool name (matching `mcp.tool.call`'s
    /// resource string). The function walks `tool_to_server` to find the
    /// owning server name, then returns the corresponding manifest from
    /// `mcp_servers`. Returns `None` for non-MCP actions or when the bundle
    /// has no mapping for the tool — the caller leaves `resource.mcp_server`
    /// undefined and Cedar policies that reference it simply won't match.
    pub fn mcp_server_for(&self, action_uid: &str) -> Option<&McpServerManifest> {
        let server_name = self.tool_to_server.get(action_uid)?;
        self.mcp_servers.get(server_name)
    }

    /// PASS2-MCP-01: decide whether a tool call is allowed past the MCP
    /// server-access fence.
    ///
    /// `tool_name` is the bare tool name (the PDP strips the `"tool:"`
    /// prefix before calling). The fence mirrors the cloud MCP gateway's
    /// `AccessCheck` semantics (`agentum-mcp/src/gateway.rs:291`):
    ///
    /// - If `mcp_server_access` is empty, the fence is **inactive**
    ///   (unconstrained) — older central / no resolved grants. Returns the
    ///   tool through; identical posture to the empty-`declared_tools` case.
    /// - If the tool does not resolve to a known MCP server via
    ///   `tool_to_server`, it is not an MCP-gated action — the fence does not
    ///   apply and the tool passes through to Cedar (the `declared_tools`
    ///   fence and Cedar still govern non-MCP tool calls).
    /// - Otherwise the tool's owning server name must appear in
    ///   `mcp_server_access`, else `Err(server_name)` is returned and the
    ///   caller denies with `deny_code = "deny_mcp_server_not_granted"`.
    ///
    /// Returns `Ok(())` when the call is permitted past the fence, or
    /// `Err(server_name)` naming the ungranted server when it is not.
    pub fn check_mcp_server_access(&self, tool_name: &str) -> Result<(), String> {
        // Empty allowlist = fence inactive (additive / back-compat).
        if self.mcp_server_access.is_empty() {
            return Ok(());
        }
        // Non-MCP tool calls (no server mapping) are out of this fence's scope.
        let Some(server_name) = self.tool_to_server.get(tool_name) else {
            return Ok(());
        };
        if self.mcp_server_access.iter().any(|s| s == server_name) {
            Ok(())
        } else {
            Err(server_name.clone())
        }
    }

    /// R21: the registered `(name, url)` of the MCP server `server_ref` —
    /// its canonical `server_id`, or, for a bundle that predates canonical
    /// ids, its registered name (the `mcp_servers` key). `None` when the
    /// bundle does not describe the server.
    ///
    /// These are the facts an `mcp.tool.call` context names the server by
    /// (`crate::engine::mcp_call_context`); they come from the signed bundle,
    /// never from the caller.
    pub fn mcp_server_facts(&self, server_ref: &str) -> Option<(&str, &str)> {
        self.mcp_servers
            .iter()
            .filter(|(_, m)| m.server_id.as_deref() == Some(server_ref))
            // Ids are unique; the ordering only keeps a malformed bundle
            // (two manifests, one id) deterministic.
            .min_by(|a, b| a.0.cmp(b.0))
            .or_else(|| self.mcp_servers.get_key_value(server_ref))
            .map(|(name, m)| (name.as_str(), m.url.as_str()))
    }

    /// MCP-REDESIGN Phase 2b (item 2): resolve the MCP server the SDK reported
    /// in the `/v1/authorize` context (`mcp_server_url` / `mcp_server_name`) to
    /// the canonical `server_id`, using the bundle's alias + registered maps.
    /// `None` when the context carries no server hint (older SDK) or it doesn't
    /// resolve — the caller then skips the tool-level fence (dual-accept).
    pub fn resolve_mcp_server_id_from_context(
        &self,
        context: &serde_json::Value,
    ) -> Option<String> {
        let field = |key: &str| {
            context
                .get(key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        };
        let reference = field("mcp_server_url").or_else(|| field("mcp_server_name"))?;
        // Alias first (framework plugin id / serverInfo.name), then a
        // registered server whose name OR url matches the reference.
        if let Some(sid) = self.mcp_aliases.get(reference) {
            return Some(sid.clone());
        }
        self.mcp_servers.iter().find_map(|(name, m)| {
            if name == reference || m.url == reference {
                m.server_id.clone()
            } else {
                None
            }
        })
    }

    /// MCP-REDESIGN Phase 2b (item 2): tool-level grant fence. With ≥1 grant
    /// present (`mcp_granted_tools` non-empty = fence active), a registered
    /// server must be granted AND the tool must be in its `allowed_tools`
    /// (`["*"]` = all). Empty map = fence inactive (back-compat). `Ok(())` =
    /// pass; `Err(reason)` = deny. The grant IS the tool-level policy.
    pub fn check_mcp_tool_access(&self, server_id: &str, plain_tool: &str) -> Result<(), String> {
        if self.mcp_granted_tools.is_empty() {
            return Ok(());
        }
        match self.mcp_granted_tools.get(server_id) {
            None => Err(format!("MCP server '{server_id}' not granted")),
            Some(tools) => {
                if mcp_tool_in_grant(tools, plain_tool) {
                    Ok(())
                } else {
                    Err(format!(
                        "tool '{plain_tool}' not granted on MCP server '{server_id}'"
                    ))
                }
            }
        }
    }

    /// MCP-REDESIGN: the canonical `mcp.tool.call` grant fence for the PDP
    /// `/v1/authorize` plane.
    ///
    /// The SDK/PDP plane sends the CANONICAL MCP action (`action =
    /// "mcp.tool.call"`, `resource = "mcp/{server_id}/{tool}"`) where
    /// `server_id` is already the canonical id (R22 resolves it before calling;
    /// a canonical-vocabulary SDK ships it directly). This is the SAME grant
    /// the R22 Gate-2 fence (`proxy.rs::McpFenceInputs`) applies before delegating
    /// to Cedar — kept here so `/v1/authorize` enforces the grant identically and
    /// a permissive Cedar policy can no longer ALLOW an ungranted tool on this
    /// plane (the SDK-plane bypass).
    ///
    /// Semantics mirror R22 exactly:
    /// - `mcp_fence_enabled == false` (endpoint / legacy default) → `Ok(())`,
    ///   the call falls through to ordinary Cedar (no new denials).
    /// - Fence ON: `server_id` must be in the agent's granted set (canonical
    ///   `mcp_granted_server_ids`, falling back to `mcp_server_access` names
    ///   resolved via `mcp_servers` / `mcp_aliases` for older centrals). An
    ///   unregistered / ungranted server is denied (fail-closed).
    /// - Fence ON + server granted: the tool must be in the server's
    ///   `mcp_granted_tools` entry (`["*"]` = all). A `None` entry means a
    ///   server-level-only grant (older central) → all tools pass, matching
    ///   `McpFenceInputs::tool_allowed`.
    ///
    /// US-7d-3 (GAP-6): the EFFECTIVE MCP grant for a request — the base agent
    /// grant with the US-7b scope-generic narrowing applied against the
    /// request's already-resolved `dims` (customer_id / user_tier / identity_key
    /// value). This is the SINGLE source of truth the R22 fence
    /// (`McpFenceInputs::from_bundle`) AND the engine's canonical `mcp.tool.call`
    /// fence (`check_mcp_canonical_grant_scoped`) both key off, so an operator-
    /// approved custom server (`source='custom_proposal'`/`observed`) reaches on
    /// BOTH planes for its matched scope — never just one. Mirrors the base-grant
    /// derivation in `McpFenceInputs::from_bundle` (canonical
    /// `mcp_granted_server_ids`, falling back to `mcp_server_access` names via
    /// `mcp_servers` / `mcp_aliases`) then applies `apply_scope_narrowing`. Pure /
    /// DB-free (PDP stays sync, L01).
    pub(crate) fn effective_mcp_grant(
        &self,
        dims: &BTreeMap<String, String>,
    ) -> (HashSet<String>, HashMap<String, Vec<String>>) {
        let base_sids: HashSet<String> = if !self.mcp_granted_server_ids.is_empty() {
            self.mcp_granted_server_ids.iter().cloned().collect()
        } else {
            let server_name_to_sid: HashMap<String, String> = self
                .mcp_servers
                .iter()
                .filter_map(|(name, m)| m.server_id.clone().map(|sid| (name.clone(), sid)))
                .collect();
            self.mcp_server_access
                .iter()
                .filter_map(|name| {
                    server_name_to_sid
                        .get(name)
                        .or_else(|| self.mcp_aliases.get(name))
                        .cloned()
                })
                .collect()
        };
        let base_tools = self.mcp_granted_tools.clone();
        crate::proxy::McpFenceInputs::apply_scope_narrowing(
            crate::proxy::McpScopeMode::parse(&self.mcp_fence_mode),
            &self.mcp_scope_access,
            dims,
            base_sids,
            base_tools,
        )
    }

    /// US-7d-3 (GAP-6): scope-aware variant of [`check_mcp_canonical_grant`]. The
    /// canonical `mcp.tool.call` fence in the engine (`engine.rs`) MUST key off
    /// the SCOPE-NARROWED effective grant, not the base grant — otherwise an
    /// operator-approved custom server passes the R22 grant fence (which is
    /// scope-aware) but is re-denied here (base-grant only), making approve a
    /// no-op at the Cedar layer. `dims` are the request's resolved dimensions
    /// (the R22 path passes them; the SDK/PDP-direct plane passes its context
    /// dims). Empty `dims` ⇒ base grant (identical to the legacy method under the
    /// default `off` mode with no matching scope entry).
    pub(crate) fn check_mcp_canonical_grant_scoped(
        &self,
        server_id: &str,
        plain_tool: &str,
        dims: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        if !self.mcp_fence_enabled {
            return Ok(());
        }
        let (granted_sids, granted_tools) = self.effective_mcp_grant(dims);
        if !granted_sids.contains(server_id) {
            return Err(format!("MCP server '{server_id}' not granted"));
        }
        match granted_tools.get(server_id) {
            None => Ok(()),
            Some(tools) => {
                if mcp_tool_in_grant(tools, plain_tool) {
                    Ok(())
                } else {
                    Err(format!(
                        "tool '{plain_tool}' not granted on MCP server '{server_id}'"
                    ))
                }
            }
        }
    }

    /// `Ok(())` = pass the fence (continue to Cedar); `Err(reason)` = deny with
    /// `DenyCode::DenyMcpServerNotGranted`.
    pub fn check_mcp_canonical_grant(
        &self,
        server_id: &str,
        plain_tool: &str,
    ) -> Result<(), String> {
        // Fence disabled → never deny here; ordinary Cedar governs (legacy /
        // endpoint posture). Mirrors `McpFenceInputs::enabled == false`.
        if !self.mcp_fence_enabled {
            return Ok(());
        }
        // Server-level grant: prefer the canonical `mcp_granted_server_ids`,
        // fall back to resolving legacy `mcp_server_access` names — identical
        // derivation to `McpFenceInputs::from_bundle`.
        if !self.is_mcp_server_granted(server_id) {
            return Err(format!("MCP server '{server_id}' not granted"));
        }
        // Tool-level grant: a server with a per-tool entry only passes the
        // listed tools (`["*"]` = all); no entry = server-level grant covers
        // all tools (matches `McpFenceInputs::tool_allowed`).
        match self.mcp_granted_tools.get(server_id) {
            None => Ok(()),
            Some(tools) => {
                if mcp_tool_in_grant(tools, plain_tool) {
                    Ok(())
                } else {
                    Err(format!(
                        "tool '{plain_tool}' not granted on MCP server '{server_id}'"
                    ))
                }
            }
        }
    }

    /// Is `server_id` (canonical) in this agent's granted set? Prefers the
    /// canonical `mcp_granted_server_ids` shipped directly by central; falls
    /// back to resolving the legacy `mcp_server_access` NAMES via the declared
    /// `mcp_servers` map OR the alias map. Same precedence as
    /// `proxy.rs::McpFenceInputs::from_bundle`'s `granted_sids`.
    fn is_mcp_server_granted(&self, server_id: &str) -> bool {
        if !self.mcp_granted_server_ids.is_empty() {
            return self.mcp_granted_server_ids.iter().any(|s| s == server_id);
        }
        self.mcp_server_access.iter().any(|name| {
            let resolved = self
                .mcp_servers
                .get(name)
                .and_then(|m| m.server_id.as_deref())
                .or_else(|| self.mcp_aliases.get(name).map(String::as_str));
            resolved == Some(server_id)
        })
    }

    /// Deterministic SHA-256 hex of the policy-relevant bundle fields.
    ///
    /// Used by `LocalEngine::load` so a bundle-only change (e.g. a flipped
    /// capability or a new tool→server mapping) bumps the engine's
    /// generation even when the Cedar policy text is byte-identical. Without
    /// this, `load()` short-circuits on policy-text hash equality alone and
    /// silently discards a fresh bundle, leaving stale entity attributes in
    /// Cedar evaluations.
    ///
    /// Included: `capabilities`, `declared_tools`,
    /// `mcp_servers`, `tool_to_server`, `agent_status`, `mcp_server_access`
    /// (PASS2-MCP-01 — a grant/revoke that changes the allowlist must bump the
    /// generation so `nudge_pdp_bundle_refetch` is a real refresh, not a
    /// no-op), and the four PASS2-PDP-02 decision-time fields:
    /// `effective_capabilities_by_scope` (per-scope capability toggle
    /// propagation), `scoping_dimension` (selects the per-scope map at decision
    /// time), `enabled_addons` (addon enable/disable propagation), and
    /// `identity_model_primary_key` (identity-model config → `principal.customer_id`).
    /// Each is read at decision time in `build_entities_from_bundle` /
    /// `loaded_enabled_addons`, so a change touching only one of them must bump
    /// the generation or `load()` silently drops the fresh bundle and the PDP
    /// keeps enforcing the stale set. Also included: `dimension_pii`
    /// (SCHEMA-DIM-PII-R22 — the R22 emit path reads it to mask shipped
    /// dimensions, so a schema PII-mode flip must bump the generation) and the
    /// AGN-2 resolver carrier maps (`dimension_defaults`, `derived_templates`,
    /// `dimension_enum_vocab` — the R22 resolver reads them, so a central change
    /// must bump the generation; each is sorted by key so the digest is stable
    /// across HashMap iteration order). Also included: `dlp` (VG-09b P2 — the
    /// per-scope DLP config governs the R22 credential-class scan; `None` and
    /// `Some(empty)` hash DISTINCTLY via a presence sentinel so a stale-bundle
    /// `None` never collides with an explicit empty config).
    /// Excluded:
    /// `agent_id` (process-level
    /// identity, not policy input), `policy` / `policy_hash` (covered by
    /// the Cedar text hash), `updated_at` (changes every sync and would
    /// defeat the cache), `hitl_grants` (GR-07 — grants live in the side
    /// cache and are reconciled additively before the `load()` short-circuit;
    /// folding them into the hash would bump the generation counter on every
    /// grant and nuke the decision cache).
    ///
    /// All `HashMap`/`HashSet` collections are sorted before feeding into
    /// the hasher so the output is independent of insertion order. Nested
    /// `serde_json::Value` objects are canonicalised recursively (object
    /// keys sorted) so a stable `Map`-vs-`Map` comparison is byte-stable.
    pub fn content_hash(&self) -> String {
        let mut hasher = Sha256::new();

        hasher.update(b"capabilities|");
        let caps_sorted: BTreeMap<&str, serde_json::Value> = self
            .capabilities
            .iter()
            .map(|(k, v)| (k.as_str(), canonical_json(v)))
            .collect();
        for (k, v) in &caps_sorted {
            hasher.update(k.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(v.to_string().as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"declared_tools|");
        let mut tools_sorted: Vec<&str> = self.declared_tools.iter().map(String::as_str).collect();
        tools_sorted.sort_unstable();
        for t in &tools_sorted {
            hasher.update(t.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"mcp_servers|");
        let mcp_sorted: BTreeMap<&str, &McpServerManifest> = self
            .mcp_servers
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        for (k, v) in &mcp_sorted {
            hasher.update(k.as_bytes());
            hasher.update(b"\x1f");
            // McpServerManifest derives Serialize; the canonicalisation of
            // its serialized form is sufficient since all field names are
            // static and string values are scalars (no nested
            // map-of-unknowns).
            let serialized = serde_json::to_value(v)
                .map(|val| canonical_json(&val).to_string())
                .unwrap_or_default();
            hasher.update(serialized.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"tool_to_server|");
        let map_sorted: BTreeMap<&str, &str> = self
            .tool_to_server
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (k, v) in &map_sorted {
            hasher.update(k.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(v.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"mcp_scope_access|");
        // Sort by (scope_dimension, scope_value) so DB-query ordering does not
        // affect the hash; each entry's serialized form is canonicalised.
        let mut scope_sorted: Vec<&McpScopeAccessEntry> = self.mcp_scope_access.iter().collect();
        scope_sorted.sort_by(|a, b| {
            (a.scope_dimension.as_str(), a.scope_value.as_str())
                .cmp(&(b.scope_dimension.as_str(), b.scope_value.as_str()))
        });
        for entry in &scope_sorted {
            let serialized = serde_json::to_value(entry)
                .map(|val| canonical_json(&val).to_string())
                .unwrap_or_default();
            hasher.update(serialized.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"mcp_fence_mode|");
        hasher.update(self.mcp_fence_mode.as_bytes());
        hasher.update(b"\x1e");

        // `agent_status` participates in the content hash so a status
        // flip (active → suspended, suspended → active, etc.) bumps
        // `combined_hash` and forces `LocalEngine::load` past the equality
        // short-circuit. Without this a bundle that differs ONLY in
        // `agent_status` would silently keep the prior LoadedState and the
        // early-deny would never fire.
        hasher.update(b"agent_status|");
        hasher.update(self.agent_status.as_bytes());
        hasher.update(b"\x1e");

        // PASS2-MCP-01: the MCP server-access allowlist participates in the
        // content hash so a grant/revoke (which changes this set) bumps
        // `combined_hash` and forces `LocalEngine::load` past the equality
        // short-circuit — making the central `nudge_pdp_bundle_refetch` after
        // a grant/revoke a real refresh. Sorted (insertion order is not
        // caller-meaningful) so the digest is stable.
        hasher.update(b"mcp_server_access|");
        let mut access_sorted: Vec<&str> =
            self.mcp_server_access.iter().map(String::as_str).collect();
        access_sorted.sort_unstable();
        for s in &access_sorted {
            hasher.update(s.as_bytes());
            hasher.update(b"\x1e");
        }
        // Phase 2b: granted server_ids participate too — a grant/revoke changes
        // this set and must bump the generation (mirrors mcp_server_access).
        hasher.update(b"mcp_granted_server_ids|");
        let mut gsids_sorted: Vec<&str> = self
            .mcp_granted_server_ids
            .iter()
            .map(String::as_str)
            .collect();
        gsids_sorted.sort_unstable();
        for s in &gsids_sorted {
            hasher.update(s.as_bytes());
            hasher.update(b"\x1e");
        }
        // Phase 2b: per-server allowed tools — a tool-grant change must bump the
        // generation. Sorted by server_id; each tool list sorted too.
        hasher.update(b"mcp_granted_tools|");
        let gtools_sorted: BTreeMap<&str, &Vec<String>> = self
            .mcp_granted_tools
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        for (sid, tools) in &gtools_sorted {
            hasher.update(sid.as_bytes());
            hasher.update(b"\x1f");
            let mut tools_sorted: Vec<&str> = tools.iter().map(String::as_str).collect();
            tools_sorted.sort_unstable();
            for t in &tools_sorted {
                hasher.update(t.as_bytes());
                hasher.update(b"\x1d");
            }
            hasher.update(b"\x1e");
        }

        // MCP-REDESIGN Phase 2a: the fence toggle + alias map are decision-time
        // inputs (the R22 Gate-2 closure reads them), so a flip / new alias must
        // bump the generation and force `LocalEngine::load` past the equality
        // short-circuit — otherwise a fence-on or freshly-aliased server keeps
        // evaluating under the stale bundle.
        hasher.update(b"mcp_fence_enabled|");
        hasher.update(if self.mcp_fence_enabled { b"1" } else { b"0" });
        hasher.update(b"\x1e");
        hasher.update(b"mcp_aliases|");
        let aliases_sorted: BTreeMap<&str, &str> = self
            .mcp_aliases
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (alias, sid) in &aliases_sorted {
            hasher.update(alias.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(sid.as_bytes());
            hasher.update(b"\x1e");
        }

        // PASS2-PDP-02: four decision-time fields the engine reads when
        // building entities / addon gates must participate in the content hash
        // so a change that touches ONLY one of them bumps `combined_hash` and
        // forces `LocalEngine::load` past the equality short-circuit. Without
        // them a per-scope capability toggle (or addon/identity/scope change)
        // re-fetches a fresh bundle that `load()` then silently drops, leaving
        // stale enforcement.
        //
        // `effective_capabilities_by_scope`: sort by scope key; each scope's
        // cap list is sorted too (order is not caller-meaningful — the central
        // resolver produces it unordered).
        hasher.update(b"effective_capabilities_by_scope|");
        let scopes_sorted: BTreeMap<&str, &Vec<String>> = self
            .effective_capabilities_by_scope
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        for (scope, caps) in &scopes_sorted {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            let mut caps_sorted: Vec<&str> = caps.iter().map(String::as_str).collect();
            caps_sorted.sort_unstable();
            for cap in &caps_sorted {
                hasher.update(cap.as_bytes());
                hasher.update(b"\x1d");
            }
            hasher.update(b"\x1e");
        }

        // `enabled_addons`: sorted (order is not caller-meaningful — matches
        // the `mcp_server_access` treatment above).
        hasher.update(b"enabled_addons|");
        let mut addons_sorted: Vec<&str> = self.enabled_addons.iter().map(String::as_str).collect();
        addons_sorted.sort_unstable();
        for a in &addons_sorted {
            hasher.update(a.as_bytes());
            hasher.update(b"\x1e");
        }

        // `scoping_dimension` / `identity_model_primary_key`: `Some(s)` hashes
        // the string with a presence marker; `None` hashes a distinct sentinel
        // so `Some("")` ≠ `None`.
        hasher.update(b"scoping_dimension|");
        match &self.scoping_dimension {
            Some(s) => {
                hasher.update(b"\x01");
                hasher.update(s.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");

        hasher.update(b"identity_model_primary_key|");
        match &self.identity_model_primary_key {
            Some(s) => {
                hasher.update(b"\x01");
                hasher.update(s.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");

        // US-2 (R4a/R1a): the identity-schema role dimensions. A schema role
        // change (declaring/moving `identity_key`/`display`) must re-hash the
        // bundle. `Some(s)` hashes the string with a presence marker; `None`
        // hashes a distinct sentinel so `Some("")` ≠ `None`.
        hasher.update(b"identity_key_dimension|");
        match &self.identity_key_dimension {
            Some(s) => {
                hasher.update(b"\x01");
                hasher.update(s.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");
        // SESSION-1: the session dimension role. A role change must
        // re-hash the bundle so the PDP reloads and the fill takes effect.
        hasher.update(b"session_dimension|");
        match &self.session_dimension {
            Some(s) => {
                hasher.update(b"\x01");
                hasher.update(s.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");

        hasher.update(b"display_dimension|");
        match &self.display_dimension {
            Some(s) => {
                hasher.update(b"\x01");
                hasher.update(s.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");

        // SCHEMA-DIM-PII-R22: the per-dimension PII modes are a decision-time
        // input to the R22 emit path (the dimension-masking pass reads them), so
        // a schema change that flips a dimension's mode (e.g. none → tokenize)
        // must bump the generation and force `LocalEngine::load` past the
        // equality short-circuit — otherwise R22 keeps masking (or not) under
        // the stale map. Sorted by dimension name (insertion order is not
        // caller-meaningful).
        hasher.update(b"dimension_pii|");
        let dim_pii_sorted: BTreeMap<&str, &str> = self
            .dimension_pii
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (name, mode) in &dim_pii_sorted {
            hasher.update(name.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(mode.as_bytes());
            hasher.update(b"\x1e");
        }

        // AGN-2: the resolver carrier maps are decision-time inputs to the R22
        // resolver (defaults/derived-templates/enum-vocab), so a central change
        // must bump the generation and force `LocalEngine::load` past the
        // equality short-circuit. Each map is sorted by dimension name so the
        // digest is stable across HashMap iteration order (mirrors the
        // `dimension_pii` pass above).
        hasher.update(b"dimension_defaults|");
        let dim_defaults_sorted: BTreeMap<&str, &str> = self
            .dimension_defaults
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (name, value) in &dim_defaults_sorted {
            hasher.update(name.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(value.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"derived_templates|");
        let derived_sorted: BTreeMap<&str, &str> = self
            .derived_templates
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (name, template) in &derived_sorted {
            hasher.update(name.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(template.as_bytes());
            hasher.update(b"\x1e");
        }

        hasher.update(b"dimension_enum_vocab|");
        let enum_vocab_sorted: BTreeMap<&str, &Vec<String>> = self
            .dimension_enum_vocab
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        for (name, values) in &enum_vocab_sorted {
            hasher.update(name.as_bytes());
            hasher.update(b"\x1f");
            for value in values.iter() {
                hasher.update(value.as_bytes());
                hasher.update(b"\x1d");
            }
            hasher.update(b"\x1e");
        }

        // VG-02: the request_header → dimension map is a decision-time input to
        // the R22 resolver (it ingests declared headers into dims before
        // resolution), so a schema header-source change must bump the generation
        // and force `LocalEngine::load` past the equality short-circuit —
        // mirroring the `dimension_defaults` pass above. Sorted by lowercased
        // header name so the digest is stable across HashMap iteration order.
        hasher.update(b"header_dimension_sources|");
        let header_sources_sorted: BTreeMap<&str, &str> = self
            .header_dimension_sources
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (header, dim) in &header_sources_sorted {
            hasher.update(header.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(dim.as_bytes());
            hasher.update(b"\x1e");
        }

        // eP0c: the capture-control toggles change R22's telemetry behavior
        // (which prompt mode it captures + whether analytics is enabled), so a
        // flip must bump the generation and force `LocalEngine::load` past the
        // equality short-circuit — mirroring the `mcp_fence_enabled` treatment.
        hasher.update(b"prompt_capture_mode|");
        hasher.update(self.prompt_capture_mode.as_bytes());
        hasher.update(b"\x1e");
        hasher.update(b"behavior_analytics|");
        hasher.update(if self.behavior_analytics { b"1" } else { b"0" });
        hasher.update(b"\x1e");

        // eP0e: the sampling rate changes R22's prompt-capture behavior (how
        // often it attaches the masked prompt), so a flip must bump the
        // generation past `LocalEngine::load`'s equality short-circuit — same
        // treatment as the capture-mode toggle above. Hash the canonical
        // string form (stable across the f64 round-trip central performs).
        hasher.update(b"prompt_capture_sample_rate|");
        hasher.update(format!("{:.6}", self.prompt_capture_sample_rate).as_bytes());
        hasher.update(b"\x1e");

        // GOVERNED-CAPABILITY-LIFECYCLE Phase A: the posture changes the
        // declared-tools fence semantics at decision time (inherit vs observe
        // vs enforce), so a posture flip must bump the generation past
        // `LocalEngine::load`'s equality short-circuit — mirroring the
        // `mcp_fence_enabled` treatment. `None` (inherit) hashes a distinct
        // sentinel so it never collides with a present posture.
        hasher.update(b"governance_posture|");
        match &self.governance_posture {
            Some(p) => {
                hasher.update(b"\x01");
                hasher.update(p.to_string().as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");

        // B3 Slice 2: the per-scope posture overrides change the fence semantics
        // at decision time (which posture applies for a given customer), so a
        // posture-only push must bump the generation past `LocalEngine::load`'s
        // equality short-circuit and swap the decision cache — mirroring the
        // `effective_capabilities_by_scope` treatment. Sort by scope key so the
        // digest is stable across HashMap iteration order.
        hasher.update(b"effective_posture_by_scope|");
        let posture_scopes_sorted: BTreeMap<&str, &agentum_core::models::agent::GovernancePosture> =
            self.effective_posture_by_scope
                .iter()
                .map(|(k, v)| (k.as_str(), v))
                .collect();
        for (scope, posture) in &posture_scopes_sorted {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(posture.to_string().as_bytes());
            hasher.update(b"\x1e");
        }

        // B4: the per-scope tier map changes the resolved `user_tier` at
        // decision time (which tier applies for a given customer), so a
        // tier-only push must bump the generation past `LocalEngine::load`'s
        // equality short-circuit and swap the decision cache — mirroring the
        // `effective_posture_by_scope` treatment. Sort by scope key so the
        // digest is stable across HashMap iteration order.
        hasher.update(b"tier_by_scope|");
        let tier_scopes_sorted: BTreeMap<&str, &str> = self
            .tier_by_scope
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (scope, tier) in &tier_scopes_sorted {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(tier.as_bytes());
            hasher.update(b"\x1e");
        }

        // VG-09b P2: the DLP config governs the R22 credential-class scan (in
        // S3), so a central change must bump the generation past
        // `LocalEngine::load`'s equality short-circuit. CRITICAL correctness
        // gate: `None` (no bundle-side config → P1 env behavior) must hash
        // DISTINCTLY from `Some(empty DlpBundleConfig)` (an explicit, present
        // but empty config). A `0x00` presence sentinel for `None` vs `0x01`
        // for `Some` guarantees this — if they collided (or the hash were
        // unstable) every 30s poll would bump the generation and nuke the
        // decision cache. All inner collections are sorted / length-treated so
        // the digest is stable across map iteration order (mirrors the
        // `tier_by_scope`/`dimension_defaults` discipline above).
        // The per-config field fold is shared by the agent-level `dlp` and each
        // per-scope entry (VG-09b-P2-S3b) so both hash identically. The
        // agent-level byte sequence is UNCHANGED from before S3b.
        let hash_dlp_cfg = |hasher: &mut Sha256, dlp: &DlpBundleConfig| {
            // per_kind: BTreeMap already sorted by key.
            hasher.update(b"per_kind|");
            for (kind, action) in &dlp.per_kind {
                hasher.update(kind.as_bytes());
                hasher.update(b"\x1f");
                hasher.update(action.as_bytes());
                hasher.update(b"\x1e");
            }
            // min_severity: presence-sentinel so `Some("")` ≠ `None`.
            hasher.update(b"min_severity|");
            match &dlp.min_severity {
                Some(s) => {
                    hasher.update(b"\x01");
                    hasher.update(s.as_bytes());
                }
                None => hasher.update(b"\x00"),
            }
            hasher.update(b"\x1e");
            // custom_regex: caller-defined order preserved (a reorder is a
            // content change). Each field length-separated.
            hasher.update(b"custom_regex|");
            for rx in &dlp.custom_regex {
                hasher.update(rx.name.as_bytes());
                hasher.update(b"\x1d");
                hasher.update(rx.pattern.as_bytes());
                hasher.update(b"\x1d");
                hasher.update(rx.kind.as_bytes());
                hasher.update(b"\x1e");
            }
        };
        hasher.update(b"dlp|");
        match &self.dlp {
            None => hasher.update(b"\x00"),
            Some(dlp) => {
                hasher.update(b"\x01");
                hash_dlp_cfg(&mut hasher, dlp);
            }
        }
        hasher.update(b"\x1e");
        // VG-09b-P2-S3b: per-scope DLP overrides. `BTreeMap` → sorted keys, so
        // the fold is insertion-order-independent. Empty map hashes to just the
        // header + trailing separator (distinct from any populated map).
        hasher.update(b"dlp_by_scope|");
        for (scope, dlp) in &self.dlp_by_scope {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            hash_dlp_cfg(&mut hasher, dlp);
            hasher.update(b"\x1e");
        }
        hasher.update(b"\x1e");

        // SPEND: per-customer spend budgets. A budget config change (cap or
        // window) MUST re-hash the bundle or the decision cache would serve a
        // stale generation. `max_cost_usd` hashes its IEEE-754 bits for a
        // deterministic fold; `None`s use a presence sentinel so `Some(0)` ≠ `None`.
        let hash_spend_cfg = |hasher: &mut Sha256, b: &SpendBudgetConfig| {
            hasher.update(b"max_tokens|");
            match b.max_tokens {
                Some(n) => {
                    hasher.update(b"\x01");
                    hasher.update(n.to_le_bytes());
                }
                None => hasher.update(b"\x00"),
            }
            hasher.update(b"\x1f");
            hasher.update(b"max_cost_usd|");
            match b.max_cost_usd {
                Some(c) => {
                    hasher.update(b"\x01");
                    hasher.update(c.to_bits().to_le_bytes());
                }
                None => hasher.update(b"\x00"),
            }
            hasher.update(b"\x1f");
            hasher.update(b"window_secs|");
            hasher.update(b.window_secs.to_le_bytes());
        };
        hasher.update(b"spend_budget|");
        match &self.spend_budget {
            None => hasher.update(b"\x00"),
            Some(b) => {
                hasher.update(b"\x01");
                hash_spend_cfg(&mut hasher, b);
            }
        }
        hasher.update(b"\x1e");
        hasher.update(b"spend_budget_by_scope|");
        for (scope, b) in &self.spend_budget_by_scope {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            hash_spend_cfg(&mut hasher, b);
            hasher.update(b"\x1e");
        }

        // SCOPE-1: all three per-scope tool-surface fields. BTreeMap iterates
        // in sorted key order, so the scope keys need no explicit sort; the tool
        // SETS do (HashSet iteration order is not stable), or an unchanged bundle
        // would hash differently across processes and thrash the PDP reload.
        hasher.update(b"declared_tools_by_scope|");
        for (scope, tools) in &self.declared_tools_by_scope {
            hasher.update(scope.as_bytes());
            hasher.update(b"\x1f");
            let mut sorted: Vec<&str> = tools.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            for t in sorted {
                hasher.update(t.as_bytes());
                hasher.update(b"\x1d");
            }
            hasher.update(b"\x1e");
        }
        hasher.update(b"tool_fence_mode|");
        hasher.update(self.tool_fence_mode.as_bytes());
        hasher.update(b"\x1e");
        hasher.update(b"capability_fence_mode|");
        hasher.update(self.capability_fence_mode.as_bytes());
        hasher.update(b"\x1e");
        // R23 §4.4: the policy model, the descriptors and the overlay decide
        // what a request's context is and whether the policy loads. The
        // descriptors keep their order (a later one replaces an earlier one
        // that matches the same tool); each is hashed as canonical JSON.
        hasher.update(b"policy_model_version|");
        hasher.update(self.policy_model_version.to_string().as_bytes());
        hasher.update(b"\x1e");
        hasher.update(b"tool_descriptors|");
        for d in &self.tool_descriptors {
            let v = serde_json::to_value(d).unwrap_or(serde_json::Value::Null);
            hasher.update(canonical_json(&v).to_string().as_bytes());
            hasher.update(b"\x1d");
        }
        hasher.update(b"\x1e");
        hasher.update(b"schema_overlay|");
        let overlay = serde_json::to_value(&self.schema_overlay).unwrap_or(serde_json::Value::Null);
        hasher.update(canonical_json(&overlay).to_string().as_bytes());
        hasher.update(b"\x1e");
        hasher.update(b"policy_validation|");
        match &self.policy_validation {
            Some(mode) => {
                hasher.update(b"\x01");
                hasher.update(mode.as_bytes());
            }
            None => hasher.update(b"\x00"),
        }
        hasher.update(b"\x1e");
        hasher.update(b"\x1e");

        hex::encode(hasher.finalize())
    }
}

/// Recursively canonicalise a `serde_json::Value` so its `to_string()` form
/// is byte-stable: every JSON object's keys are sorted, arrays preserve
/// order (caller-meaningful), scalars pass through unchanged.
fn canonical_json(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, val) in sorted {
                out.insert(k.clone(), canonical_json(val));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonical_json).collect())
        }
        other => other.clone(),
    }
}

/// Atomic-swap payload for `LocalEngine` — bundles the parsed Cedar
/// `LoadedPolicy` together with the `EnforcementBundle` that produced it.
///
/// Both fields swap together so a reader never observes a torn state where
/// the policy text and the bundle metadata are out of sync.
///
/// `combined_hash` is `sha256(policy_hash || ":" || bundle.content_hash())`
/// and is used by `LocalEngine::load` to short-circuit when nothing in the
/// policy text OR the bundle's policy-relevant fields has changed. The
/// `policy.policy_hash` field stays as-is for response payloads.
pub struct LoadedState {
    pub policy: LoadedPolicy,
    pub bundle: EnforcementBundle,
    pub combined_hash: String,
    /// R23: the tool descriptors and the MCP directory of this bundle, built
    /// once per load for the context builders.
    pub describe: std::sync::Arc<DescribeInputs>,
}

/// R23: what the context builders need from a bundle to describe a call: the
/// tool descriptors in force (built-ins plus the bundle's) and the registered
/// MCP servers (registered name, id, URL; aliases; the plain-name tool map).
#[derive(Debug, Clone, Default)]
pub struct DescribeInputs {
    /// Built-in descriptors plus [`EnforcementBundle::tool_descriptors`].
    pub descriptors: agentum_policy_model::descriptor::DescriptorSet,
    /// The registered MCP servers of the bundle.
    pub mcp: agentum_policy_model::mcp::McpDirectory,
}

impl DescribeInputs {
    /// The inputs of one bundle.
    pub fn from_bundle(bundle: &EnforcementBundle) -> Self {
        let descriptors = agentum_policy_model::descriptor::DescriptorSet::with_overrides(
            &bundle.tool_descriptors,
        );
        let mut mcp = agentum_policy_model::mcp::McpDirectory::new();
        // Sorted so a malformed bundle (two names, one id) resolves the same
        // way on every load.
        let servers: BTreeMap<&String, &McpServerManifest> = bundle.mcp_servers.iter().collect();
        for (name, m) in servers {
            mcp.add_server(name, m.server_id.as_deref().unwrap_or(""), &m.url);
        }
        let aliases: BTreeMap<&String, &String> = bundle.mcp_aliases.iter().collect();
        for (alias, target) in aliases {
            mcp.add_alias(alias, target);
        }
        let tools: BTreeMap<&String, &String> = bundle.tool_to_server.iter().collect();
        for (tool, server) in tools {
            mcp.add_tool(tool, server);
        }
        Self { descriptors, mcp }
    }

    /// Built-in descriptors and no registered MCP server: what a call is
    /// described with before any bundle has loaded.
    pub fn builtin() -> std::sync::Arc<Self> {
        static BUILTIN: std::sync::OnceLock<std::sync::Arc<DescribeInputs>> =
            std::sync::OnceLock::new();
        std::sync::Arc::clone(BUILTIN.get_or_init(|| {
            std::sync::Arc::new(DescribeInputs {
                descriptors: agentum_policy_model::descriptor::DescriptorSet::builtin().clone(),
                mcp: agentum_policy_model::mcp::McpDirectory::new(),
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::EnforcementBundle;

    // MCP-REDESIGN Phase 2b (item 2): PDP tool-level grant fence + context resolve.
    #[test]
    fn check_mcp_tool_access_enforces_grant() {
        let mut b = EnforcementBundle::default();
        // Fence inactive while no grants exist (back-compat).
        assert!(b.check_mcp_tool_access("sid-1", "write_file").is_ok());
        // Grant reads only on sid-1; star on sid-2.
        b.mcp_granted_tools.insert(
            "sid-1".to_string(),
            vec!["read_text_file".to_string(), "list_directory".to_string()],
        );
        b.mcp_granted_tools
            .insert("sid-2".to_string(), vec!["*".to_string()]);
        assert!(b.check_mcp_tool_access("sid-1", "read_text_file").is_ok());
        assert!(b.check_mcp_tool_access("sid-1", "write_file").is_err()); // tool not granted
        assert!(b.check_mcp_tool_access("sid-2", "anything").is_ok()); // star
        assert!(b.check_mcp_tool_access("sid-ghost", "x").is_err()); // server not granted
    }

    /// MCP-REDESIGN: the canonical `mcp.tool.call` grant fence helper used by
    /// the PDP `/v1/authorize` plane. Mirrors the R22 `McpFenceInputs` fence.
    #[test]
    fn check_mcp_canonical_grant_mirrors_r22_fence() {
        use agentum_policy_bundle::McpServerManifest;
        use std::collections::HashMap;

        let mut granted_tools = HashMap::new();
        granted_tools.insert("sid-1".to_string(), vec!["read_text_file".to_string()]);
        let b = EnforcementBundle {
            mcp_fence_enabled: true,
            mcp_granted_server_ids: vec!["sid-1".to_string()],
            mcp_granted_tools: granted_tools,
            ..EnforcementBundle::default()
        };

        // Fence OFF → always pass (no new denials).
        let off = EnforcementBundle {
            mcp_fence_enabled: false,
            ..b.clone()
        };
        assert!(off
            .check_mcp_canonical_grant("sid-ghost", "anything")
            .is_ok());

        // Fence ON: ungranted server denies; granted server + tool passes;
        // granted server + ungranted tool denies.
        assert!(b.check_mcp_canonical_grant("sid-ghost", "x").is_err());
        assert!(b
            .check_mcp_canonical_grant("sid-1", "read_text_file")
            .is_ok());
        assert!(b.check_mcp_canonical_grant("sid-1", "write_file").is_err());

        // Server-level-only grant (no per-tool entry) → all tools pass.
        let server_level = EnforcementBundle {
            mcp_fence_enabled: true,
            mcp_granted_server_ids: vec!["sid-2".to_string()],
            ..EnforcementBundle::default()
        };
        assert!(server_level
            .check_mcp_canonical_grant("sid-2", "any_tool")
            .is_ok());

        // Back-compat: no canonical server_ids, granted resolved from
        // `mcp_server_access` NAMES via `mcp_servers` server_id.
        let mut mcp_servers = HashMap::new();
        mcp_servers.insert(
            "secure-fs".to_string(),
            McpServerManifest {
                name: "secure-fs".to_string(),
                url: "http://fs:3100/mcp".to_string(),
                server_id: Some("sid-9".to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        let legacy = EnforcementBundle {
            mcp_fence_enabled: true,
            mcp_server_access: vec!["secure-fs".to_string()],
            mcp_servers,
            ..EnforcementBundle::default()
        };
        assert!(legacy
            .check_mcp_canonical_grant("sid-9", "any_tool")
            .is_ok());
        assert!(legacy.check_mcp_canonical_grant("sid-other", "x").is_err());
    }

    #[test]
    fn check_mcp_canonical_grant_scoped_reaches_approved_custom_server_for_its_scope() {
        // US-7d-3 (GAP-6): the canonical fence keys off the SCOPE-NARROWED
        // effective grant. Base grant = agentum-fs (sid-base, read_file). An
        // operator-APPROVED custom server (source=custom_proposal) is granted for
        // customer_id=acme.com only (sid-custom, search_pages).
        use crate::state::McpScopeAccessEntry;
        use std::collections::{BTreeMap, HashMap};
        let mut base_tools = HashMap::new();
        base_tools.insert("sid-base".to_string(), vec!["read_file".to_string()]);
        let mut tools_by_server = HashMap::new();
        tools_by_server.insert("sid-custom".to_string(), vec!["search_pages".to_string()]);
        let b = EnforcementBundle {
            mcp_fence_enabled: true,
            mcp_fence_mode: "off".to_string(),
            mcp_granted_server_ids: vec!["sid-base".to_string()],
            mcp_granted_tools: base_tools,
            mcp_scope_access: vec![McpScopeAccessEntry {
                scope_dimension: "customer_id".to_string(),
                scope_value: "acme.com".to_string(),
                server_ids: vec!["sid-custom".to_string()],
                tools_by_server,
                source: "custom_proposal".to_string(),
            }],
            ..EnforcementBundle::default()
        };
        let acme: BTreeMap<String, String> =
            [("customer_id".to_string(), "acme.com".to_string())].into();
        let globex: BTreeMap<String, String> =
            [("customer_id".to_string(), "globex.com".to_string())].into();

        // Approved custom server REACHES for acme.com (additive-by-source).
        assert!(b
            .check_mcp_canonical_grant_scoped("sid-custom", "search_pages", &acme)
            .is_ok());
        // NEVER widens to a different customer.
        assert!(b
            .check_mcp_canonical_grant_scoped("sid-custom", "search_pages", &globex)
            .is_err());
        // Tool-level bound honored (only search_pages approved).
        assert!(b
            .check_mcp_canonical_grant_scoped("sid-custom", "delete_page", &acme)
            .is_err());
        // Base grant still reachable alongside the additive entry.
        assert!(b
            .check_mcp_canonical_grant_scoped("sid-base", "read_file", &acme)
            .is_ok());
        // The legacy (base-only) method still denies the custom server — proving
        // the scope-narrowed reachability is exactly what closes the gap.
        assert!(b
            .check_mcp_canonical_grant("sid-custom", "search_pages")
            .is_err());
    }

    #[test]
    fn resolve_mcp_server_id_from_context_uses_alias_then_registry() {
        use agentum_policy_bundle::McpServerManifest;
        let mut b = EnforcementBundle::default();
        b.mcp_aliases
            .insert("agentum-fs".to_string(), "sid-1".to_string());
        b.mcp_servers.insert(
            "secure-fs".to_string(),
            McpServerManifest {
                name: "secure-fs".to_string(),
                url: "http://fs:3100/mcp".to_string(),
                server_id: Some("sid-1".to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        // alias hit
        assert_eq!(
            b.resolve_mcp_server_id_from_context(
                &serde_json::json!({"mcp_server_name": "agentum-fs"})
            )
            .as_deref(),
            Some("sid-1")
        );
        // registry name hit
        assert_eq!(
            b.resolve_mcp_server_id_from_context(
                &serde_json::json!({"mcp_server_name": "secure-fs"})
            )
            .as_deref(),
            Some("sid-1")
        );
        // registry url hit
        assert_eq!(
            b.resolve_mcp_server_id_from_context(
                &serde_json::json!({"mcp_server_url": "http://fs:3100/mcp"})
            )
            .as_deref(),
            Some("sid-1")
        );
        // no hint → None (older SDK, dual-accept)
        assert_eq!(
            b.resolve_mcp_server_id_from_context(&serde_json::json!({})),
            None
        );
    }

    /// R38 — `enabled_addons` is additive + `#[serde(default)]`: a bundle
    /// payload carrying it round-trips, and one omitting it deserialises into
    /// an empty vec (older central → consumers fail-OPEN).
    #[test]
    fn enabled_addons_deserialises() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "enabled_addons": ["addon.policy.hitl", "addon.policy.pii-advanced"],
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(
            b.enabled_addons,
            vec![
                "addon.policy.hitl".to_string(),
                "addon.policy.pii-advanced".to_string()
            ]
        );

        // Omitted → empty vec (default).
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b2: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert!(b2.enabled_addons.is_empty());
    }

    /// PASS2-PDP-02 — a per-scope capability toggle changes ONLY
    /// `effective_capabilities_by_scope`; the content hash must move so
    /// `LocalEngine::load` applies the fresh bundle.
    #[test]
    fn content_hash_changes_when_effective_capabilities_by_scope_changes() {
        let mut b = EnforcementBundle::default();
        b.effective_capabilities_by_scope
            .insert("cust-1".to_string(), vec!["cap.read".to_string()]);
        let before = b.content_hash();

        // Flip one scope's cap list.
        b.effective_capabilities_by_scope.insert(
            "cust-1".to_string(),
            vec!["cap.read".to_string(), "cap.write".to_string()],
        );
        let after = b.content_hash();

        assert_ne!(before, after);
    }

    /// PASS2-PDP-02 — enabling an add-on must move the content hash.
    #[test]
    fn content_hash_changes_when_enabled_addons_changes() {
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();

        b.enabled_addons.push("addon.policy.hitl".to_string());
        let after = b.content_hash();

        assert_ne!(before, after);
    }

    /// PASS2-PDP-02 — `None` → `Some(dim)` for the scoping dimension must move
    /// the content hash (and `Some("")` must differ from `None`).
    #[test]
    fn content_hash_changes_when_scoping_dimension_changes() {
        let mut b = EnforcementBundle::default();
        assert!(b.scoping_dimension.is_none());
        let before = b.content_hash();

        b.scoping_dimension = Some("customer_id".to_string());
        let after = b.content_hash();
        assert_ne!(before, after);

        // Some("") must be distinct from None.
        b.scoping_dimension = Some(String::new());
        assert_ne!(before, b.content_hash());
    }

    /// US-2 (R4a/R1a) — declaring `identity_key_dimension` / `display_dimension`
    /// must move the content hash so a schema role change re-syncs the bundle,
    /// and a default bundle (neither role) leaves both `None` (backward-compat).
    #[test]
    fn content_hash_changes_when_identity_key_and_display_dimension_change() {
        let b = EnforcementBundle::default();
        // Backward-compat: a default bundle declares neither role.
        assert!(b.identity_key_dimension.is_none());
        assert!(b.display_dimension.is_none());
        let base = b.content_hash();

        let with_ik = EnforcementBundle {
            identity_key_dimension: Some("user_email".to_string()),
            ..EnforcementBundle::default()
        };
        let ik_hash = with_ik.content_hash();
        assert_ne!(base, ik_hash);

        let with_display = EnforcementBundle {
            display_dimension: Some("user_name".to_string()),
            ..EnforcementBundle::default()
        };
        let display_hash = with_display.content_hash();
        assert_ne!(base, display_hash);
        // The two roles are folded under distinct labels, so setting one does
        // not collide with setting the other.
        assert_ne!(ik_hash, display_hash);

        // Some("") must be distinct from None.
        let ik_empty = EnforcementBundle {
            identity_key_dimension: Some(String::new()),
            ..EnforcementBundle::default()
        };
        assert_ne!(base, ik_empty.content_hash());
    }

    /// US-2 — a bundle JSON that omits both role fields deserialises with both
    /// `None` (exact backward-compat for older centrals).
    #[test]
    fn bundle_without_role_fields_deserialises_to_none() {
        let json = serde_json::json!({
            "agent_id": "agent-1",
            "policy": "",
            "policy_hash": "",
        });
        let b: EnforcementBundle =
            serde_json::from_value(json).expect("legacy bundle must deserialise");
        assert!(b.identity_key_dimension.is_none());
        assert!(b.display_dimension.is_none());
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A — a posture flip (the fence
    /// semantics change at decision time) must move the content hash so
    /// `LocalEngine::load` lands a fresh `LoadedState` and the new posture
    /// takes effect immediately.
    #[test]
    fn content_hash_changes_when_governance_posture_changes() {
        use agentum_core::models::agent::GovernancePosture;
        let mut b = EnforcementBundle::default();
        assert!(b.governance_posture.is_none());
        let inherit = b.content_hash();

        b.governance_posture = Some(GovernancePosture::Observe);
        let observe = b.content_hash();
        assert_ne!(inherit, observe);

        b.governance_posture = Some(GovernancePosture::Enforce);
        let enforce = b.content_hash();
        assert_ne!(observe, enforce);
        assert_ne!(inherit, enforce);
    }

    /// US-7a (R5) — the scope-generic MCP grants + fence mode participate in the
    /// content hash so a per-scope MCP change swaps the decision cache; and an
    /// empty (default) bundle hashes stably (backward-compat, inert).
    #[test]
    fn content_hash_changes_when_mcp_scope_access_and_fence_mode_change() {
        let base = EnforcementBundle::default().content_hash();
        // backward-compat: two default bundles hash identically.
        assert_eq!(base, EnforcementBundle::default().content_hash());

        let with_scope = EnforcementBundle {
            mcp_scope_access: vec![super::McpScopeAccessEntry {
                scope_dimension: "customer_id".to_string(),
                scope_value: "acme".to_string(),
                server_ids: vec!["srv-1".to_string()],
                tools_by_server: std::collections::HashMap::new(),
                source: "operator".to_string(),
            }],
            ..EnforcementBundle::default()
        };
        assert_ne!(base, with_scope.content_hash());

        let with_mode = EnforcementBundle {
            mcp_fence_mode: "strict".to_string(),
            ..EnforcementBundle::default()
        };
        assert_ne!(base, with_mode.content_hash());
    }

    /// B3 Slice 2 — a per-customer posture push (which changes the fence
    /// semantics for that scope) must move the content hash so `LocalEngine::
    /// load` swaps the decision cache and the new posture takes effect.
    #[test]
    fn content_hash_changes_when_effective_posture_by_scope_changes() {
        use agentum_core::models::agent::GovernancePosture;
        let mut b = EnforcementBundle::default();
        assert!(b.effective_posture_by_scope.is_empty());
        let before = b.content_hash();

        b.effective_posture_by_scope
            .insert("acme".to_string(), GovernancePosture::Observe);
        let with_observe = b.content_hash();
        assert_ne!(before, with_observe);

        // Flip the same scope's posture — the hash must move again.
        b.effective_posture_by_scope
            .insert("acme".to_string(), GovernancePosture::Enforce);
        let with_enforce = b.content_hash();
        assert_ne!(with_observe, with_enforce);
    }

    /// B4 — a per-customer tier push (which changes the resolved `user_tier`
    /// for that scope) must move the content hash so `LocalEngine::load` swaps
    /// the decision cache and the new tier lookup takes effect.
    #[test]
    fn content_hash_changes_when_tier_by_scope_changes() {
        let mut b = EnforcementBundle::default();
        assert!(b.tier_by_scope.is_empty());
        let before = b.content_hash();

        b.tier_by_scope
            .insert("acme".to_string(), "enterprise".to_string());
        let with_enterprise = b.content_hash();
        assert_ne!(before, with_enterprise);

        // Flip the same scope's tier — the hash must move again.
        b.tier_by_scope
            .insert("acme".to_string(), "free".to_string());
        let with_free = b.content_hash();
        assert_ne!(with_enterprise, with_free);
    }

    /// PASS2-PDP-02 — `None` → `Some(key)` for the identity-model primary key
    /// must move the content hash.
    #[test]
    fn content_hash_changes_when_identity_model_primary_key_changes() {
        let mut b = EnforcementBundle::default();
        assert!(b.identity_model_primary_key.is_none());
        let before = b.content_hash();

        b.identity_model_primary_key = Some("customer_id".to_string());
        let after = b.content_hash();
        assert_ne!(before, after);

        // Some("") must be distinct from None.
        b.identity_model_primary_key = Some(String::new());
        assert_ne!(before, b.content_hash());
    }

    /// PASS2-PDP-02 — the digest is independent of map insertion order and of
    /// the inner cap-list order: two bundles with identical content but
    /// different insertion orders must hash identically (order-independence
    /// regression guard).
    #[test]
    fn content_hash_stable_under_map_insertion_order() {
        let mut a = EnforcementBundle::default();
        a.effective_capabilities_by_scope.insert(
            "cust-a".to_string(),
            vec!["cap.read".to_string(), "cap.write".to_string()],
        );
        a.effective_capabilities_by_scope
            .insert("cust-b".to_string(), vec!["cap.delete".to_string()]);

        let mut b = EnforcementBundle::default();
        // Insert scopes in the opposite order, with the inner cap list also
        // in the opposite order.
        b.effective_capabilities_by_scope
            .insert("cust-b".to_string(), vec!["cap.delete".to_string()]);
        b.effective_capabilities_by_scope.insert(
            "cust-a".to_string(),
            vec!["cap.write".to_string(), "cap.read".to_string()],
        );

        assert_eq!(a.content_hash(), b.content_hash());
    }

    /// eP0c — the capture-control toggles are additive + `#[serde(default)]`: a
    /// bundle payload carrying them round-trips, and one omitting them
    /// deserialises into the always-on redacted floor / analytics-off default
    /// (older central → consumers fall back to the floor).
    #[test]
    fn capture_control_toggles_deserialise() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "prompt_capture_mode": "raw",
            "behavior_analytics": true,
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(b.prompt_capture_mode, "raw");
        assert!(b.behavior_analytics);

        // Omitted → redacted floor + analytics off (defaults).
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b2: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert_eq!(b2.prompt_capture_mode, "redacted");
        assert!(!b2.behavior_analytics);
    }

    /// GAP-1 — `mcp_fence_enabled` is fail-CLOSED on absence: a bundle that
    /// OMITS the field deserialises with the fence ON (the uncertain/stale
    /// case), while a bundle that explicitly ships `false` is honoured verbatim
    /// (deliberate endpoint/legacy fence-off). This closes the transient
    /// fail-OPEN window where an omitted flag silently disabled the canonical
    /// MCP grant fence.
    #[test]
    fn mcp_fence_enabled_defaults_closed_when_omitted() {
        // Omitted → ON (fail-CLOSED).
        let omitted: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        }))
        .expect("deserialise");
        assert!(
            omitted.mcp_fence_enabled,
            "omitted mcp_fence_enabled must default ON (fail-CLOSED)"
        );

        // Explicit false → honoured verbatim.
        let off: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "mcp_fence_enabled": false,
        }))
        .expect("deserialise");
        assert!(
            !off.mcp_fence_enabled,
            "explicit mcp_fence_enabled:false must be preserved"
        );

        // Explicit true → ON.
        let on: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "mcp_fence_enabled": true,
        }))
        .expect("deserialise");
        assert!(on.mcp_fence_enabled);

        // The Default impl agrees with the serde-absent default.
        assert!(EnforcementBundle::default().mcp_fence_enabled);
    }

    /// eP0e — the sampling rate is additive + `#[serde(default)]`: a bundle
    /// carrying it round-trips, and one omitting it deserialises into the
    /// capture-all `1.0` default (older central → consumers capture all).
    #[test]
    fn prompt_capture_sample_rate_deserialise() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "prompt_capture_sample_rate": 0.25,
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(b.prompt_capture_sample_rate, 0.25);

        // Omitted → capture-all (1.0) default.
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b2: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert_eq!(b2.prompt_capture_sample_rate, 1.0);
    }

    /// eP0c — flipping the prompt-capture mode (which changes R22's telemetry
    /// behavior) must move the content hash so `LocalEngine::load` applies the
    /// fresh bundle.
    #[test]
    fn content_hash_changes_when_prompt_capture_mode_changes() {
        let mut b = EnforcementBundle::default();
        assert_eq!(b.prompt_capture_mode, "redacted");
        let before = b.content_hash();

        b.prompt_capture_mode = "raw".to_string();
        let after = b.content_hash();
        assert_ne!(before, after);
    }

    /// eP0c — toggling behavior analytics must move the content hash.
    #[test]
    fn content_hash_changes_when_behavior_analytics_changes() {
        let mut b = EnforcementBundle::default();
        assert!(!b.behavior_analytics);
        let before = b.content_hash();

        b.behavior_analytics = true;
        let after = b.content_hash();
        assert_ne!(before, after);
    }

    /// eP0e — changing the prompt-capture sample rate (which changes how often
    /// R22 attaches the masked prompt) must move the content hash so
    /// `LocalEngine::load` applies the fresh bundle.
    #[test]
    fn content_hash_changes_when_sample_rate_changes() {
        let mut b = EnforcementBundle::default();
        assert_eq!(b.prompt_capture_sample_rate, 1.0);
        let before = b.content_hash();

        b.prompt_capture_sample_rate = 0.5;
        let after = b.content_hash();
        assert_ne!(before, after);
    }

    /// SCHEMA-DIM-PII-R22 — `dimension_pii` is additive + `#[serde(default)]`: a
    /// bundle carrying it round-trips, and one omitting it deserialises into an
    /// empty map (older central / no schema → no masking).
    #[test]
    fn dimension_pii_deserialises_and_roundtrips() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "dimension_pii": {
                "user_email": "tokenize",
                "user_display_name": "hash",
                "ssn": "drop",
            },
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(
            b.dimension_pii.get("user_email").map(String::as_str),
            Some("tokenize")
        );
        assert_eq!(
            b.dimension_pii.get("user_display_name").map(String::as_str),
            Some("hash")
        );
        assert_eq!(b.dimension_pii.get("ssn").map(String::as_str), Some("drop"));

        // Round-trip through serde preserves the map.
        let json = serde_json::to_value(&b).expect("serialise");
        let b2: EnforcementBundle = serde_json::from_value(json).expect("re-deserialise");
        assert_eq!(b.dimension_pii, b2.dimension_pii);

        // Omitted → empty map (default; no-schema agents unaffected).
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b3: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert!(b3.dimension_pii.is_empty());
    }

    /// SCHEMA-DIM-PII-R22 — a schema PII change (flipping a dimension's mode)
    /// must move the content hash so `LocalEngine::load` applies the fresh
    /// bundle (otherwise R22 keeps masking under the stale map).
    #[test]
    fn content_hash_changes_when_dimension_pii_changes() {
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();

        b.dimension_pii
            .insert("user_email".to_string(), "tokenize".to_string());
        let after_add = b.content_hash();
        assert_ne!(before, after_add);

        // Flip the mode → hash must move again.
        b.dimension_pii
            .insert("user_email".to_string(), "hash".to_string());
        let after_flip = b.content_hash();
        assert_ne!(after_add, after_flip);
    }

    /// SCHEMA-DIM-PII-R22 — the `dimension_pii` digest is independent of map
    /// insertion order (order-independence regression guard).
    #[test]
    fn content_hash_stable_under_dimension_pii_insertion_order() {
        let mut a = EnforcementBundle::default();
        a.dimension_pii
            .insert("user_email".to_string(), "tokenize".to_string());
        a.dimension_pii
            .insert("user_display_name".to_string(), "hash".to_string());

        let mut b = EnforcementBundle::default();
        b.dimension_pii
            .insert("user_display_name".to_string(), "hash".to_string());
        b.dimension_pii
            .insert("user_email".to_string(), "tokenize".to_string());

        assert_eq!(a.content_hash(), b.content_hash());
    }

    /// AGN-2 — each additive resolver field is folded into `content_hash()`, so
    /// a central change moves the digest (SSE invalidation fires), AND the pass
    /// is order-independent (sorted by key) so HashMap iteration order never
    /// thrashes the generation counter.
    #[test]
    fn content_hash_changes_when_agn2_resolver_fields_change() {
        // dimension_defaults
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();
        b.dimension_defaults
            .insert("region".to_string(), "us".to_string());
        let after_defaults = b.content_hash();
        assert_ne!(before, after_defaults);

        // derived_templates
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();
        b.derived_templates
            .insert("greeting".to_string(), "Hello {name}".to_string());
        let after_derived = b.content_hash();
        assert_ne!(before, after_derived);

        // dimension_enum_vocab
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();
        b.dimension_enum_vocab.insert(
            "tier".to_string(),
            vec!["free".to_string(), "pro".to_string()],
        );
        let after_vocab = b.content_hash();
        assert_ne!(before, after_vocab);
    }

    /// VG-02 — the `header_dimension_sources` map is folded into `content_hash()`
    /// so a schema header-source change moves the digest (SSE invalidation fires
    /// / the syncer re-loads), and the pass is order-independent (sorted by key).
    #[test]
    fn content_hash_changes_when_header_dimension_sources_changes() {
        let mut b = EnforcementBundle::default();
        let before = b.content_hash();
        b.header_dimension_sources.insert(
            "x-agentum-customer-id".to_string(),
            "customer_id".to_string(),
        );
        let after = b.content_hash();
        assert_ne!(
            before, after,
            "adding a header source must move the content hash"
        );

        // Order-independence: same entries, different insertion order → same digest.
        let mut a = EnforcementBundle::default();
        a.header_dimension_sources.insert(
            "x-agentum-customer-id".to_string(),
            "customer_id".to_string(),
        );
        a.header_dimension_sources.insert(
            "x-agentum-end-user-id".to_string(),
            "end_user_id".to_string(),
        );
        let mut c = EnforcementBundle::default();
        c.header_dimension_sources.insert(
            "x-agentum-end-user-id".to_string(),
            "end_user_id".to_string(),
        );
        c.header_dimension_sources.insert(
            "x-agentum-customer-id".to_string(),
            "customer_id".to_string(),
        );
        assert_eq!(a.content_hash(), c.content_hash());
    }

    /// AGN-2 — the resolver-field digests are independent of HashMap insertion
    /// order (order-independence regression guard for all three maps).
    #[test]
    fn content_hash_stable_under_agn2_resolver_insertion_order() {
        let mut a = EnforcementBundle::default();
        a.dimension_defaults
            .insert("region".to_string(), "us".to_string());
        a.dimension_defaults
            .insert("locale".to_string(), "en".to_string());
        a.derived_templates
            .insert("greeting".to_string(), "Hello {name}".to_string());
        a.derived_templates
            .insert("farewell".to_string(), "Bye {name}".to_string());
        a.dimension_enum_vocab.insert(
            "tier".to_string(),
            vec!["free".to_string(), "pro".to_string()],
        );
        a.dimension_enum_vocab.insert(
            "role".to_string(),
            vec!["admin".to_string(), "user".to_string()],
        );

        let mut b = EnforcementBundle::default();
        b.dimension_enum_vocab.insert(
            "role".to_string(),
            vec!["admin".to_string(), "user".to_string()],
        );
        b.dimension_enum_vocab.insert(
            "tier".to_string(),
            vec!["free".to_string(), "pro".to_string()],
        );
        b.derived_templates
            .insert("farewell".to_string(), "Bye {name}".to_string());
        b.derived_templates
            .insert("greeting".to_string(), "Hello {name}".to_string());
        b.dimension_defaults
            .insert("locale".to_string(), "en".to_string());
        b.dimension_defaults
            .insert("region".to_string(), "us".to_string());

        assert_eq!(a.content_hash(), b.content_hash());
    }

    /// AGN-2 — the three resolver fields are additive + `#[serde(default)]`: a
    /// bundle omitting them deserialises into empty maps (older central → no
    /// resolution), and one carrying them round-trips.
    #[test]
    fn agn2_resolver_fields_deserialise_and_roundtrip() {
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "dimension_defaults": { "region": "us" },
            "derived_templates": { "greeting": "Hello {name}" },
            "dimension_enum_vocab": { "tier": ["free", "pro"] },
        });
        let b: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        assert_eq!(
            b.dimension_defaults.get("region").map(String::as_str),
            Some("us")
        );
        assert_eq!(
            b.derived_templates.get("greeting").map(String::as_str),
            Some("Hello {name}")
        );
        assert_eq!(
            b.dimension_enum_vocab.get("tier"),
            Some(&vec!["free".to_string(), "pro".to_string()])
        );

        // Round-trip through serde preserves the maps.
        let json = serde_json::to_value(&b).expect("serialise");
        let b2: EnforcementBundle = serde_json::from_value(json).expect("re-deserialise");
        assert_eq!(b.dimension_defaults, b2.dimension_defaults);
        assert_eq!(b.derived_templates, b2.derived_templates);
        assert_eq!(b.dimension_enum_vocab, b2.dimension_enum_vocab);

        // Omitted → empty maps (default; older centrals unaffected).
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b3: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert!(b3.dimension_defaults.is_empty());
        assert!(b3.derived_templates.is_empty());
        assert!(b3.dimension_enum_vocab.is_empty());
    }

    // ── VG-09b-P2-S2: EnforcementBundle `dlp` field + content_hash ────────
    use super::DlpBundleConfig;
    use std::collections::BTreeMap;

    /// VG-09b P2 (test a) — the load-bearing correctness gate: `dlp = None`
    /// (no bundle-side config → P1 env behavior) must hash DISTINCTLY from
    /// `dlp = Some(empty DlpBundleConfig)` (an explicit, present but empty
    /// config). If they collided, every 30s poll that swaps one for the other
    /// would silently keep the stale enforcement (or thrash the cache).
    #[test]
    fn content_hash_none_distinct_from_some_empty_dlp() {
        let none = EnforcementBundle::default();
        assert!(none.dlp.is_none());
        let hash_none = none.content_hash();

        let some_empty = EnforcementBundle {
            dlp: Some(DlpBundleConfig::default()),
            ..EnforcementBundle::default()
        };
        let hash_some_empty = some_empty.content_hash();

        assert_ne!(
            hash_none, hash_some_empty,
            "dlp=None must hash distinctly from dlp=Some(empty)"
        );
    }

    /// VG-09b P2 (test b) — the digest is STABLE: hashing the same bundle twice
    /// yields the same value (no cache-nuke on an unchanged poll). Checks both
    /// the `None` and a populated `Some` case.
    #[test]
    fn content_hash_stable_for_dlp() {
        let none = EnforcementBundle::default();
        assert_eq!(none.content_hash(), none.content_hash());

        let mut per_kind = BTreeMap::new();
        per_kind.insert("aws_key".to_string(), "block".to_string());
        per_kind.insert("email".to_string(), "warn".to_string());
        let populated = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                per_kind,
                min_severity: Some("medium".to_string()),
                custom_regex: vec![super::DlpCustomRegex {
                    name: "internal-id".to_string(),
                    pattern: r"ACME-\d{6}".to_string(),
                    kind: "internal_id".to_string(),
                }],
            }),
            ..EnforcementBundle::default()
        };
        assert_eq!(populated.content_hash(), populated.content_hash());
    }

    /// VG-09b P2 (test c) — a change to `dlp.per_kind` must move the content
    /// hash so `LocalEngine::load` applies the fresh bundle. Also covers
    /// `min_severity` and `custom_regex` moving the digest.
    #[test]
    fn content_hash_changes_when_dlp_fields_change() {
        let base = EnforcementBundle {
            dlp: Some(DlpBundleConfig::default()),
            ..EnforcementBundle::default()
        };
        let before = base.content_hash();

        // per_kind add
        let mut per_kind = BTreeMap::new();
        per_kind.insert("aws_key".to_string(), "block".to_string());
        let with_kind = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                per_kind: per_kind.clone(),
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };
        assert_ne!(before, with_kind.content_hash());

        // per_kind action flip
        let mut per_kind_flipped = BTreeMap::new();
        per_kind_flipped.insert("aws_key".to_string(), "warn".to_string());
        let with_kind_flipped = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                per_kind: per_kind_flipped,
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };
        assert_ne!(with_kind.content_hash(), with_kind_flipped.content_hash());

        // min_severity Some vs None
        let with_sev = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                min_severity: Some("high".to_string()),
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };
        assert_ne!(before, with_sev.content_hash());

        // custom_regex add
        let with_rx = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                custom_regex: vec![super::DlpCustomRegex {
                    name: "id".to_string(),
                    pattern: "X-\\d+".to_string(),
                    kind: "internal".to_string(),
                }],
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };
        assert_ne!(before, with_rx.content_hash());
    }

    /// VG-09b P2 (test c, order-independence) — `per_kind` is a `BTreeMap`, so
    /// two configs with identical entries inserted in opposite order hash
    /// identically (no HashMap-iteration-order thrash).
    #[test]
    fn content_hash_stable_under_dlp_per_kind_insertion_order() {
        let mut a = BTreeMap::new();
        a.insert("aws_key".to_string(), "block".to_string());
        a.insert("email".to_string(), "warn".to_string());
        let ba = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                per_kind: a,
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };

        let mut b = BTreeMap::new();
        b.insert("email".to_string(), "warn".to_string());
        b.insert("aws_key".to_string(), "block".to_string());
        let bb = EnforcementBundle {
            dlp: Some(DlpBundleConfig {
                per_kind: b,
                ..DlpBundleConfig::default()
            }),
            ..EnforcementBundle::default()
        };

        assert_eq!(ba.content_hash(), bb.content_hash());
    }

    /// VG-09b P2 (test d) — a `BundleResponse`-shaped payload with NO `dlp`
    /// field deserialises to `None` (back-compat), and one carrying it
    /// round-trips through serde.
    #[test]
    fn dlp_deserialises_and_roundtrips() {
        // Omitted → None (older central → P1 env behavior).
        let without = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
        });
        let b: EnforcementBundle = serde_json::from_value(without).expect("deserialise");
        assert!(b.dlp.is_none());

        // Present → parsed; round-trips.
        let with = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "dlp": {
                "per_kind": { "aws_key": "block", "email": "warn" },
                "min_severity": "medium",
                "custom_regex": [
                    { "name": "internal-id", "pattern": "ACME-\\d{6}", "kind": "internal_id" }
                ]
            },
        });
        let b2: EnforcementBundle = serde_json::from_value(with).expect("deserialise");
        let dlp = b2.dlp.as_ref().expect("dlp present");
        assert_eq!(
            dlp.per_kind.get("aws_key").map(String::as_str),
            Some("block")
        );
        assert_eq!(dlp.per_kind.get("email").map(String::as_str), Some("warn"));
        assert_eq!(dlp.min_severity.as_deref(), Some("medium"));
        assert_eq!(dlp.custom_regex.len(), 1);
        assert_eq!(dlp.custom_regex[0].name, "internal-id");
        assert_eq!(dlp.custom_regex[0].pattern, r"ACME-\d{6}");
        assert_eq!(dlp.custom_regex[0].kind, "internal_id");

        // Round-trip through serde preserves the config.
        let json = serde_json::to_value(&b2).expect("serialise");
        let b3: EnforcementBundle = serde_json::from_value(json).expect("re-deserialise");
        assert_eq!(b2.dlp, b3.dlp);

        // Empty-but-present config round-trips too (and is Some, not None).
        let with_empty = serde_json::json!({
            "agent_id": "a1",
            "policy": "",
            "policy_hash": "",
            "dlp": {},
        });
        let b4: EnforcementBundle = serde_json::from_value(with_empty).expect("deserialise");
        assert_eq!(b4.dlp, Some(DlpBundleConfig::default()));
    }

    /// VG-09b P2 (test e) — the `Default` bundle has `dlp = None`.
    #[test]
    fn default_bundle_has_none_dlp() {
        assert!(EnforcementBundle::default().dlp.is_none());
    }

    /// R23 §8: the Gate-3 argument rules are retired. A bundle from a
    /// central that still ships them (plain strings, central's rule
    /// objects, per scope) loads: the keys are ignored, and they do not
    /// change the content hash.
    #[test]
    fn bundle_with_argument_blocklist_objects_or_strings_ignored() {
        let plain: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a",
            "policy": "",
            "policy_hash": "",
        }))
        .expect("bundle without rules loads");
        let with_rules: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a",
            "policy": "",
            "policy_hash": "",
            "argument_blocklist": [
                "rm -rf",
                { "tool_name": "bash", "pattern": "drop table", "severity": "block" },
                { "tool_name": 7 },
                42
            ],
            "argument_blocklist_by_scope": { "acme": ["sudo", { "pattern": "x" }], "b": 3 }
        }))
        .expect("a bundle that still carries Gate-3 rules loads");
        assert_eq!(plain.content_hash(), with_rules.content_hash());
        let wire = serde_json::to_value(&with_rules).expect("serialises");
        assert!(wire.get("argument_blocklist").is_none());
        assert!(wire.get("argument_blocklist_by_scope").is_none());
    }

    /// R23 §4.4: a bundle from a central older than R23 has none of the
    /// policy-model fields and loads with their defaults.
    #[test]
    fn bundle_without_new_fields_has_r23_defaults() {
        let b: EnforcementBundle = serde_json::from_value(serde_json::json!({
            "agent_id": "a",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "",
        }))
        .expect("pre-R23 bundle loads");
        assert_eq!(b.policy_model_version, 0);
        assert!(b.tool_descriptors.is_empty());
        assert!(b.schema_overlay.dimensions.is_empty());
        assert!(b.policy_validation.is_none());
    }

    /// R23 §4.4: the descriptors, the overlay, the validation mode and the
    /// model version are policy inputs, so each of them changes the hash.
    #[test]
    fn content_hash_changes_with_descriptors_and_overlay() {
        let base = EnforcementBundle::default();
        let h0 = base.content_hash();
        let descriptor: agentum_policy_model::descriptor::ToolDescriptor =
            serde_json::from_value(serde_json::json!({
                "id": "operator:run_cmd",
                "source": "operator",
                "match": { "names": ["run_cmd"] },
                "kind": "shell",
                "args": { "script": { "type": "string" } },
                "roles": [{ "arg": "/script", "role": "shell_command" }],
                "roles_confirmed": true
            }))
            .expect("descriptor parses");

        let with_desc = EnforcementBundle {
            tool_descriptors: vec![descriptor.clone()],
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, with_desc.content_hash(), "tool_descriptors must hash");
        let mut other = descriptor.clone();
        other.roles_confirmed = false;
        let with_other = EnforcementBundle {
            tool_descriptors: vec![other],
            ..EnforcementBundle::default()
        };
        assert_ne!(
            with_desc.content_hash(),
            with_other.content_hash(),
            "a changed descriptor must hash differently"
        );

        let overlay: agentum_authz_core::SchemaOverlay = serde_json::from_value(
            serde_json::json!({ "dimensions": [{ "attribute": "account", "type": "String" }] }),
        )
        .expect("overlay parses");
        let with_overlay = EnforcementBundle {
            schema_overlay: overlay,
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, with_overlay.content_hash(), "schema_overlay must hash");

        let enforce = EnforcementBundle {
            policy_validation: Some("enforce".to_string()),
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, enforce.content_hash(), "policy_validation must hash");
        let empty_mode = EnforcementBundle {
            policy_validation: Some(String::new()),
            ..EnforcementBundle::default()
        };
        assert_ne!(
            h0,
            empty_mode.content_hash(),
            "an absent mode and an empty one hash apart"
        );

        let v3 = EnforcementBundle {
            policy_model_version: 3,
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, v3.content_hash(), "policy_model_version must hash");

        // Round trip keeps all four.
        let full = EnforcementBundle {
            tool_descriptors: vec![descriptor],
            schema_overlay: with_overlay.schema_overlay.clone(),
            policy_validation: Some("enforce".to_string()),
            policy_model_version: 3,
            ..EnforcementBundle::default()
        };
        let back: EnforcementBundle =
            serde_json::from_value(serde_json::to_value(&full).expect("serialises"))
                .expect("round-trips");
        assert_eq!(back.content_hash(), full.content_hash());
    }

    /// SCOPE-1: the per-scope tool-surface fields must be
    /// content-hashed, or an operator narrowing a scope would not reload the PDP.
    #[test]
    fn content_hash_changes_for_every_scope1_field() {
        let base = EnforcementBundle::default();
        let h0 = base.content_hash();

        let mut a = EnforcementBundle::default();
        a.declared_tools_by_scope
            .insert("acme".to_string(), ["t1".to_string()].into_iter().collect());
        assert_ne!(h0, a.content_hash(), "declared_tools_by_scope must hash");

        let c = EnforcementBundle {
            tool_fence_mode: "strict".to_string(),
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, c.content_hash(), "tool_fence_mode must hash");

        // SCOPE-2: the capability twin must hash too, and independently.
        let f = EnforcementBundle {
            capability_fence_mode: "strict".to_string(),
            ..EnforcementBundle::default()
        };
        assert_ne!(h0, f.content_hash(), "capability_fence_mode must hash");
        assert_ne!(
            c.content_hash(),
            f.content_hash(),
            "the two fence modes must be distinguishable"
        );

        // And they must be distinguishable from each other.
        assert_ne!(a.content_hash(), c.content_hash());

        // Stability: HashSet iteration order must not leak into the hash, or an
        // unchanged bundle would thrash the PDP reload across processes.
        let mut d = EnforcementBundle::default();
        d.declared_tools_by_scope.insert(
            "acme".to_string(),
            ["t1".to_string(), "t2".to_string(), "t3".to_string()]
                .into_iter()
                .collect(),
        );
        let mut e = EnforcementBundle::default();
        e.declared_tools_by_scope.insert(
            "acme".to_string(),
            ["t3".to_string(), "t1".to_string(), "t2".to_string()]
                .into_iter()
                .collect(),
        );
        assert_eq!(
            d.content_hash(),
            e.content_hash(),
            "per-scope tool sets must hash order-independently"
        );
    }
}
