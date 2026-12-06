//! Background policy syncer.
//!
//! `PolicySyncer` fetches the Cedar policy text for a given agent from the
//! Agentum gateway API, hands it off to the `LocalEngine` for atomic hot-swap,
//! and repeats on a configurable interval.
//!
//! The `X-Agentum-Operator` HMAC header is re-computed on every request so
//! the 5-minute time-window rotates automatically without any restart.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use agentum_policy_bundle::McpServerManifest;
use sha2::{Digest, Sha256};

use crate::engine::LocalEngine;
use crate::state::EnforcementBundle;

/// VG-01b: shared last-successful-CONTACT clock (unix seconds; `0` = central
/// never contacted this session).
///
/// The staleness gate ([`crate::staleness`]) must measure freshness from the
/// last time [`PolicySyncer::fetch_policy`] returned `Ok(_)` — central answered,
/// regardless of whether the bundle content CHANGED — NOT from the last bundle
/// load (`engine.status().synced_at`, which freezes under a STABLE policy and
/// spuriously denied all traffic in VG-01 as first shipped).
///
/// Constructed ONCE in `main.rs`, threaded into the syncer as the writer (via
/// [`PolicySyncer::with_clock`], stored on every `Ok(_)` outcome in
/// [`PolicySyncer::run`] and on the eager initial sync) and into `AppState` /
/// `ProxyState` as the readers (consulted at the request boundary). `Relaxed`
/// ordering is sufficient — a single monotone-ish counter with no
/// happens-before coupling to other state.
pub type SyncClock = Arc<std::sync::atomic::AtomicI64>;

// ─── Fetch outcome ────────────────────────────────────────────────────────────

/// Distinguishes the three outcomes of a [`PolicySyncer::fetch_policy`] call.
///
/// `Changed` is intentionally larger than the unit variants — it carries the
/// freshly-fetched policy text and bundle. The variant only exists on a
/// successful fetch path and is consumed immediately by `engine.load(...)`,
/// so the size delta between variants is irrelevant in practice.
#[allow(clippy::large_enum_variant)]
pub enum FetchOutcome {
    /// Policy text + bundle freshly fetched from the gateway. Caller should
    /// hand it to `LocalEngine::load`, which performs its own
    /// `combined_hash = "{policy_hash}:{bundle_hash}"` short-circuit (see
    /// `engine.rs:232-252`) so bundle-only changes (capability flips,
    /// mcp_server churn) still reach enforcement even when the Cedar text is
    /// byte-identical to the last fetch.
    ///
    /// The `bundle` is the per-agent enforcement metadata projected into
    /// Cedar entity attributes (capabilities, declared tools, MCP servers).
    Changed {
        policy_text: String,
        bundle: EnforcementBundle,
    },
    /// **Reserved.** No longer emitted by [`PolicySyncer::fetch_policy`] —
    /// dedup responsibility moved entirely to `LocalEngine::load`'s
    /// combined-hash guard, because the syncer's previous
    /// `policy_hash`-keyed dedup silently skipped bundle-only
    /// updates (Cedar text unchanged but `capabilities` / `tool_to_server`
    /// changed). Kept in the enum so existing callers that already match
    /// on it (`main.rs`, `server.rs`) compile unchanged.
    Unchanged,
    /// **Reserved.** No longer emitted by [`PolicySyncer::fetch_policy`]: a
    /// no-policy agent now returns [`FetchOutcome::Changed`] with an empty
    /// `policy_text` (empty `PolicySet` = deny-all) so the bundle's
    /// telemetry/capability/MCP metadata still loads (observe-first fix,
    /// 2026-06-21). Kept in the enum so the `run()` match arm and any external
    /// callers compile unchanged.
    Absent,
}

// ─── API response ─────────────────────────────────────────────────────────────

/// Extended `/policies/{agent_id}?bundle=true` response shape.
///
/// Mirrors `EnforcementBundle` field-for-field so a successful fetch
/// converts directly into the bundle the engine consumes. The optional
/// fields cover two backwards-compatibility cases:
/// 1. `policy_hash` absent → talking to an older gateway. We warn-log
///    once per agent and recompute the hash locally via `sha256_hex`.
///    Bundle enrichment fields stay at their `Default` (empty) values.
/// 2. The narrower legacy shape (just `{ agent_id, policy }`) round-trips
///    cleanly because every other field is `#[serde(default)]`.
#[derive(Debug, serde::Deserialize)]
struct BundleResponse {
    #[allow(dead_code)]
    agent_id: String,
    /// Workspace scope (audit-only; not in Cedar context). `#[serde(default)]`
    /// so an older gateway (no field) still deserialises cleanly.
    #[serde(default)]
    workspace_id: Option<String>,
    /// Project scope (audit-only).
    #[serde(default)]
    project_id: Option<String>,
    /// Cedar source text. `None` (or absent) when no policy is configured
    /// for this agent — engine stays deny-all.
    #[serde(default)]
    policy: Option<String>,
    /// 64-char lowercase hex SHA-256 of `policy.as_bytes()`. Absent on an
    /// older gateway; recomputed locally in that case.
    #[serde(default)]
    policy_hash: Option<String>,
    #[serde(default)]
    capabilities: HashMap<String, serde_json::Value>,
    #[serde(default)]
    declared_tools: HashSet<String>,
    // R23 §8: `argument_blocklist` / `argument_blocklist_by_scope` (Gate-3)
    // are retired; a central that still sends them is ignored (serde skips
    // unknown keys).
    /// SCOPE-1: per-scope tool surface. Absent on an older central →
    /// empty maps → byte-identical legacy enforcement.
    #[serde(default)]
    declared_tools_by_scope: std::collections::BTreeMap<String, HashSet<String>>,
    /// SCOPE-1: `""`/`"off"` (additive-narrowing) or `"strict"`.
    #[serde(default)]
    tool_fence_mode: String,
    /// SCOPE-2: `""`/`"off"` (legacy fallback) or `"strict"`.
    #[serde(default)]
    capability_fence_mode: String,
    #[serde(default)]
    mcp_servers: HashMap<String, McpServerManifest>,
    #[serde(default)]
    tool_to_server: HashMap<String, String>,
    #[serde(default)]
    updated_at: Option<String>,
    /// Agent lifecycle status. Defaults to `"active"` for centrals that
    /// omit the field so older deployments keep working during a rolling
    /// upgrade. Non-`"active"` strings drive the PDP's
    /// `authorize_with_context` early-deny path.
    #[serde(default = "crate::state::default_active")]
    agent_status: String,
    /// S3-15b: tenant-declared scoping dimension from
    /// `agent_schemas.scoping_dimension`. `#[serde(default)]` keeps older
    /// gateway payloads (no field) deserialising. See
    /// [`crate::state::EnforcementBundle::scoping_dimension`].
    #[serde(default)]
    scoping_dimension: Option<String>,
    /// S3-15b: per-scope effective capability sets keyed by `scope_value`.
    /// `#[serde(default)]` keeps older gateway payloads (no field)
    /// deserialising into an empty map → static-capabilities fallback. See
    /// [`crate::state::EnforcementBundle::effective_capabilities_by_scope`].
    #[serde(default)]
    effective_capabilities_by_scope: HashMap<String, Vec<String>>,
    /// R38: IDs of the add-ons effective-ON for this agent's project.
    /// `#[serde(default)]` keeps older central payloads (no field)
    /// deserialising into an empty vec → consumers fail-OPEN. See
    /// [`crate::state::EnforcementBundle::enabled_addons`].
    #[serde(default)]
    enabled_addons: Vec<String>,
    /// R39: identity-model primary-key dimension exposed to Cedar as
    /// `principal.customer_id`. `#[serde(default)]` keeps older central
    /// payloads (no field) deserialising into `None`. See
    /// [`crate::state::EnforcementBundle::identity_model_primary_key`].
    #[serde(default)]
    identity_model_primary_key: Option<String>,
    /// US-2 (R4a): dimension declared `identity_key: true`. `#[serde(default)]`
    /// keeps older central payloads (no field) deserialising into `None`. See
    /// [`crate::state::EnforcementBundle::identity_key_dimension`].
    #[serde(default)]
    identity_key_dimension: Option<String>,
    /// US-2 (R1a): dimension declared `display: true`. `#[serde(default)]`
    /// keeps older central payloads (no field) deserialising into `None`. See
    /// [`crate::state::EnforcementBundle::display_dimension`].
    #[serde(default)]
    display_dimension: Option<String>,
    /// SESSION-1: dimension carrying the end-user session id. See
    /// [`crate::state::EnforcementBundle::session_dimension`].
    #[serde(default)]
    session_dimension: Option<String>,
    /// SCHEMA-DIM-PII-R22: per-dimension Stage-A PII modes (dimension name →
    /// `"none" | "hash" | "tokenize" | "drop"`), projected from
    /// `agent_schemas.definition`. The R22 emit path masks declared dimensions
    /// before shipping audit so they are never stored RAW on the zero-code
    /// plane. `#[serde(default)]` keeps older central payloads (no field)
    /// deserialising into an empty map → no masking (no-schema agents
    /// unaffected). See [`crate::state::EnforcementBundle::dimension_pii`].
    #[serde(default)]
    dimension_pii: std::collections::HashMap<String, String>,
    /// AGN-2: dimension name → static fallback value. `#[serde(default)]`
    /// keeps older central payloads (no field) deserialising into an empty map
    /// → no defaults. See
    /// [`crate::state::EnforcementBundle::dimension_defaults`].
    #[serde(default)]
    dimension_defaults: std::collections::HashMap<String, String>,
    /// AGN-2: dimension name → raw derived template text. `#[serde(default)]`
    /// keeps older central payloads (no field) deserialising into an empty map
    /// → no derived dimensions. See
    /// [`crate::state::EnforcementBundle::derived_templates`].
    #[serde(default)]
    derived_templates: std::collections::HashMap<String, String>,
    /// AGN-2: dimension name → allowed enum values. `#[serde(default)]` keeps
    /// older central payloads (no field) deserialising into an empty map → no
    /// enum vocab. See
    /// [`crate::state::EnforcementBundle::dimension_enum_vocab`].
    #[serde(default)]
    dimension_enum_vocab: std::collections::HashMap<String, Vec<String>>,
    /// VG-02: lowercased request-header name → dimension name for
    /// `Source::RequestHeader` dims. `#[serde(default)]` keeps older central
    /// payloads (no field) deserialising into an empty map → no header
    /// ingestion. See
    /// [`crate::state::EnforcementBundle::header_dimension_sources`].
    #[serde(default)]
    header_dimension_sources: std::collections::HashMap<String, String>,
    /// GR-07: active HITL grants for restart/reconnect catch-up.
    /// `#[serde(default)]` keeps older central payloads (no field)
    /// deserialising into an empty vec. See
    /// [`crate::state::EnforcementBundle::hitl_grants`].
    #[serde(default)]
    hitl_grants: Vec<crate::state::BundleHitlGrant>,
    /// PASS2-MCP-01: MCP server names this agent is granted access to.
    /// `#[serde(default)]` keeps older central payloads (no field)
    /// deserialising into an empty vec → the PDP's MCP fence stays inactive
    /// (unconstrained) until the central upgrades. See
    /// [`crate::state::EnforcementBundle::mcp_server_access`].
    #[serde(default)]
    mcp_server_access: Vec<String>,
    /// MCP-REDESIGN Phase 2b: canonical granted server_ids. `#[serde(default)]`
    /// → empty for older centrals (fence falls back to name resolution).
    #[serde(default)]
    mcp_granted_server_ids: Vec<String>,
    /// MCP-REDESIGN Phase 2b: per-server allowed tools (server_id → tools).
    #[serde(default)]
    mcp_granted_tools: std::collections::HashMap<String, Vec<String>>,
    /// MCP-REDESIGN Phase 2a: per-tenant MCP fence toggle. GAP-1: defaults to
    /// `true` (fence ON, fail-CLOSED) when a central OMITS the field — the
    /// uncertain/older-central case — so an ungranted `mcp.tool.call` is denied
    /// rather than falling through to permit-all Cedar. A central that
    /// explicitly ships `false` is honoured verbatim (deliberate fence-off
    /// posture). Mirrors central's authoritative `effective_mcp_fence_enabled`
    /// (`.unwrap_or(true)`). See
    /// [`crate::state::EnforcementBundle::mcp_fence_enabled`].
    #[serde(default = "crate::state::default_mcp_fence_enabled")]
    mcp_fence_enabled: bool,
    /// MCP-REDESIGN Phase 2a: alias → canonical `server_id` map.
    /// `#[serde(default)]` → empty for older centrals. See
    /// [`crate::state::EnforcementBundle::mcp_aliases`].
    #[serde(default)]
    mcp_aliases: std::collections::HashMap<String, String>,
    /// US-7a (R5): scope-generic MCP sub-control grants. `#[serde(default)]` →
    /// empty for older centrals. See
    /// [`crate::state::EnforcementBundle::mcp_scope_access`].
    #[serde(default)]
    mcp_scope_access: Vec<crate::state::McpScopeAccessEntry>,
    /// US-7a (R5): MCP fence mode for the per-scope grants (`""`/`"off"`/`"strict"`).
    #[serde(default)]
    mcp_fence_mode: String,
    /// eP0c: audit-floor capture level for REQUEST prompts. `#[serde(default)]`
    /// → `"redacted"` (the always-on floor) for older centrals. See
    /// [`crate::state::EnforcementBundle::prompt_capture_mode`].
    #[serde(default = "default_prompt_capture_mode_wire")]
    prompt_capture_mode: String,
    /// eP0c: per-tenant behavior-analytics opt-in. `#[serde(default)]` →
    /// `false` for older centrals. See
    /// [`crate::state::EnforcementBundle::behavior_analytics`].
    #[serde(default)]
    behavior_analytics: bool,
    /// eP0e: per-tenant prompt-capture sampling fraction in `[0.0, 1.0]`.
    /// `#[serde(default)]` → `1.0` (capture all) for older centrals. See
    /// [`crate::state::EnforcementBundle::prompt_capture_sample_rate`].
    #[serde(default = "default_prompt_capture_sample_rate_wire")]
    prompt_capture_sample_rate: f64,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase A: per-agent governance posture.
    /// `#[serde(default)]` → `None` (inherit) for older centrals. See
    /// [`crate::state::EnforcementBundle::governance_posture`].
    #[serde(default)]
    governance_posture: Option<agentum_core::models::agent::GovernancePosture>,
    /// B3 Slice 2: per-scope governance posture overrides keyed by
    /// `scope_value`. `#[serde(default)]` keeps older central payloads (no
    /// field) deserialising into an empty map → every scope falls back to
    /// `governance_posture`. See
    /// [`crate::state::EnforcementBundle::effective_posture_by_scope`].
    #[serde(default)]
    effective_posture_by_scope: HashMap<String, agentum_core::models::agent::GovernancePosture>,
    /// B4: per-scope `user_tier` overrides keyed by `scope_value`.
    /// `#[serde(default)]` keeps older central payloads (no field)
    /// deserialising into an empty map → the R22 tier fill never fires. See
    /// [`crate::state::EnforcementBundle::tier_by_scope`].
    #[serde(default)]
    tier_by_scope: HashMap<String, String>,
    /// VG-09b P2: per-agent/per-scope DLP config. `#[serde(default)]` keeps
    /// older central payloads (no field) deserialising into `None` → the R22
    /// credential-class scan reproduces the P1 env behavior exactly. See
    /// [`crate::state::EnforcementBundle::dlp`].
    #[serde(default)]
    dlp: Option<crate::state::DlpBundleConfig>,
    /// VG-09b-P2-S3b: per-customer DLP configs keyed by scope_value. `#[serde(
    /// default)]` keeps older central payloads (no field) deserialising into an
    /// empty map → no per-customer overrides. See
    /// [`crate::state::EnforcementBundle::dlp_by_scope`].
    #[serde(default)]
    dlp_by_scope: std::collections::BTreeMap<String, crate::state::DlpBundleConfig>,
    /// SPEND: agent-level fallback spend budget. `#[serde(default)]` keeps
    /// older central payloads (no field) → `None` → no budget enforcement. See
    /// [`crate::state::EnforcementBundle::spend_budget`].
    #[serde(default)]
    spend_budget: Option<crate::state::SpendBudgetConfig>,
    /// SPEND: per-customer spend budgets keyed by scope_value. `#[serde(
    /// default)]` keeps older central payloads (no field) → empty map. See
    /// [`crate::state::EnforcementBundle::spend_budget_by_scope`].
    #[serde(default)]
    spend_budget_by_scope: std::collections::BTreeMap<String, crate::state::SpendBudgetConfig>,
    /// R23 §4.4: the policy-model version central built the bundle for
    /// (`0` = older than R23). See
    /// [`crate::state::EnforcementBundle::policy_model_version`].
    #[serde(default)]
    policy_model_version: u32,
    /// R23 §4.4: the agent's non-built-in tool descriptors. See
    /// [`crate::state::EnforcementBundle::tool_descriptors`].
    #[serde(default)]
    tool_descriptors: Vec<agentum_policy_model::descriptor::ToolDescriptor>,
    /// R23 §4.4: the agent's schema overlay (identity dimensions). See
    /// [`crate::state::EnforcementBundle::schema_overlay`].
    #[serde(default)]
    schema_overlay: agentum_authz_core::SchemaOverlay,
    /// R23 §6.4: `off` | `warn` | `enforce`; absent = `warn`. See
    /// [`crate::state::EnforcementBundle::policy_validation`].
    #[serde(default)]
    policy_validation: Option<String>,
}

/// `serde(default)` for [`PolicyPayload::prompt_capture_mode`]: the always-on
/// masked-request floor when a central payload omits the field.
fn default_prompt_capture_mode_wire() -> String {
    "redacted".to_string()
}

/// `serde(default)` for [`PolicyPayload::prompt_capture_sample_rate`]:
/// capture-all (`1.0`) when a central payload omits the field (eP0e).
fn default_prompt_capture_sample_rate_wire() -> f64 {
    1.0
}

// ─── Syncer ───────────────────────────────────────────────────────────────────

/// Fetches Cedar policies from the Agentum gateway and drives `LocalEngine`.
pub struct PolicySyncer {
    client: reqwest::Client,
    gateway_url: String,
    agent_id: String,
    email: String,
    role: String,
    tenant_id: String,
    secret_bytes: Vec<u8>,
    /// PDPC-B3: optional service-principal HMAC secret
    /// (`AGENTUM_SERVICE_SECRET_HEX`). When `Some`, [`PolicySyncer::fetch_policy`]
    /// signs with `build_service_header` (reserved `service` role) and targets
    /// central's dedicated service-pull route
    /// (`/api/v1/service/policies/{agent_id}/bundle`). When `None`, it falls back
    /// to the legacy operator credential on `/api/v1/policies/{agent_id}?bundle=true`
    /// so a mixed fleet keeps working under central's dual-accept window.
    service_secret_bytes: Option<Vec<u8>>,
    /// One-shot guard so the "talking to an older gateway, recomputing
    /// `policy_hash` locally" warning prints once per agent rather than on
    /// every poll. Reset on process restart.
    legacy_hash_warned: std::sync::atomic::AtomicBool,
    /// Coalescing wake signal. The SSE subscriber (and any future
    /// invalidation source) calls [`PolicySyncer::sync_now`] which forwards
    /// to `notify_one()`. The `run()` loop awaits this alongside the
    /// periodic tick via `tokio::select!`. `Notify::notify_one` is
    /// idempotent across rapid bursts: N concurrent signals collapse into
    /// at most one pending wake, so a flapping SSE source cannot generate a
    /// fetch storm.
    sync_signal: Arc<tokio::sync::Notify>,
    /// VG-01b: shared last-successful-CONTACT clock (unix seconds; `0` = never
    /// contacted this session). [`PolicySyncer::run`] stores
    /// `Utc::now().timestamp()` here on EVERY `Ok(_)` fetch outcome (`Changed`,
    /// `Unchanged`, `Absent` — all mean central was reachable) and never on
    /// `Err(_)`. The staleness gate reads it at the request boundary. Defaults to
    /// a private `0` clock; `main.rs` overrides it via [`PolicySyncer::with_clock`]
    /// with the same `Arc` it shares into `AppState` / `ProxyState`.
    sync_clock: SyncClock,
}

impl PolicySyncer {
    /// Create a new `PolicySyncer`.
    ///
    /// `secret_bytes` must be exactly 32 bytes (decoded from the 64-hex config
    /// value) — validated by [`crate::config::Config::secret_bytes`] at startup.
    pub fn new(
        gateway_url: String,
        agent_id: String,
        email: String,
        role: String,
        tenant_id: String,
        secret_bytes: Vec<u8>,
    ) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build HTTP client: {e}"))?;

        Ok(Self {
            client,
            gateway_url,
            agent_id,
            email,
            role,
            tenant_id,
            secret_bytes,
            service_secret_bytes: None,
            legacy_hash_warned: std::sync::atomic::AtomicBool::new(false),
            sync_signal: Arc::new(tokio::sync::Notify::new()),
            // Default private clock; `main.rs` shares the real one via
            // `with_clock` so the gate readers observe the writer's stores.
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
        })
    }

    /// PDPC-B3: wire the optional service-principal HMAC secret into the syncer.
    ///
    /// Builder rather than a constructor argument so the six existing
    /// `PolicySyncer::new` callsites (main + tests) keep compiling unchanged.
    /// When `Some`, [`PolicySyncer::fetch_policy`] uses the service credential +
    /// service-pull route; when `None` it stays on the legacy operator path.
    #[must_use]
    pub fn with_service_secret(mut self, service_secret_bytes: Option<Vec<u8>>) -> Self {
        self.service_secret_bytes = service_secret_bytes;
        self
    }

    /// VG-01b: wire the SHARED last-successful-CONTACT clock into the syncer.
    ///
    /// Builder rather than a constructor argument so the existing
    /// `PolicySyncer::new` and `run()` call sites (main + tests) keep compiling
    /// unchanged. `main.rs` constructs the clock once and passes the SAME `Arc`
    /// here (writer) and into `AppState` / `ProxyState` (readers), so a store in
    /// [`PolicySyncer::run`] is observed by the request-boundary staleness gate.
    #[must_use]
    pub fn with_clock(mut self, clock: SyncClock) -> Self {
        self.sync_clock = clock;
        self
    }

    /// Accessors used by the SSE subscriber to construct an authenticated
    /// `GET /api/v1/policy/stream` request without breaking the existing
    /// encapsulation of the HMAC inputs. These mirror the fields the polling
    /// path reads from `&self` inside [`PolicySyncer::fetch_policy`].
    #[doc(hidden)]
    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    #[doc(hidden)]
    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }

    #[doc(hidden)]
    pub fn operator_email(&self) -> &str {
        &self.email
    }

    #[doc(hidden)]
    pub fn operator_role(&self) -> &str {
        &self.role
    }

    #[doc(hidden)]
    pub fn operator_tenant(&self) -> &str {
        &self.tenant_id
    }

    #[doc(hidden)]
    pub fn operator_secret_bytes(&self) -> &[u8] {
        &self.secret_bytes
    }

    /// Wake the [`PolicySyncer::run`] loop and force an immediate refetch.
    ///
    /// Fire-and-forget: `notify_one()` is idempotent across rapid bursts, so
    /// callers (e.g. the SSE subscriber on every `policy` / `lagged` event)
    /// never need to debounce. An in-flight fetch blocks the loop until it
    /// finishes, after which exactly one follow-up fetch runs regardless of
    /// how many notifies arrived during the in-flight window.
    pub fn sync_now(&self) {
        self.sync_signal.notify_one();
    }

    /// Fetch the Cedar policy text + enforcement bundle for the configured
    /// agent from the gateway.
    ///
    /// The `X-Agentum-Operator` header is computed fresh on each call so the
    /// HMAC time-window rotates automatically. This uses the
    /// `?bundle=true` shape so the gateway round-trips `policy_hash` and the
    /// enforcement-metadata fields (capabilities, declared_tools,
    /// mcp_servers, tool_to_server) directly. An older gateway that
    /// ignores the query param and returns the legacy `{ agent_id, policy }`
    /// shape still deserialises cleanly: every extended field is
    /// `#[serde(default)]`. In that case we recompute `policy_hash`
    /// locally (warn-logged once per agent) and leave the enrichment
    /// fields at their `Default` values.
    ///
    /// Returns `Err` only on network or HTTP-level failures.
    pub async fn fetch_policy(&self) -> anyhow::Result<FetchOutcome> {
        // PDPC-B3: choose the service credential + service-pull route when the
        // service secret is configured, otherwise the legacy operator path.
        // Both round-trip the identical bundle JSON; the service route
        // (`/api/v1/service/policies/{id}/bundle`) was added in PDPC-B2 as the
        // service-authed counterpart to `get_agent_policy`'s `?bundle=true`
        // branch. Sending the `service`-role header on the operator route would
        // 401 (operator verify rejects the reserved role), so the URL and the
        // header switch together.
        let base = self.gateway_url.trim_end_matches('/');
        // The URL is stable; the `X-Agentum-Operator` header is rebuilt on every
        // attempt so its HMAC time-window is always current.
        let url = match &self.service_secret_bytes {
            Some(_) => format!("{}/api/v1/service/policies/{}/bundle", base, self.agent_id),
            None => format!("{}/api/v1/policies/{}?bundle=true", base, self.agent_id),
        };
        let build_header = || match &self.service_secret_bytes {
            Some(svc) => build_service_header(svc, &self.tenant_id),
            None => {
                build_operator_header(&self.email, &self.role, &self.tenant_id, &self.secret_bytes)
            }
        };

        // Retry-once-with-a-fresh-credential on an auth reject. The service
        // credential's window rotates per-call, but a request signed at the tail
        // of one window can land in the next on central (window-boundary race),
        // and a central that has just been recreated can briefly reject a
        // still-valid credential before it finishes warming. Both surface as a
        // 401/403; a second attempt with a freshly-built header clears them
        // without waiting for the 60s outer backoff. Transport failures and
        // other statuses are NOT retried here (the outer loop handles them).
        // (Hardening from the B2B2B-TIER live finding, 2026-07-06.)
        const MAX_ATTEMPTS: u32 = 2;
        let mut response_opt = None;
        for attempt in 1..=MAX_ATTEMPTS {
            let header_value = build_header();
            tracing::debug!(url = %url, attempt, "fetching policy from gateway");

            let response = self
                .client
                .get(&url)
                .header("X-Agentum-Operator", header_value)
                .send()
                .await
                .map_err(|e| {
                    // Transport failure (DNS / TCP / TLS / read).
                    metrics::counter!(
                        "agentum_pdp_sync_failures_total",
                        "kind" => "http",
                    )
                    .increment(1);
                    anyhow::anyhow!("gateway request failed: {e}")
                })?;

            let status = response.status();
            if status.is_success() {
                response_opt = Some(response);
                break;
            }

            // Auth reject at a window boundary or during a central warm-up:
            // rebuild the header (fresh window) and retry once before failing.
            let is_auth_reject = status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN;
            if is_auth_reject && attempt < MAX_ATTEMPTS {
                tracing::warn!(
                    url = %url, %status, attempt,
                    "policy fetch auth-rejected; retrying once with a fresh service-credential window"
                );
                continue;
            }

            // Non-2xx is still an HTTP-layer failure (auth reject, 5xx, etc).
            metrics::counter!(
                "agentum_pdp_sync_failures_total",
                "kind" => "http",
            )
            .increment(1);
            let body = response
                .text()
                .await
                .unwrap_or_else(|_| "<unreadable body>".into());
            anyhow::bail!("gateway returned {status}: {body}");
        }

        // Unreachable in practice: the loop either breaks with a success
        // response or bails on the final attempt. Guard without a panic.
        let Some(response) = response_opt else {
            anyhow::bail!("policy fetch exhausted {MAX_ATTEMPTS} attempts without a response");
        };

        let payload: BundleResponse = response.json().await.map_err(|e| {
            // Body deserialization failure (malformed JSON, shape drift).
            metrics::counter!(
                "agentum_pdp_sync_failures_total",
                "kind" => "parse",
            )
            .increment(1);
            anyhow::anyhow!("failed to parse gateway response: {e}")
        })?;

        // ENGINE-LIVE-ASSESSMENT 2026-06-21 (observe-first onboarding fix):
        // when the agent has no Cedar policy yet, the engine must still stay
        // deny-all — but we keep building + loading the bundle below so its
        // telemetry / capability / MCP metadata (`behavior_analytics`,
        // `prompt_capture_mode`, `declared_tools`,
        // `mcp_servers`, `capabilities`, …) takes effect. An empty policy text
        // parses to an empty `PolicySet` (deny-all), so the *decision* posture
        // is byte-for-byte unchanged. Previously this early-returned `Absent`,
        // which skipped the bundle build entirely and silently dropped ALL
        // bundle-derived governance + observability until a Cedar policy
        // existed — breaking the common observe-first flow (behavior-analytics
        // dataset never captured, MCP fence + capability gating never applied)
        // even though central had them enabled.
        let policy_text = match payload.policy {
            Some(text) if !text.is_empty() => text,
            _ => {
                tracing::info!(
                    agent_id = %self.agent_id,
                    "no Cedar policy on gateway — engine stays deny-all; loading \
                     bundle metadata (behavior_analytics / prompt-capture / MCP / \
                     capabilities) only"
                );
                String::new()
            }
        };

        // Resolve `policy_hash`: prefer the gateway-supplied value,
        // recompute locally on an older gateway. The warn-log fires once
        // per agent so a partial-upgrade window is observable without
        // log spam.
        let policy_hash = match payload.policy_hash {
            Some(h) if !h.is_empty() => h,
            _ => {
                // Only the genuine pre-L03 case (a NON-empty policy whose hash
                // the gateway omitted) warrants the "stale gateway" warning. A
                // no-policy agent legitimately has no hash — recompute
                // sha256("") silently rather than mislabel it a pre-L03 server.
                if !policy_text.is_empty()
                    && !self
                        .legacy_hash_warned
                        .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    tracing::warn!(
                        agent_id = %self.agent_id,
                        "gateway response missing policy_hash — pre-L03 server, \
                         recomputing locally; capabilities/declared_tools/mcp_servers \
                         will stay at default until the gateway upgrades"
                    );
                }
                sha256_hex(&policy_text)
            }
        };

        // No syncer-side dedup: a `policy_hash` match would correctly skip a
        // re-parse but would *also* drop bundle-only changes (capability
        // flips, mcp_server churn) on the floor — the bundle hash is not
        // covered by `policy_hash`. `LocalEngine::load` performs the right
        // dedup via `combined_hash = "{policy_hash}:{bundle_hash}"`
        // (see `engine.rs:232-252`); when nothing changed it short-circuits
        // before the Cedar parse for the cost of two SHA-256 hashes plus an
        // ArcSwap load — negligible against the 30s poll interval. Always
        // returning `Changed` here keeps the enforcement plane authoritative
        // about what reaches the engine.
        let bundle = EnforcementBundle {
            agent_id: self.agent_id.clone(),
            workspace_id: payload.workspace_id,
            project_id: payload.project_id,
            policy: policy_text.clone(),
            policy_hash,
            capabilities: payload.capabilities,
            declared_tools: payload.declared_tools,
            declared_tools_by_scope: payload.declared_tools_by_scope,
            tool_fence_mode: payload.tool_fence_mode,
            capability_fence_mode: payload.capability_fence_mode,
            mcp_servers: payload.mcp_servers,
            tool_to_server: payload.tool_to_server,
            updated_at: payload.updated_at,
            // Propagate the central-emitted lifecycle status into the
            // engine bundle. Centrals that omit the field have serde fill in
            // `"active"` via `default_active` so older deployments keep
            // serving allowing decisions during rollout.
            agent_status: payload.agent_status,
            // S3-15b: forward the per-scope wire fields so the engine's
            // `build_entities_from_bundle` can project the right effective
            // set at evaluation time. Older centrals (no field) deserialise
            // into `None` / empty map → engine falls back to static
            // capabilities per HYG-05.
            scoping_dimension: payload.scoping_dimension,
            effective_capabilities_by_scope: payload.effective_capabilities_by_scope,
            // R38: forward the enabled add-on IDs so the engine/SDK can gate
            // off-PDP enforcement features (e.g. HITL escalation, the S5 PII
            // pipeline). Older centrals (no field) deserialise into an empty
            // vec → consumers fail-OPEN per the field contract.
            enabled_addons: payload.enabled_addons,
            // R39: forward the identity-model primary key so the engine's
            // `build_entities_from_bundle` can expose `principal.customer_id`.
            // Older centrals (no field) deserialise into `None`.
            identity_model_primary_key: payload.identity_model_primary_key,
            // US-2 (R4a/R1a): forward the identity-schema dimension roles.
            // Behavior-neutral — carried on the bundle, not yet consumed at
            // ingest/resolve (US-3). Older centrals (no field) deserialise into
            // `None`.
            identity_key_dimension: payload.identity_key_dimension,
            display_dimension: payload.display_dimension,
            session_dimension: payload.session_dimension,
            // SCHEMA-DIM-PII-R22: forward the per-dimension PII modes so the
            // R22 emit path masks declared dimensions before shipping audit.
            // Older centrals (no field) deserialise into an empty map → no
            // masking (no-schema agents unaffected).
            dimension_pii: payload.dimension_pii,
            // AGN-2: forward the R22 identity-resolver carrier maps so the
            // resolver (AGN-2d) can read them. Older centrals (no field)
            // deserialise into empty maps → no resolution (no behavior change).
            dimension_defaults: payload.dimension_defaults,
            derived_templates: payload.derived_templates,
            dimension_enum_vocab: payload.dimension_enum_vocab,
            // VG-02: forward the request_header → dimension map so the R22
            // resolver ingests schema-declared per-header identity (e.g.
            // `x-agentum-customer-id` → `customer_id`) into `identity.dimensions`
            // before derived resolution. Older centrals (no field) deserialise
            // into an empty map → no ingestion (no behavior change).
            header_dimension_sources: payload.header_dimension_sources,
            // GR-07: forward active HITL grants so `LocalEngine::load`
            // reconciles them into the grant cache on restart/reconnect.
            // Older centrals (no field) deserialise into an empty vec.
            hitl_grants: payload.hitl_grants,
            // PASS2-MCP-01: forward the MCP server-access allowlist so the
            // engine's pre-Cedar fence can deny tool calls to ungranted MCP
            // servers. Older centrals (no field) deserialise into an empty
            // vec → fence inactive (unconstrained).
            mcp_server_access: payload.mcp_server_access,
            // Phase 2b: forward the canonical granted server_ids + per-server tools.
            mcp_granted_server_ids: payload.mcp_granted_server_ids,
            mcp_granted_tools: payload.mcp_granted_tools,
            // MCP-REDESIGN Phase 2a: forward the per-tenant fence toggle + the
            // alias→server_id map so the R22 Gate-2 closure can resolve and
            // fail-closed without a DB round-trip. Older centrals → false/empty.
            mcp_fence_enabled: payload.mcp_fence_enabled,
            mcp_aliases: payload.mcp_aliases,
            // eP0c: forward the operator capture-control toggles so R22 reads
            // the per-tenant prompt-capture mode (replacing its hardcoded
            // Redacted) without a DB round-trip. Older centrals → redacted
            // floor / analytics-off.
            prompt_capture_mode: payload.prompt_capture_mode,
            behavior_analytics: payload.behavior_analytics,
            // eP0e: forward the per-tenant prompt-capture sampling fraction so
            // R22 can shed capture cost without a DB round-trip. Older centrals
            // → 1.0 (capture all).
            prompt_capture_sample_rate: payload.prompt_capture_sample_rate,
            // GOVERNED-CAPABILITY-LIFECYCLE Phase A: forward the per-agent
            // posture so the engine's declared-tools fence branches on it.
            // Older centrals (no field) → None (inherit) → exact legacy fence.
            governance_posture: payload.governance_posture,
            // B3 Slice 2: forward the per-customer posture overrides so the
            // engine's `resolve_effective_posture` can pick the per-scope
            // posture at decision time. Older centrals (no field) → empty map
            // → every scope falls back to `governance_posture`.
            effective_posture_by_scope: payload.effective_posture_by_scope,
            // B4: forward the operator-declared per-customer tier map so the
            // R22 resolver (`proxy.rs::resolve_and_mask`) can fill `user_tier`
            // from the scope value at decision time. Older centrals (no field)
            // → empty map → the tier fill never fires.
            tier_by_scope: payload.tier_by_scope,
            // VG-09b P2: forward the per-scope DLP config so the R22 scan (S3)
            // can be governed centrally. Older centrals (no field) → `None` →
            // the R22 scan reproduces the P1 env behavior exactly.
            dlp: payload.dlp,
            // VG-09b-P2-S3b: forward the per-customer DLP overrides so the R22
            // scan composes them tighten-only with the agent baseline + floor.
            dlp_by_scope: payload.dlp_by_scope,
            // US-7a (R5): forward the scope-generic MCP sub-control grants +
            // fence mode. INERT at this slice — the engine/R22 fence does not
            // consume them yet (US-7b enforces). Older centrals (no field) →
            // empty vec + `Off` → exact backward-compat.
            mcp_scope_access: payload.mcp_scope_access,
            mcp_fence_mode: payload.mcp_fence_mode,
            // SPEND: forward the per-customer spend budgets so the R22
            // pre-flight can deny once a scope exceeds its cap. Older centrals
            // (no field) → `None` / empty map → no budget enforcement.
            spend_budget: payload.spend_budget,
            spend_budget_by_scope: payload.spend_budget_by_scope,
            // R23 §4.4: the descriptors, the overlay and the validation mode.
            // Older centrals (no field) → version 0, built-ins only, no
            // overlay, `warn`.
            policy_model_version: payload.policy_model_version,
            tool_descriptors: payload.tool_descriptors,
            schema_overlay: payload.schema_overlay,
            policy_validation: payload.policy_validation,
        };

        Ok(FetchOutcome::Changed {
            policy_text,
            bundle,
        })
    }

    /// Run the sync loop forever.
    ///
    /// On startup: fetch immediately, then sleep `interval_secs` between
    /// successive fetches.  Errors are logged but never terminate the loop —
    /// the PDP keeps serving the last successfully loaded policy.
    ///
    /// When `cache_path` is `Some`, the policy is written to disk atomically
    /// after every successful `FetchOutcome::Changed` load so that it survives
    /// restarts without requiring a gateway sync.
    pub async fn run(
        self: Arc<Self>,
        engine: Arc<LocalEngine>,
        interval_secs: u64,
        cache_path: Option<PathBuf>,
    ) {
        let interval = std::time::Duration::from_secs(interval_secs);
        let agent_id = self.agent_id.as_str();
        let cache_key = cache_path
            .as_ref()
            .map(|_| derive_cache_key(&self.secret_bytes));

        // `tokio::time::interval` fires immediately on the first `.tick()`,
        // which preserves the loop's "fetch on entry" behavior — the
        // caller in `main.rs` already sleeps `interval_secs` before spawning
        // `run()` to avoid a redundant t=0 fetch (the eager initial sync runs
        // before the spawn). `MissedTickBehavior::Delay` prevents a
        // long-blocked iteration from immediately firing a backlog of ticks.
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            // Wake on either the periodic backstop tick OR an explicit
            // `sync_now()` signal. `Notify::notify_one()` is idempotent across
            // bursts, so 100 concurrent notifies collapse into at most one
            // pending wake → exactly one follow-up fetch after the in-flight
            // call finishes (see `sync_signal` field comment for the
            // coalescing invariant).
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.sync_signal.notified() => {
                    tracing::debug!(agent_id, "sync_now() signalled — fetching policy");
                }
            }

            let outcome = self.fetch_policy().await;
            // VG-01b: any `Ok(_)` means central was reachable this poll
            // (`Changed`, `Unchanged`, AND `Absent`) — advance the shared
            // last-contact clock so the staleness gate stays fresh under a
            // STABLE policy. `Err(_)` (transport / HTTP failure) deliberately
            // does NOT advance it: that is the "lost contact" case that must
            // age and eventually fail closed.
            if outcome.is_ok() {
                self.sync_clock.store(
                    chrono::Utc::now().timestamp(),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            match outcome {
                Ok(FetchOutcome::Changed {
                    policy_text,
                    bundle,
                }) => {
                    // Count the *attempt* with outcome="changed" up
                    // front, then mark `last_success_seconds` regardless of
                    // whether the engine accepted the bundle. `engine.load`
                    // can still reject on validation (`validate_advice_annotations`),
                    // in which case we additionally bump `sync_failures_total{kind=validate}`.
                    metrics::counter!(
                        "agentum_pdp_sync_attempts_total",
                        "outcome" => "changed",
                    )
                    .increment(1);
                    record_sync_last_success();
                    // Snapshot the bundle for the disk cache before `engine.load`
                    // consumes it — only when a cache path is configured, so the
                    // clone is skipped on the no-cache fast path.
                    let cache_snapshot = match (&cache_path, &cache_key) {
                        (Some(path), Some(key)) => Some((path.clone(), *key, bundle.clone())),
                        _ => None,
                    };
                    match engine.load(&policy_text, bundle) {
                        Ok(true) => {
                            tracing::info!("policy synced and updated");
                            if let Some((path, key, bundle)) = &cache_snapshot {
                                persist_bundle_to_disk(path, bundle, key);
                            }
                        }
                        Ok(false) => {
                            tracing::debug!("policy hash unchanged after fetch — no swap")
                        }
                        Err(e) => {
                            // `engine.load` only fails on Cedar parse
                            // or `@advice` validation. Both are "the bundle
                            // we received does not pass local validation" —
                            // bucket as `validate` per the spec.
                            metrics::counter!(
                                "agentum_pdp_sync_failures_total",
                                "kind" => "validate",
                            )
                            .increment(1);
                            tracing::error!(error = %e, "failed to load fetched policy");
                        }
                    }
                }
                Ok(FetchOutcome::Unchanged) => {
                    metrics::counter!(
                        "agentum_pdp_sync_attempts_total",
                        "outcome" => "unchanged",
                    )
                    .increment(1);
                    record_sync_last_success();
                    tracing::debug!(
                        agent_id,
                        "policy text identical to last fetch — skipping load"
                    );
                }
                Ok(FetchOutcome::Absent) => {
                    metrics::counter!(
                        "agentum_pdp_sync_attempts_total",
                        "outcome" => "absent",
                    )
                    .increment(1);
                    // No success timestamp update on Absent: the reachability
                    // is fine, but there's no bundle on the gateway. SREs
                    // alerting on `last_success_seconds` age want "we got a
                    // bundle"; `absent` means we did not.
                    tracing::info!(
                        agent_id,
                        "no policy file on gateway — engine stays deny-all"
                    );
                }
                Err(e) => {
                    metrics::counter!(
                        "agentum_pdp_sync_attempts_total",
                        "outcome" => "error",
                    )
                    .increment(1);
                    // `sync_failures_total{kind=…}` was already incremented at
                    // the failure site inside `fetch_policy`.
                    tracing::warn!(error = %e, "policy sync failed — retrying in {interval_secs}s");
                }
            }
        }
    }
}

/// Publish the current Unix timestamp as the
/// `agentum_pdp_sync_last_success_seconds` gauge. Pulled out so every
/// caller agrees on the gauge name and clock source (`SystemTime::now`,
/// which can go backwards on NTP slew — a stalled gauge is a clearer
/// signal than a negative delta).
fn record_sync_last_success() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    metrics::gauge!("agentum_pdp_sync_last_success_seconds").set(now);
}

// ─── Hash helper ──────────────────────────────────────────────────────────────

/// Compute SHA-256 hex of `text`. Mirrors the helper in `engine.rs` so the
/// bundle-builder can stamp `policy_hash` without crossing the privacy
/// boundary into the engine.
fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

// ─── Disk persistence helpers ─────────────────────────────────────────────────

/// Derive a 32-byte AES-256 key from the operator secret.
///
/// SHA-256 is applied over `secret_bytes || "agentum-bundle-cache-v2"` so the
/// cache key is domain-separated from the HMAC signing key even though both
/// originate from the same operator secret.
///
/// The `v2` domain separator (was `v1` when the cache stored policy text only)
/// distinguishes the full-bundle JSON cache format introduced in OPEN-09. An
/// old PDP reading a new cache (or vice versa) sees an AES-GCM decryption
/// failure and falls through to a live gateway sync — safe degradation with no
/// migration code needed.
pub fn derive_cache_key(secret_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(secret_bytes);
    h.update(b"agentum-bundle-cache-v2");
    h.finalize().into()
}

/// Encrypt `plaintext` with AES-256-GCM.
///
/// Returns `nonce (12 bytes) || ciphertext+tag` — the nonce is randomly
/// generated per call so every write produces distinct ciphertext even for
/// identical policy text.
fn encrypt_policy(cache_key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::rand_core::RngCore;
    use aes_gcm::aead::OsRng;

    let cipher = Aes256Gcm::new(cache_key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("AES-GCM encryption cannot fail on a valid key/nonce");
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypt `data` (`nonce || ciphertext+tag`) using `cache_key`.
///
/// Returns the raw plaintext bytes, or `None` if the data is too short or the
/// MAC fails (tampering or key mismatch). UTF-8 / JSON validation is the
/// caller's responsibility.
fn decrypt_bytes(cache_key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new(cache_key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher.decrypt(nonce, ciphertext).ok()
}

/// Atomically write an AES-256-GCM encrypted copy of the full
/// [`EnforcementBundle`] (serialised to JSON) to `path`.
///
/// Uses a write-then-rename strategy so readers never observe a partial write.
/// The on-disk format is opaque binary: `nonce (12 bytes) || ciphertext+tag`,
/// where the plaintext is the bundle's JSON encoding (OPEN-09 v2 format).
///
/// Serialisation failure logs and returns without writing — the next live sync
/// will re-write the cache, so a transient encode error is safe degradation.
pub fn persist_bundle_to_disk(
    path: &std::path::Path,
    bundle: &EnforcementBundle,
    cache_key: &[u8; 32],
) {
    let json = match serde_json::to_vec(bundle) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "failed to serialise bundle for disk cache");
            return;
        }
    };
    let encrypted = encrypt_policy(cache_key, &json);
    let tmp = path.with_extension("cedar.tmp");
    match std::fs::write(&tmp, &encrypted) {
        Ok(()) => {
            if let Err(e) = std::fs::rename(&tmp, path) {
                tracing::warn!(error = %e, path = %path.display(), "failed to rename bundle cache");
                let _ = std::fs::remove_file(&tmp);
            } else {
                tracing::debug!(path = %path.display(), "encrypted bundle written to disk cache");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "failed to write bundle cache");
        }
    }
}

/// Read, decrypt, and deserialise the cached [`EnforcementBundle`] from `path`.
///
/// Returns `None` when the file does not exist or is empty (expected on a
/// fresh installation), when decryption or MAC verification fails (tampering,
/// key mismatch, or a legacy `v1` policy-only cache after the domain-separator
/// change), when the plaintext does not parse as bundle JSON, or on any I/O
/// error. Failures are logged as warnings so startup is never blocked; on
/// `None` the PDP falls through to a fresh gateway sync.
pub fn load_bundle_from_disk(
    path: &std::path::Path,
    cache_key: &[u8; 32],
) -> Option<EnforcementBundle> {
    let data = match std::fs::read(path) {
        Ok(d) if !d.is_empty() => d,
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "failed to read bundle cache");
            return None;
        }
    };
    let plaintext = match decrypt_bytes(cache_key, &data) {
        Some(p) => p,
        None => {
            tracing::warn!(
                path = %path.display(),
                "bundle cache decryption failed — ignoring (tampering, key mismatch, or legacy v1 cache)"
            );
            return None;
        }
    };
    match serde_json::from_slice::<EnforcementBundle>(&plaintext) {
        Ok(b) => Some(b),
        Err(e) => {
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "bundle cache parse failed (old v1 policy-only format?) — ignoring"
            );
            None
        }
    }
}

// ─── HMAC header builder ──────────────────────────────────────────────────────

// AUTH-A: the signer is consolidated into the neutral `agentum-core` crate so
// the PDP puller and the cloud gateway HITL client share one byte-identical
// implementation against the single `verify_operator_header` verifier. This
// re-export keeps the PDP's own callers (`hitl_client.rs`, `sse_subscriber.rs`,
// and `PolicySyncer` below) importing `crate::sync::build_operator_header`
// unchanged.
pub use agentum_core::operator_hmac::build_operator_header;

// PDPC-B3: the service-principal signer for the bundle puller's service-pull
// path. Re-exported alongside `build_operator_header` so `fetch_policy` and the
// inline tests reference a single import surface.
pub use agentum_core::operator_hmac::build_service_header;

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::BundleHitlGrant;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_secret() -> Vec<u8> {
        vec![0xABu8; 32]
    }

    fn test_header() -> String {
        build_operator_header("user@example.com", "admin", "tenant-uuid", &test_secret())
    }

    /// Inline HMAC-SHA256 verification matching the agentum-api middleware logic.
    fn verify_header(header: &str, secret: &[u8]) -> bool {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;
        let dot = header.rfind('.').unwrap();
        let payload = &header[..dot];
        let provided = &header[dot + 1..];
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).unwrap();
        mac.update(payload.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        expected == provided
    }

    // ─── Disk-cache bundle round-trip (OPEN-09) ──────────────────────────────

    #[test]
    fn bundle_disk_cache_round_trips_full_bundle() {
        let key = derive_cache_key(&test_secret());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.cache");

        let mut capabilities = HashMap::new();
        capabilities.insert("cap.web_search".to_string(), serde_json::json!(true));
        let mut declared_tools = HashSet::new();
        declared_tools.insert("search".to_string());
        let mut effective = HashMap::new();
        effective.insert(
            "customer-42".to_string(),
            vec!["cap.web_search".to_string(), "cap.email".to_string()],
        );

        let bundle = EnforcementBundle {
            agent_id: "agent-1".to_string(),
            policy: "permit(principal, action, resource);".to_string(),
            policy_hash: "deadbeef".to_string(),
            capabilities,
            declared_tools,
            policy_validation: Some("enforce".to_string()),
            policy_model_version: 3,
            effective_capabilities_by_scope: effective,
            scoping_dimension: Some("customer_id".to_string()),
            enabled_addons: vec!["addon.policy.hitl".to_string()],
            identity_model_primary_key: Some("customer_id".to_string()),
            hitl_grants: vec![BundleHitlGrant {
                tool: "wire_transfer".to_string(),
                args_hash: "abc123".to_string(),
                granted_by: "ops@example.com".to_string(),
                request_id: Some("req-9".to_string()),
                expires_at: "2099-01-01T00:00:00Z".to_string(),
            }],
            ..EnforcementBundle::default()
        };

        persist_bundle_to_disk(&path, &bundle, &key);
        let restored = load_bundle_from_disk(&path, &key).expect("bundle should restore");

        assert_eq!(restored.agent_id, "agent-1");
        assert_eq!(restored.policy, "permit(principal, action, resource);");
        assert_eq!(restored.policy_hash, "deadbeef");
        assert_eq!(
            restored.capabilities.get("cap.web_search"),
            Some(&serde_json::json!(true))
        );
        assert!(restored.declared_tools.contains("search"));
        // R23: the validation mode and the model version survive the
        // persisted form.
        assert_eq!(restored.policy_validation.as_deref(), Some("enforce"));
        assert_eq!(restored.policy_model_version, 3);
        assert_eq!(restored.content_hash(), bundle.content_hash());
        assert_eq!(
            restored.effective_capabilities_by_scope.get("customer-42"),
            Some(&vec!["cap.web_search".to_string(), "cap.email".to_string()])
        );
        assert_eq!(restored.scoping_dimension.as_deref(), Some("customer_id"));
        assert_eq!(
            restored.enabled_addons,
            vec!["addon.policy.hitl".to_string()]
        );
        assert_eq!(
            restored.identity_model_primary_key.as_deref(),
            Some("customer_id")
        );
        assert_eq!(restored.hitl_grants.len(), 1);
        assert_eq!(restored.hitl_grants[0].tool, "wire_transfer");
        assert_eq!(restored.hitl_grants[0].args_hash, "abc123");
    }

    #[test]
    fn load_bundle_rejects_wrong_key() {
        let key = derive_cache_key(&test_secret());
        let other_key = derive_cache_key(&[0x55u8; 32]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.cache");

        let bundle = EnforcementBundle {
            agent_id: "agent-1".to_string(),
            ..EnforcementBundle::default()
        };
        persist_bundle_to_disk(&path, &bundle, &key);

        // Decryption under the wrong key fails the AES-GCM MAC → None, no panic.
        assert!(load_bundle_from_disk(&path, &other_key).is_none());
    }

    #[test]
    fn load_bundle_rejects_legacy_policy_only_blob() {
        // An old v1 cache held AES-GCM(policy_text) under the v1 key. After the
        // domain-separator bump the new key can't decrypt it, so we simulate the
        // closest in-format failure: a blob that decrypts under the current key
        // but whose plaintext is raw Cedar text, not bundle JSON.
        let key = derive_cache_key(&test_secret());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.cache");

        let legacy_plaintext = b"permit(principal, action, resource);";
        let encrypted = encrypt_policy(&key, legacy_plaintext);
        std::fs::write(&path, &encrypted).unwrap();

        // Decrypts fine but fails JSON parse → None (PDP falls through to sync).
        assert!(load_bundle_from_disk(&path, &key).is_none());
    }

    #[test]
    fn load_bundle_missing_file_is_none() {
        let key = derive_cache_key(&test_secret());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.cache");
        assert!(load_bundle_from_disk(&path, &key).is_none());
    }

    // ─── PDPC-B3: service-vs-legacy puller selection ──────────────────────

    /// Build a syncer with deterministic operator inputs and an optional
    /// service secret, pointed at the wiremock base URL.
    fn syncer_for(base_url: &str, service_secret: Option<Vec<u8>>) -> PolicySyncer {
        PolicySyncer::new(
            base_url.to_string(),
            "00000000-0000-0000-0000-000000000abc".to_string(),
            "ops@example.com".to_string(),
            "operator".to_string(),
            "tenant-uuid".to_string(),
            test_secret(),
        )
        .expect("syncer builds")
        .with_service_secret(service_secret)
    }

    const PERMIT_BODY: &str = r#"{"agent_id":"00000000-0000-0000-0000-000000000abc","policy":"permit(principal, action, resource);","policy_hash":"deadbeef"}"#;

    /// With AGENTUM_SERVICE_SECRET_HEX set, the puller hits the service-pull
    /// route AND signs with the reserved `service` role (PDPC-B3). The legacy
    /// operator route is never touched.
    #[tokio::test]
    async fn fetch_policy_uses_service_route_and_header_when_secret_set() {
        use wiremock::matchers::{header_exists, method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let svc_secret = vec![0x11u8; 32];

        Mock::given(method("GET"))
            .and(path(
                "/api/v1/service/policies/00000000-0000-0000-0000-000000000abc/bundle",
            ))
            .and(header_exists("X-Agentum-Operator"))
            .respond_with(move |req: &Request| {
                // The header must be a service-role HMAC keyed by the service
                // secret and bound to the configured tenant.
                let hdr = req
                    .headers
                    .get("X-Agentum-Operator")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                assert!(
                    hdr.starts_with("service|service|tenant-uuid|"),
                    "service header prefix drifted: {hdr}"
                );
                assert!(
                    verify_header(&hdr, &[0x11u8; 32]),
                    "service header must verify under the service secret"
                );
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(PERMIT_BODY)
            })
            .expect(1)
            .mount(&server)
            .await;

        let syncer = syncer_for(&server.uri(), Some(svc_secret));
        let outcome = syncer.fetch_policy().await.expect("fetch ok");
        assert!(matches!(outcome, FetchOutcome::Changed { .. }));
    }

    /// A 401 at an HMAC window boundary / during a central warm-up is retried
    /// once with a freshly-built service-credential header; the second attempt
    /// succeeds. (Hardening from the B2B2B-TIER live finding, 2026-07-06.)
    #[tokio::test]
    async fn fetch_policy_retries_once_on_auth_reject_then_succeeds() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let svc_secret = vec![0x11u8; 32];
        let calls = Arc::new(AtomicU32::new(0));
        let calls_r = calls.clone();

        Mock::given(method("GET"))
            .and(path(
                "/api/v1/service/policies/00000000-0000-0000-0000-000000000abc/bundle",
            ))
            .respond_with(move |_req: &Request| {
                // First attempt is auth-rejected; the retry succeeds.
                if calls_r.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(401).set_body_string("stale window")
                } else {
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/json")
                        .set_body_string(PERMIT_BODY)
                }
            })
            .expect(2)
            .mount(&server)
            .await;

        let syncer = syncer_for(&server.uri(), Some(svc_secret));
        let outcome = syncer.fetch_policy().await.expect("retry succeeds");
        assert!(matches!(outcome, FetchOutcome::Changed { .. }));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "should have retried exactly once"
        );
    }

    /// A PERSISTENT auth reject fails after the single retry — the retry is
    /// bounded (no infinite loop) and the final status is surfaced.
    #[tokio::test]
    async fn fetch_policy_gives_up_after_one_retry_on_persistent_auth_reject() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let svc_secret = vec![0x11u8; 32];
        let calls = Arc::new(AtomicU32::new(0));
        let calls_r = calls.clone();

        Mock::given(method("GET"))
            .and(path(
                "/api/v1/service/policies/00000000-0000-0000-0000-000000000abc/bundle",
            ))
            .respond_with(move |_req: &Request| {
                calls_r.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(403).set_body_string("forbidden")
            })
            .mount(&server)
            .await;

        let syncer = syncer_for(&server.uri(), Some(svc_secret));
        // `expect_err` would require `FetchOutcome: Debug`; take the error via
        // `.err()` (drops the Ok value) so we don't constrain the success type.
        let result = syncer.fetch_policy().await;
        assert!(result.is_err(), "persistent 403 must fail");
        let err = result.err().expect("is_err checked above");
        assert!(
            err.to_string().contains("403"),
            "err surfaces the status: {err}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "exactly two attempts (initial + one retry)"
        );
    }

    /// With no service secret, the puller stays on the legacy operator route
    /// and signs with `build_operator_header` (operator role) — so a mixed
    /// fleet keeps working under central's dual-accept window.
    #[tokio::test]
    async fn fetch_policy_uses_legacy_operator_route_when_secret_unset() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/api/v1/policies/00000000-0000-0000-0000-000000000abc",
            ))
            .and(query_param("bundle", "true"))
            .respond_with(move |req: &Request| {
                let hdr = req
                    .headers
                    .get("X-Agentum-Operator")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                // Legacy operator credential: real operator email + role, NOT
                // the reserved service principal.
                assert!(
                    hdr.starts_with("ops@example.com|operator|tenant-uuid|"),
                    "operator header prefix drifted: {hdr}"
                );
                assert!(
                    verify_header(&hdr, &test_secret()),
                    "operator header must verify under the operator secret"
                );
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(PERMIT_BODY)
            })
            .expect(1)
            .mount(&server)
            .await;

        let syncer = syncer_for(&server.uri(), None);
        let outcome = syncer.fetch_policy().await.expect("fetch ok");
        assert!(matches!(outcome, FetchOutcome::Changed { .. }));
    }

    #[test]
    fn header_has_four_pipe_sections_before_dot() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let left = &header[..dot];
        let parts: Vec<&str> = left.split('|').collect();
        assert_eq!(parts.len(), 4);
    }

    #[test]
    fn header_email_is_first_part() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let left = &header[..dot];
        let parts: Vec<&str> = left.split('|').collect();
        assert_eq!(parts[0], "user@example.com");
    }

    #[test]
    fn header_role_is_second_part() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let left = &header[..dot];
        let parts: Vec<&str> = left.split('|').collect();
        assert_eq!(parts[1], "admin");
    }

    #[test]
    fn header_tenant_is_third_part() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let left = &header[..dot];
        let parts: Vec<&str> = left.split('|').collect();
        assert_eq!(parts[2], "tenant-uuid");
    }

    #[test]
    fn header_window_is_current() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let left = &header[..dot];
        let parts: Vec<&str> = left.split('|').collect();
        let window_in_header: u64 = parts[3].parse().expect("window must be a u64");
        let current_window = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 300;
        assert_eq!(window_in_header, current_window);
    }

    #[test]
    fn header_hmac_is_64_hex_chars() {
        let header = test_header();
        let dot = header.rfind('.').unwrap();
        let hmac_part = &header[dot + 1..];
        assert_eq!(hmac_part.len(), 64);
        assert!(hmac_part.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn header_stable_within_window() {
        let secret = test_secret();
        let h1 = build_operator_header("a@b.com", "viewer", "t1", &secret);
        let h2 = build_operator_header("a@b.com", "viewer", "t1", &secret);
        assert_eq!(h1, h2);
    }

    #[test]
    fn header_changes_with_different_email() {
        let secret = test_secret();
        let h1 = build_operator_header("alice@example.com", "viewer", "t1", &secret);
        let h2 = build_operator_header("bob@example.com", "viewer", "t1", &secret);
        assert_ne!(h1, h2);
    }

    #[test]
    fn header_changes_with_different_secret() {
        let secret1 = vec![0x11u8; 32];
        let secret2 = vec![0x22u8; 32];
        let h1 = build_operator_header("a@b.com", "viewer", "t1", &secret1);
        let h2 = build_operator_header("a@b.com", "viewer", "t1", &secret2);
        assert_ne!(h1, h2);
    }

    #[test]
    fn header_hmac_verifies_correctly() {
        let secret = test_secret();
        let header = build_operator_header("user@example.com", "admin", "tenant-uuid", &secret);
        assert!(verify_header(&header, &secret));
    }

    // ─── BundleResponse deserialisation ──────────────────────────────────────

    /// Happy path — every field present, deserialises cleanly into the
    /// shape `fetch_policy` will project into `EnforcementBundle`.
    #[test]
    fn bundle_response_full_shape_deserializes() {
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
            "capabilities": { "web_search": true },
            "declared_tools": ["send_email"],
            "mcp_servers": {
                "github": { "name": "github", "url": "https://api.github.com" }
            },
            "tool_to_server": { "create_issue": "github" },
            "updated_at": "2026-05-09T00:00:00Z"
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert_eq!(
            r.policy.as_deref(),
            Some("permit(principal, action, resource);")
        );
        assert_eq!(r.policy_hash.as_deref(), Some("deadbeef"));
        assert_eq!(
            r.capabilities.get("web_search"),
            Some(&serde_json::json!(true))
        );
        assert!(r.declared_tools.contains("send_email"));
        assert_eq!(
            r.mcp_servers.get("github").unwrap().url,
            "https://api.github.com"
        );
        assert_eq!(
            r.tool_to_server.get("create_issue").map(String::as_str),
            Some("github")
        );
        assert_eq!(r.updated_at.as_deref(), Some("2026-05-09T00:00:00Z"));
    }

    // ─── R23: retired Gate-3 rules, new policy-model fields ──────────────────

    async fn fetch_body(body: serde_json::Value) -> anyhow::Result<FetchOutcome> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v1/service/policies/00000000-0000-0000-0000-000000000abc/bundle",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(body.to_string()),
            )
            .mount(&server)
            .await;
        let syncer = syncer_for(&server.uri(), Some(vec![0x11u8; 32]));
        syncer.fetch_policy().await
    }

    /// R23 §8: central still ships the Gate-3 rules (strings, its rule
    /// objects, per scope, odd shapes) until `migrate-gate3 --finalize`.
    /// This engine ignores them, and the bundle syncs and loads.
    #[tokio::test]
    async fn bundle_with_argument_blocklist_objects_or_strings_ignored() {
        // The rule objects in the shape central serialises them.
        let rules = [
            serde_json::json!({ "tool_name": "bash", "pattern": "drop table", "severity": "block_and_alert" }),
            serde_json::json!({ "tool_name": "*", "pattern": "password", "severity": "warn" }),
        ];
        let outcome = fetch_body(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
            "declared_tools": ["send_email"],
            "argument_blocklist": [rules[0].clone(), rules[1].clone(), "rm -rf", 7],
            "argument_blocklist_by_scope": { "acme": ["sudo"], "odd": 3 },
        }))
        .await
        .expect("Gate-3 rules in any shape must not fail the bundle sync");
        let FetchOutcome::Changed {
            bundle,
            policy_text,
        } = outcome
        else {
            panic!("expected a Changed outcome");
        };
        assert!(bundle.declared_tools.contains("send_email"));
        let engine = crate::engine::LocalEngine::new();
        assert!(engine.load(&policy_text, bundle).expect("loads"));
        // Nothing of the old rules is enforced any more: an argument that
        // matched a rule is allowed by the permit-all policy.
        let ctx = serde_json::json!({ "arguments": { "command": "rm -rf / ; drop table x" } });
        assert_eq!(
            engine
                .authorize_with_context(
                    "00000000-0000-0000-0000-000000000abc",
                    "tool:send_email",
                    "*",
                    &ctx
                )
                .decision,
            "allow"
        );
    }

    /// R23 §4.4: a central older than R23 sends none of the policy-model
    /// fields; the bundle syncs with their defaults and loads (validation
    /// `warn`, built-in descriptors, no overlay).
    #[tokio::test]
    async fn bundle_without_new_fields_loads() {
        let outcome = fetch_body(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action == Agentum::Action::\"tool:bash\", resource);",
            "policy_hash": "deadbeef",
        }))
        .await
        .expect("a pre-R23 bundle syncs");
        let FetchOutcome::Changed {
            bundle,
            policy_text,
        } = outcome
        else {
            panic!("expected a Changed outcome");
        };
        assert_eq!(bundle.policy_model_version, 0);
        assert!(bundle.tool_descriptors.is_empty());
        assert!(bundle.schema_overlay.dimensions.is_empty());
        assert!(bundle.policy_validation.is_none());
        let engine = crate::engine::LocalEngine::new();
        assert!(engine.load(&policy_text, bundle).expect("loads"));
        assert_eq!(
            engine
                .authorize("00000000-0000-0000-0000-000000000abc", "tool:bash", "*")
                .decision,
            "allow"
        );
    }

    /// R23 §4.4: the new fields arrive in the engine bundle as central sent
    /// them.
    #[tokio::test]
    async fn bundle_carries_descriptors_overlay_and_mode() {
        let outcome = fetch_body(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
            "policy_model_version": 3,
            "tool_descriptors": [{
                "id": "operator:run_cmd",
                "source": "operator",
                "match": { "names": ["run_cmd"] },
                "kind": "shell",
                "args": { "script": { "type": "string" } },
                "roles": [{ "arg": "/script", "role": "shell_command" }],
                "roles_confirmed": true
            }],
            "schema_overlay": { "dimensions": [{ "attribute": "account", "type": "String" }] },
            "policy_validation": "enforce",
        }))
        .await
        .expect("an R23 bundle syncs");
        let FetchOutcome::Changed { bundle, .. } = outcome else {
            panic!("expected a Changed outcome");
        };
        assert_eq!(bundle.policy_model_version, 3);
        assert_eq!(bundle.tool_descriptors.len(), 1);
        assert_eq!(bundle.tool_descriptors[0].id, "operator:run_cmd");
        assert_eq!(bundle.schema_overlay.dimensions.len(), 1);
        assert_eq!(bundle.schema_overlay.dimensions[0].attribute, "account");
        assert_eq!(bundle.policy_validation.as_deref(), Some("enforce"));
    }

    /// Legacy gateway shape — only `{ agent_id, policy }`. Every extended
    /// field must default cleanly so the syncer can fall back to local
    /// `policy_hash` recomputation without erroring.
    #[test]
    fn bundle_response_legacy_shape_deserializes_with_defaults() {
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);"
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert_eq!(
            r.policy.as_deref(),
            Some("permit(principal, action, resource);")
        );
        assert!(r.policy_hash.is_none());
        assert!(r.capabilities.is_empty());
        assert!(r.declared_tools.is_empty());
        assert!(r.mcp_servers.is_empty());
        assert!(r.tool_to_server.is_empty());
    }

    /// AGN-2 — a `BundleResponse` JSON missing the three additive resolver
    /// fields (`dimension_defaults`, `derived_templates`, `dimension_enum_vocab`)
    /// still deserialises (serde default → empty maps), proving byte-for-byte
    /// back-compat with older centrals that never emit them. A body carrying
    /// them populates the maps.
    #[test]
    fn bundle_response_agn2_resolver_fields_default_and_roundtrip() {
        // Omitted → empty maps (older central).
        let without: BundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
        }))
        .unwrap();
        assert!(without.dimension_defaults.is_empty());
        assert!(without.derived_templates.is_empty());
        assert!(without.dimension_enum_vocab.is_empty());

        // Present → populated.
        let with: BundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
            "dimension_defaults": { "region": "us" },
            "derived_templates": { "greeting": "Hello {name}" },
            "dimension_enum_vocab": { "tier": ["free", "pro"] },
        }))
        .unwrap();
        assert_eq!(
            with.dimension_defaults.get("region").map(String::as_str),
            Some("us")
        );
        assert_eq!(
            with.derived_templates.get("greeting").map(String::as_str),
            Some("Hello {name}")
        );
        assert_eq!(
            with.dimension_enum_vocab.get("tier"),
            Some(&vec!["free".to_string(), "pro".to_string()])
        );
    }

    /// GAP-1 — the syncer's `BundleResponse.mcp_fence_enabled` is fail-CLOSED on
    /// absence: a central that OMITS the field deserialises with the fence ON, so
    /// `fetch_policy` ships a bundle whose canonical MCP grant fence is active
    /// rather than a silent no-op. A central that explicitly ships `false` is
    /// preserved (deliberate fence-off posture).
    #[test]
    fn bundle_response_mcp_fence_defaults_closed_when_omitted() {
        // Omitted → ON (fail-CLOSED).
        let omitted: BundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
        }))
        .unwrap();
        assert!(
            omitted.mcp_fence_enabled,
            "omitted mcp_fence_enabled on the wire must default ON (fail-CLOSED)"
        );

        // Explicit false → honoured verbatim.
        let off: BundleResponse = serde_json::from_value(serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
            "mcp_fence_enabled": false,
        }))
        .unwrap();
        assert!(!off.mcp_fence_enabled);
    }

    /// `workspace_id` + `project_id` round-trip through `BundleResponse` so
    /// the syncer can propagate them into the `EnforcementBundle` it loads
    /// into the engine. Both fields are audit-only (kept out of Cedar
    /// context), but they must survive the deserialise → struct →
    /// re-serialise hop or the PDP's audit emitter will lose the scope
    /// columns on every event.
    #[test]
    fn bundle_response_carries_workspace_and_project() {
        let workspace_uuid = "11111111-1111-1111-1111-111111111111";
        let project_uuid = "22222222-2222-2222-2222-222222222222";
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "workspace_id": workspace_uuid,
            "project_id": project_uuid,
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert_eq!(r.workspace_id.as_deref(), Some(workspace_uuid));
        assert_eq!(r.project_id.as_deref(), Some(project_uuid));
    }

    /// Backward-compat — a bundle JSON omitting `workspace_id` / `project_id`
    /// (an older API replica still in a rolling deploy, or a tenant-scope-only
    /// future bundle) must still deserialise with both fields defaulting to
    /// `None`. Without `#[serde(default)]` on the new fields this would 500
    /// the syncer.
    #[test]
    fn bundle_response_without_workspace_project_defaults_to_none() {
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);",
            "policy_hash": "deadbeef",
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert!(r.workspace_id.is_none());
        assert!(r.project_id.is_none());
    }

    /// Null-policy bundle — `policy: null` plus a hash for the empty
    /// string. The handler returns this when the agent exists but no
    /// `.cedar` file is on disk.
    #[test]
    fn bundle_response_null_policy_deserializes() {
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": null,
            "policy_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert!(r.policy.is_none());
        assert_eq!(
            r.policy_hash.as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    /// `sha256_hex("")` matches the well-known empty-string SHA-256 digest.
    /// Locks the API ↔ PDP hash convention for the null-policy case.
    #[test]
    fn sha256_hex_of_empty_matches_well_known_constant() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    // ─── agent_status default + round-trip ─────────────────────────────────

    /// Backward compat: a central response with no `agent_status`
    /// field must deserialise into a `BundleResponse` whose default is
    /// `"active"`. Without the `#[serde(default = "default_active")]`
    /// attribute, deserialization would fail OR (worse) default to `""`,
    /// which would silently trip the PDP early-deny on every authorize call
    /// during a rolling upgrade — exactly the regression this assertion
    /// guards against.
    #[test]
    fn bundle_response_omitted_agent_status_defaults_to_active() {
        let body = serde_json::json!({
            "agent_id": "00000000-0000-0000-0000-000000000abc",
            "policy": "permit(principal, action, resource);"
        });
        let r: BundleResponse = serde_json::from_value(body).unwrap();
        assert_eq!(
            r.agent_status, "active",
            "pre-B6 central omitting agent_status must default to \"active\""
        );
    }

    /// Happy path: a central response carrying `agent_status: "suspended"`
    /// round-trips through `BundleResponse` and then into the
    /// `EnforcementBundle` the engine consumes — the field is the load-
    /// bearing input to the PDP early-deny.
    #[test]
    fn bundle_response_agent_status_round_trips() {
        for status in &[
            "active",
            "suspended",
            "quarantined",
            "decommissioned",
            "inactive",
            "provisioning",
        ] {
            let body = serde_json::json!({
                "agent_id": "00000000-0000-0000-0000-000000000abc",
                "policy": "permit(principal, action, resource);",
                "agent_status": status,
            });
            let r: BundleResponse = serde_json::from_value(body).unwrap();
            assert_eq!(
                r.agent_status, *status,
                "round-trip of agent_status={status} must preserve value"
            );
        }
    }
}
