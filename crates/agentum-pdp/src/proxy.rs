//! R22 — LLM reverse-proxy plane.
//!
//! A second Axum listener inside the PDP binary (default `127.0.0.1:7081`)
//! that carries agent→LLM traffic locally: agents point provider base-URLs
//! at `http://127.0.0.1:7081/proxy/{provider}/...`. The proxy:
//!
//! 1. Maps `{provider}` to a static (or env-extended) upstream base URL.
//! 2. Extracts identity context from `X-Agentum-*` headers (stripped before
//!    forwarding).
//! 3. Runs a pre-flight Cedar decision on confirmed LLM requests.
//! 4. Forwards to the upstream over the proxy's own TLS (no MITM, no CA).
//! 5. Filters the response through the same Gate-1/2/3 body-filter stack the
//!    cloud gateway runs (`agentum_mitm_core::body_filter::*`).
//! 6. Audits every decision via the buffered shipper.
//!
//! Compliant with ADR-0011: loopback-only, plaintext HTTP on loopback, the
//! proxy makes the upstream TLS connection itself, no TLS interception, no CA.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use agentum_llm_filter::{confirm_llm_request, detect_provider, is_streaming_request, LlmProvider};
use agentum_mitm_core::{GatewayMode, MitmContext};
use axum::{
    body::Body,
    extract::{OriginalUri, Path, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};

use crate::audit_shipper::AuditShipper;
use crate::engine::LocalEngine;
use crate::hitl::HitlGrantKey;
use crate::hitl_client::PdpHitlClient;
use crate::mitm_ctx::PdpMitmContext;
use crate::server::{merge_dimensions_into_context, DECISION_SOURCE_PROXY};
use crate::vault_client::PdpVaultClient;

/// SEAM-2 (PII egress masking) — add-on id whose presence in the bundle's
/// `enabled_addons` turns ON outbound PII redaction of the LLM request body
/// (not just the audit copy). Matches the S5 "Advanced PII Masking" add-on the
/// SDK gates on. When the add-on is NOT enabled (absent, or an empty
/// `enabled_addons` list) egress masking is OFF — the forwarded body is
/// byte-for-byte the agent's original, so an agent without the add-on is
/// completely unaffected (default-safe, we never silently rewrite an
/// un-opted-in agent's prompt).
const ADDON_PII_ADVANCED: &str = "addon.policy.pii-advanced";

/// Maximum concurrent pre-flight HITL holds across the proxy process
/// (`PDP_MAX_CONCURRENT_HITL`). A held request parks a Tokio task awaiting the
/// grant oneshot; the cap bounds the number of simultaneously-suspended
/// end-user requests so a flood of `require_hitl` calls cannot exhaust memory
/// / connection slots. Over the cap → immediate fail-CLOSED deny.
const DEFAULT_MAX_CONCURRENT_HITL: usize = 64;

/// The pre-flight HITL hold concurrency limiter. Lazily sized from
/// `PDP_MAX_CONCURRENT_HITL` (default 64) on first use; process-global so the
/// cap is shared across all proxy requests regardless of how many
/// `ProxyState` clones exist.
static HITL_HOLD_SEMAPHORE: once_cell::sync::Lazy<Arc<tokio::sync::Semaphore>> =
    once_cell::sync::Lazy::new(|| {
        let permits = std::env::var("PDP_MAX_CONCURRENT_HITL")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_HITL);
        Arc::new(tokio::sync::Semaphore::new(permits))
    });

/// SPEND: process-local rolling spend counter, keyed by
/// `(agent_id, scope_value)`. The PDP is DB-free (the bundle is the contract),
/// so per-customer spend is accumulated in-process and RESETS on restart — the
/// same durability tradeoff as the HITL concurrency cap above. Enforcement is
/// PRE-FLIGHT (deny a new request once the window is over budget); measurement
/// is POST-RESPONSE (a streaming turn cannot be halted mid-stream, so the
/// request that crosses the cap completes and the NEXT one is denied).
static CUSTOMER_SPEND: once_cell::sync::Lazy<dashmap::DashMap<(String, String), SpendWindow>> =
    once_cell::sync::Lazy::new(dashmap::DashMap::new);

/// One scope's accumulated spend within the current rolling window.
#[derive(Clone, Copy, Default)]
struct SpendWindow {
    /// Unix epoch (secs) when the current window began.
    window_start_epoch: u64,
    /// Tokens (prompt + completion) accumulated this window.
    tokens: u64,
    /// Best-effort USD cost accumulated this window.
    cost_usd: f64,
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve the customer scope value for a request = the value of the bundle's
/// `identity_model_primary_key` dimension. `None` when no primary key is
/// declared or the request carries no (non-empty) value for it — per-customer
/// budgeting is then undefined and enforcement is skipped (fail-open, matching
/// the DLP per-scope resolution).
fn spend_scope(
    bundle: &crate::state::EnforcementBundle,
    dims: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    let pk = bundle.identity_model_primary_key.as_deref()?;
    dims.get(pk).filter(|v| !v.is_empty()).cloned()
}

/// SPEND-2: accounting bucket used when the request resolves NO customer
/// scope. Deliberately not a legal identity value (double-underscored) so it
/// cannot collide with a real `customer_id`.
const UNSCOPED_SPEND_SCOPE: &str = "__unscoped__";

/// SPEND-2 — the scope a request is ACCOUNTED under, closing a fail-OPEN.
///
/// [`spend_scope`] resolves the customer scope and returns `None` when the
/// bundle declares no `identity_model_primary_key` or the request carries no
/// value for it. Every caller previously bailed on that `None`, so an operator
/// who had configured an **agent-level** `spend_budget` got NO enforcement and
/// NO accounting for any request whose identity failed to resolve — the budget
/// looked configured and silently did nothing.
///
/// Now: a resolved customer scope is used as-is (per-customer caps unchanged);
/// otherwise, IFF an agent-level budget exists, the request is accounted under
/// [`UNSCOPED_SPEND_SCOPE`] so that cap still binds. When neither a scope NOR an
/// agent-level budget exists there is genuinely nothing configured, and `None`
/// (no enforcement) remains correct — this never invents a limit.
fn effective_spend_scope(
    bundle: &crate::state::EnforcementBundle,
    dims: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    if let Some(scope) = spend_scope(bundle, dims) {
        return Some(scope);
    }
    bundle
        .spend_budget
        .as_ref()
        .map(|_| UNSCOPED_SPEND_SCOPE.to_string())
}

/// The budget applicable to `scope`: a per-scope entry OVERRIDES the agent-level
/// fallback (it is a distinct customer's cap). `None` = no budget for this scope.
fn spend_budget_for(
    bundle: &crate::state::EnforcementBundle,
    scope: &str,
) -> Option<crate::state::SpendBudgetConfig> {
    bundle
        .spend_budget_by_scope
        .get(scope)
        .cloned()
        .or_else(|| bundle.spend_budget.clone())
}

/// Current window usage for `(agent_id, scope)`, applying window expiry. An
/// expired (or absent) window reads as zero and does NOT mutate the counter —
/// the reset happens lazily on the next `record_spend`.
fn current_window_usage(agent_id: &str, scope: &str, window_secs: u64) -> (u64, f64) {
    let key = (agent_id.to_string(), scope.to_string());
    match CUSTOMER_SPEND.get(&key) {
        Some(w) => {
            if window_secs > 0
                && now_epoch_secs().saturating_sub(w.window_start_epoch) >= window_secs
            {
                (0, 0.0)
            } else {
                (w.tokens, w.cost_usd)
            }
        }
        None => (0, 0.0),
    }
}

/// `Some((used_tokens, used_cost))` when the scope's current-window spend has
/// reached EITHER configured ceiling — i.e. a new request must be denied.
/// `None` when under budget (or the budget sets no ceiling — an inert config).
fn spend_over_budget(
    agent_id: &str,
    scope: &str,
    budget: &crate::state::SpendBudgetConfig,
) -> Option<(u64, f64)> {
    let (tokens, cost) = current_window_usage(agent_id, scope, budget.window_secs);
    let over_tokens = budget.max_tokens.is_some_and(|cap| tokens >= cap);
    let over_cost = budget.max_cost_usd.is_some_and(|cap| cost >= cap);
    if over_tokens || over_cost {
        Some((tokens, cost))
    } else {
        None
    }
}

/// Add a completed turn's spend to the scope's counter, resetting the window
/// first if it has expired. No-op when there is nothing to record (an upstream
/// that returned no usage). Takes no locks across an await (DashMap entry guard
/// is released at function end).
fn record_spend(agent_id: &str, scope: &str, tokens: u64, cost: f64, window_secs: u64) {
    if tokens == 0 && cost == 0.0 {
        return;
    }
    let key = (agent_id.to_string(), scope.to_string());
    let now = now_epoch_secs();
    let mut entry = CUSTOMER_SPEND.entry(key).or_insert_with(|| SpendWindow {
        window_start_epoch: now,
        tokens: 0,
        cost_usd: 0.0,
    });
    if window_secs > 0 && now.saturating_sub(entry.window_start_epoch) >= window_secs {
        entry.window_start_epoch = now;
        entry.tokens = 0;
        entry.cost_usd = 0.0;
    }
    entry.tokens = entry.tokens.saturating_add(tokens);
    entry.cost_usd += cost;
}

/// SPEND: resolve scope → budget → over-budget check for a request. Returns
/// `Some((scope, used_tokens, used_cost, reason))` when the request must be
/// DENIED, else `None`. Centralises the pre-flight decision so the handler stays
/// readable. `bundle` is the current snapshot; `dims` the resolved dimensions.
fn spend_budget_denial(
    agent_id: &str,
    bundle: &crate::state::EnforcementBundle,
    dims: &std::collections::BTreeMap<String, String>,
) -> Option<(String, u64, f64)> {
    // SPEND-2: accounts under the customer scope when it resolves, else
    // under the unscoped bucket IFF an agent-level budget exists (fail-open closed).
    let scope = effective_spend_scope(bundle, dims)?;
    let budget = spend_budget_for(bundle, &scope)?;
    let (tokens, cost) = spend_over_budget(agent_id, &scope, &budget)?;
    Some((scope, tokens, cost))
}

/// Shared state for the proxy listener.
#[derive(Clone)]
pub struct ProxyState {
    pub engine: Arc<LocalEngine>,
    pub agent_id: String,
    pub mode: GatewayMode,
    pub shipper: AuditShipper,
    /// HTTP client used to make the upstream call. Reused across requests.
    pub client: reqwest::Client,
    /// HITL-4: S2S client for creating runtime approval requests on central
    /// when the pre-flight gate returns `hitl_pending`. `None` disables the
    /// pre-flight hold (the proxy then falls back to the deny path on a
    /// `require_hitl` deny — fail-CLOSED).
    pub hitl_client: Option<PdpHitlClient>,
    /// PDPC-A: S2S client that resolves `agentum://SECRET/<lease_id>` vault
    /// placeholders out-of-process via central's `POST /api/v1/vault/resolve`
    /// before forwarding upstream. `None` disables resolution — the placeholder
    /// then passes through and upstream auth fails (no plaintext leak; the
    /// agent never holds the secret in either case).
    pub vault_client: Option<Arc<PdpVaultClient>>,
    /// SEAM-1 (identity attestation) — when `true`, the R22 proxy REQUIRES a
    /// valid `X-Agentum-Identity-Sig` HMAC over the canonical identity claims
    /// (see [`extract_identity`] for the trust model). A request with a missing
    /// or invalid signature is rejected fail-CLOSED. Opt-in via
    /// `PDP_REQUIRE_SIGNED_IDENTITY=1`; default `false` (loopback-trust mode:
    /// the integrator's agent is trusted to attest its own end-users).
    pub require_signed_identity: bool,
    /// SEAM-1 — HMAC-SHA256 key used to verify `X-Agentum-Identity-Sig` when
    /// `require_signed_identity` is on. Sourced from `AGENTUM_SERVICE_SECRET_HEX`
    /// (the same S2S secret the bundle puller / vault client use). `None` while
    /// verification is off, OR when the secret is unavailable — in the latter
    /// case with the mode ON every request fails CLOSED (see the handler), since
    /// no signature can be verified without a key.
    pub identity_hmac_key: Option<Arc<Vec<u8>>>,
    /// S5-C — base URL of central (`cfg.gateway_url`). The network-level MCP
    /// route (`handle_mcp_proxy`) derives the session-report endpoint
    /// (`{gateway_url}/api/v1/mcp/sessions/report`) from it and POSTs
    /// best-effort MCP session lifecycle events so the console "MCP → Sessions"
    /// tab is populated for governed HTTP-family MCP traffic on the zero-code
    /// plane. Reporting is fire-and-forget and NEVER blocks the proxy hop.
    pub gateway_url: String,
    /// S5-C — the SDK-plane audit key (`AGENTUM_AUDIT_API_KEY`), reused to
    /// authenticate the MCP session-report POST (the same `x-api-key` the audit
    /// shipper uses for `/audit/ingest`). `None`/empty disables session
    /// reporting (the enforcement + audit paths are unaffected).
    pub audit_api_key: Option<String>,
    /// VG-01: max bundle staleness (seconds) before the R22 proxy plane fails
    /// CLOSED. `None` / `Some(0)` = gate disabled (default-OFF, back-compat).
    /// Sourced from `Config::max_staleness_secs`
    /// (`AGENTUM_PDP_MAX_STALENESS_SECS`). When enabled and the loaded bundle is
    /// older than the window (or none ever loaded), `handle_proxy` returns 403
    /// `deny_stale_bundle` WITHOUT contacting the upstream. See
    /// [`crate::staleness`].
    pub max_staleness_secs: Option<u64>,
    /// VG-01b: shared last-successful-CONTACT clock (unix seconds; `0` = never
    /// contacted this session). Written by the syncer's `run()` loop on every
    /// `Ok(_)` fetch; read here at the request boundary so the staleness gate
    /// keys on last CONTACT rather than the loaded bundle's frozen `synced_at`.
    /// See [`crate::staleness::stale_bundle_denial`].
    pub sync_clock: crate::sync::SyncClock,
    /// ENG-6 B1a: cold-boot grace deadline (unix seconds; `0` = no grace).
    /// Computed ONCE at startup as `now + 2 * sync_interval` and shared with the
    /// decision plane. While central has NOT been contacted this session and
    /// `now < boot_grace_until_secs`, the R22 proxy serves off the disk-cached
    /// bundle instead of 403-ing every request from t=0. Once the grace elapses
    /// the gate fails CLOSED. See [`crate::staleness::stale_bundle_denial`].
    pub boot_grace_until_secs: i64,
    /// VG-37b: when `false` (the fail-CLOSED default), an unconfirmed-pattern
    /// request (`confirmed.is_none()`) is DENIED under Enforce — the proxy 403s
    /// before contacting the upstream. When `true` (operator opted OUT via
    /// `PDP_PROXY_PASSTHROUGH_ALLOW`, or the legacy `PDP_PROXY_PASSTHROUGH_DENY`
    /// back-compat maps to allow), the request is forwarded as before. The gate
    /// is mode-gated: Observe never blocks (it forwards + emits `would_block`).
    /// Sourced from `Config::proxy_allow_unconfirmed_passthrough()`.
    pub allow_unconfirmed_passthrough: bool,
    /// SHAPE-1 — R22-LOCAL declarations for an INTERNAL gateway's wire shape
    /// (see `crate::upstream_shape`). Empty (the default) is a total no-op. The
    /// shared classifier in `agentum-llm-filter` is deliberately untouched, so the
    /// cloud-gateway and endpoint shield-proxy planes are unaffected.
    pub shape_rules: std::sync::Arc<crate::upstream_shape::ShapeRules>,
    /// ENG-7 S2: process start instant, captured once in `main.rs` at proxy
    /// construction (mirrors `AppState::started_at`). `proxy_health` reports
    /// `uptime_secs` off it so the R22 `/v1/health` body carries the same
    /// uptime signal the decision-plane `/v1/health` does.
    pub started_at: std::time::Instant,
}

/// Built-in provider → upstream base-URL map. Extended/overridden via
/// `PDP_PROXY_UPSTREAM_<PROVIDER>` (uppercased provider segment).
fn builtin_upstream(provider: &str) -> Option<&'static str> {
    match provider.to_ascii_lowercase().as_str() {
        "openai" => Some("https://api.openai.com"),
        "anthropic" => Some("https://api.anthropic.com"),
        "deepseek" => Some("https://api.deepseek.com"),
        // PASS2-PDP-01 item B: native R22 routing for the remaining
        // first-class providers. Bedrock is intentionally absent — it speaks
        // AWS SigV4 (region-scoped signed requests, not a static base URL),
        // so it stays env-only via `PDP_PROXY_UPSTREAM_BEDROCK` until the SigV4
        // signing path lands.
        "cohere" => Some("https://api.cohere.ai"),
        "gemini" => Some("https://generativelanguage.googleapis.com"),
        "mistral" => Some("https://api.mistral.ai"),
        _ => None,
    }
}

/// Resolve the upstream base URL for `provider`. Env override wins over the
/// built-in map. Returns `None` for an unknown provider with no env mapping
/// (the proxy is never an open relay — the host must come from the static
/// map or explicit config).
fn resolve_upstream(provider: &str) -> Option<String> {
    // Provider segment is uppercased for the env key. Only alphanumerics +
    // underscore are permitted so a crafted path segment can't smuggle a
    // weird env-var name.
    if provider.is_empty()
        || !provider
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let env_key = format!("PDP_PROXY_UPSTREAM_{}", provider.to_ascii_uppercase());
    if let Ok(val) = std::env::var(&env_key) {
        let val = val.trim();
        if !val.is_empty() {
            return Some(val.trim_end_matches('/').to_string());
        }
    }
    builtin_upstream(provider).map(str::to_string)
}

/// Build the proxy router. Single catch-all route for
/// `ANY /proxy/{provider}/{*rest}`.
///
/// S5-C: the network-level MCP execution route
/// `ANY /proxy/mcp/{server_id}/{*rest}` is served through this SAME catch-all
/// (`handle_proxy` dispatches to [`handle_mcp_proxy`] when `provider == "mcp"`)
/// rather than a second sibling route. matchit 0.7 (axum 0.7) rejects an
/// overlapping static (`mcp`) + param (`:provider`) sibling at the same path
/// position with a build-time conflict panic; a single catch-all with an
/// in-handler dispatch is the conflict-free equivalent and keeps the external
/// URL shape identical.
pub fn build_proxy_router(state: ProxyState) -> Router {
    Router::new()
        .route("/proxy/:provider/*rest", any(handle_proxy))
        // P0-4 (ENG-1) — liveness/readiness probe on the R22 proxy plane.
        // Ops health-checks the port agents actually connect to (:7081); before
        // this, only the PDP decision plane (:7080) exposed `/v1/health`, so a
        // probe against the proxy port 404'd. See [`proxy_health`].
        .route("/v1/health", get(proxy_health))
        .with_state(state)
}

/// P0-4 (ENG-1) — liveness/readiness probe for the R22 proxy plane (:7081).
///
/// Returns `200` once the engine has loaded its first bundle, `503` before.
/// Reports the same config-landed signals the console's Engine-Health surface
/// consumes — `bundle_content_hash` (moves on every push, incl. non-Cedar
/// grant/capability/posture changes) and `synced_at` — so an operator can
/// confirm a config-push actually reached the engine, not just "Saved".
async fn proxy_health(State(state): State<ProxyState>) -> Response {
    let uptime_secs = state.started_at.elapsed().as_secs();
    let (policy_hash, synced_at, http_status) = match state.engine.status() {
        Some((hash, ts)) => (Some(hash), Some(ts.to_rfc3339()), StatusCode::OK),
        None => (None, None, StatusCode::SERVICE_UNAVAILABLE),
    };
    // ENG-7 S2: derive `(stale, bundle_age_secs)` from the SAME shared helper the
    // decision-plane `/v1/health` (server.rs::health) uses, so the two bodies
    // can't drift. `stale` is AND-ed with readiness — only a loaded-but-stale
    // bundle is surfaced as degraded (a not-yet-loaded bundle is already 503).
    let last_contact = state.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
    let (gate_stale, bundle_age_secs) = crate::staleness::health_staleness(
        last_contact,
        state.max_staleness_secs,
        state.boot_grace_until_secs,
    );
    let stale = gate_stale && http_status == StatusCode::OK;
    let status = if http_status != StatusCode::OK || stale {
        "degraded"
    } else {
        "ok"
    };
    let body = serde_json::json!({
        "status": status,
        "plane": "r22-proxy",
        "agent_id": state.agent_id,
        "mode": format!("{:?}", state.mode),
        "policy_hash": policy_hash,
        "bundle_content_hash": state.engine.bundle_content_hash(),
        "synced_at": synced_at,
        "uptime_secs": uptime_secs,
        "stale": stale,
        "bundle_age_secs": bundle_age_secs,
    });
    (http_status, Json(body)).into_response()
}

/// Hop-by-hop headers that must not be forwarded to the upstream.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Per-request identity context lifted from `X-Agentum-*` headers.
struct IdentityCtx {
    session_id: String,
    user_id: Option<String>,
    /// RAW resolved dimension values. Used to build the Cedar evaluation
    /// context (`merge_dimensions_into_context`) — Cedar matches against the
    /// raw identity references the policy was authored for.
    dimensions: BTreeMap<String, String>,
    /// SCHEMA-DIM-PII-R22: the dimensions map AFTER Stage-A PII masking
    /// (hash/tokenize/drop per the bundle's `dimension_pii`). This is what is
    /// shipped to central audit so declared PII dimensions are never stored
    /// RAW on the zero-code plane. Defaults to a clone of `dimensions` (no
    /// masking) until `apply_dimension_masking` runs; for a no-schema agent it
    /// stays byte-for-byte equal to `dimensions`.
    masked_dimensions: BTreeMap<String, String>,
    /// SCHEMA-DIM-PII-R22: the `pii_key_id` fingerprint to stamp on shipped
    /// audit events when at least one dimension was masked, so dashboards can
    /// pin the masking-secret rotation epoch (matches the SDK/CLI
    /// `SHA-256(secret)[:16]`). `None` when nothing was masked.
    pii_key_id: Option<String>,
    /// US-3b (R1b) — the RAW (unmasked) value of the schema-declared `display`
    /// dimension, captured in `resolve_and_mask` BEFORE `apply_dimension_masking`
    /// hashes/drops it. Shipped to central (as `display_name_plain`) so central
    /// can encrypt + store a human-readable name; NEVER persisted plaintext on
    /// the engine side. `None` when no `display_dimension` is declared or the
    /// dimension value is absent/empty (backward-compat: no name captured).
    display_name_plain: Option<String>,
}

/// SEAM-1 — the `X-Agentum-Identity-Sig` header carrying the HMAC-SHA256 (hex)
/// signature over the canonical identity claims. Present only when the agent's
/// SDK signs identity (the SDK signer is the follow-up to this task); verified
/// only when `PDP_REQUIRE_SIGNED_IDENTITY` is on.
const IDENTITY_SIG_HEADER: &str = "x-agentum-identity-sig";

/// Extract per-request identity context from the `X-Agentum-*` headers.
///
/// # Trust model (SEAM-1)
///
/// R22 binds loopback (`127.0.0.1`) per ADR-0011, so these headers arrive from a
/// process co-located with the agent. **By default the proxy TRUSTS them**: the
/// integrator's agent is trusted to attest its own end-users (`user_tier`,
/// `customer_id`, `end_user_id`, `session`). This is an acceptable posture for
/// the common single-tenant-per-host deployment — the agent is the thing being
/// governed and has no incentive to lie about its own users.
///
/// The residual threat is **untrusted code co-located with the agent on the same
/// host** (e.g. multi-tenant-on-one-host): a raw `curl` to the loopback port can
/// spoof any tier / customer, because nothing binds the claims to a secret only
/// the real agent holds.
///
/// For that case R22 supports an **opt-in zero-trust mode**
/// (`PDP_REQUIRE_SIGNED_IDENTITY=1`, wired onto [`ProxyState::require_signed_identity`]).
/// When ON, the caller must send an `X-Agentum-Identity-Sig` header carrying an
/// HMAC-SHA256 (hex) over the canonical identity claims, keyed by
/// `AGENTUM_SERVICE_SECRET_HEX`. A request whose signature is missing or invalid
/// is rejected **fail-CLOSED** (401) — the stricter of the two sane defaults, so
/// an unauthenticated caller cannot make a governed LLM call at all (rather than
/// being silently downgraded to an anonymous identity, which would let it bypass
/// per-tier / per-customer policy). The canonical string is
/// [`canonical_identity_claims`].
///
/// **Follow-up:** the SDK-side TS signer that produces `X-Agentum-Identity-Sig`
/// is NOT implemented here; until it ships, turning the mode on requires the
/// integrator to sign the header themselves. This task delivers the R22
/// verification side + the trust-model documentation only.
fn extract_identity(headers: &HeaderMap) -> IdentityCtx {
    let session_id = headers
        .get("x-agentum-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let user_id = headers
        .get("x-agentum-user-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut dimensions = headers
        .get("x-agentum-dimensions")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(s).ok())
        .unwrap_or_default();
    // P1 (SUC-B2B2B-TIER-REWORK): an agent-forwarded end-user tier ships to
    // central via the existing `dimensions` map under key "user_tier" — no new
    // wire field. The explicit header wins over any inline dimension.
    if let Some(tier) = headers
        .get("x-agentum-user-tier")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        dimensions.insert("user_tier".to_string(), tier.to_string());
    }
    // `masked_dimensions` starts as a raw clone; `apply_dimension_masking`
    // (called from `handle_proxy` once the live bundle is available) replaces
    // it with the Stage-A-masked copy and sets `pii_key_id`. Until then (and
    // for no-schema agents) it equals the raw map → no masking, no behavior
    // change.
    let masked_dimensions = dimensions.clone();
    IdentityCtx {
        session_id,
        user_id,
        dimensions,
        masked_dimensions,
        pii_key_id: None,
        // Populated by `resolve_and_mask` from the schema-declared `display`
        // dimension, RAW, before masking. None until then (and for agents with
        // no `display_dimension` declared).
        display_name_plain: None,
    }
}

/// SEAM-1 — build the canonical string the `X-Agentum-Identity-Sig` HMAC is
/// computed over. The claims are read directly from the raw headers (NOT the
/// already-parsed [`IdentityCtx`], so the signed bytes are exactly what the
/// caller sent — no lossy round-trip) and serialized in a FIXED order with a
/// domain-separation prefix and newline-joined `key=value` lines:
///
/// ```text
/// agentum-identity-v1
/// session_id=<...>
/// user_id=<...>
/// user_tier=<...>
/// customer_id=<...>
/// end_user_id=<...>
/// dimensions=<raw x-agentum-dimensions header verbatim>
/// ```
///
/// Absent headers contribute an empty value (the line is always present) so the
/// canonical form is deterministic. `dimensions` uses the raw header string
/// verbatim so the signer and verifier never disagree on map serialization. The
/// SDK-side signer (follow-up) MUST produce this exact string.
fn canonical_identity_claims(headers: &HeaderMap) -> String {
    let h = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    };
    format!(
        "agentum-identity-v1\n\
         session_id={}\n\
         user_id={}\n\
         user_tier={}\n\
         customer_id={}\n\
         end_user_id={}\n\
         dimensions={}",
        h("x-agentum-session-id"),
        h("x-agentum-user-id"),
        h("x-agentum-user-tier"),
        h("x-agentum-customer-id"),
        h("x-agentum-end-user-id"),
        h("x-agentum-dimensions"),
    )
}

/// SEAM-1 — verify the `X-Agentum-Identity-Sig` HMAC-SHA256 over the canonical
/// identity claims. Returns `true` only when the header is present, is valid hex,
/// and matches the recomputed HMAC in constant time. Any failure (missing
/// header, bad hex, wrong length, mismatch) returns `false` → the caller
/// fail-CLOSES. Constant-time comparison is provided by the `hmac` crate's
/// `verify_slice`, so this does not leak timing on a partial-prefix match.
fn verify_identity_signature(headers: &HeaderMap, key: &[u8]) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let Some(sig_hex) = headers
        .get(IDENTITY_SIG_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let canonical = canonical_identity_claims(headers);
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return false;
    };
    mac.update(canonical.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

/// SCHEMA-DIM-PII-R22 — apply Stage-A identity-dimension PII masking to the
/// audit-shipped (`masked_dimensions`) copy, leaving the raw `dimensions` (used
/// for Cedar) untouched.
///
/// Reads the per-dimension modes from the live enforcement bundle
/// (`dimension_pii`, projected centrally from `agent_schemas.definition`) and
/// the tenant-held secret material from the agent's own env
/// (`LUPID_PII_HASH_SECRET` / `LUPID_PII_TOKENIZE_KEY`) — the same secrets the
/// SDK Stage-A pipeline uses; Lupid never holds them. `drop` omits the dim;
/// `hash`/`tokenize` replace the value; a missing secret fails CLOSED (the dim
/// is dropped, never stored raw). When at least one dim is masked the
/// `pii_key_id` fingerprint is stamped so the shipped rows carry it.
///
/// Gated behind schema presence: an EMPTY `dimension_pii` map (no schema, or an
/// older central) is a no-op and leaves `masked_dimensions == dimensions`
/// (byte-for-byte unaffected).
fn apply_dimension_masking(
    identity: &mut IdentityCtx,
    dimension_pii: &std::collections::HashMap<String, String>,
) {
    if dimension_pii.is_empty() {
        return;
    }
    let modes: BTreeMap<String, agentum_mitm_core::dim_pii::DimPiiMode> = dimension_pii
        .iter()
        .map(|(name, mode)| {
            (
                name.clone(),
                agentum_mitm_core::dim_pii::DimPiiMode::from_wire(mode),
            )
        })
        .collect();
    let secrets = agentum_mitm_core::dim_pii::DimPiiSecrets::from_env();
    // Mask a fresh copy of the raw dimensions so Cedar context keeps the raw
    // values.
    let mut masked = identity.dimensions.clone();
    let changed = agentum_mitm_core::dim_pii::apply_dimension_pii(&mut masked, &modes, &secrets);
    identity.masked_dimensions = masked;
    if changed {
        identity.pii_key_id = secrets.fingerprint();
    }
}

/// AGN-2d — run identity-schema dimension resolution on the zero-code R22 plane,
/// then apply Stage-A PII masking, so that BOTH Cedar (`identity.dimensions`) and
/// the audit copy (`identity.masked_dimensions`) reflect the resolved values.
///
/// Order (identity-schema §6, minus enrichment which is excluded from the bundle
/// and pre-resolved centrally — PDP stays sync + DB-free, L01):
///   1. Resolve derived templates → `when_missing` defaults → enum validation
///      over the raw dimension map, using the bundle-projected resolver inputs.
///   2. Re-sync the audit copy from the (now-resolved) raw map. This is REQUIRED
///      because [`apply_dimension_masking`] EARLY-RETURNS when `dimension_pii` is
///      empty, skipping its internal re-clone — without this explicit re-sync the
///      audit copy would be stale (pre-resolution) on no-PII tenants.
///   3. Mask: [`apply_dimension_masking`] overwrites `masked_dimensions` with the
///      Stage-A-masked copy when `dimension_pii` is non-empty; when empty it is a
///      no-op and the re-sync from step 2 stands.
///
/// Empty bundle maps → resolver + masker are both no-ops → identical to the
/// pre-AGN-2d behavior (raw dims through, no masking).
/// VG-02 — ingest schema-declared `request_header` identity dimensions into the
/// raw dimension map BEFORE derived-template resolution runs.
///
/// For each `(lowercased_header_name, dim_name)` in the bundle's
/// `header_dimension_sources` (projected centrally from `Source::RequestHeader`
/// dims), read the request header; if it is present, non-empty, AND the
/// dimension is not already set, insert it. This lets a documented per-header
/// identity source (e.g. `x-agentum-customer-id` → `customer_id`) resolve on the
/// zero-code R22 plane and feed both Cedar and audit — previously such headers
/// were read only into the HMAC canonical string and then discarded.
///
/// Precedence (baked, matches the SDK's two-stage lookup): an inline
/// `x-agentum-dimensions` JSON value (already parsed into `identity.dimensions`
/// by [`extract_identity`]) WINS; a header source only fills an absent slot. An
/// absent header leaves the dim absent for downstream `when_missing`/default
/// handling.
///
/// Framework-agnostic: whatever header the tenant declared resolves to the dim
/// they named — NO hardcoded header/dim names. `HeaderMap::get` is
/// case-insensitive, so the centrally-lowercased key matches whatever case the
/// caller sent. An EMPTY map is a no-op (byte-for-byte pre-VG-02 behavior).
fn ingest_header_dimensions(
    identity: &mut IdentityCtx,
    headers: &HeaderMap,
    header_dimension_sources: &std::collections::HashMap<String, String>,
) {
    for (header_name, dim_name) in header_dimension_sources {
        // Inline `x-agentum-dimensions` values (and the explicit
        // `x-agentum-user-tier`) win — never overwrite an already-set slot.
        if identity.dimensions.contains_key(dim_name) {
            continue;
        }
        if let Some(value) = headers
            .get(header_name)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            identity
                .dimensions
                .insert(dim_name.clone(), value.to_string());
        }
    }
}

fn resolve_and_mask(
    identity: &mut IdentityCtx,
    headers: &HeaderMap,
    snapshot: &crate::state::EnforcementBundle,
) {
    // VG-02: fill dims declared with a `request_header` source from the request
    // headers BEFORE the derived resolver runs, so derived templates can compose
    // off a header-sourced value. Inline `x-agentum-dimensions` values already in
    // the map win (see `ingest_header_dimensions`). Empty map ⇒ no-op.
    ingest_header_dimensions(identity, headers, &snapshot.header_dimension_sources);

    let inputs = agentum_identity_schema::ResolverInputs {
        derived_templates: &snapshot.derived_templates,
        dimension_defaults: &snapshot.dimension_defaults,
        enum_vocab: &snapshot.dimension_enum_vocab,
    };
    agentum_identity_schema::resolve_dimensions(&inputs, &mut identity.dimensions);

    // ── SESSION-1: fill `session_id` from the DECLARED session dimension ──
    // Precedence: the DIRECT `X-Agentum-Session-Id` header wins (agent-attested
    // and explicit); only when it is absent do we adopt the schema-declared
    // dimension's resolved value. Runs AFTER `ingest_header_dimensions` +
    // `resolve_dimensions`, so a host's own session header (mapped via
    // `header_dimension_sources`, e.g. `x-vendor-session-id` → `session_id`) or a
    // derived/default value is eligible.
    //
    // WHY: binding the session column to ONE hardcoded header meant every host
    // that names its session header differently silently produced NO sessions at
    // all (the ingest upsert is skipped on an empty id) — the console's Sessions
    // view rendered blank while the turns themselves were governed correctly.
    // Keying on a declared dimension makes this work for any host, with zero
    // host-specific code. `None` / missing / empty ⇒ exact legacy behaviour.
    if identity.session_id.is_empty() {
        if let Some(dim) = snapshot.session_dimension.as_deref() {
            if let Some(v) = identity.dimensions.get(dim).filter(|v| !v.is_empty()) {
                identity.session_id = v.clone();
            }
        }
    }

    // ── B2B2B-TIER-FIRSTCLASS P1: operator-declared tier is authoritative ──
    // The operator-declared `customer_tier_map` (pre-resolved centrally into the
    // bundle's `tier_by_scope`) is THE authoritative, customer-level tier source.
    // When the customer scope value (the `identity_model_primary_key` dimension)
    // IS present AND `tier_by_scope` has an entry for it, the operator-declared
    // tier OVERRIDES any wire/derived `user_tier` (owner decision 2026-07-05 —
    // tier is operator-owned, never client-attested). When the customer is NOT in
    // `tier_by_scope`, the current wire/derived value is left untouched
    // (backward-compat fallback). L01-safe: no webhook, no network hop — the PDP
    // reads the bundle in-process. Mirroring the resolver's enum step, a value
    // outside a declared `user_tier` enum vocab is skipped (fail-safe) so the
    // operator tier is validated the same as a derived one. Runs BEFORE the
    // masked-dimensions re-sync so the resolved tier flows into both the Cedar
    // map and the audit copy.
    if let Some(pk) = snapshot.identity_model_primary_key.as_deref() {
        let declared: Option<String> = identity
            .dimensions
            .get(pk)
            .filter(|v| !v.is_empty())
            .and_then(|scope_val| snapshot.tier_by_scope.get(scope_val))
            .filter(|tier| {
                snapshot
                    .dimension_enum_vocab
                    .get("user_tier")
                    .map(|vocab| vocab.iter().any(|v| v == *tier))
                    .unwrap_or(true)
            })
            .cloned();
        if let Some(tier) = declared {
            identity.dimensions.insert("user_tier".to_string(), tier);
        }
    }

    // US-3b (R1b) — capture the human-readable display value RAW, BEFORE any
    // masking. The bundle's `display_dimension` names the one schema dimension
    // declared with the `display` role (US-2); its value is a human name/email
    // that the per-tenant PII pipeline would hash/drop below. Lift it here so
    // central can encrypt + store it under its own reversible cipher. This is
    // in-flight to central only — the PDP never logs or persists it plaintext.
    // Absent `display_dimension` or empty value ⇒ None (backward-compat).
    identity.display_name_plain = snapshot
        .display_dimension
        .as_deref()
        .and_then(|dim| identity.dimensions.get(dim))
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_string);

    // Re-sync BEFORE masking so the audit copy carries resolved values even when
    // `dimension_pii` is empty (see step 2 above). Do NOT alter the masker's
    // early-return.
    identity.masked_dimensions = identity.dimensions.clone();
    apply_dimension_masking(identity, &snapshot.dimension_pii);
}

/// Maximum byte length for a body-extracted user identifier. Prevents an
/// unusually long `user` field from inflating audit rows. Identifiers longer
/// than this cap are ignored (treated as absent) — the agent-only fallback
/// applies.
const USER_ID_MAX_LEN: usize = 256;

/// Extract the end-user identifier from the OpenAI-compatible request body's
/// top-level `user` field. Trims surrounding whitespace. Returns `None` when
/// the field is absent, not a string, empty after trimming, or exceeds
/// `USER_ID_MAX_LEN` bytes.
///
/// Dify, OpenWebUI, LiteLLM, and other OpenAI-compatible clients populate
/// this field with their internal user ID. Reading it enables per-user
/// Cedar policy evaluation and audit attribution without requiring clients
/// to send `X-Agentum-User-Id` headers.
fn extract_user_from_body(body: Option<&serde_json::Value>) -> Option<String> {
    let trimmed = body?
        .get("user")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if trimmed.len() > USER_ID_MAX_LEN {
        tracing::debug!(
            len = trimmed.len(),
            "R22 proxy: body `user` field exceeds {USER_ID_MAX_LEN} bytes — ignoring"
        );
        return None;
    }
    Some(trimmed.to_string())
}

/// Build the JSON error envelope matching the detected provider's shape so
/// the calling SDK surfaces a native-looking error.
fn provider_error_envelope(provider: LlmProvider, message: &str) -> serde_json::Value {
    match provider {
        LlmProvider::Anthropic => serde_json::json!({
            "type": "error",
            "error": { "type": "permission_error", "message": message }
        }),
        LlmProvider::OpenAi => serde_json::json!({
            "error": {
                "message": message,
                "type": "permission_error",
                "param": serde_json::Value::Null,
                "code": "policy_denied"
            }
        }),
        // Bedrock runtime errors are a flat AWS-style envelope; the SDK surfaces
        // the `message` field. Anthropic-on-Bedrock invoke is classified as
        // Anthropic and uses that arm instead.
        LlmProvider::BedrockConverse | LlmProvider::BedrockInvokePassthrough => serde_json::json!({
            "message": message
        }),
        // Gemini native (generativelanguage.googleapis.com) uses Google's
        // `{ error: { code, message, status } }` shape.
        LlmProvider::GeminiNative => serde_json::json!({
            "error": { "code": 403, "message": message, "status": "PERMISSION_DENIED" }
        }),
        // Cohere v2 surfaces a flat `{ message }` error envelope.
        LlmProvider::CohereNative => serde_json::json!({
            "message": message
        }),
    }
}

/// Construct a 403 provider-shaped deny response.
fn deny_response(provider: LlmProvider, message: &str) -> Response {
    let body = provider_error_envelope(provider, message);
    (StatusCode::FORBIDDEN, axum::Json(body)).into_response()
}

/// 401 fail-CLOSED response for a vault placeholder that could not be resolved.
/// Provider-shaped so the SDK surfaces a clean error; the placeholder (or any
/// partial secret) is NEVER forwarded upstream when this is returned.
fn vault_resolve_failed_response(provider: LlmProvider, message: &str) -> Response {
    let body = provider_error_envelope(provider, message);
    (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response()
}

/// Marker substring identifying an `agentum://SECRET/<lease_id>` vault
/// placeholder embedded in a forwarded header value (e.g.
/// `Authorization: Bearer agentum://SECRET/<id>` or `X-Api-Key: agentum://...`).
const VAULT_PLACEHOLDER_MARKER: &str = "agentum://SECRET/";

/// Extract the `agentum://SECRET/<lease_id>` placeholder token from a header
/// value that contains it (e.g. `Bearer agentum://SECRET/abc-123`). The token
/// starts at [`VAULT_PLACEHOLDER_MARKER`] and runs to the first whitespace or
/// end of string. Returns the whole value if the marker is absent (the caller
/// only invokes this after a `contains` check, so that branch is defensive).
fn extract_vault_placeholder(value: &str) -> &str {
    let Some(start) = value.find(VAULT_PLACEHOLDER_MARKER) else {
        return value;
    };
    let rest = &value[start..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    &rest[..end]
}

/// VG-01: 403 fail-CLOSED response for a stale enforcement bundle. Provider is
/// unknown this early, so the body is the generic proxy-error shape PLUS a
/// first-class `deny_code: "deny_stale_bundle"` field the SDK can branch on. The
/// upstream is NEVER contacted when this is returned.
fn stale_bundle_deny_response(info: &crate::staleness::StaleInfo) -> Response {
    let body = serde_json::json!({
        "error": {
            "message": info.reason(),
            "type": "proxy_error",
            "code": 403,
        },
        "deny_code": agentum_authz_core::DenyCode::StaleBundle.as_str(),
    });
    (StatusCode::FORBIDDEN, axum::Json(body)).into_response()
}

/// 502 JSON for an unknown upstream / config error (not provider-shaped —
/// we don't know the provider yet).
fn upstream_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({ "error": { "message": message, "type": "proxy_error" } })),
    )
        .into_response()
}

// ── VG-09b Phase 1: R22 request-path DLP credential block ────────────────
//
// Mirror the cloud gateway's request-side DLP fold (`run_request_dlp_scans` →
// `worst_dlp_outcome` → `dlp_enforcement_response`, crates/agentum-gateway/
// src/proxy.rs) into the R22 proxy over the ALREADY-buffered request body
// (no extra copy). Phase 1 is env-fallback only: the same `DLP_ACTION_TABLE` /
// `PROMPT_MIN_SEVERITY` process env that governs the gateway now governs R22.
// A per-scope `dlp` EnforcementBundle section is Phase 2 (deferred).

/// Credential-floor (baked VG-09b decision): only these credential-class DLP
/// kinds are allowed to 403 on the R22 request path. `generic_high_entropy`
/// (redact tag `SECRET`) and all non-credential PII (email / phone / SSN / …)
/// are observe/warn only — never a block — to avoid false-positives on vision
/// data-URLs / base64 embeddings. The set derives from the `agentum-dlp`
/// taxonomy so it can't drift from the detector's `redact_tag()` wire form,
/// which is what `DlpOutcome::Block.kinds` carries.
fn is_credential_block_kind(tag: &str) -> bool {
    use agentum_dlp::FindingKind;
    const CREDENTIAL_KINDS: &[FindingKind] = &[
        FindingKind::AwsAccessKeyId,
        FindingKind::AwsSecretAccessKey,
        FindingKind::GithubToken,
        FindingKind::SlackToken,
        FindingKind::OpenAiKey,
        FindingKind::AnthropicKey,
        FindingKind::GoogleApiKey,
        FindingKind::JwtToken,
        FindingKind::BearerToken,
        FindingKind::PrivateKeyPem,
    ];
    CREDENTIAL_KINDS.iter().any(|k| k.redact_tag() == tag)
}

/// Apply the credential floor to a single scan outcome: a `Block` whose kinds
/// contain NO credential-class kind is downgraded to `Pass` (observe/warn — the
/// per-finding audit rows were still emitted inside the scan). A `Block` with at
/// least one credential kind is returned unchanged.
#[allow(dead_code)]
fn apply_credential_floor(
    outcome: agentum_mitm_core::body_filter::DlpOutcome,
) -> agentum_mitm_core::body_filter::DlpOutcome {
    use agentum_mitm_core::body_filter::DlpOutcome;
    match &outcome {
        DlpOutcome::Block { kinds, .. } if kinds.iter().any(|k| is_credential_block_kind(k)) => {
            outcome
        }
        DlpOutcome::Block { .. } => DlpOutcome::Pass,
        DlpOutcome::Pass => outcome,
    }
}

/// VG-09b-P2-S3a: the PDP-local post-scan block decision. Distinct from the
/// neutral-crate `DlpOutcome` so the *decision* (block/warn/pass) stays a
/// PDP-side concern and the `agentum-mitm-core` scan signatures are untouched
/// (5+ callers across gateway/shield — zero-code-sharing).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DlpDecision {
    /// No finding met the block threshold. Request should proceed.
    Pass,
    /// At least one finding is block-worthy under the composed authority
    /// (credential floor OR bundle.dlp OR env fallback).
    Block {
        severity: agentum_dlp::Severity,
        kinds: Vec<String>,
    },
}

/// Parse a bundle `min_severity` string (`"low" | "medium" | "high" |
/// "critical"`) into an `agentum_dlp::Severity`. `None` or an unrecognised
/// value means "no severity floor" → every severity clears the threshold.
/// This is the bundle-side analogue of `PROMPT_MIN_SEVERITY` but it can NEVER
/// let a credential finding pass (the floor is applied independently below).
fn parse_bundle_min_severity(min_severity: Option<&str>) -> Option<agentum_dlp::Severity> {
    use agentum_dlp::Severity;
    match min_severity.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("low") => Some(Severity::Low),
        Some("medium") => Some(Severity::Medium),
        Some("high") => Some(Severity::High),
        Some("critical") => Some(Severity::Critical),
        // Absent / unrecognised → no floor (accept every severity).
        _ => None,
    }
}

/// Pure resolver (VG-09b-P2-S3a): decide Block/Pass over the scan findings,
/// composed **strictest-wins** across three authorities:
///
/// 1. **Hard credential floor (INVIOLABLE):** any finding whose tag is a
///    credential-class kind (`is_credential_block_kind`) is ALWAYS a Block.
///    No `bundle.dlp` value — action `observe`/`warn`, an absent `per_kind`
///    entry, or a raised `min_severity` — can drop a credential kind below
///    Block. The floor is evaluated first and independently, so it can only
///    ADD blocks, never remove them.
/// 2. **`bundle.dlp` (when `Some`):** for each finding, `per_kind[tag]` (and
///    `custom_regex[].kind → action` mappings) select the action; a finding
///    with action `block` whose severity is at/above the bundle
///    `min_severity` threshold is a Block. `warn`/`observe`/absent do NOT
///    block on the bundle authority (but the floor above may still block).
/// 3. **env fallback (when `bundle.dlp` is `None`):** byte-identical to P1.
///    P1's `run_request_dlp_scan` ran each scan under the `DLP_ACTION_TABLE` /
///    `PROMPT_MIN_SEVERITY` env decision, then applied `apply_credential_floor`
///    which downgraded any non-credential block to Pass. The NET P1 decision
///    was therefore "block iff a credential-class kind is present" — exactly
///    the credential floor in (1). So when `bundle.dlp` is `None`, the env
///    fallback adds NOTHING beyond the floor: non-credential findings Pass.
///
/// `finding_kinds` is the flattened `(tag, severity)` list the scan surfaced.
/// The returned `Block.severity` is the highest severity among the blocking
/// findings; `kinds` is the sorted/deduped set of blocking tags.
fn resolve_dlp_block(
    finding_kinds: &[(String, agentum_dlp::Severity)],
    layers: &[&crate::state::DlpBundleConfig],
) -> DlpDecision {
    let mut blocking: Vec<(String, agentum_dlp::Severity)> = Vec::new();
    for (tag, sev) in finding_kinds {
        // (1) Hard credential floor — always wins, evaluated first and
        // independent of any bundle value. INVIOLABLE.
        if is_credential_block_kind(tag) {
            blocking.push((tag.clone(), *sev));
            continue;
        }

        // (2) TIGHTEN-ONLY compose across the active DLP layers (agent-level
        // baseline `bundle.dlp` + the per-customer `bundle.dlp_by_scope` entry,
        // S3b). A finding blocks if ANY layer sets its kind tag to `block` AND
        // the finding meets THAT layer's own `min_severity` floor. This is a
        // UNION of block-triggers: adding a layer can only ADD blocks, never
        // relax one — so a spoofable customer scope value is safe (it can only
        // land the request in a STRICTER bucket, never a laxer one). With no
        // layers (`&[]`) only the credential floor fires — byte-identical to the
        // P1 env fallback (P1 downgraded every non-credential block to Pass and
        // the floor already captured every credential finding).
        //
        // A `custom_regex` entry only DECLARES that a kind tag exists (its
        // matches are classified as `kind`); the block/warn action for that kind
        // is still authored in the layer's `per_kind`.
        let blocked_by_a_layer = layers.iter().any(|cfg| {
            let is_block = matches!(cfg.per_kind.get(tag).map(String::as_str), Some("block"));
            let meets_floor = parse_bundle_min_severity(cfg.min_severity.as_deref())
                .map(|floor| *sev >= floor)
                .unwrap_or(true);
            is_block && meets_floor
        });
        if blocked_by_a_layer {
            blocking.push((tag.clone(), *sev));
        }
    }

    if blocking.is_empty() {
        return DlpDecision::Pass;
    }

    let severity = blocking
        .iter()
        .map(|(_, s)| *s)
        .max()
        .unwrap_or(agentum_dlp::Severity::Low);
    let mut kinds: Vec<String> = blocking.into_iter().map(|(k, _)| k).collect();
    kinds.sort();
    kinds.dedup();
    DlpDecision::Block { severity, kinds }
}

/// Fold the three request-side DLP outcomes to the worst one. Mirrors the
/// gateway's `worst_dlp_outcome`: `agentum_dlp::Severity` is `Ord`
/// (Low < Medium < High < Critical), so the highest-severity `Block` wins.
#[allow(dead_code)]
fn worst_dlp_outcome(
    outcomes: [agentum_mitm_core::body_filter::DlpOutcome; 3],
) -> agentum_mitm_core::body_filter::DlpOutcome {
    use agentum_mitm_core::body_filter::DlpOutcome;
    let mut worst = DlpOutcome::Pass;
    for o in outcomes {
        let replace = match (&worst, &o) {
            (DlpOutcome::Pass, DlpOutcome::Block { .. }) => true,
            (DlpOutcome::Block { severity: w, .. }, DlpOutcome::Block { severity: n, .. }) => n > w,
            _ => false,
        };
        if replace {
            worst = o;
        }
    }
    worst
}

/// Run the three request-side DLP scans over the already-buffered body and
/// resolve the PDP-local block decision (VG-09b-P2-S3a).
///
/// The neutral `agentum-mitm-core` `scan_request_*` helpers run UNCHANGED
/// (their signatures have 5+ callers across gateway/shield — zero-code-sharing).
/// We collect the `(tag, severity)` findings they surface and hand them to the
/// pure `resolve_dlp_block`, which composes the credential floor + `bundle.dlp`
/// (when present) + env fallback (when `None`) strictest-wins. The credential
/// floor is applied INSIDE `resolve_dlp_block` (not per-scan here) so a
/// bundle-authored block on a NON-credential kind can survive to the resolver
/// — the P1 `apply_credential_floor` per-scan downgrade would have dropped it
/// before the bundle got a vote. Back-compat is preserved because with
/// `bundle_dlp == None` the resolver blocks credential kinds ONLY, exactly as
/// the old per-scan floor did.
///
/// Capture is `None` — the R22 masked-prompt capture runs separately in
/// `handle_proxy` (eP0b); this scan only needs the DLP-finding + decision path.
#[allow(clippy::too_many_arguments)]
fn run_request_dlp_scan(
    provider: LlmProvider,
    body_bytes: &[u8],
    ctx: &PdpMitmContext,
    agent_id: &str,
    session_id: &str,
    tenant_id: &str,
    host: &str,
    dlp_layers: &[&crate::state::DlpBundleConfig],
) -> DlpDecision {
    let capture_mode = agentum_core::tier_limits::PromptCaptureMode::None;
    let o1 = agentum_mitm_core::body_filter::scan_request_prompts(
        provider,
        body_bytes,
        ctx,
        agent_id,
        session_id,
        tenant_id,
        host,
        capture_mode,
        // R22 loopback proxy has no shield uprobe PID surface.
        None,
    );
    let o2 = agentum_mitm_core::body_filter::scan_request_tool_results(
        provider, body_bytes, ctx, agent_id, session_id, tenant_id, host,
    );
    let o3 = agentum_mitm_core::body_filter::scan_request_tool_call_arguments(
        provider, body_bytes, ctx, agent_id, session_id, tenant_id, host,
        // R22 loopback proxy has no shield uprobe PID surface.
        None,
    );
    // S3a v1 fed the resolver only the kinds from the three `DlpOutcome::Block`
    // sets above — but those are env-severity-gated, so a bundle that blocks a
    // sub-threshold kind (e.g. Medium `EMAIL`) never saw the finding and the
    // block was inert end-to-end. Feed the FULL unfiltered finding set instead,
    // so `resolve_dlp_block` can apply the bundle's OWN per-kind threshold. The
    // `scan_request_*` calls above are retained for their audit / capture
    // side-effects; only their block SIGNAL is superseded here.
    let _ = (&o1, &o2, &o3);
    let findings = agentum_mitm_core::body_filter::detect_request_findings(
        provider,
        body_bytes,
        ctx.dlp_scope(),
    );
    resolve_dlp_block(&findings, dlp_layers)
}

/// Main proxy handler.
async fn handle_proxy(
    State(state): State<ProxyState>,
    Path((provider, rest)): Path<(String, String)>,
    OriginalUri(original_uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // ── VG-01: stale-bundle fail-CLOSED gate ─────────────────────────────
    // BEFORE anything else — before the MCP dispatch, before the body is read,
    // and before ANY upstream byte is sent: if the operator enabled the
    // max-staleness gate and the loaded bundle is older than the window (or no
    // bundle ever loaded), refuse with 403 `deny_stale_bundle`. Central going
    // dark then denies instead of forwarding off a frozen bundle forever
    // (engine gap G1). The upstream (LLM provider / MCP server) is NEVER
    // contacted on this path — that is the whole point. Reading the wall clock
    // here is a request-boundary check, NOT inside the clock-free
    // `LocalEngine::authorize` (L01). Default-OFF: `stale_bundle_denial` returns
    // `None` when the gate is unset, so this block is a pure no-op.
    let last_contact = state.sync_clock.load(std::sync::atomic::Ordering::Relaxed);
    if let Some(info) = crate::staleness::stale_bundle_denial(
        last_contact,
        state.max_staleness_secs,
        state.boot_grace_until_secs,
    ) {
        let identity = extract_identity(&headers);
        tracing::warn!(
            agent_id = %state.agent_id,
            bundle_age_secs = ?info.bundle_age_secs,
            max_staleness_secs = info.max_staleness_secs,
            "R22 stale-bundle gate FIRED — failing closed (upstream NOT contacted)"
        );
        state.shipper.send(crate::audit_shipper::AuditEventPayload {
            session_id: identity.session_id.clone(),
            event_type: "llm_tool_call_blocked".to_string(),
            outcome: Some("blocked".to_string()),
            tool: None,
            resource: Some(format!("/{rest}")),
            detail: Some(serde_json::json!({
                "stage": "stale_bundle",
                "reason": info.reason(),
                "deny_code": agentum_authz_core::DenyCode::StaleBundle.as_str(),
                "bundle_age_secs": info.bundle_age_secs,
                "max_staleness_secs": info.max_staleness_secs,
                "provider": provider,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: state.agent_id.clone(),
            policy_hash: state.engine.policy_hash(),
            bundle_hash: state.engine.bundle_content_hash(),
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            dimensions: identity.masked_dimensions.clone(),
            pii_key_id: identity.pii_key_id.clone(),
            user_id: identity.user_id.clone(),
            display_name_plain: identity.display_name_plain.clone(),
            messages: None,
            prompt_request_id: None,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
        return stale_bundle_deny_response(&info);
    }

    // S5-C — network-level MCP execution governance. `/proxy/mcp/<server_id>/...`
    // is dispatched here (not a sibling route; see `build_proxy_router`). `rest`
    // is `<server_id>/<upstream-subpath>`; `handle_mcp_proxy` splits it.
    if provider.eq_ignore_ascii_case("mcp") {
        return handle_mcp_proxy(state, rest, original_uri, method, headers, body).await;
    }

    let Some(upstream_base) = resolve_upstream(&provider) else {
        return upstream_error(
            StatusCode::BAD_GATEWAY,
            &format!("unknown provider {provider:?}: no built-in or PDP_PROXY_UPSTREAM_* mapping"),
        );
    };

    // Buffer the request body (LLM request payloads are small; the body cap
    // upstream in the body-filter is the real guard). On read failure return
    // a 400.
    let body_bytes = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {e}"),
            );
        }
    };

    // ── SEAM-1: zero-trust identity attestation (opt-in) ─────────────────
    // When `PDP_REQUIRE_SIGNED_IDENTITY` is on, the caller MUST present a valid
    // `X-Agentum-Identity-Sig` HMAC over the canonical identity claims. A missing
    // or invalid signature is rejected fail-CLOSED (401) BEFORE any identity is
    // trusted, any Cedar decision runs, or any upstream byte is sent — so an
    // untrusted co-located process cannot spoof a tier / customer on the loopback
    // port. When the mode is OFF (default) this block is skipped entirely and the
    // proxy trusts the headers (loopback-trust; see `extract_identity` docs).
    if state.require_signed_identity {
        let verified = match state.identity_hmac_key.as_deref() {
            Some(key) => verify_identity_signature(&headers, key),
            // Mode ON but no verification key available → cannot verify any
            // signature → fail-CLOSED for every request (deny-all, never trust
            // unverifiable claims).
            None => false,
        };
        if !verified {
            tracing::warn!(
                agent_id = %state.agent_id,
                "R22 identity verification ON: missing/invalid X-Agentum-Identity-Sig — rejecting (401)"
            );
            // Provider is unknown this early; OpenAI shape is the safe fallback
            // (SDK agents are the primary R22 consumers).
            let mut resp = deny_response(
                LlmProvider::OpenAi,
                "identity signature required: missing or invalid X-Agentum-Identity-Sig",
            );
            *resp.status_mut() = StatusCode::UNAUTHORIZED;
            return resp;
        }
    }

    let mut identity = extract_identity(&headers);

    // eP1a — mint ONE per-request correlation id, unconditionally, at the top
    // of the proxy handler. This `turn_id` joins every audit row for the same
    // governed turn: it is shipped as the `prompt_request_id` on `llm_call`
    // (so the masked-prompt row joins, even when prompt-capture is sampled out)
    // and as the first-class `turn_id` field on both `llm_end` emits
    // (non-streaming + streaming). Pure correlation id — no PII, no gating.
    let turn_id = uuid::Uuid::new_v4().to_string();

    // eP1b — start the per-request latency clock at the top of the handler,
    // right next to the `turn_id` mint. `Instant` is `Copy`, so it is cloned
    // into the streaming filter task before its `move` closure and read at
    // BOTH `llm_end` emit sites (non-streaming + streaming) as
    // `t0.elapsed().as_millis()`. Ungated, no PII — a pure timing primitive on
    // the `llm_end` row.
    let t0 = std::time::Instant::now();

    // The upstream URL host drives provider detection. The request path+query
    // are reconstructed from OriginalUri: axum's `*rest` wildcard captures the
    // path segment only; the query string lives on the original URI.
    let upstream_host = upstream_base
        .strip_prefix("https://")
        .or_else(|| upstream_base.strip_prefix("http://"))
        .unwrap_or(&upstream_base)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    // Preserve the query string so provider APIs that use query parameters
    // (e.g. ?stream=true, beta feature flags) are forwarded correctly.
    let upstream_path = match original_uri.query().filter(|q| !q.is_empty()) {
        Some(query) => format!("/{rest}?{query}"),
        None => format!("/{rest}"),
    };

    // ── Pre-flight Cedar decision on confirmed LLM requests ──────────────
    // F1 (R22-local): some internal LLM gateways serve the
    // OpenAI/Responses API under an INFIX path prefix like
    // `/gateway/chat/completions`. `detect_provider` matches on leading path
    // segments, so strip a configured prefix for DETECTION ONLY — the forwarded
    // `upstream_path` is unchanged. Comma-separated prefixes via
    // `PDP_PROXY_STRIP_PATH_PREFIX` (default empty ⇒ no behavior change, safe
    // for every existing deployment). Kept R22-local rather than broadening the
    // shared `detect_provider` (also consumed by the cloud gateway + endpoint
    // shield-proxy), which would change classification on those planes.
    // SHAPE-1: detection-path normalisation + operator-declared shape now live
    // in `crate::upstream_shape` (startup-resolved onto ProxyState) instead of a
    // per-request env read. Still R22-LOCAL: the shared `detect_provider` is
    // untouched, so the cloud gateway + endpoint shield-proxy are unaffected.
    let detection_path = state.shape_rules.detection_path(&provider, &upstream_path);
    let declared_hint = state.shape_rules.declared_shape(&provider, &detection_path);
    // `.or()` ORDER IS LOAD-BEARING: a declaration can only turn `None` into
    // `Some`, so the shared classifier's verdict always wins and an operator typo
    // can never re-shape a canonical path.
    let provider_hint = detect_provider(&upstream_host, &detection_path).or(declared_hint);
    let body_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
    // Precedence: X-Agentum-User-Id header > body["user"] > agent-only.
    // The body is already buffered above; this adds no I/O cost.
    if identity.user_id.is_none() {
        identity.user_id = extract_user_from_body(body_json.as_ref());
    }

    // AGN-2d: resolve declared dimensions (derived templates → defaults → enum
    // validation) THEN apply Stage-A identity-dimension PII masking, using the
    // live bundle's resolver inputs + per-dimension modes (both projected
    // centrally from the agent's identity schema; secret material stays agent-VPC
    // held). Raw `identity.dimensions` carries resolved values for Cedar; only
    // `identity.masked_dimensions` (what is shipped) is masked. No-schema agents
    // (empty bundle maps) are byte-for-byte unaffected.
    {
        let snapshot = state.engine.current_bundle_snapshot().unwrap_or_default();
        resolve_and_mask(&mut identity, &headers, &snapshot);
    }

    let confirmed = match (provider_hint, &body_json) {
        (Some(hint), Some(json)) => confirm_llm_request(hint, json).or_else(|| {
            // SHAPE-1: an INTERNAL gateway resolves model + account server-side
            // and legitimately omits the top-level `model` the shared confirm
            // requires. Relax that ONE precondition, and ONLY on a path the
            // operator declared — never globally, so real provider traffic on
            // other segments is unaffected. Structural markers stay mandatory.
            if declared_hint.is_some() {
                crate::upstream_shape::confirm_declared_shape(hint, json)
            } else {
                None
            }
        }),
        _ => None,
    };

    if let (Some(detected), Some(json)) = (confirmed, &body_json) {
        let model = json
            .get("model")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        let streaming = is_streaming_request(json);
        let tools_requested: Vec<String> = json
            .get("tools")
            .and_then(|t| t.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| {
                        t.get("name")
                            .or_else(|| t.get("function").and_then(|f| f.get("name")))
                            .and_then(|n| n.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();

        // Build the Cedar context: request meta + identity + merged
        // dimensions (reusing the decision-plane merge contract).
        let mut arguments = serde_json::Map::new();
        arguments.insert("model".to_string(), serde_json::json!(model));
        arguments.insert("streaming".to_string(), serde_json::json!(streaming));
        arguments.insert(
            "tools_requested".to_string(),
            serde_json::json!(tools_requested),
        );
        // R23 §7: the complete context v3 of an LLM request. The request
        // facts stay under `context.arguments` (projected like a tool call's
        // arguments; the HITL grant hash `arguments_hash` is over the raw
        // record, as before).
        let context = llm_request_context(
            &serde_json::Value::Object(arguments),
            &identity.session_id,
            identity.user_id.as_deref().unwrap_or(""),
            &identity.dimensions,
        );

        // Request-admission pre-flight. We deliberately use the `llm:` action
        // prefix (NOT `tool:chat.completion` as the R22 spec text suggested):
        // the PDP engine's `declared_tools` early-deny fences EVERY
        // `tool:<name>` action whose name is absent from the bundle's
        // `declared_tools` set (`engine.rs::check_declared_tools`). Since
        // `chat.completion` is never a declared *tool*, a `tool:`-prefixed
        // pre-flight would deny every request whenever the agent declares any
        // tools at all. The per-tool declared_tools/Cedar/arg gates run on the
        // RESPONSE side (Gate-1/2/3) where the real tool names appear — that
        // is the core enforcement value. The pre-flight is a coarse
        // request-admission check (model / streaming / dimensions) under the
        // `llm:` namespace, which bypasses the tool fence by design.
        let result = state.engine.authorize_with_context(
            &state.agent_id,
            "llm:chat.completion",
            if model.is_empty() {
                &upstream_path
            } else {
                &model
            },
            &context,
        );

        // ── HITL-4: pre-flight synchronous hold for human approval ───────────
        // `hitl_pending` from Cedar means: decision == "deny" AND a
        // `require_hitl` advice fired AND no live grant short-circuited. In
        // Enforce mode with a configured S2S client we HOLD the entire request
        // here (no upstream byte sent yet — this is the only checkpoint that can
        // pause; the streaming closure at `filter_streaming_response` cannot
        // pause mid-stream — tool results are blocked at delivery, and the
        // agent retries post-grant). On approval (grant over SSE) we forward; on
        // timeout / deny / create-failure we fail-CLOSED 403.
        if result.hitl_pending && state.mode == GatewayMode::Enforce {
            if let Some(hitl_client) = state.hitl_client.clone() {
                match preflight_hitl_hold(
                    &state,
                    &hitl_client,
                    &identity,
                    &context,
                    &result,
                    detected,
                    &model,
                    &upstream_path,
                    &upstream_host,
                    // eP1a — thread the governed-turn correlation id into every
                    // HITL audit emit so HITL deny/hold rows join the rest of the
                    // turn (the field was hardcoded `None` before).
                    &turn_id,
                )
                .await
                {
                    HitlHoldOutcome::Granted => {
                        // Approved within the window — fall through to the
                        // forward path below (skip the deny block).
                    }
                    HitlHoldOutcome::Denied(resp) => return resp,
                }
            } else {
                // No S2S client wired: cannot escalate → fail-CLOSED deny.
                tracing::warn!(
                    agent_id = %state.agent_id,
                    "R22 pre-flight require_hitl deny but no HITL client configured — denying"
                );
                let reason = result
                    .reason
                    .clone()
                    .unwrap_or_else(|| "human approval required (HITL not configured)".to_string());
                return deny_response(detected, &reason);
            }
        } else if result.decision != "allow" && state.mode == GatewayMode::Enforce {
            let reason = result
                .reason
                .clone()
                .unwrap_or_else(|| "denied by local policy".to_string());
            // Emit a blocked audit event for the whole request.
            state.shipper.send(crate::audit_shipper::AuditEventPayload {
                session_id: identity.session_id.clone(),
                event_type: "llm_tool_call_blocked".to_string(),
                outcome: Some("blocked".to_string()),
                tool: Some("chat.completion".to_string()),
                resource: Some(if model.is_empty() {
                    upstream_path.clone()
                } else {
                    model.clone()
                }),
                detail: Some(serde_json::json!({
                    "stage": "preflight",
                    "reason": reason,
                    "deny_code": result.deny_code,
                    "host": upstream_host,
                })),
                ts: Some(chrono::Utc::now().to_rfc3339()),
                agent_id: state.agent_id.clone(),
                policy_hash: Some(result.policy_hash.clone()),
                // PE-6 — full-bundle generation that governed this decision.
                bundle_hash: state.engine.bundle_content_hash(),
                decision_source: DECISION_SOURCE_PROXY.to_string(),
                // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
                dimensions: identity.masked_dimensions.clone(),
                pii_key_id: identity.pii_key_id.clone(),
                user_id: identity.user_id.clone(),
                display_name_plain: identity.display_name_plain.clone(),
                messages: None,
                prompt_request_id: None,
                turn_id: Some(turn_id.clone()),
                latency_ms: None,
                // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
                prompt_tokens: None,
                completion_tokens: None,
                cost_usd: None,
            });
            return deny_response(detected, &reason);
        }

        // ── SPEND: per-customer spend-budget pre-flight ──────────────
        // Deny a NEW request once this scope's rolling window has reached its
        // token/cost cap. Measurement is post-response (in the streaming +
        // non-streaming filters), so the turn that CROSSES the cap completes and
        // this fires on the FOLLOWING turn — a streaming turn cannot be halted
        // mid-stream. Fail-OPEN when no scope/budget applies (no declared primary
        // key, or none configured). Enforce-only: Observe never denies.
        if state.mode == GatewayMode::Enforce {
            let snapshot = state.engine.current_bundle_snapshot().unwrap_or_default();
            if let Some((scope, used_tokens, used_cost)) =
                spend_budget_denial(&state.agent_id, &snapshot, &identity.dimensions)
            {
                let reason = format!(
                    "spend budget exceeded for scope '{scope}': {used_tokens} tokens / ${used_cost:.4} used this window"
                );
                state.shipper.send(crate::audit_shipper::AuditEventPayload {
                    session_id: identity.session_id.clone(),
                    event_type: "llm_tool_call_blocked".to_string(),
                    outcome: Some("blocked".to_string()),
                    tool: Some("chat.completion".to_string()),
                    resource: Some(if model.is_empty() {
                        upstream_path.clone()
                    } else {
                        model.clone()
                    }),
                    detail: Some(serde_json::json!({
                        "stage": "spend_budget",
                        "reason": reason,
                        "deny_code": "deny_spend_budget_exceeded",
                        "scope": scope,
                        "used_tokens": used_tokens,
                        "used_cost_usd": used_cost,
                        "host": upstream_host,
                    })),
                    ts: Some(chrono::Utc::now().to_rfc3339()),
                    agent_id: state.agent_id.clone(),
                    policy_hash: None,
                    bundle_hash: state.engine.bundle_content_hash(),
                    decision_source: DECISION_SOURCE_PROXY.to_string(),
                    dimensions: identity.masked_dimensions.clone(),
                    pii_key_id: identity.pii_key_id.clone(),
                    user_id: identity.user_id.clone(),
                    display_name_plain: identity.display_name_plain.clone(),
                    messages: None,
                    prompt_request_id: None,
                    turn_id: Some(turn_id.clone()),
                    latency_ms: None,
                    prompt_tokens: None,
                    completion_tokens: None,
                    cost_usd: None,
                });
                return deny_response(detected, &reason);
            }
        }

        // ── VG-09b Phase 1: request-path DLP credential block ────────────
        // Mirror the cloud gateway's request-side DLP fold over the ALREADY-
        // buffered body (no extra copy). Only credential-class kinds 403
        // (`generic_high_entropy` / PII stay observe/warn — no false-positive
        // on vision data-URLs / embeddings). Mode-aware, gateway-consistent:
        //   * Enforce + Block → provider-shaped `deny_response` 403 + a durable
        //     block audit; the upstream is NEVER contacted (we return here,
        //     before the `llm_call` emit + forward).
        //   * Observe + Block → forward as today (fall through), but ship a
        //     `would_block: true` DLP audit so posture dashboards see it.
        // Env fallback = gateway parity (`DLP_ACTION_TABLE` block@high/critical
        // + `PROMPT_MIN_SEVERITY`, default high). Reuses the VG-01 stale-bundle
        // deny-audit convention: `outcome: blocked`, `detail.stage = "dlp"`,
        // `detail.dlp_kinds`, `detail.deny_code = "deny_dlp"`, joined by turn_id.
        {
            let dlp_ctx = PdpMitmContext::with_identity_pii(
                state.mode,
                state.shipper.clone(),
                identity.masked_dimensions.clone(),
                identity.user_id.clone(),
                identity.pii_key_id.clone(),
            );
            // VG-09b-P2-S3a/S3b: resolve the block decision from the DLP layers —
            // the AGENT-LEVEL `bundle.dlp` baseline PLUS the per-customer
            // `bundle.dlp_by_scope` entry for THIS request's customer scope —
            // composed TIGHTEN-ONLY with the hard credential floor (env fallback
            // when no layers, byte-identical P1). The customer scope value is
            // read SCHEMA-DRIVEN off the bundle's `identity_model_primary_key`
            // dimension (no hardcoded `customer_id`), mirroring the tier_by_scope
            // resolve. Snapshot the live bundle here into OWNED clones (no ArcSwap
            // guard held across the later `.await`, per the lock-across-await rule).
            let (agent_dlp, customer_dlp) = match state.engine.current_bundle_snapshot() {
                Some(b) => {
                    let agent = b.dlp.clone();
                    let customer = b
                        .identity_model_primary_key
                        .as_deref()
                        .and_then(|pk| identity.dimensions.get(pk))
                        .filter(|v| !v.is_empty())
                        .and_then(|scope_val| b.dlp_by_scope.get(scope_val))
                        .cloned();
                    (agent, customer)
                }
                None => (None, None),
            };
            let mut dlp_layers: Vec<&crate::state::DlpBundleConfig> = Vec::new();
            if let Some(a) = agent_dlp.as_ref() {
                dlp_layers.push(a);
            }
            if let Some(c) = customer_dlp.as_ref() {
                dlp_layers.push(c);
            }
            let dlp_outcome = run_request_dlp_scan(
                detected,
                &body_bytes,
                &dlp_ctx,
                &state.agent_id,
                &identity.session_id,
                // R22 `ProxyState` carries no per-request tenant; the block
                // decision does not depend on it (the scan's audit rows fall
                // back to the empty/device-context tenant, matching the other
                // R22 emits which also omit it).
                "",
                &upstream_host,
                &dlp_layers,
            );
            if let DlpDecision::Block { severity, kinds } = &dlp_outcome {
                let reason = format!("dlp:{}", kinds.join(","));
                let enforce = state.mode == GatewayMode::Enforce;
                state.shipper.send(crate::audit_shipper::AuditEventPayload {
                    session_id: identity.session_id.clone(),
                    event_type: "llm_tool_call_blocked".to_string(),
                    outcome: Some(if enforce { "blocked" } else { "would_block" }.to_string()),
                    tool: Some("chat.completion".to_string()),
                    resource: Some(if model.is_empty() {
                        upstream_path.clone()
                    } else {
                        model.clone()
                    }),
                    detail: Some(serde_json::json!({
                        "stage": "dlp",
                        "dlp_kinds": kinds,
                        "deny_code": "deny_dlp",
                        "severity": format!("{severity:?}"),
                        "reason": reason.clone(),
                        "host": upstream_host,
                        // Observe-mode signal: the request WAS forwarded but
                        // would have been blocked under Enforce.
                        "would_block": !enforce,
                    })),
                    ts: Some(chrono::Utc::now().to_rfc3339()),
                    agent_id: state.agent_id.clone(),
                    policy_hash: Some(result.policy_hash.clone()),
                    // PE-6 — full-bundle generation that governed this decision.
                    bundle_hash: state.engine.bundle_content_hash(),
                    decision_source: DECISION_SOURCE_PROXY.to_string(),
                    dimensions: identity.masked_dimensions.clone(),
                    pii_key_id: identity.pii_key_id.clone(),
                    user_id: identity.user_id.clone(),
                    display_name_plain: identity.display_name_plain.clone(),
                    messages: None,
                    prompt_request_id: None,
                    turn_id: Some(turn_id.clone()),
                    latency_ms: None,
                    prompt_tokens: None,
                    completion_tokens: None,
                    cost_usd: None,
                });
                if enforce {
                    tracing::warn!(
                        agent_id = %state.agent_id,
                        dlp_kinds = ?kinds,
                        "R22 request-path DLP gate FIRED — failing closed (upstream NOT contacted)"
                    );
                    return deny_response(detected, &format!("blocked by DLP: {reason}"));
                }
            }
        }

        // eP0b — capture the PII-masked REQUEST prompt off the already-buffered
        // body and attach it to the `llm_call` event so central persists an
        // `llm_prompt_observed` row (R22 prompt parity with the SDK). Pure CPU
        // on bytes we already hold — no extra I/O, never blocks egress. `None`
        // when the body isn't a recognised prompt shape (e.g. embeddings) so
        // non-chat calls add no prompt row. A fresh UUID correlates this masked
        // prompt with the `llm_end` row for the same request.
        //
        // eP0c — the capture mode is now the per-tenant operator toggle flowed
        // through the bundle (`prompt_capture_mode`), replacing the hardcoded
        // Redacted. `from_wire` parses it and falls back to the always-on
        // Redacted floor on unknown/empty (central already tier-gates raw and
        // clamps none→redacted, so this is `redacted` or `raw`). The bundle is
        // the contract — R22 has no DB.
        //
        // eP0e — the prompt-CAPTURE attach is sampled per the per-tenant
        // `prompt_capture_sample_rate` (also flowed through the bundle). We draw
        // one rng value in [0,1) and SKIP the masked-prompt capture when
        // `draw >= sample_rate` (at 1.0 always captures since draw < 1.0; at 0.0
        // never; at 0.5 ~half). Only the prompt-CAPTURE is sampled out — the
        // `llm_call` decision/metadata event below is UNAFFECTED. Cheap: one
        // rng draw on the already-buffered path, before the redaction CPU work.
        let bundle_snapshot = state.engine.current_bundle_snapshot();
        let capture_mode = agentum_core::tier_limits::PromptCaptureMode::from_wire(
            &bundle_snapshot
                .as_ref()
                .map(|b| b.prompt_capture_mode.clone())
                .unwrap_or_default(),
        );
        let sample_rate = bundle_snapshot
            .as_ref()
            .map(|b| b.prompt_capture_sample_rate)
            .unwrap_or(1.0);
        let capture_sampled_in = rand::random::<f64>() < sample_rate;
        let masked_messages = if capture_sampled_in {
            agentum_mitm_core::body_filter::redact_request_messages(
                detected,
                &body_bytes,
                capture_mode,
            )
            .map(|msgs| {
                msgs.into_iter()
                    .map(crate::audit_shipper::ShippedRedactedMessage::from)
                    .collect::<Vec<_>>()
            })
        } else {
            None
        };
        // eP1a — the eP0b prompt-capture REUSES the top-level `turn_id` as its
        // `prompt_request_id` (instead of minting a fresh UUID only when capture
        // is sampled in). This makes the masked-prompt row join the `llm_end`
        // row by `turn_id` even when capture is sampled out, and keeps
        // `prompt_request_id == turn_id` for the whole request.
        let prompt_request_id = Some(turn_id.clone());

        // Pre-flight passed (or Observe mode): record the outbound LLM call.
        // In Observe mode a denied decision still forwards, so the outcome
        // distinguishes "ok" from "would_block" for posture dashboards.
        state.shipper.send(crate::audit_shipper::AuditEventPayload {
            session_id: identity.session_id.clone(),
            event_type: "llm_call".to_string(),
            outcome: Some(if result.decision == "allow" {
                "ok".to_string()
            } else {
                "would_block".to_string()
            }),
            tool: Some("chat.completion".to_string()),
            resource: Some(if model.is_empty() {
                upstream_path.clone()
            } else {
                model.clone()
            }),
            detail: Some(serde_json::json!({
                "host": upstream_host,
                "model": model,
                "streaming": streaming,
                "tools_requested": tools_requested,
                "user_id": identity.user_id,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: state.agent_id.clone(),
            policy_hash: Some(result.policy_hash.clone()),
            // PE-6 — full-bundle generation that governed this decision.
            bundle_hash: state.engine.bundle_content_hash(),
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
            dimensions: identity.masked_dimensions.clone(),
            pii_key_id: identity.pii_key_id.clone(),
            user_id: identity.user_id.clone(),
            display_name_plain: identity.display_name_plain.clone(),
            messages: masked_messages,
            prompt_request_id,
            // eP1a: stamp the turn_id COLUMN on llm_call too (not only as the
            // prompt_request_id) so every governed-turn row joins on one key.
            turn_id: Some(turn_id.clone()),
            // eP1b — latency is measured at `llm_end`, not on the pre-flight
            // `llm_call` event.
            latency_ms: None,
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
    }

    // ── VG-37b: fail-CLOSED gate for unconfirmed requests ────────────────
    // An unconfirmed pattern (`confirmed.is_none()`: `detect_provider` None OR
    // body parse failed OR `confirm_llm_request` found no marker) is DENIED by
    // default (fail-CLOSED). This flips the old fail-OPEN posture where such
    // requests were forwarded upstream unmodified.
    //
    //   * The branch key is `confirmed.is_none()` ONLY — it MUST NOT couple to
    //     `is_streaming_request` (VG-37a, deferred). A CONFIRMED streaming turn
    //     (`stream:true` + valid model+messages) never reaches this block and
    //     flows to the normal filter/forward path unchanged.
    //   * Mode-gate is mandatory: this deny runs ONLY under Enforce. In Observe
    //     (or when the operator opted OUT via `PDP_PROXY_PASSTHROUGH_ALLOW`) the
    //     request falls through to the forward below and is audited as
    //     `passthrough` with `would_block: true`. A mode-BLIND flip would make
    //     Observe deployments start blocking.
    //   * The deny runs BEFORE the upstream forward: the provider is NEVER
    //     contacted. Reuses the VG-01 stale-gate convention (ProxyState field →
    //     no-upstream-contact deny + audit with a `deny_code`).
    //
    // `allow_unconfirmed_passthrough` resolves `PDP_PROXY_PASSTHROUGH_ALLOW`
    // (opt-OUT) with legacy `PDP_PROXY_PASSTHROUGH_DENY` back-compat in
    // `Config::proxy_allow_unconfirmed_passthrough()`.
    if confirmed.is_none()
        && state.mode == GatewayMode::Enforce
        && !state.allow_unconfirmed_passthrough
    {
        state.shipper.send(crate::audit_shipper::AuditEventPayload {
            session_id: identity.session_id.clone(),
            event_type: "llm_passthrough_unconfirmed".to_string(),
            outcome: Some("blocked_unconfirmed".to_string()),
            tool: None,
            resource: Some(upstream_path.clone()),
            detail: Some(serde_json::json!({
                "host": upstream_host,
                "path": upstream_path,
                "deny_code": "deny_unconfirmed_passthrough",
                // Actually blocked (Enforce) — not a "would" signal.
                "would_block": false,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: state.agent_id.clone(),
            policy_hash: None,
            // PE-6 — full-bundle generation in force at this emit.
            bundle_hash: state.engine.bundle_content_hash(),
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
            dimensions: identity.masked_dimensions.clone(),
            pii_key_id: identity.pii_key_id.clone(),
            user_id: identity.user_id.clone(),
            display_name_plain: identity.display_name_plain.clone(),
            messages: None,
            prompt_request_id: None,
            turn_id: Some(turn_id.clone()),
            latency_ms: None,
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
        tracing::warn!(
            agent_id = %state.agent_id,
            path = %upstream_path,
            "R22 unconfirmed-passthrough gate FIRED — failing closed (upstream NOT contacted)"
        );
        // Provider is unknown at this point (confirm returned None) — use OpenAI
        // shape as the safe fallback since SDK agents are the primary R22
        // consumers and expect OpenAI-compatible error envelopes.
        return deny_response(
            LlmProvider::OpenAi,
            "request pattern not recognised by R22 proxy; \
             blocked by fail-closed unconfirmed-passthrough policy \
             (set PDP_PROXY_PASSTHROUGH_ALLOW=1 to opt out)",
        );
    }

    // ── SEAM-2: PII egress masking of the OUTBOUND request body ──────────
    // When the "Advanced PII Masking" add-on is enabled for this agent, redact
    // PII from the request body BEFORE it is proxied upstream, so the
    // third-party LLM receives redacted PII (not just the audit copy). Reuses
    // the SAME `agentum-dlp` detector/redactor the audit-copy masking uses
    // (`redact_egress_body` in `agentum-mitm-core`) for byte-consistency.
    //
    // Gating (default-safe): ON only when the bundle's `enabled_addons` list
    // contains `addon.policy.pii-advanced`. When the add-on is not enabled (or
    // the bundle carries an empty list) egress masking is OFF and the forwarded
    // body is the agent's original bytes — an un-opted-in agent is byte-for-byte
    // unaffected. Fail-safe: `redact_egress_body` returns `None` for a non-JSON
    // or PII-free body, so we forward the original in those cases too and the
    // DLP path can never corrupt a body it doesn't understand or crash the proxy.
    //
    // Cedar / audit are UNCHANGED: the pre-flight decision + prompt-capture ran
    // above on the original `body_bytes`; only the forwarded copy is masked here.
    let egress_body: Vec<u8> = {
        let pii_egress_enabled = state
            .engine
            .current_bundle_snapshot()
            .map(|b| b.enabled_addons.iter().any(|a| a == ADDON_PII_ADVANCED))
            .unwrap_or(false);
        if pii_egress_enabled {
            // DLP-2: this runs BEFORE the MitmContext is built, so resolve the
            // DLP scope directly. Owned, because the bundle snapshot is a temporary.
            let egress_scope: Option<String> = state
                .engine
                .current_bundle_snapshot()
                .and_then(|b| b.identity_model_primary_key.clone())
                .and_then(|pk| identity.dimensions.get(&pk).cloned())
                .filter(|v| !v.is_empty());
            match agentum_mitm_core::body_filter::redact_egress_body(
                &body_bytes,
                egress_scope.as_deref(),
            ) {
                Some(masked) => {
                    tracing::debug!(
                        agent_id = %state.agent_id,
                        "R22 PII egress masking: redacted PII from outbound request body"
                    );
                    masked
                }
                // PII-free or non-JSON → forward original (no-op, fail-safe).
                None => body_bytes.to_vec(),
            }
        } else {
            body_bytes.to_vec()
        }
    };

    // ── Forward to upstream ──────────────────────────────────────────────
    let upstream_url = format!("{upstream_base}{upstream_path}");
    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return upstream_error(StatusCode::BAD_REQUEST, "invalid HTTP method"),
    };
    let mut req = state.client.request(reqwest_method, &upstream_url);
    // Forward original headers minus X-Agentum-* and hop-by-hop. Authorization
    // passes through untouched (the app's provider key) — UNLESS it carries an
    // `agentum://SECRET/<lease_id>` vault placeholder, in which case PDPC-A
    // resolves it out-of-process here and substitutes the real secret BEFORE
    // forwarding. The agent never holds plaintext; the resolved value is never
    // echoed back into any X-Agentum-* header.
    //
    // Provider for the fail-CLOSED error envelope: prefer the detected/confirmed
    // provider, else fall back to OpenAI (the primary R22 SDK consumer shape).
    let fail_closed_provider = confirmed.unwrap_or(LlmProvider::OpenAi);
    for (name, value) in headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        // X-Agentum-* headers are dropped entirely (never echo resolved
        // plaintext into them); hop-by-hop are stripped per the proxy contract.
        if lname.starts_with("x-agentum-") || HOP_BY_HOP.contains(&lname.as_str()) {
            continue;
        }

        // Fast path: header value is valid UTF-8 and contains a vault
        // placeholder → resolve + substitute. Non-UTF-8 or no-marker values are
        // forwarded verbatim.
        if let Ok(val_str) = value.to_str() {
            if val_str.contains(VAULT_PLACEHOLDER_MARKER) {
                let Some(vault) = state.vault_client.as_ref() else {
                    // Resolution disabled: do NOT forward the placeholder
                    // upstream (it would leak the lease and definitely fail
                    // auth). Fail-CLOSED.
                    return vault_resolve_failed_response(
                        fail_closed_provider,
                        "vault placeholder present but R22 vault resolution is disabled",
                    );
                };
                // Extract the placeholder token (the marker plus the lease id
                // that follows it) and resolve it. We resolve the whole header
                // value's embedded placeholder, then splice the secret back in
                // place of the placeholder substring so any prefix (e.g.
                // `Bearer `) is preserved.
                let placeholder = extract_vault_placeholder(val_str);
                // VAULT-V2: pass the bound agent so central enforces the lease
                // belongs to this agent before returning plaintext.
                let secret = match vault.resolve(placeholder, &state.agent_id).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(
                            header = %lname,
                            error = %e,
                            "R22 vault placeholder resolution failed — failing CLOSED (401)"
                        );
                        return vault_resolve_failed_response(
                            fail_closed_provider,
                            "vault placeholder resolution failed",
                        );
                    }
                };
                let resolved = val_str.replacen(placeholder, &secret, 1);
                match reqwest::header::HeaderValue::from_str(&resolved) {
                    Ok(hv) => {
                        req = req.header(name, hv);
                        continue;
                    }
                    Err(_) => {
                        // Resolved secret is not a valid header value — do NOT
                        // forward the placeholder as a fallback. Fail-CLOSED.
                        return vault_resolve_failed_response(
                            fail_closed_provider,
                            "resolved vault secret is not a valid header value",
                        );
                    }
                }
            }
        }
        req = req.header(name, value);
    }
    // SEAM-2: forward the (possibly PII-masked) egress body computed above.
    let req = req.body(egress_body);

    let upstream_resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request to {upstream_host} failed: {e}"),
            );
        }
    };

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();

    // Determine whether this is a confirmed LLM response we should filter.
    // Non-LLM requests (e.g. /models, /tokenize, embeddings with unusual shape)
    // are forwarded verbatim but we always emit an audit event so the governance
    // trail has no silent gaps.
    //
    // VG-37b: the fail-closed deny path is handled BEFORE the upstream forward
    // above; reaching here with `confirmed.is_none()` means the unconfirmed
    // request was forwarded because we are in Observe mode OR the operator opted
    // OUT (`PDP_PROXY_PASSTHROUGH_ALLOW`). Emit `would_block: true` so posture
    // dashboards see the unconfirmed passthrough the fail-closed policy targets.
    if confirmed.is_none() {
        state.shipper.send(crate::audit_shipper::AuditEventPayload {
            session_id: identity.session_id.clone(),
            event_type: "llm_passthrough_unconfirmed".to_string(),
            outcome: Some("passthrough".to_string()),
            tool: None,
            resource: Some(upstream_path.clone()),
            detail: Some(serde_json::json!({
                "host": upstream_host,
                "path": upstream_path,
                "status": status.as_u16(),
                "deny_code": "deny_unconfirmed_passthrough",
                // Forwarded (Observe or opt-out) but the fail-closed policy
                // targets this pattern under Enforce.
                "would_block": true,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: state.agent_id.clone(),
            policy_hash: None,
            // PE-6 — full-bundle generation in force at this emit.
            bundle_hash: state.engine.bundle_content_hash(),
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
            dimensions: identity.masked_dimensions.clone(),
            pii_key_id: identity.pii_key_id.clone(),
            user_id: identity.user_id.clone(),
            display_name_plain: identity.display_name_plain.clone(),
            messages: None,
            prompt_request_id: None,
            turn_id: Some(turn_id.clone()),
            latency_ms: None,
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });
        return passthrough_response(status, &resp_headers, upstream_resp).await;
    }

    let detected = confirmed.unwrap_or(LlmProvider::OpenAi);
    let streaming = body_json
        .as_ref()
        .map(is_streaming_request)
        .unwrap_or(false);
    // eP1c (live-found) — re-derive the real request model here (the earlier
    // `model` binding at the pre-flight Cedar block is out of scope) so the
    // response filters can stamp the governed-turn record's `model` field with
    // the model (e.g. `deepseek-chat`) rather than the upstream host.
    let model = body_json
        .as_ref()
        .and_then(|json| json.get("model"))
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();

    // Build the per-request MitmContext from the live bundle.
    let bundle = state.engine.current_bundle_snapshot().unwrap_or_default();
    // eP1c — read the per-tenant `behavior_analytics` opt-in from the live
    // bundle (eP0c flowed it through the EnforcementBundle, content-hashed so a
    // flip reloads the PDP). When ON, the response handlers emit a SECOND
    // `llm_turn_observed` behavior record after the `llm_end` event. When OFF
    // (default + any snapshot miss above collapses to `EnforcementBundle::
    // default()` → `behavior_analytics = false`), nothing extra ships and the
    // turn is byte-for-byte identical to today. MIRRORS the `prompt_capture_mode`
    // bundle read above.
    let behavior_analytics = bundle.behavior_analytics;
    // SCOPE-1: narrow the tool surface to this request's scope. Resolved from
    // the RAW dimensions (see `tool_scope_from_dims`). Empty per-scope maps borrow
    // the agent-level values unchanged, so this is byte-identical for every
    // existing deployment.
    let tool_scope = tool_scope_from_dims(&bundle, &identity.dimensions);
    // DLP-2: per-tenant DLP patterns (different key than the tool surface — see
    // `dlp_scope_from_dims`).
    let dlp_scope = dlp_scope_from_dims(&bundle, &identity.dimensions);
    let scoped_declared = crate::engine::effective_declared_tools(&bundle, tool_scope);
    let declared_tools: Vec<String> = scoped_declared.iter().cloned().collect();
    // FENCE: surface an INERT Gate-1 (unset posture → Inherit + empty
    // declared_tools ⇒ every tool passes) exactly once per process. Visibility
    // only — never changes the decision.
    crate::mitm_ctx::warn_if_fence_inert(bundle.governance_posture, declared_tools.len());
    // SCHEMA-DIM-PII-R22: the MitmContext's dimensions feed ONLY the `emit_*`
    // audit hooks (tool-decision rows) — not Cedar (the streaming `cedar_check`
    // closure builds its own context from the RAW `identity.dimensions`). So
    // thread the Stage-A-masked copy + the masking fingerprint here.
    // GOVERNED-CAPABILITY-LIFECYCLE Phase A.2: thread the agent's governance
    // posture (from the live bundle) into the MitmContext so the body parser's
    // Gate-1 declared-tools fence enforces it on the proxied stream. The bundle
    // carries `None` for an agent that has not adopted the lifecycle → mapped to
    // Inherit → the EXACT legacy fence (this path is byte-for-byte unchanged for
    // those agents).
    let ctx = PdpMitmContext::with_posture(
        state.mode,
        state.shipper.clone(),
        identity.masked_dimensions.clone(),
        identity.user_id.clone(),
        identity.pii_key_id.clone(),
        bundle.governance_posture,
    )
    .with_dlp_scope(dlp_scope);

    if streaming {
        filter_streaming_response(
            detected,
            status,
            &resp_headers,
            upstream_resp,
            &state,
            &identity,
            &declared_tools,
            &ctx,
            &upstream_host,
            &model,
            &turn_id,
            t0,
            behavior_analytics,
        )
        .await
    } else {
        filter_non_streaming_response(
            detected,
            status,
            &resp_headers,
            upstream_resp,
            &state,
            &identity,
            &declared_tools,
            &ctx,
            &upstream_host,
            &model,
            &turn_id,
            t0,
            behavior_analytics,
        )
        .await
    }
}

// ─────────────────────────────────────────────────────────────────────────
// S5-C — network-level MCP execution governance (`/proxy/mcp/<server_id>/...`)
// ─────────────────────────────────────────────────────────────────────────

/// Resolve the real upstream MCP base URL for a canonical `server_id`.
///
/// Resolution order (fail-CLOSED — an unresolved server is a 502, NEVER a blind
/// forward):
/// 1. The enforcement bundle's `mcp_servers` map — a manifest whose
///    `server_id` matches (Phase-1 canonical id), else a manifest keyed by that
///    exact name. The bundle already carries per-server URLs, so a registered +
///    granted server is resolvable with zero config.
/// 2. Env allowlist: `PDP_MCP_UPSTREAM_<SANITIZED_SERVER_ID>` (uppercased,
///    non-alphanumerics → `_`), then a `PDP_MCP_UPSTREAMS` JSON object keyed by
///    the raw `server_id` (handles UUID ids that aren't env-key-safe).
fn resolve_mcp_upstream(state: &ProxyState, server_id: &str) -> Option<String> {
    if let Some(bundle) = state.engine.current_bundle_snapshot() {
        // Prefer the canonical server_id match.
        if let Some(url) = bundle.mcp_servers.values().find_map(|m| {
            if m.server_id.as_deref() == Some(server_id) && !m.url.trim().is_empty() {
                Some(m.url.trim().trim_end_matches('/').to_string())
            } else {
                None
            }
        }) {
            return Some(url);
        }
        // Fall back to the map key (server name) matching the path segment.
        if let Some(m) = bundle.mcp_servers.get(server_id) {
            if !m.url.trim().is_empty() {
                return Some(m.url.trim().trim_end_matches('/').to_string());
            }
        }
    }
    resolve_mcp_upstream_env(server_id)
}

/// Env-based upstream resolution for [`resolve_mcp_upstream`] — kept separate so
/// it is unit-testable without a live engine/bundle.
fn resolve_mcp_upstream_env(server_id: &str) -> Option<String> {
    if server_id.is_empty() {
        return None;
    }
    // Per-server env: sanitize the id to an env-key-safe token so a crafted
    // path segment can't smuggle a weird env-var name.
    let token: String = server_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if let Ok(val) = std::env::var(format!("PDP_MCP_UPSTREAM_{token}")) {
        let val = val.trim();
        if !val.is_empty() {
            return Some(val.trim_end_matches('/').to_string());
        }
    }
    // JSON map keyed by the RAW server_id (UUID-safe).
    if let Ok(raw) = std::env::var("PDP_MCP_UPSTREAMS") {
        if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) {
            if let Some(url) = map.get(server_id) {
                let url = url.trim();
                if !url.is_empty() {
                    return Some(url.trim_end_matches('/').to_string());
                }
            }
        }
    }
    None
}

/// Build an in-band JSON-RPC 2.0 error response (HTTP 200) for a policy deny.
/// MCP transports carry errors in-band, so a blocked `tools/call` returns a
/// well-formed error object echoing the request `id` rather than an HTTP error.
fn mcp_jsonrpc_error(id: serde_json::Value, reason: &str) -> Response {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": format!("blocked by policy: {reason}"),
        }
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// Fail-CLOSED 502 for an *allowed* MCP call whose upstream can't be resolved
/// (not in the bundle and no `PDP_MCP_UPSTREAM_*` / `PDP_MCP_UPSTREAMS` map).
/// Only reachable AFTER the fence allows (BUG-2): an ungranted server is denied
/// in-band before we ever try to resolve an upstream.
fn mcp_unresolvable_upstream(server_id: &str) -> Response {
    upstream_error(
        StatusCode::BAD_GATEWAY,
        &format!(
            "unknown MCP server {server_id:?}: not in the enforcement bundle \
             and no PDP_MCP_UPSTREAM_* / PDP_MCP_UPSTREAMS mapping"
        ),
    )
}

/// Extract the JSON-RPC `id` to echo on an in-band error (Number/String/Null).
/// Absent → `null` per the JSON-RPC spec for un-correlatable errors.
fn jsonrpc_id(body_json: Option<&serde_json::Value>) -> serde_json::Value {
    body_json
        .and_then(|v| v.get("id"))
        .cloned()
        .unwrap_or(serde_json::Value::Null)
}

/// Emit an MCP audit event on the R22 proxy plane. Mirrors the field shape of
/// the other R22 audit emits (`emit_hitl_audit` / the `llm_end` row) so
/// dashboards key off one shape; `decision_source` stays `proxy` since this is
/// the R22 binary. Dimensions are the Stage-A-masked copy.
fn emit_mcp_audit(
    state: &ProxyState,
    identity: &IdentityCtx,
    event_type: &str,
    outcome: &str,
    resource: &str,
    tool: Option<&str>,
    detail: serde_json::Value,
) {
    state.shipper.send(crate::audit_shipper::AuditEventPayload {
        session_id: identity.session_id.clone(),
        event_type: event_type.to_string(),
        outcome: Some(outcome.to_string()),
        tool: tool.map(str::to_string),
        resource: Some(resource.to_string()),
        detail: Some(detail),
        ts: Some(chrono::Utc::now().to_rfc3339()),
        agent_id: state.agent_id.clone(),
        policy_hash: None,
        // PE-6 — full-bundle generation in force at this emit.
        bundle_hash: state.engine.bundle_content_hash(),
        decision_source: DECISION_SOURCE_PROXY.to_string(),
        dimensions: identity.masked_dimensions.clone(),
        pii_key_id: identity.pii_key_id.clone(),
        user_id: identity.user_id.clone(),
        display_name_plain: identity.display_name_plain.clone(),
        messages: None,
        prompt_request_id: None,
        turn_id: None,
        latency_ms: None,
        prompt_tokens: None,
        completion_tokens: None,
        cost_usd: None,
    });
}

/// US-7b (R5): emit the observe-driven custom-MCP-server signal. Fired when an
/// MCP tool call targets a server that is NOT in the EFFECTIVE granted set (an
/// ungoverned/custom server the user configured on the agent). Rides the
/// existing `mcp_tool_deny` audit event (no new AuditEventType / no frontend
/// action-vocabulary churn) but tags `detail.custom_server_observed = true` +
/// the observed server name/url + resolved scope so central's `/audit/batch`
/// ingest upserts a pending `mcp_server_proposals` row (idempotent). This is the
/// OBSERVE half of observe→operator-approve (US-7c does the approve). The tool
/// call itself is STILL DENIED by the caller — observing is not allowing.
///
/// PDP stays sync/DB-free: it only ships the audit event; the Postgres upsert
/// happens centrally on ingest.
fn emit_mcp_custom_server_observed(
    state: &ProxyState,
    identity: &IdentityCtx,
    observed_server: &str,
    observed_url: Option<&str>,
    tool: Option<&str>,
    resource: &str,
) {
    // Resolve the request's PRIMARY scope (dimension + raw value) from the
    // bundle's `identity_model_primary_key` so the proposal is scope-attributed
    // (the operator sees WHICH customer/tier/user's config surfaced the server).
    // Empty when the agent declares no primary scope dimension.
    let bundle = state.engine.current_bundle_snapshot().unwrap_or_default();
    let (scope_dimension, scope_value) = match bundle
        .identity_model_primary_key
        .as_deref()
        .filter(|d| !d.is_empty())
    {
        Some(dim) => (
            dim.to_string(),
            identity.dimensions.get(dim).cloned().unwrap_or_default(),
        ),
        None => (String::new(), String::new()),
    };
    emit_mcp_audit(
        state,
        identity,
        "mcp_tool_deny",
        "deny",
        resource,
        tool,
        serde_json::json!({
            // Central's `/audit/batch` ingest keys the proposal upsert off this
            // marker — a plain `mcp_tool_deny` without it never touches the
            // proposal table.
            "custom_server_observed": true,
            "server_id": observed_server,
            "server_name": observed_server,
            "server_url": observed_url.unwrap_or(""),
            "scope_dimension": scope_dimension,
            "scope_value": scope_value,
            "reason": "MCP server not granted (observed custom server)",
            "grant_denied": true,
        }),
    );
}

/// Fire-and-forget MCP session report to central's
/// `POST /api/v1/mcp/sessions/report` (S5-A contract). Best-effort: a report
/// failure must NEVER break the agent's MCP hop, so this spawns a detached task
/// and swallows errors. Disabled (no-op) when the audit API key is unset. The
/// `session_id` is the agent-attested `X-Agentum-Session-Id`; when absent we
/// derive a stable per-(agent, server) id so central still sees one session row
/// instead of dropping the report on an empty id.
fn report_mcp_session(
    state: &ProxyState,
    identity: &IdentityCtx,
    mcp_server_url: &str,
    mcp_server_name: &str,
    event: &str,
    tool_name: Option<&str>,
) {
    let Some(api_key) = state.audit_api_key.clone().filter(|k| !k.is_empty()) else {
        return;
    };
    let session_id = if identity.session_id.trim().is_empty() {
        // No agent-attested session id — derive a stable per-connection token
        // from the agent + server so central keys one session, not many.
        format!("r22-mcp-{}-{}", state.agent_id, mcp_server_name)
    } else {
        identity.session_id.clone()
    };
    let url = format!(
        "{}/api/v1/mcp/sessions/report",
        state.gateway_url.trim_end_matches('/')
    );
    let client = state.client.clone();
    let agent_id = state.agent_id.clone();
    let body = serde_json::json!({
        "session_id": session_id,
        "agent_id": agent_id,
        "mcp_server_url": mcp_server_url,
        "mcp_server_name": mcp_server_name,
        "transport": "http",
        "event": event,
        "tool_name": tool_name,
    });
    tokio::spawn(async move {
        // Same `x-api-key` auth the audit shipper uses for `/audit/ingest`.
        if let Err(e) = client
            .post(&url)
            .header("x-api-key", api_key)
            .json(&body)
            .send()
            .await
        {
            tracing::debug!(error = %e, "R22 MCP session report failed (best-effort)");
        }
    });
}

/// Forward an MCP request to the resolved upstream and stream the response back
/// verbatim. `x-agentum-*` and hop-by-hop headers are stripped; the buffered
/// request body is forwarded unchanged.
async fn forward_mcp(
    state: &ProxyState,
    upstream_base: &str,
    subpath: &str,
    original_uri: &axum::http::Uri,
    method: &Method,
    headers: &HeaderMap,
    body_bytes: &[u8],
) -> Response {
    // An empty subpath must NOT append a trailing `/` — the bundle URL is the
    // full registered MCP endpoint (e.g. `https://host/github`) and appending a
    // slash would miss the exact upstream path.
    let query = original_uri.query().filter(|q| !q.is_empty());
    let upstream_path = match (subpath.is_empty(), query) {
        (true, None) => String::new(),
        (true, Some(q)) => format!("?{q}"),
        (false, None) => format!("/{subpath}"),
        (false, Some(q)) => format!("/{subpath}?{q}"),
    };
    let upstream_url = format!("{upstream_base}{upstream_path}");
    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return upstream_error(StatusCode::BAD_REQUEST, "invalid HTTP method"),
    };
    let mut req = state.client.request(reqwest_method, &upstream_url);
    for (name, value) in headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if lname.starts_with("x-agentum-") || HOP_BY_HOP.contains(&lname.as_str()) {
            continue;
        }
        req = req.header(name, value);
    }
    let upstream_resp = match req.body(body_bytes.to_vec()).send().await {
        Ok(r) => r,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream MCP request failed: {e}"),
            )
        }
    };
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    passthrough_response(status, &resp_headers, upstream_resp).await
}

/// S5-C — network-level MCP execution governance handler. Dispatched from
/// [`handle_proxy`] for `/proxy/mcp/<server_id>/<subpath>`; `rest` is the
/// `<server_id>/<subpath>` tail.
///
/// Flow:
/// - Parse the JSON-RPC body. A `tools/call` runs the SAME grant + Cedar MCP
///   fence [`mcp_fence_decision`] the response-side gate uses; on ALLOW it
///   forwards to the resolved upstream + audits `mcp_tool_call` + reports a
///   `call` session, on DENY it returns an in-band JSON-RPC error (HTTP 200) +
///   audits `mcp_tool_deny` and NEVER forwards.
/// - `initialize` forwards + reports an `initialize` session.
/// - `tools/list` / `ping` / other methods forward unchanged.
///
/// PDP stays DB-free (L01): all state comes from the bundle + env; Cedar is
/// evaluated synchronously.
async fn handle_mcp_proxy(
    state: ProxyState,
    rest: String,
    original_uri: axum::http::Uri,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Split `<server_id>/<subpath>` (subpath may be empty).
    let (server_id, subpath) = match rest.split_once('/') {
        Some((sid, sub)) => (sid.to_string(), sub.to_string()),
        None => (rest.clone(), String::new()),
    };
    if server_id.is_empty() {
        return upstream_error(
            StatusCode::BAD_REQUEST,
            "missing MCP server_id in /proxy/mcp/<server_id>/... path",
        );
    }

    // Buffer the request body (JSON-RPC payloads are small).
    let body_bytes = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_REQUEST,
                &format!("failed to read request body: {e}"),
            )
        }
    };

    // ── SEAM-1: zero-trust identity attestation (opt-in) — same posture as the
    // LLM path. Rejected fail-CLOSED before any decision or forward.
    if state.require_signed_identity {
        let verified = match state.identity_hmac_key.as_deref() {
            Some(key) => verify_identity_signature(&headers, key),
            None => false,
        };
        if !verified {
            tracing::warn!(
                agent_id = %state.agent_id,
                "R22 MCP identity verification ON: missing/invalid X-Agentum-Identity-Sig — rejecting (401)"
            );
            let mut resp = mcp_jsonrpc_error(
                jsonrpc_id(
                    serde_json::from_slice::<serde_json::Value>(&body_bytes)
                        .ok()
                        .as_ref(),
                ),
                "identity signature required",
            );
            *resp.status_mut() = StatusCode::UNAUTHORIZED;
            return resp;
        }
    }

    let mut identity = extract_identity(&headers);
    let body_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
    if identity.user_id.is_none() {
        identity.user_id = extract_user_from_body(body_json.as_ref());
    }
    // AGN-2d: resolve declared dimensions (derived → defaults → enum) THEN apply
    // Stage-A PII masking of the audit-shipped copy (raw `dimensions` carries
    // resolved values for Cedar). No-schema agents (empty bundle maps) unaffected.
    {
        let snapshot = state.engine.current_bundle_snapshot().unwrap_or_default();
        resolve_and_mask(&mut identity, &headers, &snapshot);
    }

    let method_name = body_json
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(|v| v.as_str());

    // ── tools/call → run the fence FIRST (BUG-2, S5-C) ───────────────────
    // The grant + Cedar decision runs BEFORE upstream resolution so an
    // ungranted/undeclared server (e.g. an unregistered `github-mcp`) gets the
    // in-band JSON-RPC `-32000` deny + `mcp_tool_deny` audit — NOT a bare 502
    // at upstream resolution that leaks internal detail and skips the audit.
    // The upstream is resolved only AFTER an ALLOW (we forward on allow anyway).
    if let Some(call) = agentum_llm_filter::parse_mcp_tools_call(&body_bytes) {
        let bundle = state.engine.current_bundle_snapshot().unwrap_or_default();
        // US-7b: narrow the fence against THIS request's resolved dims.
        let fence = McpFenceInputs::from_bundle(&bundle, &identity.dimensions);
        let ctx = merge_dimensions_into_context(None, &identity.dimensions);
        let observe_only = crate::engine::mcp_fence_observe_only(fence.governance_posture);
        // The path `<server_id>` is treated as the canonical server id.
        // R23 §7: the call's arguments are Cedar facts; this route sends the
        // call to `server_id` itself, so that is its MCP identity.
        let arguments_json = if call.arguments.is_null() {
            String::new()
        } else {
            call.arguments.to_string()
        };
        let dec = mcp_fence_decision_call(
            &state.engine,
            &state.agent_id,
            &ctx,
            &fence,
            &server_id,
            &call.name,
            &call.name,
            &arguments_json,
        );
        // A grant-fence deny under Observe is a would-block pass-through (audit
        // but forward). A Cedar deny is a hard deny regardless of posture.
        let observe_pass_through = dec.grant_denied && observe_only;
        let blocked = !dec.allowed && !observe_pass_through;
        if blocked {
            // US-7b (R5): observe-driven custom-MCP detection. When the deny is a
            // grant deny for a server NOT in the EFFECTIVE granted set (an
            // ungoverned/custom server the user configured — after scope
            // narrowing), record it for operator governance. This is the observe
            // half of observe→operator-approve: the audit event carries the
            // `custom_server_observed` marker + the observed server name/url +
            // resolved scope so central's ingest upserts a pending
            // `mcp_server_proposals` row (idempotent). The call is STILL DENIED
            // below (observing ≠ allowing; fail-closed).
            if dec.grant_denied && !fence.granted_sids.contains(&server_id) {
                emit_mcp_custom_server_observed(
                    &state,
                    &identity,
                    &server_id,
                    resolve_mcp_upstream(&state, &server_id).as_deref(),
                    Some(&call.name),
                    &dec.resource,
                );
            }
            emit_mcp_audit(
                &state,
                &identity,
                "mcp_tool_deny",
                "deny",
                &dec.resource,
                Some(&call.name),
                dec.deny_detail(&server_id),
            );
            return mcp_jsonrpc_error(jsonrpc_id(body_json.as_ref()), &dec.reason);
        }
        // F2: MCP-plane HITL (require_hitl). A `require_hitl` advice permits the
        // tool only AFTER human approval. The deny-form (`forbid @advice`) was
        // already hard-denied by `blocked` above; the permit-form
        // (`permit @advice(require_hitl)`) returns ALLOW here and previously
        // FORWARDED/EXECUTED the tool unheld — the silent no-op. R22 has no MCP
        // approval-hold channel yet (central-integration follow-up), so under
        // Enforce we FAIL-CLOSED: deny rather than silently forward.
        if dec.allowed && dec.requires_hitl && state.mode == GatewayMode::Enforce {
            emit_mcp_audit(
                &state,
                &identity,
                "mcp_tool_deny",
                "deny",
                &dec.resource,
                Some(&call.name),
                serde_json::json!({
                    "server_id": server_id,
                    "reason": "require_hitl: human approval required — held, failing closed (no MCP approval channel)",
                    "hitl_pending": true,
                }),
            );
            return mcp_jsonrpc_error(
                jsonrpc_id(body_json.as_ref()),
                "MCP tool requires human approval (require_hitl) — failing closed",
            );
        }
        // ALLOW (or Observe would-block) → NOW resolve the upstream. A 502 here
        // means an *allowed* call could not be routed (BUG-2: the 502 is scoped
        // to the allow-but-unresolvable case, never the ungranted-server case).
        let Some(upstream_base) = resolve_mcp_upstream(&state, &server_id) else {
            return mcp_unresolvable_upstream(&server_id);
        };
        // ALLOW (or Observe would-block) → forward, audit, report the call.
        let forwarded = forward_mcp(
            &state,
            &upstream_base,
            &subpath,
            &original_uri,
            &method,
            &headers,
            &body_bytes,
        )
        .await;
        let outcome = if dec.allowed { "allow" } else { "observed" };
        emit_mcp_audit(
            &state,
            &identity,
            "mcp_tool_call",
            outcome,
            &dec.resource,
            Some(&call.name),
            serde_json::json!({
                "server_id": server_id,
                "would_block": !dec.allowed,
            }),
        );
        report_mcp_session(
            &state,
            &identity,
            &upstream_base,
            &server_id,
            "call",
            Some(&call.name),
        );
        return forwarded;
    }

    // ── initialize → forward + report a session ──────────────────────────
    if method_name == Some("initialize") {
        let Some(upstream_base) = resolve_mcp_upstream(&state, &server_id) else {
            return mcp_unresolvable_upstream(&server_id);
        };
        let forwarded = forward_mcp(
            &state,
            &upstream_base,
            &subpath,
            &original_uri,
            &method,
            &headers,
            &body_bytes,
        )
        .await;
        report_mcp_session(
            &state,
            &identity,
            &upstream_base,
            &server_id,
            "initialize",
            None,
        );
        return forwarded;
    }

    // ── tools/list / ping / other → resolve + forward unchanged ──────────
    let Some(upstream_base) = resolve_mcp_upstream(&state, &server_id) else {
        return mcp_unresolvable_upstream(&server_id);
    };
    forward_mcp(
        &state,
        &upstream_base,
        &subpath,
        &original_uri,
        &method,
        &headers,
        &body_bytes,
    )
    .await
}

/// Outcome of a pre-flight HITL hold (HITL-4).
enum HitlHoldOutcome {
    /// The grant arrived (SSE-fired waiter, or already present on the
    /// fast-exit re-check) within the timeout — forward upstream.
    Granted,
    /// Denied: cap exceeded, create failed, timeout, or the waiter resolved
    /// with an error. Carries the fail-CLOSED 403 response to return.
    Denied(Response),
}

/// Default grant TTL / hold window when the `require_hitl` advice carries no
/// `timeout=` directive. Mirrors central's `DEFAULT_HITL_GRANT_TTL_SECS`
/// (§4.3) so the proxy never waits longer than the grant could live.
const DEFAULT_HITL_TIMEOUT_SECS: u64 = 300;
/// Clamp bounds for the advice-derived hold window (matches central's
/// `clamp(timeout_secs, 10, 3600)` in §4.3).
const HITL_TIMEOUT_MIN_SECS: u64 = 10;
const HITL_TIMEOUT_MAX_SECS: u64 = 3600;

/// HITL-4 pre-flight synchronous hold.
///
/// Register-before-POST ordering (fix H-R1):
/// 1. Compute the grant key `(agent_id, "chat.completion", args_hash)` from the
///    pre-flight context `arguments` (same canonical hash the engine uses).
/// 2. Register a oneshot waiter on the engine BEFORE creating the request.
/// 3. Fast-exit re-check the grant cache — if the grant landed between
///    registration and now, forward immediately.
/// 4. Acquire a `PDP_MAX_CONCURRENT_HITL` permit — over cap → deny/429.
/// 5. POST the approval request to central (fail-CLOSED on non-2xx/transport).
/// 6. `tokio::time::timeout(window, rx).await` — Ok(Ok(())) → forward;
///    timeout / RecvError → 403. The await is a cooperative parked future (no
///    `spawn_blocking`, no spin loop).
#[allow(clippy::too_many_arguments)]
async fn preflight_hitl_hold(
    state: &ProxyState,
    hitl_client: &PdpHitlClient,
    identity: &IdentityCtx,
    context: &serde_json::Value,
    result: &crate::engine::AuthzResult,
    provider: LlmProvider,
    model: &str,
    upstream_path: &str,
    upstream_host: &str,
    // eP1a — governed-turn correlation id minted at the top of `handle_proxy`.
    // Threaded into every `emit_hitl_audit` call below so HITL deny/hold audit
    // rows carry the same `turn_id` as the rest of the turn (was hardcoded
    // `None`). Pure correlation id — no PII, no gating.
    turn_id: &str,
) -> HitlHoldOutcome {
    // Tool name for the grant key. The R22 pre-flight gates the whole LLM
    // request, not a per-tool call, so the grant tool is the synthetic
    // `chat.completion` (matching the audit tool name). args_hash is computed
    // over the `arguments` member of the Cedar context — the same field the
    // engine's `tool:` grant short-circuit hashes — so a central-issued grant
    // for this request keys identically.
    let tool = "chat.completion";
    // R23: the hash of the RAW request facts (`context.arguments_hash`), as
    // the engine's grant lookup keys on it.
    let args_hash = crate::hitl::grant_args_hash(context);
    let grant_key = HitlGrantKey {
        agent_id: state.agent_id.clone(),
        tool: tool.to_string(),
        args_hash: args_hash.clone(),
    };

    let resource = if model.is_empty() {
        upstream_path
    } else {
        model
    };

    // Derive the hold window from the `require_hitl:timeout=` advice, clamped.
    let timeout_secs = agentum_authz_core::HitlAdvice::from_advice(&result.advice)
        .and_then(|a| a.timeout_seconds)
        .map(|t| u64::from(t).clamp(HITL_TIMEOUT_MIN_SECS, HITL_TIMEOUT_MAX_SECS))
        .unwrap_or(DEFAULT_HITL_TIMEOUT_SECS);
    let required_approvals = agentum_authz_core::HitlAdvice::from_advice(&result.advice)
        .and_then(|a| a.required_approvals)
        .unwrap_or(1);

    // ── Step 2+3: register the waiter BEFORE the POST, then fast-exit ────────
    let rx = state.engine.register_hitl_waiter(grant_key.clone());
    if state.engine.lookup_hitl_grant(&grant_key).is_some() {
        // Grant already present (raced ahead of registration) — consume it.
        state.engine.cancel_hitl_waiter(&grant_key);
        tracing::debug!(
            agent_id = %state.agent_id,
            "R22 pre-flight HITL: grant already present on fast-exit — forwarding"
        );
        return HitlHoldOutcome::Granted;
    }

    // ── Step 4: concurrency cap ─────────────────────────────────────────────
    let permit = match HITL_HOLD_SEMAPHORE.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            state.engine.cancel_hitl_waiter(&grant_key);
            metrics::counter!("agentum_pdp_hitl_holds_rejected_total").increment(1);
            tracing::warn!(
                agent_id = %state.agent_id,
                "R22 pre-flight HITL: concurrent-hold cap reached — denying (429)"
            );
            emit_hitl_audit(
                state,
                identity,
                "llm_tool_call_blocked",
                "blocked",
                resource,
                serde_json::json!({
                    "stage": "preflight_hitl",
                    "reason": "concurrent HITL hold cap exceeded",
                    "host": upstream_host,
                }),
                Some(result.policy_hash.clone()),
                turn_id,
            );
            let mut resp = deny_response(provider, "too many pending human-approval holds");
            *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return HitlHoldOutcome::Denied(resp);
        }
    };
    metrics::gauge!("agentum_pdp_hitl_holds_active").increment(1.0);

    // ── Step 5: create the approval request on central (fail-CLOSED) ────────
    if let Err(e) = hitl_client
        .create_service_request(
            &state.agent_id,
            "llm:chat.completion",
            resource,
            context,
            tool,
            &args_hash,
            timeout_secs,
            required_approvals,
            &result.advice,
        )
        .await
    {
        state.engine.cancel_hitl_waiter(&grant_key);
        drop(permit);
        metrics::gauge!("agentum_pdp_hitl_holds_active").decrement(1.0);
        tracing::warn!(
            agent_id = %state.agent_id,
            error = %e,
            "R22 pre-flight HITL: create-request failed — fail-CLOSED deny"
        );
        emit_hitl_audit(
            state,
            identity,
            "llm_tool_call_blocked",
            "blocked",
            resource,
            serde_json::json!({
                "stage": "preflight_hitl",
                "reason": "failed to create approval request",
                "host": upstream_host,
            }),
            Some(result.policy_hash.clone()),
            turn_id,
        );
        return HitlHoldOutcome::Denied(deny_response(
            provider,
            "human approval required: could not create approval request",
        ));
    }

    // Audit the hold-open so dashboards show the request is parked.
    emit_hitl_audit(
        state,
        identity,
        "llm_hitl_hold",
        "pending",
        resource,
        serde_json::json!({
            "stage": "preflight_hitl",
            "timeout_seconds": timeout_secs,
            "required_approvals": required_approvals,
            "host": upstream_host,
        }),
        Some(result.policy_hash.clone()),
        turn_id,
    );

    // ── Step 6: await the grant with a bounded timeout ──────────────────────
    let outcome = match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), rx).await
    {
        Ok(Ok(crate::engine::HitlSignal::Granted)) => {
            tracing::info!(
                agent_id = %state.agent_id,
                "R22 pre-flight HITL: grant received — forwarding"
            );
            metrics::counter!("agentum_pdp_hitl_holds_granted_total").increment(1);
            HitlHoldOutcome::Granted
        }
        Ok(Ok(crate::engine::HitlSignal::Denied)) => {
            // C3-01: central explicitly DENIED the held request over SSE.
            // Release immediately with 403 instead of waiting out the timeout.
            metrics::counter!("agentum_pdp_hitl_holds_denied_total").increment(1);
            tracing::info!(
                agent_id = %state.agent_id,
                "R22 pre-flight HITL: explicit deny received — denying (403)"
            );
            emit_hitl_audit(
                state,
                identity,
                "llm_tool_call_blocked",
                "blocked",
                resource,
                serde_json::json!({
                    "stage": "preflight_hitl",
                    "reason": "human approval denied",
                    "host": upstream_host,
                }),
                Some(result.policy_hash.clone()),
                turn_id,
            );
            HitlHoldOutcome::Denied(deny_response(
                provider,
                "human approval required: request was denied",
            ))
        }
        Ok(Err(_recv)) => {
            // Sender dropped without sending (waiter replaced / engine
            // shutdown). Fail-CLOSED.
            state.engine.cancel_hitl_waiter(&grant_key);
            tracing::warn!(
                agent_id = %state.agent_id,
                "R22 pre-flight HITL: waiter channel closed without grant — denying"
            );
            HitlHoldOutcome::Denied(deny_response(
                provider,
                "human approval required: request was not approved",
            ))
        }
        Err(_elapsed) => {
            // Timed out — remove the stale waiter and deny.
            state.engine.cancel_hitl_waiter(&grant_key);
            metrics::counter!("agentum_pdp_hitl_holds_timed_out_total").increment(1);
            tracing::info!(
                agent_id = %state.agent_id,
                timeout_seconds = timeout_secs,
                "R22 pre-flight HITL: approval timed out — denying (403)"
            );
            emit_hitl_audit(
                state,
                identity,
                "llm_tool_call_blocked",
                "blocked",
                resource,
                serde_json::json!({
                    "stage": "preflight_hitl",
                    "reason": "human approval timed out",
                    "host": upstream_host,
                }),
                Some(result.policy_hash.clone()),
                turn_id,
            );
            HitlHoldOutcome::Denied(deny_response(
                provider,
                "human approval required: approval timed out",
            ))
        }
    };
    drop(permit);
    metrics::gauge!("agentum_pdp_hitl_holds_active").decrement(1.0);
    outcome
}

/// eP1c — build the SECOND, behavior-analytics-only `llm_turn_observed`
/// payload that rides after the `llm_end` event. The `behavior_analytics`
/// gate is encoded HERE: when it is `false` this returns `None` and the caller
/// ships nothing, so a turn is byte-for-byte identical to today. When `true`,
/// returns a minimal governed-turn record (`{turn_id, model, provider,
/// latency_ms, envelope_version, source}`) that central ingest persists as a
/// `LlmTurnObserved` row via `emit_masked_turn_observed`. The skeleton carries
/// no masked content yet (eP1e/eP1f add response + token/cost). eP1d adds the
/// optional `tool_sequence` — an already-DLP-masked JSON array (the masking
/// happens in `agentum-mitm-core`, the masking home); when `Some`, it is
/// serialized into `detail.tool_sequence`, and is only ever `Some` when
/// `behavior_analytics` is on (the proxy paths build it under that gate). Pure +
/// side-effect-free so the gate-off / gate-on behavior is unit-testable without
/// a live shipper.
#[allow(clippy::too_many_arguments)]
fn build_turn_observed_payload(
    behavior_analytics: bool,
    session_id: &str,
    agent_id: &str,
    turn_id: &str,
    model: &str,
    provider: &str,
    outcome: &str,
    latency_ms: u64,
    dimensions: &std::collections::BTreeMap<String, String>,
    user_id: &Option<String>,
    // eP1d — already-masked `tool_sequence` JSON array (built by the caller via
    // `agentum_mitm_core::body_filter::build_tool_sequence`). Serialized into
    // `detail.tool_sequence` only when `Some`. Always `None` when the gate is
    // off, so a gated-off turn is byte-for-byte today.
    tool_sequence: Option<serde_json::Value>,
    // eP1e — already-masked `response_messages` JSON array (built by the caller
    // via `agentum_mitm_core::body_filter::build_response_messages`,
    // role=assistant, DLP-masked + 8 KiB-capped). Serialized into
    // `detail.response_messages` only when `Some`. Always `None` when the gate
    // is off, so a gated-off turn is byte-for-byte today. The response carries
    // heightened PII (the model may echo prompt PII), so it is masked at the
    // producer; the central ingest `sanitize_detail_json` DLP pass still runs
    // over `detail` as defense-in-depth.
    response_messages: Option<serde_json::Value>,
    // eP1f — upstream-reported prompt/completion token counts for this turn,
    // parsed from the buffered non-streaming `usage` block by the caller
    // (`None` for the streaming path — OQ-3 deferred). Stamped on the carrier's
    // first-class `prompt_tokens`/`completion_tokens` fields AND mirrored into
    // `detail` so the JSON is self-contained.
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    // eP1f — best-effort estimated USD cost (OQ-4, NOT billing-grade). The
    // caller computes this only when both token counts are present and the
    // `(provider, model)` price table has the pair; else `None`. f64 (Float32
    // rounds money).
    cost_usd: Option<f64>,
    // PE-6 — hex `content_hash()` of the loaded bundle that governed this turn,
    // captured by the caller from the live engine. Records which FULL-bundle
    // generation was in force, independent of the Cedar-text `policy_hash`.
    bundle_hash: Option<String>,
) -> Option<crate::audit_shipper::AuditEventPayload> {
    if !behavior_analytics {
        return None;
    }
    let mut detail = serde_json::json!({
        "turn_id": turn_id,
        "model": model,
        "provider": provider,
        "latency_ms": latency_ms,
        "envelope_version": "ep1.v1",
        "source": "r22_proxy_turn",
    });
    // eP1f — mirror the token/cost enrichment into `detail` so the carrier JSON
    // is self-contained (the first-class columns carry the same values). Only
    // attach keys that are present, keeping a gated-off / no-usage turn lean.
    if let Some(obj) = detail.as_object_mut() {
        if let Some(pt) = prompt_tokens {
            obj.insert("prompt_tokens".to_string(), serde_json::json!(pt));
        }
        if let Some(ct) = completion_tokens {
            obj.insert("completion_tokens".to_string(), serde_json::json!(ct));
        }
        if let Some(cost) = cost_usd {
            obj.insert("cost_usd".to_string(), serde_json::json!(cost));
        }
    }
    // eP1d — attach the masked tool_sequence array when present. Defense-in-depth:
    // the central ingest `sanitize_detail_json` DLP pass still runs over `detail`.
    if let Some(seq) = tool_sequence {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("tool_sequence".to_string(), seq);
        }
    }
    // eP1e — attach the masked response_messages array when present. Defense-in-depth:
    // the central ingest `sanitize_detail_json` DLP pass still runs over `detail`.
    if let Some(msgs) = response_messages {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("response_messages".to_string(), msgs);
        }
    }
    Some(crate::audit_shipper::AuditEventPayload {
        session_id: session_id.to_string(),
        event_type: "llm_turn_observed".to_string(),
        outcome: Some(outcome.to_string()),
        // `tool` carries the model, `resource` the provider — same column
        // convention as `llm_call` / `llm_end` so dashboards key off one shape.
        tool: Some(model.to_string()),
        resource: Some(provider.to_string()),
        detail: Some(detail),
        ts: Some(chrono::Utc::now().to_rfc3339()),
        agent_id: agent_id.to_string(),
        policy_hash: None,
        // PE-6 — full-bundle generation that governed this turn.
        bundle_hash,
        decision_source: DECISION_SOURCE_PROXY.to_string(),
        dimensions: dimensions.clone(),
        // SCHEMA-DIM-PII-R22: the caller stamps `pii_key_id` after this helper
        // returns (it owns the masking fingerprint); `None` here keeps the
        // helper free of secret/identity concerns and side-effect-free.
        pii_key_id: None,
        user_id: user_id.clone(),
        // US-3b: the display value rides the request-side emit sites; this
        // token/cost carrier does not re-ship it (central fills once).
        display_name_plain: None,
        messages: None,
        prompt_request_id: None,
        turn_id: Some(turn_id.to_string()),
        latency_ms: Some(latency_ms),
        // eP1f — first-class token/cost enrichment (also mirrored into `detail`
        // above). `None` when usage couldn't be parsed (streaming, OQ-3) or the
        // price table missed the (provider, model).
        prompt_tokens,
        completion_tokens,
        cost_usd,
    })
}

/// Small helper to emit a HITL-related audit event with the proxy's standard
/// fields filled in.
// reason: each parameter is a distinct audit field (identity, event_type,
// outcome, resource, detail, policy_hash, turn_id). Bundling into a struct would
// just move the same fields to the call sites without simplifying anything.
#[allow(clippy::too_many_arguments)]
fn emit_hitl_audit(
    state: &ProxyState,
    identity: &IdentityCtx,
    event_type: &str,
    outcome: &str,
    resource: &str,
    detail: serde_json::Value,
    policy_hash: Option<String>,
    // eP1a — governed-turn correlation id. Stamped on the HITL audit payload so
    // every HITL deny/hold row joins the rest of the turn (the field was
    // hardcoded `None`). Pure correlation id — no PII, no gating.
    turn_id: &str,
) {
    state.shipper.send(crate::audit_shipper::AuditEventPayload {
        session_id: identity.session_id.clone(),
        event_type: event_type.to_string(),
        outcome: Some(outcome.to_string()),
        tool: Some("chat.completion".to_string()),
        resource: Some(resource.to_string()),
        detail: Some(detail),
        ts: Some(chrono::Utc::now().to_rfc3339()),
        agent_id: state.agent_id.clone(),
        policy_hash,
        // PE-6 — full-bundle generation in force at this emit.
        bundle_hash: state.engine.bundle_content_hash(),
        decision_source: DECISION_SOURCE_PROXY.to_string(),
        // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
        dimensions: identity.masked_dimensions.clone(),
        pii_key_id: identity.pii_key_id.clone(),
        user_id: identity.user_id.clone(),
        display_name_plain: identity.display_name_plain.clone(),
        messages: None,
        prompt_request_id: None,
        turn_id: Some(turn_id.to_string()),
        latency_ms: None,
        // eP1f — token/cost ride the gated `llm_turn_observed` carrier only.
        prompt_tokens: None,
        completion_tokens: None,
        cost_usd: None,
    });
}

/// Forward the upstream response verbatim (non-LLM path).
async fn passthrough_response(
    status: StatusCode,
    resp_headers: &reqwest::header::HeaderMap,
    upstream_resp: reqwest::Response,
) -> Response {
    let bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_GATEWAY,
                &format!("reading upstream body failed: {e}"),
            )
        }
    };
    let mut builder = Response::builder().status(status);
    for (name, value) in resp_headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lname.as_str()) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder.body(Body::from(bytes)).unwrap_or_else(|_| {
        upstream_error(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
    })
}

/// Filter a non-streaming JSON response through the Gate-1/2/3 body filter.
#[allow(clippy::too_many_arguments)]
async fn filter_non_streaming_response(
    provider: LlmProvider,
    status: StatusCode,
    resp_headers: &reqwest::header::HeaderMap,
    upstream_resp: reqwest::Response,
    state: &ProxyState,
    identity: &IdentityCtx,
    declared_tools: &[String],
    ctx: &PdpMitmContext,
    host: &str,
    // eP1c (live-found) — the real request model (e.g. `deepseek-chat`), parsed
    // from the request body in `handle_proxy`. Threaded here so the governed-turn
    // record's `model` field is the model, not the upstream host.
    model: &str,
    // eP1a — per-request governed-turn correlation id minted at the top of
    // `handle_proxy`; stamped on the `llm_end` row so the turn's audit rows join.
    turn_id: &str,
    // eP1b — latency clock started at the top of `handle_proxy`; read here at
    // the `llm_end` emit as elapsed milliseconds.
    t0: std::time::Instant,
    // eP1c — per-tenant `behavior_analytics` opt-in (read from the bundle in
    // `handle_proxy`). When true, emit a second `llm_turn_observed` behavior
    // record after `llm_end`; when false, ship nothing extra.
    behavior_analytics: bool,
) -> Response {
    let body_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return upstream_error(
                StatusCode::BAD_GATEWAY,
                &format!("reading upstream body failed: {e}"),
            )
        }
    };

    // The body filter writes `update_content_length(headers_bytes) + body`
    // into the `client` writer and returns `Ok(true)`; on `Ok(false)` we
    // forward the ORIGINAL bytes. We capture into an in-memory buffer
    // (non-streaming bodies are small) and pass an empty `headers_bytes`, so
    // the written prefix is exactly `update_content_length("")` == `"\r\n"`.
    // We strip that 2-byte sentinel prefix to recover the pure JSON body
    // (axum sets Content-Length itself from the `Body`).
    let mut rewritten_buf: Vec<u8> = Vec::new();
    let policy = Arc::clone(&state.engine);
    let agent_id = state.agent_id.clone();
    let dims = identity.dimensions.clone();
    // MCP-REDESIGN Phase 2a: same fence as the streaming path so a buffered
    // (non-SSE) response can't bypass it. Snapshot once; `Arc` so the `Fn`
    // closure can share it across calls. The tracker hands us the pre-built
    // action string — normalise the legacy `tool:` prefix back to the bare
    // tool name so the marker parse + canonical vocabulary apply uniformly.
    let fence = Arc::new(McpFenceInputs::from_bundle(
        &state.engine.current_bundle_snapshot().unwrap_or_default(),
        &dims,
    ));

    // eP1d-nonstream — masked tool_sequence slot. Only wired when
    // `behavior_analytics` is on; the filter populates it (DLP-masked, from the
    // REAL Gate-1/2/3 decisions — so a blocked tool carries `allowed=false` +
    // its deny `reason`, matching the streaming shape) after evaluation. When the
    // gate is off we pass `None` and the response is byte-for-byte today (no
    // masking work runs).
    let tool_sequence_slot: Option<Arc<std::sync::Mutex<Option<serde_json::Value>>>> =
        if behavior_analytics {
            Some(Arc::new(std::sync::Mutex::new(None)))
        } else {
            None
        };

    let filter_result = agentum_mitm_core::body_filter::filter_non_streaming_body(
        provider,
        &body_bytes,
        &[], // headers_bytes: we rebuild Content-Length below, so pass empty
        &mut rewritten_buf,
        &agent_id,
        &identity.session_id,
        "", // tenant_id: PDP is single-agent; tenant carried in bundle, not needed for the closure
        declared_tools,
        "", // trust_level
        ctx,
        host,
        // R23 §7: the arguments are Cedar facts on this plane too.
        move |aid, action, _tenant, arguments_json| {
            let policy = Arc::clone(&policy);
            let aid = aid.to_string();
            let tool_name = action.strip_prefix("tool:").unwrap_or(action).to_string();
            let arguments_json = arguments_json.to_string();
            let dims = dims.clone();
            let fence = Arc::clone(&fence);
            async move {
                let ctx = merge_dimensions_into_context(None, &dims);
                tool_call_allowed_args(&policy, &aid, &ctx, &tool_name, &arguments_json, &fence)
            }
        },
        tool_sequence_slot.clone(),
    )
    .await;

    // `Ok(true)` → the filter wrote rewritten bytes into `rewritten_buf`.
    // `Ok(false)` → forward the original body unchanged. `Err(_)` → I/O
    // failure writing into our in-memory buffer (shouldn't happen for a
    // `Vec`); fail-safe to forwarding the original bytes.
    let was_filtered = matches!(filter_result, Ok(true));
    // eP1d — only capture the tool_sequence from the Ok/filtered arms. On the
    // `Err` fallthrough we forward the ORIGINAL (unfiltered) bytes and must NOT
    // read them as if they were a governed response.
    let filter_errored = filter_result.is_err();
    let out_bytes = match filter_result {
        Ok(true) => {
            // Strip the leading `"\r\n"` sentinel written by
            // `update_content_length("")`; the remainder is the JSON body.
            if rewritten_buf.starts_with(b"\r\n") {
                rewritten_buf.split_off(2)
            } else {
                rewritten_buf
            }
        }
        Ok(false) => body_bytes.to_vec(),
        Err(e) => {
            tracing::warn!(error = %e, "R22 proxy plane: non-streaming filter errored — forwarding original");
            body_bytes.to_vec()
        }
    };

    // eP1b — capture the turn latency ONCE so the `llm_end` row and the eP1c
    // `llm_turn_observed` record report the same value.
    let latency_ms = t0.elapsed().as_millis() as u64;

    // eP1d-nonstream — read the ordered, DLP-MASKED tool-call sequence the filter
    // produced (when `behavior_analytics` is on). Unlike the old code, this now
    // carries the REAL per-tool Gate-1/2/3 decisions: a tool blocked by Gate-1/2
    // or Gate-3 is recorded with `allowed=false` + its deny `reason`, matching
    // the streaming shape — instead of re-parsing the (possibly rewritten) body
    // with a hardcoded `allowed=true`, which mis-recorded blocked tools as
    // allowed. The slot is `None` when the gate is off (byte-for-byte today).
    let tool_sequence: Option<serde_json::Value> =
        tool_sequence_slot.and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));

    // eP1e — when `behavior_analytics` is on, capture the MASKED assistant
    // RESPONSE text of this turn. Parse the FILTERED `out_bytes` (never the
    // `Err` fallthrough, which forwards unfiltered upstream bytes) for the
    // assistant text via `agentum_llm_filter::extract_response_text`, then mask
    // it via the masking home (`agentum-mitm-core::build_response_messages`,
    // which DLP-redacts + 8 KiB-caps). The response carries heightened PII (the
    // model may echo prompt PII) — raw response text NEVER ships. `None` keeps
    // the gate-off turn byte-for-byte today.
    let response_messages: Option<serde_json::Value> = if behavior_analytics && !filter_errored {
        std::str::from_utf8(&out_bytes)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|json| agentum_llm_filter::extract_response_text(provider, &json))
            .and_then(|text| agentum_mitm_core::body_filter::build_response_messages(&text))
    } else {
        None
    };

    // eP1f — when `behavior_analytics` is on, parse the upstream `usage` block
    // from the FILTERED `out_bytes` (never the `Err` fallthrough) for the
    // prompt/completion token counts, and compute a BEST-EFFORT USD cost from
    // the hardcoded `(provider, model)` price table. Cost is `None` unless BOTH
    // token counts are present AND the price table has the pair (we never
    // guess). `(None, None, None)` keeps the gate-off turn byte-for-byte today.
    // Streaming usage is deferred (OQ-3) — only this non-streaming path enriches.
    // Parse the upstream `usage` block ALWAYS (independent of the analytics
    // gate) — the SPEND budget counter must measure every completed turn.
    // Cheap: one JSON parse of the already-buffered `out_bytes` (never the Err
    // fallthrough). Cost is best-effort — only when the price table knows the
    // (provider, model) pair.
    let parsed_usage: Option<(u64, u64)> = if !filter_errored {
        std::str::from_utf8(&out_bytes)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|json| agentum_llm_filter::parse_usage(provider, &json))
    } else {
        None
    };
    let parsed_cost: Option<f64> = parsed_usage
        .and_then(|(pt, ct)| agentum_llm_filter::estimate_cost_usd(host, model, pt, ct));

    // SPEND: record this turn's spend into the per-scope process-local
    // counter (post-response measurement; enforcement was pre-flight). No-op
    // when no budget applies or the upstream returned no usage.
    if let Some((pt, ct)) = parsed_usage {
        let snapshot = state.engine.current_bundle_snapshot().unwrap_or_default();
        if let Some(scope) = effective_spend_scope(&snapshot, &identity.dimensions) {
            if let Some(budget) = spend_budget_for(&snapshot, &scope) {
                record_spend(
                    &state.agent_id,
                    &scope,
                    pt.saturating_add(ct),
                    parsed_cost.unwrap_or(0.0),
                    budget.window_secs,
                );
            }
        }
    }

    // eP1f — the analytics carrier stays gated: when `behavior_analytics` is off
    // the turn ships NULL tokens/cost (byte-for-byte as before).
    let (prompt_tokens, completion_tokens, cost_usd): (Option<u64>, Option<u64>, Option<f64>) =
        if behavior_analytics {
            match parsed_usage {
                Some((pt, ct)) => (Some(pt), Some(ct), parsed_cost),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };

    // Response complete: close the call lifecycle for dashboards/sessions.
    state.shipper.send(crate::audit_shipper::AuditEventPayload {
        session_id: identity.session_id.clone(),
        event_type: "llm_end".to_string(),
        outcome: Some(if was_filtered {
            "filtered".to_string()
        } else {
            "ok".to_string()
        }),
        tool: Some("chat.completion".to_string()),
        resource: None,
        detail: Some(serde_json::json!({
            "host": host,
            "upstream_status": status.as_u16(),
            "streaming": false,
        })),
        ts: Some(chrono::Utc::now().to_rfc3339()),
        agent_id: state.agent_id.clone(),
        policy_hash: None,
        // PE-6 — full-bundle generation in force at this emit.
        bundle_hash: state.engine.bundle_content_hash(),
        decision_source: DECISION_SOURCE_PROXY.to_string(),
        // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
        dimensions: identity.masked_dimensions.clone(),
        pii_key_id: identity.pii_key_id.clone(),
        user_id: identity.user_id.clone(),
        display_name_plain: identity.display_name_plain.clone(),
        messages: None,
        prompt_request_id: None,
        turn_id: Some(turn_id.to_string()),
        // eP1b — wall-clock latency from `handle_proxy` top to the
        // non-streaming `llm_end` emit, in milliseconds.
        latency_ms: Some(latency_ms),
        // eP1f — token/cost ride the gated `llm_turn_observed` carrier (emitted
        // just below), not the `llm_end` row.
        prompt_tokens: None,
        completion_tokens: None,
        cost_usd: None,
    });

    // eP1c — when the per-tenant `behavior_analytics` opt-in is on, emit the
    // SECOND governed-turn behavior record AFTER the `llm_end` event. The gate
    // lives in `build_turn_observed_payload` (returns `None` when off), so when
    // the flag is false NOTHING extra ships and the turn is byte-for-byte today.
    if let Some(mut payload) = build_turn_observed_payload(
        behavior_analytics,
        &identity.session_id,
        &state.agent_id,
        turn_id,
        // eP1c (live-found) — `model` arg is the real request model; the
        // `provider` arg stays the host (central recovers provider from host,
        // same convention as llm_call/llm_end).
        model,
        host,
        if was_filtered { "filtered" } else { "ok" },
        latency_ms,
        // SCHEMA-DIM-PII-R22: ship the Stage-A-masked dimensions.
        &identity.masked_dimensions,
        &identity.user_id,
        // eP1d — masked tool_sequence (None when the gate is off / no tool calls).
        tool_sequence,
        // eP1e — masked response_messages (None when the gate is off / no text).
        response_messages,
        // eP1f — token counts + best-effort cost parsed from the upstream usage
        // block (None when the gate is off / no usage / unknown price).
        prompt_tokens,
        completion_tokens,
        cost_usd,
        // PE-6 — full-bundle generation that governed this turn.
        state.engine.bundle_content_hash(),
    ) {
        // SCHEMA-DIM-PII-R22: stamp the masking fingerprint to match the
        // `llm_call` / `llm_end` rows for this turn.
        payload.pii_key_id = identity.pii_key_id.clone();
        state.shipper.send(payload);
    }

    let mut builder = Response::builder().status(status);
    for (name, value) in resp_headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        // Drop Content-Length (we may have rewritten) + hop-by-hop; axum sets
        // Content-Length from the Body.
        if HOP_BY_HOP.contains(&lname.as_str()) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder.body(Body::from(out_bytes)).unwrap_or_else(|_| {
        upstream_error(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")
    })
}

// ── MCP-REDESIGN Phase 2a: the LLM-plane MCP fence ────────────────────────
//
// LobeChat-class agents call MCP tools via the LLM tool-call stream (e.g.
// `agentum-fs____read_file____mcp`), which reaches enforcement here at R22
// Gate-2 — NOT the cloud MCP gateway. This is the agnostic enforcement seam:
// detect the MCP marker, resolve the framework's identifier to the canonical
// `server_id` via the bundle (aliases / registered server names / tool map —
// NOT framework-specific string rules beyond marker detection), then apply the
// fence + the canonical Cedar vocabulary. Non-MCP tools fall through to the
// legacy `tool:{name}` path unchanged (built-in dual-accept).

/// Detect an MCP-namespaced tool name and split it into `(identifier, tool)`.
/// Handles the two live wire shapes: the LobeChat LLM-plane `<id>____<tool>____mcp`
/// and the SDK `<tool>_mcp_<server>`. Returns `None` for ordinary tool calls.
fn parse_mcp_tool_name(name: &str) -> Option<(String, String)> {
    use agentum_llm_filter::{MCP_LLM_PLANE_SEP, MCP_LLM_PLANE_SUFFIX, MCP_SDK_INFIX};
    if let Some(stripped) = name.strip_suffix(MCP_LLM_PLANE_SUFFIX) {
        let mut it = stripped.splitn(2, MCP_LLM_PLANE_SEP);
        if let (Some(id), Some(tool)) = (it.next(), it.next()) {
            if !id.is_empty() && !tool.is_empty() {
                return Some((id.to_string(), tool.to_string()));
            }
        }
    }
    if let Some(idx) = name.find(MCP_SDK_INFIX) {
        let (tool, rest) = (&name[..idx], &name[idx + MCP_SDK_INFIX.len()..]);
        if !tool.is_empty() && !rest.is_empty() {
            return Some((rest.to_string(), tool.to_string()));
        }
    }
    None
}

/// Bundle-derived inputs for the MCP fence, snapshotted ONCE per response so
/// the per-tool closure does no allocation/clone of the live bundle.
pub(crate) struct McpFenceInputs {
    enabled: bool,
    /// identifier (alias or registered server name) → canonical `server_id`.
    ident_to_sid: HashMap<String, String>,
    /// plain tool name → registered server name (bundle `tool_to_server`).
    tool_to_server: HashMap<String, String>,
    /// registered server name → canonical `server_id`.
    server_name_to_sid: HashMap<String, String>,
    /// `server_id`s this agent is granted (derived from `mcp_server_access`).
    granted_sids: HashSet<String>,
    /// Phase 2b: per-server allowed tools (`server_id` → tools; `["*"]` = all).
    /// When a granted server has an entry here, only the listed tools pass the
    /// fence — tool-level enforcement straight from the grant. Empty (older
    /// central) → server-level only (all tools on a granted server).
    granted_tools: HashMap<String, Vec<String>>,
    /// F-26-MCP (C3-FIX-7): the agent's governance posture, snapshotted from the
    /// bundle. Used via `crate::engine::mcp_fence_observe_only` so an MCP-fence
    /// deny under Observe becomes a would-block pass-through (`allowed = true`,
    /// `would_block = true`) instead of a false `blocked` + CRITICAL alert.
    /// `None` (inherit) and `Enforce` keep the exact legacy hard-deny.
    governance_posture: Option<agentum_core::models::agent::GovernancePosture>,
}

/// US-7b (R5): the fence mode for the scope-generic per-`(dimension, value)`
/// MCP sub-control grants. Parsed from `EnforcementBundle::mcp_fence_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpScopeMode {
    /// Additive-narrowing (the default): a matching per-scope entry narrows the
    /// agent grant by intersection; a scope with no entry leaves the grant
    /// intact. NEVER widens beyond the agent grant.
    Off,
    /// Curated allowlist (per-agent opt-in): a scope with a matching entry is
    /// limited to exactly that entry (still ∩ the agent grant — never widens); a
    /// request whose resolved dims match NO entry gets NOTHING (deny).
    Strict,
}

/// DLP-2 — resolve the DLP scope for a request.
///
/// Keyed on `identity_model_primary_key`, NOT `scoping_dimension`: that is the key
/// `dlp_by_scope` already uses to pick the per-scope DLP *action*
/// (`proxy.rs` customer-DLP resolve), and detection must key identically or a
/// finding could be detected under one tenant's patterns and actioned under
/// another tenant's config. RAW dimensions only — a masked value would not match.
fn dlp_scope_from_dims<'a>(
    bundle: &crate::state::EnforcementBundle,
    dims: &'a std::collections::BTreeMap<String, String>,
) -> Option<&'a str> {
    bundle
        .identity_model_primary_key
        .as_deref()
        .and_then(|pk| dims.get(pk))
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

/// SCOPE-1 — resolve the per-scope tool-surface key from RESOLVED IDENTITY
/// DIMENSIONS. This is the R22 data plane's counterpart to
/// [`crate::engine::tool_scope_value`], which reads a Cedar context JSON.
///
/// **Always pass the RAW `identity.dimensions`, never `masked_dimensions`.** A
/// PII-masked scope value (e.g. a per-user scope) would not match the bundle's
/// scope keys, so the fence would silently fall back to the agent-level union —
/// or, under `strict`, deny every tool. The Cedar path has the same rule.
fn tool_scope_from_dims<'a>(
    bundle: &crate::state::EnforcementBundle,
    dims: &'a std::collections::BTreeMap<String, String>,
) -> Option<&'a str> {
    bundle
        .scoping_dimension
        .as_deref()
        .and_then(|dim| dims.get(dim))
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

impl McpScopeMode {
    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim() {
            "strict" => McpScopeMode::Strict,
            // "" / "off" / any unknown value → the safe additive default.
            _ => McpScopeMode::Off,
        }
    }
}

/// US-7b: intersect two `allowed_tools` lists, honouring the `"*"` wildcard on
/// EITHER side (a wildcard means "all", so `∩` collapses to the other side).
/// Result is de-duplicated + deterministically ordered (sorted). Never widens:
/// a non-wildcard `∩` non-wildcard keeps only the tools present in BOTH.
pub(crate) fn intersect_tools(a: &[String], b: &[String]) -> Vec<String> {
    let a_wild = a.iter().any(|t| t == "*");
    let b_wild = b.iter().any(|t| t == "*");
    let mut out: Vec<String> = match (a_wild, b_wild) {
        (true, true) => vec!["*".to_string()],
        (true, false) => b.iter().filter(|t| *t != "*").cloned().collect(),
        (false, true) => a.iter().filter(|t| *t != "*").cloned().collect(),
        (false, false) => {
            let set: HashSet<&String> = b.iter().collect();
            a.iter().filter(|t| set.contains(*t)).cloned().collect()
        }
    };
    out.sort();
    out.dedup();
    out
}

/// Union two tool lists. `*` on EITHER side means "all tools" (the wildcard
/// wins). Used by the US-7d-2 additive-by-source path when merging an
/// operator-APPROVED per-scope entry's tools into the effective set for its
/// matched scope. Unlike [`intersect_tools`] this WIDENS (adds tools) — safe
/// only because the operator explicitly approved the entry.
pub(crate) fn union_tools(a: &[String], b: &[String]) -> Vec<String> {
    if a.iter().any(|t| t == "*") || b.iter().any(|t| t == "*") {
        return vec!["*".to_string()];
    }
    let mut out: Vec<String> = a.iter().chain(b.iter()).cloned().collect();
    out.sort();
    out.dedup();
    out
}

/// US-7d-2 (GAP-2): is this per-scope entry ADDITIVE (an operator-approved
/// custom / observed server) rather than a narrowing menu-selection? An
/// approve (`approve_mcp_proposal`) writes `source='custom_proposal'`; an
/// approved observed server carries `source='observed'`. Both mean "the
/// operator explicitly granted this server for this scope" → UNION it into the
/// effective set rather than intersecting it away (a custom server is never in
/// the base agent grant, so intersection would drop it → approve is a no-op).
/// `operator` / `user_self_select` / empty keep the existing intersective
/// (narrowing) semantics.
pub(crate) fn is_additive_source(source: &str) -> bool {
    matches!(source, "custom_proposal" | "observed")
}

impl McpFenceInputs {
    /// Build the fence inputs from the bundle, resolving the base agent grant
    /// AND applying US-7b scope-generic narrowing against the request's already-
    /// resolved `dims` (customer_id / user_tier / identity_key value on the R22
    /// plane). PDP stays sync/DB-free — this reads the bundle only.
    fn from_bundle(
        b: &crate::state::EnforcementBundle,
        dims: &std::collections::BTreeMap<String, String>,
    ) -> Self {
        let server_name_to_sid: HashMap<String, String> = b
            .mcp_servers
            .iter()
            .filter_map(|(name, m)| m.server_id.clone().map(|sid| (name.clone(), sid)))
            .collect();
        // Resolution order: explicit aliases first, then registered server names.
        let mut ident_to_sid = b.mcp_aliases.clone();
        for (name, sid) in &server_name_to_sid {
            ident_to_sid
                .entry(name.clone())
                .or_insert_with(|| sid.clone());
        }
        // ── US-7b scope-generic grant (base + narrowing) ──────────────────
        // The base agent grant AND the US-7b scope-generic narrowing (additive-
        // by-source under `off`, curated-allowlist under `strict`) are computed
        // by the shared `EnforcementBundle::effective_mcp_grant` so the R22 fence
        // here and the engine's canonical `mcp.tool.call` fence
        // (`check_mcp_canonical_grant_scoped`, US-7d-3/GAP-6) key off the EXACT
        // same effective set — an operator-approved custom server reaches on BOTH
        // planes for its matched scope, not just this one.
        let (granted_sids, granted_tools) = b.effective_mcp_grant(dims);

        Self {
            enabled: b.mcp_fence_enabled,
            ident_to_sid,
            tool_to_server: b.tool_to_server.clone(),
            server_name_to_sid,
            granted_sids,
            granted_tools,
            governance_posture: b.governance_posture,
        }
    }

    /// Apply the US-7b scope-generic narrowing to a base agent grant. Pure /
    /// deterministic (no I/O) so it is unit-testable in isolation. Invariants:
    /// - NEVER widens beyond `base_sids` / `base_tools` (the agent grant).
    /// - `off` + no matching entries → the base grant is returned UNCHANGED
    ///   (exact backward-compat when no per-scope rows apply).
    /// - `strict` + per-scope rows present but none match the request → the
    ///   empty grant (deny everything — the curated-menu posture).
    pub(crate) fn apply_scope_narrowing(
        mode: McpScopeMode,
        scope_access: &[crate::state::McpScopeAccessEntry],
        dims: &std::collections::BTreeMap<String, String>,
        base_sids: HashSet<String>,
        base_tools: HashMap<String, Vec<String>>,
    ) -> (HashSet<String>, HashMap<String, Vec<String>>) {
        // The entries whose scope resolves live for THIS request.
        let matching: Vec<&crate::state::McpScopeAccessEntry> = scope_access
            .iter()
            .filter(|e| {
                !e.scope_dimension.is_empty()
                    && dims.get(&e.scope_dimension).map(String::as_str) == Some(&e.scope_value)
            })
            .collect();

        // US-7d-2 (GAP-2): split the matched entries by source. `operator` /
        // `user_self_select` entries are NARROWING (intersect the base grant);
        // operator-APPROVED `custom_proposal` / `observed` entries are ADDITIVE
        // (union into the effective set for THIS matched scope only — a custom
        // server is never in the base agent grant, so intersecting would drop
        // it and make approve a no-op). The additive union NEVER touches the
        // base grant itself and applies ONLY to entries whose scope matched
        // this request (never widens for other customers/tiers/users).
        let (additive, narrowing): (
            Vec<&crate::state::McpScopeAccessEntry>,
            Vec<&crate::state::McpScopeAccessEntry>,
        ) = matching.iter().partition(|e| is_additive_source(&e.source));

        // Apply the ADDITIVE (approved custom/observed) entries on top of an
        // already-computed effective (sids, tools). Bounded by each entry's own
        // `allowed_tools` (`tools_by_server`) — a server with no per-tool list
        // grants all tools (`["*"]`), matching the base-grant convention.
        let apply_additive = |mut sids: HashSet<String>,
                              mut tools: HashMap<String, Vec<String>>|
         -> (HashSet<String>, HashMap<String, Vec<String>>) {
            for entry in &additive {
                for sid in &entry.server_ids {
                    sids.insert(sid.clone());
                    let entry_tools = entry
                        .tools_by_server
                        .get(sid)
                        .cloned()
                        .unwrap_or_else(|| vec!["*".into()]);
                    // Union with any tools already reachable for this sid so a
                    // second approved entry (or the base) widens rather than
                    // clobbers — still bounded to the approved tool set.
                    let current = tools.get(sid).cloned().unwrap_or_default();
                    tools.insert(sid.clone(), union_tools(&current, &entry_tools));
                }
            }
            (sids, tools)
        };

        match mode {
            McpScopeMode::Off => {
                if narrowing.is_empty() && additive.is_empty() {
                    // No matching per-scope entry → the agent grant stands
                    // (exact legacy behavior; never widens, never narrows).
                    return (base_sids, base_tools);
                }
                // Narrow by the intersection of EVERY matching NARROWING entry.
                // Each matched dim independently constrains the grant.
                let mut sids = base_sids;
                let mut tools = base_tools;
                for entry in &narrowing {
                    let allow: HashSet<&String> = entry.server_ids.iter().collect();
                    sids.retain(|sid| allow.contains(sid));
                    // Tool-level narrowing: for a server the entry lists tools
                    // for, intersect the effective tools with the entry's tools
                    // (bounded — a wildcard on either side keeps the other side).
                    for (sid, entry_tools) in &entry.tools_by_server {
                        if !sids.contains(sid) {
                            continue;
                        }
                        let current = tools.get(sid).cloned().unwrap_or_else(|| vec!["*".into()]);
                        tools.insert(sid.clone(), intersect_tools(&current, entry_tools));
                    }
                }
                // Drop any per-server tool entries for servers no longer granted.
                tools.retain(|sid, _| sids.contains(sid));
                // Now UNION the operator-approved additive entries on top.
                let (sids, tools) = apply_additive(sids, tools);
                (sids, tools)
            }
            McpScopeMode::Strict => {
                if scope_access.is_empty() {
                    // No per-scope rows at all → strict is inert; the agent
                    // grant stands (a fence mode with no curated menu must not
                    // lock the agent out — backward-compat safety).
                    return (base_sids, base_tools);
                }
                // Per-scope rows EXIST. Only the matching NARROWING entries'
                // servers are allowed (∩ the agent grant so we never widen).
                let mut sids: HashSet<String> = HashSet::new();
                let mut tools: HashMap<String, Vec<String>> = HashMap::new();
                for entry in &narrowing {
                    for sid in &entry.server_ids {
                        if !base_sids.contains(sid) {
                            continue; // never widen beyond the agent grant
                        }
                        sids.insert(sid.clone());
                        let entry_tools = entry
                            .tools_by_server
                            .get(sid)
                            .cloned()
                            .unwrap_or_else(|| vec!["*".into()]);
                        let base = base_tools
                            .get(sid)
                            .cloned()
                            .unwrap_or_else(|| vec!["*".into()]);
                        // ∩ the agent grant's tools (never widen tool-level either).
                        tools.insert(sid.clone(), intersect_tools(&base, &entry_tools));
                    }
                }
                // US-7d-2: an operator-APPROVED custom/observed entry is
                // additive EVEN under strict — approval is an explicit grant, so
                // it bypasses the "∩ base grant" ceiling for its matched scope
                // (a custom server has no base-grant row by definition).
                let (sids, tools) = apply_additive(sids, tools);
                (sids, tools)
            }
        }
    }

    /// Is `plain_tool` allowed on the granted `sid`? `true` when the grant has
    /// no per-tool entry for the server (server-level grant = all tools, the
    /// older-central / `["*"]` case) or the tool is explicitly listed. Only
    /// meaningful for an already-granted server.
    fn tool_allowed(&self, sid: &str, plain_tool: &str) -> bool {
        match self.granted_tools.get(sid) {
            None => true, // no tool-level grant data → server-level grant covers all tools
            // Shared canonical rule (one source of truth across the planes).
            Some(tools) => crate::state::mcp_tool_in_grant(tools, plain_tool),
        }
    }

    /// Resolve an MCP tool call's `(identifier, tool)` to the canonical
    /// `server_id`. `None` = the observed server is not registered.
    ///
    /// C3-02 — server-identity match under an enabled fence. When the fence is
    /// ON, the wire-form `ident` MUST match a registered server alias / name
    /// (the `ident_to_sid` map). We deliberately do NOT fall back to
    /// tool-name → server resolution: that fallback let a fabricated server
    /// identifier ride a GRANTED tool name into a granted server
    /// (`totally-fake-server____read_file____mcp` → ALLOWED), a cross-server
    /// spoof + audit mis-attribution. An unrecognized `ident` under an enabled
    /// fence resolves to `None`, which the caller turns into a fail-closed deny
    /// (fence: unregistered server).
    ///
    /// When the fence is OFF (observe / unauth-permissive per config) the
    /// tool-name fallback is preserved so attribution is best-effort and the
    /// legacy behaviour is unchanged.
    fn resolve_sid(&self, ident: &str, plain_tool: &str) -> Option<String> {
        if let Some(sid) = self.ident_to_sid.get(ident).cloned() {
            return Some(sid);
        }
        if self.enabled {
            // Unrecognized server ident under an enabled fence — refuse to
            // guess the server from the tool name (cross-server spoof guard).
            return None;
        }
        self.tool_to_server
            .get(plain_tool)
            .and_then(|name| self.server_name_to_sid.get(name).cloned())
    }

    /// AGN-1: resolve a BARE (delimiter-less) MCP tool name to its canonical
    /// `server_id` via the bundle inventory (`tool_to_server` → `server_name_to_sid`).
    /// This is how Dify-class frameworks — which emit the raw MCP tool name with no
    /// `____mcp` / `_mcp_` marker — are detected. `None` = not a known MCP tool
    /// (genuine built-in) → the caller falls through to the legacy `tool:{name}` path.
    fn resolve_bare_tool_sid(&self, plain_tool: &str) -> Option<String> {
        self.tool_to_server
            .get(plain_tool)
            .and_then(|name| self.server_name_to_sid.get(name).cloned())
    }
}

/// Result of the shared MCP fence decision (S5-C). Reused by the response-side
/// [`tool_call_allowed`] (streaming + non-streaming tool_use gate) AND the
/// network-level [`handle_mcp_proxy`] route so the grant + Cedar logic lives in
/// exactly ONE place.
struct McpFenceDecision {
    /// The raw ENFORCE decision (posture-agnostic): `true` = allow, `false` =
    /// deny. Callers apply Observe-posture softening themselves.
    allowed: bool,
    /// `true` when a deny came from the grant fence (server or tool not
    /// granted) — the posture-aware branch on the response side. `false` means
    /// the decision came from Cedar (`mcp.tool.call` on the canonical resource).
    grant_denied: bool,
    /// F2: `true` when the determining Cedar decision carried a `require_hitl`
    /// advice — the tool is permitted only AFTER human approval. The deny-form
    /// (`forbid @advice(require_hitl)`) is already denied by the `blocked` branch;
    /// this flag exists for the PERMIT-form (`permit @advice(require_hitl)`) which
    /// returns `allow` with `hitl_pending == false` (the engine hard-codes that on
    /// allow — gated-allow is "handled SDK-side off advice"). That permit-with-advice
    /// case was the silent no-op: R22 forwarded/executed the tool despite the advice.
    /// Surfaced so `handle_mcp_proxy` fails-closed. Only acted on when `allowed == true`.
    requires_hitl: bool,
    /// Deny reason (empty on allow). For a grant-fence deny the fence's own
    /// text; for an engine deny the ENGINE's reason (R21) — in particular the
    /// fixed form `forbid_error:<policy_id>` when a forbid errored, so the
    /// audit row and the caller's error name the broken rule.
    reason: String,
    /// R21: the policy that decided an engine deny, when there is one.
    rule_id: Option<String>,
    /// R21: the engine's categorical deny code, when it denied.
    deny_code: Option<String>,
    /// Canonical `mcp/{sid}/{tool}` resource for audit attribution.
    resource: String,
}

impl McpFenceDecision {
    /// The `detail` of the `mcp_tool_deny` audit row for this deny.
    fn deny_detail(&self, server_id: &str) -> serde_json::Value {
        let mut detail = serde_json::json!({
            "server_id": server_id,
            "reason": self.reason,
            "grant_denied": self.grant_denied,
        });
        if let Some(rule_id) = &self.rule_id {
            detail["rule_id"] = serde_json::Value::String(rule_id.clone());
        }
        if let Some(deny_code) = &self.deny_code {
            detail["deny_code"] = serde_json::Value::String(deny_code.clone());
        }
        detail
    }
}

/// Prefix of the engine's deny reason when a `forbid` errored during
/// evaluation (`forbid_error:<policy_id>`, R21).
const FORBID_ERROR_REASON_PREFIX: &str = "forbid_error:";

/// R21: the response-gate deny notice for a tool the engine denied. `None`
/// (the generic "tool not authorized by policy: <tool>") unless a forbid
/// ERRORED: then the notice also names that forbid, so the audit row points
/// the operator at the broken rule. The generic wording is kept as the
/// prefix — the audit deny code is derived from it.
fn forbid_error_notice(tool_name: &str, engine_reason: Option<&str>) -> Option<String> {
    engine_reason
        .filter(|reason| reason.starts_with(FORBID_ERROR_REASON_PREFIX))
        .map(|reason| format!("tool not authorized by policy: {tool_name} ({reason})"))
}

/// Shared MCP fence decision over an ALREADY-RESOLVED canonical `sid` + plain
/// tool. Runs the SAME grant fence (server-level + tool-level straight from the
/// grant) and the canonical `mcp.tool.call` Cedar check that the response-side
/// [`tool_call_allowed`] applies — so the network-level R22 route and the
/// response-side gate never diverge. Synchronous: PDP stays DB-free (L01) and
/// Cedar evaluation is sync.
/// (Tests: the same decision without arguments, identity from `ctx`.)
#[cfg(test)]
fn mcp_fence_decision(
    policy: &LocalEngine,
    agent_id: &str,
    ctx: &serde_json::Value,
    fence: &McpFenceInputs,
    sid: &str,
    plain_tool: &str,
) -> McpFenceDecision {
    mcp_fence_decision_call(
        policy, agent_id, ctx, fence, sid, plain_tool, plain_tool, "",
    )
}

// ─── R23 §7: tool-call context on the R22 plane ──────────────────────────────

/// R23 §7: the context v3 of the R22 request-admission check
/// (`llm:chat.completion`): the LLM family, the session and user ids, the
/// identity dimensions, and the request facts (`model`, `streaming`,
/// `tools_requested`) as `context.arguments`.
fn llm_request_context(
    request_facts: &serde_json::Value,
    session_id: &str,
    user_id: &str,
    dims: &std::collections::BTreeMap<String, String>,
) -> serde_json::Value {
    use agentum_policy_model::context::{CallMeta, Ctx, Plane};
    let meta = CallMeta {
        session_id,
        user_id,
        dims,
        ..CallMeta::default()
    };
    let mut ctx = Ctx::new(
        Plane::LlmProxy,
        agentum_policy_model::action::Family::Llm,
        &meta,
    );
    ctx.set_arguments(agentum_policy_model::args::project_call(
        Some(request_facts),
        None,
        &agentum_policy_model::mask::PrefixSecretDetector,
    ));
    let mut value = ctx.finish().value;
    restore_tools_requested(&mut value, request_facts);
    value
}

/// The tool-argument projection keeps the first `MAX_SET` (64) elements of
/// a set, but `tools_requested` is not a caller's tool argument: it is what
/// this plane read off the request, and an agent with several MCP servers
/// routinely offers more than 64 tools. A forbid such as
/// `context.arguments.tools_requested.contains("mcp__x__dangerous")` must see
/// every name (before R23 it did), so the admission check carries the whole
/// list and does not report it as cut.
fn restore_tools_requested(value: &mut serde_json::Value, request_facts: &serde_json::Value) {
    let Some(full) = request_facts
        .get("tools_requested")
        .and_then(serde_json::Value::as_array)
    else {
        return;
    };
    let mut names: Vec<&str> = full.iter().filter_map(serde_json::Value::as_str).collect();
    names.sort_unstable();
    names.dedup();
    if let Some(args) = value
        .get_mut("arguments")
        .and_then(serde_json::Value::as_object_mut)
    {
        args.insert("tools_requested".to_string(), serde_json::json!(names));
    }
    if let Some(truncated) = value
        .get_mut("arguments_meta")
        .and_then(|m| m.get_mut("truncated"))
        .and_then(serde_json::Value::as_array_mut)
    {
        truncated.retain(|p| p.as_str() != Some("/tools_requested"));
    }
}

/// Kill switch for the program requests of a shell tool call on this plane
/// (R23 §7): `AGENTUM_PROGRAM_FACTS=off` evaluates the base request only.
pub const PROGRAM_FACTS_ENV: &str = "AGENTUM_PROGRAM_FACTS";

pub(crate) fn program_facts_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        !std::env::var(PROGRAM_FACTS_ENV)
            .map(|v| v.trim().eq_ignore_ascii_case("off"))
            .unwrap_or(false)
    })
}

/// The identity dimensions of a dimensions-only context (what
/// `merge_dimensions_into_context(None, dims)` builds): its top-level string
/// entries.
fn dims_of(ctx: &serde_json::Value) -> std::collections::BTreeMap<String, String> {
    ctx.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Describe one tool call of this plane (R23 §2.3): the requests a policy is
/// asked about, each with the complete context v3 — the projected, masked
/// arguments, the descriptor's facts, the MCP identity from the bundle's
/// registered servers, and the request's identity dimensions.
fn describe_r22_call(
    policy: &LocalEngine,
    dims: &std::collections::BTreeMap<String, String>,
    tool_name: &str,
    arguments_json: &str,
    mcp: Option<agentum_policy_model::mcp::McpHint<'_>>,
) -> agentum_llm_filter::Described {
    let inputs = policy.describe_inputs();
    let meta = agentum_policy_model::context::CallMeta {
        dims,
        mcp,
        ..agentum_policy_model::context::CallMeta::default()
    };
    agentum_llm_filter::describe::tool_call(
        &inputs.descriptors,
        &inputs.mcp,
        agentum_policy_model::context::Plane::LlmProxy,
        tool_name,
        arguments_json,
        &meta,
    )
}

/// R23 §7: evaluate `requests` (`(action, context)`, the program and
/// `@unanalyzable` requests of one tool call) in FORBID-ONLY mode and return
/// the first that denies, with its result. Existing policies permit
/// `tool:bash` and have no permit for `tool:bash:kubectl:get`, so such a
/// request denies the call only when a matching `forbid` (or another
/// non-default deny: a fence, a `require_hitl` forbid) denied it — never for
/// want of a permit, also not when an unrelated permit errored
/// ([`AuthzResult::denies_in_forbid_only_mode`]). Callers check
/// [`program_facts_enabled`].
pub(crate) fn first_forbid_only_deny<'a>(
    policy: &LocalEngine,
    agent_id: &str,
    resource: &str,
    requests: impl IntoIterator<Item = (&'a str, &'a serde_json::Value)>,
) -> Option<(&'a str, crate::engine::AuthzResult)> {
    requests.into_iter().find_map(|(action, context)| {
        let res = policy.authorize_with_context(agent_id, action, resource, context);
        res.denies_in_forbid_only_mode().then_some((action, res))
    })
}

/// [`first_forbid_only_deny`] over the non-base requests of a described
/// call on this plane. Returns the deny notice of the first request that
/// denies.
fn program_requests_forbid(
    policy: &LocalEngine,
    agent_id: &str,
    tool_name: &str,
    described: &agentum_llm_filter::Described,
) -> Option<String> {
    if !program_facts_enabled() {
        return None;
    }
    let requests = described
        .requests
        .iter()
        .filter(|r| r.kind != agentum_llm_filter::ShellRequestKind::Base)
        .map(|r| (r.action.as_str(), &r.context.value));
    first_forbid_only_deny(policy, agent_id, "*", requests).map(|(action, res)| {
        let why = res
            .reason
            .unwrap_or_else(|| "denied by Cedar policy".to_string());
        format!("tool not authorized by policy: {tool_name} ({action}: {why})")
    })
}

/// [`mcp_fence_decision`] for one MCP tool call with its arguments: the
/// context of the canonical `mcp.tool.call` check is the call's context v3,
/// with the MCP identity of `sid` (this plane routes, or resolved, the call
/// to that registered server) — so `action in Agentum::Action::"tool:mcp:…"`
/// rules see the call — and the program requests of a shell-kind MCP tool
/// are checked forbid-only.
#[allow(clippy::too_many_arguments)]
fn mcp_fence_decision_call(
    policy: &LocalEngine,
    agent_id: &str,
    ctx: &serde_json::Value,
    fence: &McpFenceInputs,
    sid: &str,
    plain_tool: &str,
    wire_tool: &str,
    arguments_json: &str,
) -> McpFenceDecision {
    let resource = format!("mcp/{sid}/{plain_tool}");
    if fence.enabled {
        // Server-level grant fence.
        if !fence.granted_sids.contains(sid) {
            return McpFenceDecision {
                allowed: false,
                grant_denied: true,
                requires_hitl: false,
                reason: "MCP server not granted".to_string(),
                rule_id: None,
                deny_code: None,
                resource,
            };
        }
        // Tool-level grant fence: the grant's `allowed_tools` IS the tool-level
        // policy ("authorize≡enforce by construction"). A tool not in the grant
        // is denied without consulting Cedar.
        if !fence.tool_allowed(sid, plain_tool) {
            return McpFenceDecision {
                allowed: false,
                grant_denied: true,
                requires_hitl: false,
                reason: "MCP tool not granted".to_string(),
                rule_id: None,
                deny_code: None,
                resource,
            };
        }
    }
    // Canonical vocabulary so any finer tool-level Cedar policy (argument
    // constraints, HITL) still governs on top of the grant. With a permissive
    // policy, the grant decision stands.
    //
    // R21: `ctx` is the request's identity dimensions. The engine completes
    // it for this action with the name and URL of the server `sid` resolves
    // to in the bundle (`crate::engine::mcp_call_context`), so a rule that
    // names a server (`context.mcp_server_name == "…"`) works on this plane.
    let dims = dims_of(ctx);
    let hint = agentum_policy_model::mcp::McpHint {
        server_id: sid,
        tool: plain_tool,
        method: "tools/call",
        ..agentum_policy_model::mcp::McpHint::default()
    };
    let described = describe_r22_call(policy, &dims, wire_tool, arguments_json, Some(hint));
    let call_ctx = described
        .requests
        .first()
        .map(|r| r.context.value.clone())
        .unwrap_or_else(|| ctx.clone());
    let res = policy.authorize_with_context(agent_id, "mcp.tool.call", &resource, &call_ctx);
    let mut allowed = res.decision == "allow";
    let mut program_deny = None;
    if allowed {
        program_deny = program_requests_forbid(policy, agent_id, wire_tool, &described);
        allowed = program_deny.is_none();
    }
    // F2: surface a `require_hitl` advice on the DETERMINING decision. `res.hitl_pending`
    // is deny-only (the engine hard-codes it `false` on allow), so it can't catch a
    // `permit @advice(require_hitl)` — the permit-with-advice case that previously
    // forwarded/executed unheld. Derive from the advice set (populated on both allow and
    // deny) so both authoring forms are seen; the deny form is still hard-denied upstream
    // by the `blocked` branch, this flag drives the fail-closed on the ALLOW form.
    let requires_hitl = agentum_authz_core::HitlAdvice::from_advice(&res.advice).is_some();
    let (reason, rule_id, deny_code) = if allowed {
        (String::new(), None, None)
    } else if let Some(notice) = program_deny {
        (notice, None, None)
    } else {
        (
            res.reason.unwrap_or_else(|| "denied by policy".to_string()),
            res.rule_id,
            res.deny_code,
        )
    };
    McpFenceDecision {
        allowed,
        grant_denied: false,
        requires_hitl,
        reason,
        rule_id,
        deny_code,
        resource,
    }
}

/// One tool-call admission decision for the R22 Gate-2 closures (streaming +
/// non-streaming share this). The `allowed` bool drives delivery (`true` allow,
/// `false` strip/deny); the `resource` + `server_id` (G2) carry the canonical
/// MCP attribution resolved for the audit row and are `None` for built-in /
/// non-MCP tools. Applies the MCP fence + canonical `mcp.tool.call` /
/// `mcp/{server_id}/{tool}` vocabulary; non-MCP tools use the legacy
/// `tool:{name}` action so existing policies keep matching (dual-accept).
///
/// G2: the canonical `mcp/{server_id}/{tool}` resource + `server_id` were
/// already computed here for the fence but were dropped on the stack. They now
/// ride out so `emit_tool_call_decision` can attribute the audit row to the
/// concrete MCP server/tool. This NEVER changes the `allowed` semantics — it is
/// additive audit attribution.
/// ── EXEC-1: the TOOL-EXECUTION authorization contract ────────────────────
///
/// Answers ONE question for a host agent runtime: *may this tool call execute?*
/// — at the point of DISPATCH rather than at the point of proposal.
///
/// WHY THIS EXISTS (and why it is not a duplicate of the response-side gate).
/// R22's streaming fence strips a tool_call out of the model's RESPONSE, which
/// governs only tools the model proposes over a governed LLM leg. Any dispatch
/// that does not traverse that leg is therefore unfenced — realtime/voice
/// sessions that execute tools over a provider WebSocket, workflow/skill
/// dispatch, retries replayed from stored state, and any host whose runtime
/// resolves a tool by registry lookup. A host runtime that calls this function
/// (or its HTTP route, `POST /v1/authorize/tool`) immediately before it executes
/// gets the SAME decision the response leg would have made, at the boundary
/// where the side effect actually happens.
///
/// VENDOR-NEUTRAL BY CONSTRUCTION: the input is `(tool_name, resolved
/// dimensions)` — no provider, transport, framework or wire format is assumed —
/// so any runtime can adopt it at its own dispatch boundary.
///
/// Composes, in order: Gate-1 `declared_tools` (posture-aware), the MCP
/// grant/alias fence when the name carries an MCP marker, Gate-2 per-tool Cedar
/// on the canonical action, and the `require_hitl` hold (F2b) — i.e. exactly
/// [`tool_call_allowed`], so the two planes can never diverge.
///
/// The route carries no arguments, so argument rules (`context.arguments`,
/// R23 — Gate-3 regex is retired) see a call without arguments: callers should
/// treat an `allowed` verdict as "the tool is permitted", not "these arguments
/// are safe".
pub fn authorize_tool_execution(
    engine: &LocalEngine,
    agent_id: &str,
    tool: &str,
    dims: &std::collections::BTreeMap<String, String>,
) -> ToolExecVerdict {
    let bundle = engine.current_bundle_snapshot().unwrap_or_default();
    let fence = McpFenceInputs::from_bundle(&bundle, dims);
    let ctx = merge_dimensions_into_context(None, dims);
    let v = tool_call_allowed(engine, agent_id, &ctx, tool, &fence);
    ToolExecVerdict {
        allowed: v.allowed,
        would_block: v.would_block,
        resource: v.resource,
        server_id: v.server_id,
        reason: if v.allowed {
            None
        } else {
            // R21: when a forbid errored, the verdict's notice names it.
            Some(v.deny_reason.unwrap_or_else(|| {
                "denied by tool policy (declared_tools / Cedar / require_hitl)".to_string()
            }))
        },
    }
}

/// Decision returned by [`authorize_tool_execution`].
///
/// `allowed == false` means DO NOT EXECUTE. `would_block == true` with
/// `allowed == true` is the Observe posture: the host should execute but the
/// decision is recorded as a would-deny, which is what makes an observe→enforce
/// rollout safe.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolExecVerdict {
    pub allowed: bool,
    pub would_block: bool,
    /// Canonical `mcp/{server_id}/{tool}` resource when the name resolved to an
    /// MCP inventory entry; `None` for a plain in-process tool.
    pub resource: Option<String>,
    pub server_id: Option<String>,
    pub reason: Option<String>,
}

fn tool_call_allowed(
    policy: &LocalEngine,
    agent_id: &str,
    ctx: &serde_json::Value,
    tool_name: &str,
    fence: &McpFenceInputs,
) -> agentum_llm_filter::ToolCallVerdict {
    tool_call_allowed_args(policy, agent_id, ctx, tool_name, "", fence)
}

/// [`tool_call_allowed`] with the call's arguments (R23 §7): every request
/// carries the complete context v3 with `context.arguments`; `ctx` holds the
/// request's identity dimensions.
fn tool_call_allowed_args(
    policy: &LocalEngine,
    agent_id: &str,
    ctx: &serde_json::Value,
    tool_name: &str,
    arguments_json: &str,
    fence: &McpFenceInputs,
) -> agentum_llm_filter::ToolCallVerdict {
    // F-26-MCP (C3-FIX-7): under an Observe posture the MCP fence must NOT block
    // — it lets the call THROUGH (`allowed = true`) but flags `would_block = true`
    // so the audit labels it `llm_tool_call_observed` / `would_block` (no false
    // `blocked` + CRITICAL alert). `None` (inherit) and `Enforce` keep the exact
    // legacy hard-deny (`allowed = false`). Reuse the SAME engine posture helper.
    let observe_only = crate::engine::mcp_fence_observe_only(fence.governance_posture);
    // Build the fence's deny verdict, posture-aware. `resource` / `server_id` are
    // carried for audit attribution on both the block and the would-block.
    let fence_deny =
        |resource: Option<String>, server_id: Option<String>| agentum_llm_filter::ToolCallVerdict {
            allowed: observe_only,
            would_block: observe_only,
            resource,
            server_id,
            deny_reason: None,
            shell: None,
        };
    match parse_mcp_tool_name(tool_name) {
        Some((ident, plain_tool)) => {
            match fence.resolve_sid(&ident, &plain_tool) {
                None => {
                    // Observed server is unregistered. Fence ON → deny (fail-closed),
                    // or would-block under Observe; OFF → fall through to the legacy
                    // path below. No resolved server_id, so no MCP attribution.
                    if fence.enabled {
                        return fence_deny(None, None);
                    }
                }
                Some(sid) => {
                    // Shared grant + Cedar fence (S5-C): the SAME decision the
                    // network-level `handle_mcp_proxy` route runs, so the response
                    // plane and the wire plane never diverge.
                    let dec = mcp_fence_decision_call(
                        policy,
                        agent_id,
                        ctx,
                        fence,
                        &sid,
                        &plain_tool,
                        tool_name,
                        arguments_json,
                    );
                    if !dec.allowed && dec.grant_denied {
                        // Grant-fence deny (server or tool not granted) — posture-aware
                        // (Observe → would-block pass-through; Enforce/inherit → deny).
                        return fence_deny(Some(dec.resource), Some(sid));
                    }
                    // F2b: a `require_hitl` advice HOLDS the tool. The response-leg
                    // SSE closure cannot pause mid-stream, so a hold is a posture-aware
                    // fail-closed STRIP (Enforce) / would-block (Observe) — mirroring
                    // the `handle_mcp_proxy` F2 branch on this (agent-reaching) leg.
                    if dec.allowed && dec.requires_hitl {
                        return fence_deny(Some(dec.resource), Some(sid));
                    }
                    // Cedar decision (allow, or a Cedar deny) — honoured directly.
                    // A Cedar deny is a hard deny regardless of posture, matching the
                    // pre-S5-C behaviour.
                    return agentum_llm_filter::ToolCallVerdict {
                        allowed: dec.allowed,
                        would_block: false,
                        deny_reason: forbid_error_notice(tool_name, Some(&dec.reason)),
                        resource: Some(dec.resource),
                        server_id: Some(sid),
                        shell: None,
                    };
                }
            }
        }
        None => {
            // AGN-1: Dify-class BARE MCP tool name (no wire delimiter). Detect via the
            // bundle inventory; if it is a known MCP tool, run the SAME grant + Cedar
            // fence the wire-form path uses (server grant → tool grant → mcp.tool.call),
            // so a bare-name MCP call can never bypass the fence. Unknown bare names
            // (genuine built-ins) fall through to the legacy path below unchanged.
            if let Some(sid) = fence.resolve_bare_tool_sid(tool_name) {
                let dec = mcp_fence_decision_call(
                    policy,
                    agent_id,
                    ctx,
                    fence,
                    &sid,
                    tool_name,
                    tool_name,
                    arguments_json,
                );
                if !dec.allowed && dec.grant_denied {
                    return fence_deny(Some(dec.resource), Some(sid));
                }
                // F2b: require_hitl → posture-aware hold (see the wire-form path).
                if dec.allowed && dec.requires_hitl {
                    return fence_deny(Some(dec.resource), Some(sid));
                }
                return agentum_llm_filter::ToolCallVerdict {
                    allowed: dec.allowed,
                    would_block: false,
                    deny_reason: forbid_error_notice(tool_name, Some(&dec.reason)),
                    resource: Some(dec.resource),
                    server_id: Some(sid),
                    shell: None,
                };
            }
        }
    }
    // Legacy / non-MCP path (dual-accept): unchanged behaviour. Built-in tools
    // carry no MCP attribution.
    let action = format!("tool:{tool_name}");
    let described = describe_r22_call(policy, &dims_of(ctx), tool_name, arguments_json, None);
    let call_ctx = described
        .requests
        .first()
        .map(|r| r.context.value.clone())
        .unwrap_or_else(|| ctx.clone());
    let res = policy.authorize_with_context(agent_id, &action, "*", &call_ctx);
    let allowed = res.decision == "allow";
    // F2b: a `require_hitl` advice on a built-in / in-process tool — the path
    // an in-process tool-definition registry takes (no MCP wire delimiter, not
    // in the MCP inventory) — must HOLD. The response-leg SSE closure cannot pause
    // mid-stream, so a hold is a posture-aware fail-closed STRIP (Enforce) /
    // would-block (Observe), closing the no-op where a `require_hitl`'d in-process tool
    // executed unheld. `resource`/`server_id` stay `None` (built-in, no MCP attribution).
    if allowed && agentum_authz_core::HitlAdvice::from_advice(&res.advice).is_some() {
        return fence_deny(None, None);
    }
    // R23 §7: the programs a shell tool runs, forbid-only.
    if allowed {
        if let Some(notice) = program_requests_forbid(policy, agent_id, tool_name, &described) {
            let mut verdict = agentum_llm_filter::ToolCallVerdict::plain(false);
            verdict.deny_reason = Some(notice);
            return verdict;
        }
    }
    let mut verdict = agentum_llm_filter::ToolCallVerdict::plain(allowed);
    if !allowed {
        // R21: name an erroring forbid in the deny notice.
        verdict.deny_reason = forbid_error_notice(tool_name, res.reason.as_deref());
    }
    verdict
}

/// Filter a streaming SSE response. Bridges the reqwest byte stream into an
/// `AsyncRead`, runs `filter_sse_stream` writing into a `tokio::io::duplex`
/// pair, and streams the read end out as the axum response body.
#[allow(clippy::too_many_arguments)]
async fn filter_streaming_response(
    provider: LlmProvider,
    status: StatusCode,
    resp_headers: &reqwest::header::HeaderMap,
    upstream_resp: reqwest::Response,
    state: &ProxyState,
    identity: &IdentityCtx,
    declared_tools: &[String],
    ctx: &PdpMitmContext,
    host: &str,
    // eP1c (live-found) — the real request model (e.g. `deepseek-chat`), parsed
    // from the request body in `handle_proxy`. Captured into the spawned filter
    // task so the governed-turn record's `model` field is the model, not the host.
    model: &str,
    // eP1a — per-request governed-turn correlation id minted at the top of
    // `handle_proxy`; cloned into the spawned filter task + stamped on the
    // streaming `llm_end` row so the turn's audit rows join.
    turn_id: &str,
    // eP1b — latency clock started at the top of `handle_proxy`. `Instant` is
    // `Copy`, so it is captured into the spawned filter task by the `move`
    // closure and read at the streaming `llm_end` emit as elapsed ms.
    t0: std::time::Instant,
    // eP1c — per-tenant `behavior_analytics` opt-in (read from the bundle in
    // `handle_proxy`). When true, emit a second `llm_turn_observed` behavior
    // record after the streaming `llm_end`; when false, ship nothing extra.
    behavior_analytics: bool,
) -> Response {
    use futures::TryStreamExt;
    use tokio_util::io::StreamReader;

    // Build the synchronous Cedar streaming check closure over the engine.
    //
    // HITL-4 streaming boundary: this closure is a sync `bool` and CANNOT
    // pause. A mid-stream tool call that is `require_hitl`-gated comes back as
    // `decision == "deny"` (with `hitl_pending == true` on the result), so the
    // closure returns `false` and the body filter strips the tool-result chunk
    // + injects a deny notice (mirroring `agentum-llm-filter/src/sse.rs`). The
    // model already emitted the call — it can be blocked at DELIVERY but not
    // un-generated. Only the pre-flight admission gate (`preflight_hitl_hold`)
    // holds the whole request synchronously before any upstream byte is sent.
    // The agent's NEXT identical call short-circuits on the grant once
    // approved. We deliberately do NOT try to make this closure async.
    let policy = Arc::clone(&state.engine);
    let agent_id = state.agent_id.clone();
    let dims = identity.dimensions.clone();
    // MCP-REDESIGN Phase 2a: snapshot the bundle's fence inputs ONCE (the
    // closure fires per tool_call in the stream — no per-call bundle clone).
    let fence = McpFenceInputs::from_bundle(
        &state.engine.current_bundle_snapshot().unwrap_or_default(),
        &dims,
    );
    let cedar_check: agentum_llm_filter::StreamingCedarCheck = // R23 §7: the arguments are Cedar facts on this plane too.
    Arc::new(move |tool_name: &str, arguments_json: &str| {
        let ctx = merge_dimensions_into_context(None, &dims);
        // MCP tool calls go through the fence + canonical vocabulary;
        // non-MCP tools keep the legacy `tool:{name}` action. A deny
        // (decision != "allow" or fence block) → false → chunk stripped.
        // G2: the verdict also carries the canonical MCP resource +
        // server_id for audit attribution (None for non-MCP tools).
        tool_call_allowed_args(&policy, &agent_id, &ctx, tool_name, arguments_json, &fence)
    });

    // Bridge the reqwest stream → AsyncRead.
    let stream = upstream_resp.bytes_stream().map_err(std::io::Error::other);
    let mut upstream_read = StreamReader::new(stream);

    // Duplex pipe: the filter writes the (possibly rewritten) SSE bytes into
    // `pipe_w`; the axum body streams from `pipe_r`. Per the spec gotcha,
    // this avoids the double-write / empty-write trap.
    let (pipe_w, pipe_r) = tokio::io::duplex(16 * 1024);

    // Move the data we need into the filter task (owned clones only). The
    // `PdpMitmContext` is not `Clone` and the streaming filter borrows it for
    // the duration of the spawned task, so we rebuild a fresh context from
    // the live bundle inside the task. The streaming filter only touches
    // `gateway_mode`, the posture and the `emit_*` hooks (R23: no Gate-3
    // argument rules any more).
    let agent_id_t = state.agent_id.clone();
    let session_id_t = identity.session_id.clone();
    let declared_t: Vec<String> = declared_tools.to_vec();
    let host_t = host.to_string();
    let mode = ctx.gateway_mode();
    let shipper = state.shipper.clone();
    let end_shipper = state.shipper.clone();
    // SCHEMA-DIM-PII-R22: the streaming `llm_end` / `llm_turn_observed` rows and
    // the spawned `task_ctx` audit hooks all SHIP these dimensions, so capture
    // the Stage-A-masked copy + the masking fingerprint. The Cedar
    // `cedar_check` closure above uses the separate RAW `dims` capture.
    let end_dims = identity.masked_dimensions.clone();
    let end_pii_key_id = identity.pii_key_id.clone();
    let end_user_id = identity.user_id.clone();
    // eP1a — clone the top-level turn_id into the spawned filter task BEFORE the
    // `move` closure so the streaming `llm_end` row joins the same governed turn.
    let turn_id_t = turn_id.to_string();
    // eP1c — clone the identity + behavior gate into the spawned task so the
    // SECOND `llm_turn_observed` record can be built after the streaming
    // `llm_end` (which moves `end_dims` / `end_user_id`). `host_t` carries the
    // upstream host (== provider on the llm_call convention).
    let turn_dims = end_dims.clone();
    // SCHEMA-DIM-PII-R22: carry the masking fingerprint into the turn closure.
    let turn_pii_key_id = end_pii_key_id.clone();
    let turn_user_id = end_user_id.clone();
    let turn_agent_id = agent_id_t.clone();
    let turn_session_id = session_id_t.clone();
    let turn_host = host_t.clone();
    // eP1c (live-found) — capture the real request model into the spawned task
    // so the governed-turn record's `model` is the model, not the host.
    let turn_model = model.to_string();
    let upstream_status = status.as_u16();
    let bundle = state.engine.current_bundle_snapshot().unwrap_or_default();
    // PE-6 — capture the full-bundle `content_hash()` ONCE before the streaming
    // task is spawned (the loaded bundle can't move under a live stream) and
    // move it in, so the streamed `llm_end` + `llm_turn_observed` rows record
    // which FULL-bundle generation governed the turn.
    let turn_bundle_hash = Some(bundle.content_hash());
    // GOVERNED-CAPABILITY-LIFECYCLE Phase A.2: same posture wiring as the
    // top-level context — the spawned streaming-filter task rebuilds the
    // MitmContext, so it must also carry the bundle's `governance_posture` or
    // the SSE tool-call path would silently fall back to Inherit.
    // DLP-2: RAW dims — `end_dims` above is the MASKED copy and would not match
    // the bundle's scope keys.
    let task_dlp_scope = dlp_scope_from_dims(&bundle, &identity.dimensions);
    let task_ctx = PdpMitmContext::with_posture(
        mode,
        shipper,
        end_dims.clone(),
        end_user_id.clone(),
        end_pii_key_id.clone(),
        bundle.governance_posture,
    )
    .with_dlp_scope(task_dlp_scope);

    // HITL-GAP-02: shared "was-filtered/was-rewritten" flag. The streaming
    // filter sets it to `true` if it strips/rewrites any chunk (tool_use →
    // text, Gate-3 arg redaction, or a Cedar/HITL deny). We read it after the
    // stream completes to stamp the `llm_end` outcome as "filtered" instead of
    // hardcoding "ok" — mirroring the non-streaming path above.
    let was_filtered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let was_filtered_filter = Arc::clone(&was_filtered);

    // eP1d — masked tool_sequence slot. Only wired when `behavior_analytics` is
    // on; the filter populates it (DLP-masked, from `tracker.completed`) after
    // the stream completes. When the gate is off we pass `None` and the stream
    // is byte-for-byte today (no masking work runs).
    let tool_sequence_slot: Option<Arc<std::sync::Mutex<Option<serde_json::Value>>>> =
        if behavior_analytics {
            Some(Arc::new(std::sync::Mutex::new(None)))
        } else {
            None
        };
    let tool_sequence_filter = tool_sequence_slot.clone();

    // eP1e — masked response_messages slot. Only wired when `behavior_analytics`
    // is on; the filter populates it (DLP-masked assistant text, from
    // `tracker.response_text_buf`) after the stream completes. When the gate is
    // off we pass `None` and the stream is byte-for-byte today (no masking work
    // runs, and the response text buffer is never read).
    let response_messages_slot: Option<Arc<std::sync::Mutex<Option<serde_json::Value>>>> =
        if behavior_analytics {
            Some(Arc::new(std::sync::Mutex::new(None)))
        } else {
            None
        };
    let response_messages_filter = response_messages_slot.clone();

    // eP1f — streaming token-usage slot. Only wired when `behavior_analytics`
    // is on; the filter populates it (the prompt/completion token counts the
    // tracker accumulated observe-only from the SSE usage events) after the
    // stream completes. When the gate is off we pass `None` and the stream is
    // byte-for-byte today (no usage is read; tokens ship NULL). Absent usage
    // events (e.g. OpenAI requests without `stream_options.include_usage`) leave
    // the slot unwritten → tokens/cost stay NULL rather than being fabricated.
    // SPEND: the usage slot is ALWAYS wired now (previously gated on
    // `behavior_analytics`) — the spend-budget counter needs post-stream token
    // totals regardless of the analytics opt-in. Wiring it changes no wire bytes
    // (it is an out-param the filter writes; the streamed body is untouched). The
    // analytics CARRIER below stays gated on `behavior_analytics`.
    let usage_slot: Option<agentum_mitm_core::body_filter::StreamingUsageSlot> =
        Some(Arc::new(std::sync::Mutex::new(None)));
    let usage_filter = usage_slot.clone();
    // SPEND: capture the scope + applicable window BEFORE the spawn — the
    // task moves owned data only and cannot see `state`/`identity`. `None` when
    // no budget applies (no primary key, or none configured).
    let spend_ctx: Option<(String, u64)> = effective_spend_scope(&bundle, &identity.dimensions)
        .and_then(|scope| spend_budget_for(&bundle, &scope).map(|b| (scope, b.window_secs)));
    let spend_agent_id = state.agent_id.clone();

    let mut pipe_w = pipe_w;
    tokio::spawn(async move {
        if let Err(e) = agentum_mitm_core::body_filter::filter_sse_stream(
            &mut upstream_read,
            &mut pipe_w,
            provider,
            &agent_id_t,
            &session_id_t,
            "", // tenant_id
            &declared_t,
            "", // trust_level
            &task_ctx,
            &host_t,
            false, // is_chunked: reqwest decodes transfer-encoding for us
            false, // output_chunked: axum frames the response body itself
            Some(cedar_check),
            Some(was_filtered_filter),
            tool_sequence_filter,
            response_messages_filter,
            usage_filter,
        )
        .await
        {
            tracing::debug!(error = %e, "R22 proxy plane: SSE filter ended with error");
        }
        // Stream finished (filter flushed + pipe closing): close the call
        // lifecycle so streamed chats are visible in dashboards/sessions.
        let streamed_filtered = was_filtered.load(std::sync::atomic::Ordering::Relaxed);
        // eP1d — read the masked tool_sequence the filter produced (if gated on).
        let tool_sequence: Option<serde_json::Value> =
            tool_sequence_slot.and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
        // eP1e — read the masked response_messages the filter produced (if gated on).
        let response_messages: Option<serde_json::Value> =
            response_messages_slot.and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
        // eP1f — read the accumulated streaming usage (if gated on). When both
        // token counts are present, compute a BEST-EFFORT USD cost from the
        // hardcoded (provider, model) price table (same call the non-streaming
        // path makes). Absent usage / unknown price → all three stay None; we
        // never fabricate. `turn_host` is the provider key, `turn_model` the model.
        let parsed_stream_usage: Option<(u64, u64)> =
            usage_slot.and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
        let parsed_stream_cost: Option<f64> = parsed_stream_usage.and_then(|(pt, ct)| {
            agentum_llm_filter::estimate_cost_usd(&turn_host, &turn_model, pt, ct)
        });
        // SPEND: measure the completed streaming turn's spend into the
        // per-scope counter (always — independent of the analytics gate).
        if let (Some((pt, ct)), Some((scope, window_secs))) = (parsed_stream_usage, &spend_ctx) {
            record_spend(
                &spend_agent_id,
                scope,
                pt.saturating_add(ct),
                parsed_stream_cost.unwrap_or(0.0),
                *window_secs,
            );
        }
        // eP1f — the analytics carrier stays gated: when `behavior_analytics` is
        // off, tokens/cost ship NULL (byte-for-byte as before).
        let (streaming_pt, streaming_ct, streaming_cost): (Option<u64>, Option<u64>, Option<f64>) =
            if behavior_analytics {
                match parsed_stream_usage {
                    Some((pt, ct)) => (Some(pt), Some(ct), parsed_stream_cost),
                    None => (None, None, None),
                }
            } else {
                (None, None, None)
            };
        // eP1b — capture the turn latency ONCE so the `llm_end` row and the
        // eP1c `llm_turn_observed` record report the same value.
        let latency_ms = t0.elapsed().as_millis() as u64;
        end_shipper.send(crate::audit_shipper::AuditEventPayload {
            session_id: session_id_t.clone(),
            event_type: "llm_end".to_string(),
            outcome: Some(if streamed_filtered {
                "filtered".to_string()
            } else {
                "ok".to_string()
            }),
            tool: Some("chat.completion".to_string()),
            resource: None,
            detail: Some(serde_json::json!({
                "host": host_t,
                "upstream_status": upstream_status,
                "streaming": true,
            })),
            ts: Some(chrono::Utc::now().to_rfc3339()),
            agent_id: agent_id_t.clone(),
            policy_hash: None,
            // PE-6 — full-bundle generation that governed this streamed turn.
            bundle_hash: turn_bundle_hash.clone(),
            decision_source: DECISION_SOURCE_PROXY.to_string(),
            // SCHEMA-DIM-PII-R22: Stage-A-masked dimensions + masking fingerprint.
            dimensions: end_dims,
            pii_key_id: end_pii_key_id.clone(),
            user_id: end_user_id.clone(),
            // US-3b: the display value is captured + shipped on the request-side
            // `llm_call` emit; central fills `encrypted_display_name` once, so the
            // streaming `llm_end` row does not re-ship it.
            display_name_plain: None,
            messages: None,
            prompt_request_id: None,
            turn_id: Some(turn_id_t.clone()),
            // eP1b — wall-clock latency from `handle_proxy` top to the
            // streaming `llm_end` emit (stream fully filtered + flushed).
            latency_ms: Some(latency_ms),
            // eP1f — token/cost ride the gated `llm_turn_observed` carrier
            // (emitted just below), not the `llm_end` row — mirroring the
            // non-streaming path.
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
        });

        // eP1c — when `behavior_analytics` is on, emit the SECOND governed-turn
        // behavior record AFTER the streaming `llm_end`. The gate lives in
        // `build_turn_observed_payload` (returns `None` when off), so when the
        // flag is false NOTHING extra ships and the stream is byte-for-byte
        // identical to today.
        if let Some(mut payload) = build_turn_observed_payload(
            behavior_analytics,
            &turn_session_id,
            &turn_agent_id,
            &turn_id_t,
            // eP1c (live-found) — `model` arg is the real request model; the
            // `provider` arg stays the host (central recovers provider from host).
            &turn_model,
            &turn_host,
            if streamed_filtered { "filtered" } else { "ok" },
            latency_ms,
            // SCHEMA-DIM-PII-R22: Stage-A-masked dimensions (== masked end_dims).
            &turn_dims,
            &turn_user_id,
            // eP1d — masked tool_sequence from the SSE filter (None when gated off).
            tool_sequence,
            // eP1e — masked response_messages from the SSE filter (None when gated off).
            response_messages,
            // eP1f — streaming token counts + best-effort cost accumulated from
            // the SSE usage events (None when gated off / no usage / unknown price).
            streaming_pt,
            streaming_ct,
            streaming_cost,
            // PE-6 — full-bundle generation that governed this streamed turn.
            turn_bundle_hash,
        ) {
            // SCHEMA-DIM-PII-R22: stamp the masking fingerprint.
            payload.pii_key_id = turn_pii_key_id.clone();
            end_shipper.send(payload);
        }
    });

    let reader_stream = tokio_util::io::ReaderStream::new(pipe_r);
    let mut builder = Response::builder().status(status);
    for (name, value) in resp_headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lname.as_str()) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from_stream(reader_stream))
        .unwrap_or_else(|_| {
            upstream_error(StatusCode::INTERNAL_SERVER_ERROR, "stream build failed")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G6 anti-drift guard: every `event_type` string the R22 plane emits MUST
    /// round-trip through `agentum_core::AuditEventType`. If central's parser
    /// collapses a token to `Unknown`, the audit row loses its type at ingest
    /// (this is exactly how `llm_passthrough_unconfirmed` silently degraded —
    /// the variant was missing). The emitter↔parser contract, pinned as a test:
    /// a new emit token without a matching variant fails here. Keep in sync with
    /// the `event_type:` literals across proxy.rs / server.rs / mitm_ctx.rs and
    /// the `emit_mcp_audit` / `emit_hitl_audit` call sites.
    #[test]
    fn r22_emitted_event_types_round_trip_through_central_parser() {
        use agentum_core::models::audit::AuditEventType;
        use std::str::FromStr;

        // The complete set of event_type tokens the R22 engine ships to central.
        const R22_EMITTED: &[&str] = &[
            "llm_call",
            "llm_end",
            "llm_turn_observed",
            "llm_tool_call_blocked",
            "llm_tool_call_observed",
            "llm_passthrough_unconfirmed",
            "llm_hitl_hold",
            "mcp_tool_call",
            "mcp_tool_deny",
            "policy_allow",
            "policy_deny",
        ];

        for tok in R22_EMITTED {
            let parsed = AuditEventType::from_str(tok).unwrap_or(AuditEventType::Unknown);
            assert_ne!(
                parsed,
                AuditEventType::Unknown,
                "R22 emits event_type='{tok}' but central's AuditEventType parser \
                 collapses it to Unknown — add the matching variant to \
                 agentum_core::models::audit::AuditEventType (G6)"
            );
            // And it must serialize back to the SAME token (no aliasing drift).
            assert_eq!(
                parsed.to_string(),
                *tok,
                "AuditEventType for '{tok}' does not Display back to the same wire token"
            );
        }
    }

    // ── eP1c: behavior_analytics gate on the llm_turn_observed record ──────

    fn empty_dims() -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }

    /// Gate-OFF (the default): NO `llm_turn_observed` payload is produced, so a
    /// governed turn is byte-for-byte identical to today.
    #[test]
    fn turn_observed_gate_off_produces_no_payload() {
        let out = build_turn_observed_payload(
            false, // behavior_analytics OFF
            "sess-1",
            "agent-1",
            "turn-1",
            "gpt-4",
            "api.openai.com",
            "ok",
            42,
            &empty_dims(),
            &Some("user-1".to_string()),
            None,
            None,
            None, // prompt_tokens
            None, // completion_tokens
            None, // cost_usd
            None, // PE-6 bundle_hash
        );
        assert!(
            out.is_none(),
            "behavior_analytics=false must produce NO llm_turn_observed payload"
        );
    }

    /// Gate-ON: exactly one minimal `llm_turn_observed` record with the
    /// ep1.v1 envelope, turn_id correlation, and latency.
    #[test]
    fn turn_observed_gate_on_produces_minimal_record() {
        let out = build_turn_observed_payload(
            true, // behavior_analytics ON
            "sess-1",
            "agent-1",
            "turn-1",
            "gpt-4",
            "api.openai.com",
            "filtered",
            42,
            &empty_dims(),
            &Some("user-1".to_string()),
            None,
            None,
            None, // prompt_tokens
            None, // completion_tokens
            None, // cost_usd
            None, // PE-6 bundle_hash
        )
        .expect("behavior_analytics=true must produce a payload");

        assert_eq!(out.event_type, "llm_turn_observed");
        assert_eq!(out.turn_id.as_deref(), Some("turn-1"));
        assert_eq!(out.latency_ms, Some(42));
        assert_eq!(out.outcome.as_deref(), Some("filtered"));
        assert_eq!(out.tool.as_deref(), Some("gpt-4"));
        assert_eq!(out.resource.as_deref(), Some("api.openai.com"));
        assert_eq!(out.decision_source, DECISION_SOURCE_PROXY);
        // No masked content in the eP1c skeleton.
        assert!(out.messages.is_none());
        let detail = out.detail.expect("detail present");
        assert_eq!(detail["envelope_version"], "ep1.v1");
        assert_eq!(detail["source"], "r22_proxy_turn");
        assert_eq!(detail["turn_id"], "turn-1");
        assert_eq!(detail["latency_ms"], 42);
        // eP1c skeleton: no tool_sequence attached when none is passed.
        assert!(detail.get("tool_sequence").is_none());
        // eP1e: no response_messages attached when none is passed.
        assert!(detail.get("response_messages").is_none());
        // eP1f: no token/cost first-class fields or detail keys when none passed.
        assert!(out.prompt_tokens.is_none());
        assert!(out.completion_tokens.is_none());
        assert!(out.cost_usd.is_none());
        assert!(detail.get("prompt_tokens").is_none());
        assert!(detail.get("completion_tokens").is_none());
        assert!(detail.get("cost_usd").is_none());
    }

    // ── eP1d: masked tool_sequence in the GovernedTurnRecord ───────────────

    /// Gate-OFF: no tool_sequence is ever built/attached — the carrier itself
    /// is `None`, so a tool-calling turn is byte-for-byte today.
    #[test]
    fn tool_sequence_gate_off_yields_no_payload() {
        let seq = agentum_mitm_core::body_filter::build_tool_sequence(
            None,
            std::iter::once((
                "call_1",
                "send_email",
                r#"{"to":"ops@example.com"}"#,
                true,
                false,
                None,
            )),
        );
        let out = build_turn_observed_payload(
            false, // behavior_analytics OFF
            "sess-1",
            "agent-1",
            "turn-1",
            "gpt-4",
            "api.openai.com",
            "ok",
            7,
            &empty_dims(),
            &Some("user-1".to_string()),
            // Even if a sequence were somehow built, the gate must suppress it.
            Some(seq),
            None,
            None, // prompt_tokens
            None, // completion_tokens
            None, // cost_usd
            None, // PE-6 bundle_hash
        );
        assert!(
            out.is_none(),
            "behavior_analytics=false must produce NO payload, hence no tool_sequence"
        );
    }

    /// Gate-ON: a captured tool call whose args carry PII comes out MASKED —
    /// the raw value is absent and `args_pii_kinds` is non-empty — and the
    /// masked sequence lands in `detail.tool_sequence` in order.
    #[test]
    fn tool_sequence_gate_on_masks_pii_args() {
        // SSN is a built-in DLP kind; the raw digits must not survive masking.
        let raw_ssn = "123-45-6789";
        let args = format!(r#"{{"note":"ssn is {raw_ssn}"}}"#);
        let seq = agentum_mitm_core::body_filter::build_tool_sequence(
            None,
            std::iter::once(("call_42", "store_record", args.as_str(), true, false, None)),
        );
        let out = build_turn_observed_payload(
            true, // behavior_analytics ON
            "sess-1",
            "agent-1",
            "turn-9",
            "claude-3",
            "api.anthropic.com",
            "ok",
            11,
            &empty_dims(),
            &Some("user-1".to_string()),
            Some(seq),
            None,
            None, // prompt_tokens
            None, // completion_tokens
            None, // cost_usd
            None, // PE-6 bundle_hash
        )
        .expect("behavior_analytics=true must produce a payload");

        let detail = out.detail.expect("detail present");
        let arr = detail
            .get("tool_sequence")
            .and_then(|v| v.as_array())
            .expect("tool_sequence array present");
        assert_eq!(arr.len(), 1, "exactly one captured tool call");
        let item = &arr[0];
        assert_eq!(item["index"], 0);
        assert_eq!(item["tool_call_id"], "call_42");
        assert_eq!(item["tool_name"], "store_record");
        assert_eq!(item["allowed"], true);
        assert!(item["reason"].is_null());

        let masked = item["args_masked"]
            .as_str()
            .expect("args_masked is a string");
        assert!(
            !masked.contains(raw_ssn),
            "raw PII must NOT survive masking: {masked}"
        );
        let kinds = item["args_pii_kinds"]
            .as_array()
            .expect("args_pii_kinds is an array");
        assert!(
            !kinds.is_empty(),
            "a PII-bearing arg must report at least one pii kind"
        );
    }

    // ── eP1f: token counts + best-effort cost in the GovernedTurnRecord ────

    /// Gate-ON: passed token counts + a cost land on the carrier's first-class
    /// fields AND are mirrored into `detail` (self-contained JSON).
    #[test]
    fn tokens_and_cost_attach_to_carrier_first_class_and_detail() {
        let out = build_turn_observed_payload(
            true, // behavior_analytics ON
            "sess-1",
            "agent-1",
            "turn-tok",
            "gpt-4o",
            "api.openai.com",
            "ok",
            33,
            &empty_dims(),
            &Some("user-1".to_string()),
            None,
            None,
            Some(82),           // prompt_tokens
            Some(17),           // completion_tokens
            Some(0.000375_f64), // cost_usd (best-effort estimate)
            None,               // PE-6 bundle_hash
        )
        .expect("behavior_analytics=true must produce a payload");

        // First-class fields.
        assert_eq!(out.prompt_tokens, Some(82));
        assert_eq!(out.completion_tokens, Some(17));
        assert_eq!(out.cost_usd, Some(0.000375_f64));

        // Mirrored into detail so the JSON is self-contained.
        let detail = out.detail.expect("detail present");
        assert_eq!(detail["prompt_tokens"], 82);
        assert_eq!(detail["completion_tokens"], 17);
        assert_eq!(detail["cost_usd"], 0.000375_f64);
    }

    /// Gate-ON but no usage parsed: token/cost stay absent (None + no detail
    /// keys) — the carrier still ships with the eP1c skeleton.
    #[test]
    fn no_usage_leaves_tokens_and_cost_absent() {
        let out = build_turn_observed_payload(
            true,
            "sess-1",
            "agent-1",
            "turn-no-usage",
            "gpt-4o",
            "api.openai.com",
            "ok",
            10,
            &empty_dims(),
            &Some("user-1".to_string()),
            None,
            None,
            None,
            None,
            None,
            None, // PE-6 bundle_hash
        )
        .expect("payload present");
        assert!(out.prompt_tokens.is_none());
        assert!(out.completion_tokens.is_none());
        assert!(out.cost_usd.is_none());
        let detail = out.detail.expect("detail present");
        assert!(detail.get("prompt_tokens").is_none());
        assert!(detail.get("completion_tokens").is_none());
        assert!(detail.get("cost_usd").is_none());
    }

    // ── MCP-REDESIGN Phase 2a: fence-helper unit tests ────────────────────
    #[test]
    fn parse_mcp_tool_name_handles_both_wire_shapes() {
        // LobeChat LLM-plane: <ident>____<tool>____mcp
        assert_eq!(
            parse_mcp_tool_name("agentum-fs____read_file____mcp"),
            Some(("agentum-fs".to_string(), "read_file".to_string()))
        );
        // SDK: <tool>_mcp_<server>
        assert_eq!(
            parse_mcp_tool_name("read_file_mcp_filesystem"),
            Some(("filesystem".to_string(), "read_file".to_string()))
        );
        // Ordinary (non-MCP) tool call → None (legacy path).
        assert_eq!(parse_mcp_tool_name("get_weather"), None);
        // Marker present but a part is empty → not a valid MCP name.
        assert_eq!(parse_mcp_tool_name("____mcp"), None);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn fence_inputs_resolve_via_alias_name_and_tool_map() {
        use agentum_policy_bundle::McpServerManifest;
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_servers.insert(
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
        bundle
            .mcp_aliases
            .insert("agentum-fs".to_string(), "sid-1".to_string());
        bundle
            .tool_to_server
            .insert("read_file".to_string(), "secure-fs".to_string());
        bundle.mcp_server_access.push("secure-fs".to_string());

        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        // Resolve by alias (the LobeChat plugin id).
        assert_eq!(
            fence.resolve_sid("agentum-fs", "read_file").as_deref(),
            Some("sid-1")
        );
        // Resolve by registered server name.
        assert_eq!(
            fence.resolve_sid("secure-fs", "read_file").as_deref(),
            Some("sid-1")
        );
        // C3-02: an UNKNOWN ident with a GRANTED tool name does NOT fall back
        // to tool→server resolution while the fence is ENABLED — that fallback
        // was the cross-server spoof. Unrecognized ident → None → fail-closed.
        assert_eq!(fence.resolve_sid("unknown-ident", "read_file"), None);
        // Unregistered server → None (fence will deny).
        assert_eq!(fence.resolve_sid("ghost", "delete_everything"), None);
        // The granted server's id is in the allowlist set.
        assert!(fence.granted_sids.contains("sid-1"));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn fence_tool_level_grant_enforces_allowed_tools() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids.push("sid-1".to_string());
        // Grant only reads on sid-1; a star-grant on sid-2.
        bundle.mcp_granted_tools.insert(
            "sid-1".to_string(),
            vec!["read_text_file".to_string(), "list_directory".to_string()],
        );
        bundle
            .mcp_granted_tools
            .insert("sid-2".to_string(), vec!["*".to_string()]);
        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        // Tool-level grant: read allowed, write denied — straight from the grant.
        assert!(fence.tool_allowed("sid-1", "read_text_file"));
        assert!(fence.tool_allowed("sid-1", "list_directory"));
        assert!(!fence.tool_allowed("sid-1", "write_file"));
        // Star grant → any tool allowed.
        assert!(fence.tool_allowed("sid-2", "anything"));
        // No tool-level entry → server-level grant covers all tools (back-compat).
        assert!(fence.tool_allowed("sid-unknown", "whatever"));
    }

    /// MCP-R22-RESOLVE-GAP defect (A) regression: the zero-code R22 plane.
    /// The agent declares NO `mcp_servers` inventory and there are NO explicit
    /// `mcp_server_aliases` rows — exactly the proven-live bundle state. The
    /// API-side fix projects the granted server's `name→server_id` into
    /// `mcp_aliases`; this test reproduces that projected bundle and proves
    /// `resolve_sid("github-mcp", …)` now resolves to the granted sid, the
    /// granted sid is in the allowlist, and tool-level grants gate correctly.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn fence_resolves_granted_server_name_to_sid_on_zero_code_plane() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        // Zero-code plane: the agent declares no inventory.
        assert!(bundle.mcp_servers.is_empty());
        // The grant ships id + per-tool grant (search_issues, list_repos).
        bundle.mcp_granted_server_ids.push("2c38e091".to_string());
        bundle.mcp_granted_tools.insert(
            "2c38e091".to_string(),
            vec!["search_issues".to_string(), "list_repos".to_string()],
        );
        // The API-side fix (defect A): name→sid projected into the alias map,
        // even though no explicit `mcp_server_aliases` row exists.
        bundle
            .mcp_aliases
            .insert("github-mcp".to_string(), "2c38e091".to_string());

        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

        // resolve_sid now maps the granted server NAME → sid (was None before
        // the fix → fail-closed deny for granted + ungranted alike).
        assert_eq!(
            fence.resolve_sid("github-mcp", "search_issues").as_deref(),
            Some("2c38e091"),
            "granted server name must resolve to sid on the zero-code plane"
        );
        // The resolved sid is in the granted set.
        assert!(fence.granted_sids.contains("2c38e091"));
        // Granted tool passes the tool-level grant; ungranted tool on the same
        // granted server is denied by the grant.
        assert!(fence.tool_allowed("2c38e091", "search_issues"));
        assert!(fence.tool_allowed("2c38e091", "list_repos"));
        assert!(
            !fence.tool_allowed("2c38e091", "delete_repo"),
            "delete_repo is not in the grant → tool-level fence must deny"
        );
        // An unregistered server name still fails to resolve → fail-closed.
        assert_eq!(fence.resolve_sid("ghost-mcp", "anything"), None);
    }

    /// C3-02 regression: under an ENABLED fence, a FABRICATED server ident that
    /// carries a GRANTED tool name must be DENIED (cross-server spoof guard),
    /// while a legitimately registered server with the same granted tool is
    /// ALLOWED. Before the fix, `resolve_sid` fell back to `tool_to_server`, so
    /// `totally-fake-server____read_file____mcp` resolved to the granted server
    /// and was allowed.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn fence_denies_spoofed_server_ident_but_allows_registered() {
        use agentum_policy_bundle::McpServerManifest;
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_servers.insert(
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
        // The tool→server map points `read_file` at the granted server — this
        // is exactly the data the old fallback abused.
        bundle
            .tool_to_server
            .insert("read_file".to_string(), "secure-fs".to_string());
        bundle.mcp_granted_server_ids.push("sid-1".to_string());

        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

        // Legit registered server name with a granted tool → resolves + granted.
        let sid = fence
            .resolve_sid("secure-fs", "read_file")
            .expect("registered server ident must resolve under enabled fence");
        assert_eq!(sid, "sid-1");
        assert!(fence.granted_sids.contains(&sid));

        // Spoofed/fabricated server ident with the SAME granted tool name →
        // None under the enabled fence (no tool→server fallback) → fail-closed.
        assert_eq!(
            fence.resolve_sid("totally-fake-server", "read_file"),
            None,
            "fabricated server ident must NOT resolve via the granted tool name"
        );
    }

    /// C3-02 boundary: with the fence OFF, the tool-name fallback is PRESERVED
    /// so attribution stays best-effort and legacy/observe behaviour is
    /// unchanged. (The deny only kicks in when the fence is enabled.)
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn fence_off_preserves_tool_name_fallback() {
        use agentum_policy_bundle::McpServerManifest;
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = false; // observe / fence OFF
        bundle.mcp_servers.insert(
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
        bundle
            .tool_to_server
            .insert("read_file".to_string(), "secure-fs".to_string());

        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        // Fence OFF: an unknown ident still falls back to tool→server.
        assert_eq!(
            fence.resolve_sid("unknown-ident", "read_file").as_deref(),
            Some("sid-1"),
            "tool-name fallback must remain when the fence is OFF"
        );
    }

    /// G2: `tool_call_allowed` must now surface the canonical MCP
    /// `resource` + `server_id` it resolves so the audit row can attribute the
    /// decision to a concrete MCP server/tool. An MCP tool whose alias resolves
    /// to a granted server carries `resource = Some("mcp/{sid}/{tool}")` +
    /// `server_id = Some(sid)`; a built-in / non-MCP tool (no `____mcp` marker)
    /// carries `None` for both. The allow/deny bool is unchanged.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn tool_call_allowed_threads_canonical_resource_and_server_id() {
        // Bundle: alias `myserver` → server_id `sid-echo`; fence ON, the server
        // granted; `agent_status` active. The SAME bundle is loaded into the
        // engine and projected into the `McpFenceInputs` snapshot so the canonical
        // `mcp.tool.call` grant fence + a permissive Cedar policy resolve to allow.
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.agent_status = "active".to_string();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids.push("sid-echo".to_string());
        bundle
            .mcp_aliases
            .insert("myserver".to_string(), "sid-echo".to_string());

        // Permissive Cedar policy so the MCP path resolves to allow — the point
        // of this test is the attribution, not the allow/deny decision.
        let engine = LocalEngine::new();
        engine
            .load(r#"permit(principal, action, resource);"#, bundle.clone())
            .expect("permissive policy loads");

        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

        let ctx = serde_json::json!({});

        // MCP tool: `myserver____echo____mcp` → resolves to sid-echo.
        let mcp = tool_call_allowed(&engine, "agent-1", &ctx, "myserver____echo____mcp", &fence);
        assert!(mcp.allowed, "permissive policy + granted server → allow");
        assert_eq!(
            mcp.resource.as_deref(),
            Some("mcp/sid-echo/echo"),
            "MCP tool must carry the canonical mcp/{{server_id}}/{{tool}} resource"
        );
        assert_eq!(
            mcp.server_id.as_deref(),
            Some("sid-echo"),
            "MCP tool must carry the resolved server_id"
        );

        // Built-in tool with NO `____mcp` marker → no MCP attribution.
        let builtin = tool_call_allowed(&engine, "agent-1", &ctx, "srv____tool", &fence);
        assert!(
            builtin.allowed,
            "permissive policy → allow on the legacy path"
        );
        assert_eq!(
            builtin.resource, None,
            "non-MCP tool must carry no canonical resource"
        );
        assert_eq!(
            builtin.server_id, None,
            "non-MCP tool must carry no server_id"
        );
    }

    /// F-26-MCP (C3-FIX-7): the R22 MCP fence must be posture-aware. A denial
    /// against a NON-granted MCP server must:
    ///   - under Observe → pass through (`allowed = true`, `would_block = true`)
    ///     so the audit labels it `llm_tool_call_observed` / `would_block` (no
    ///     false `blocked` + CRITICAL alert);
    ///   - under Enforce → hard-deny (`allowed = false`, `would_block = false`)
    ///     so a real block still blocks + logs `blocked`;
    ///   - and a GRANTED server+tool is allowed cleanly (`would_block = false`)
    ///     under every posture (unchanged).
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn mcp_fence_is_posture_aware_observe_would_block_enforce_blocks() {
        use agentum_core::models::agent::GovernancePosture;

        // Bundle: alias `granted` → `sid-granted` (GRANTED); alias `denied` →
        // `sid-denied` (registered but NOT granted). Fence ON. The posture is set
        // per-case below.
        let base_bundle = || {
            let mut b = crate::state::EnforcementBundle::default();
            b.agent_status = "active".to_string();
            b.mcp_fence_enabled = true;
            b.mcp_granted_server_ids.push("sid-granted".to_string());
            b.mcp_aliases
                .insert("granted".to_string(), "sid-granted".to_string());
            b.mcp_aliases
                .insert("denied".to_string(), "sid-denied".to_string());
            b
        };

        let permissive = r#"permit(principal, action, resource);"#;
        let ctx = serde_json::json!({});

        // ── Observe: a call to the NON-granted server passes through with the
        // would-block signal (this is what mitm_ctx maps to observed/would_block).
        {
            let mut bundle = base_bundle();
            bundle.governance_posture = Some(GovernancePosture::Observe);
            let engine = LocalEngine::new();
            engine
                .load(permissive, bundle.clone())
                .expect("permissive policy loads");
            let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

            let v = tool_call_allowed(&engine, "agent-1", &ctx, "denied____read____mcp", &fence);
            assert!(
                v.allowed,
                "observe: a non-granted MCP server must NOT be blocked (pass-through)"
            );
            assert!(
                v.would_block,
                "observe: a non-granted MCP server must flag would_block for the observed audit"
            );
            assert_eq!(
                v.server_id.as_deref(),
                Some("sid-denied"),
                "observe would-block still carries the resolved server_id for attribution"
            );
        }

        // ── Enforce: the SAME call to the non-granted server is hard-denied.
        {
            let mut bundle = base_bundle();
            bundle.governance_posture = Some(GovernancePosture::Enforce);
            let engine = LocalEngine::new();
            engine
                .load(permissive, bundle.clone())
                .expect("permissive policy loads");
            let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

            let v = tool_call_allowed(&engine, "agent-1", &ctx, "denied____read____mcp", &fence);
            assert!(
                !v.allowed,
                "enforce: a non-granted MCP server must STILL be blocked (real block preserved)"
            );
            assert!(!v.would_block, "enforce: a real block is not a would-block");
        }

        // ── None (inherit): legacy hard-deny, byte-for-byte unchanged.
        {
            let bundle = base_bundle(); // governance_posture stays None
            let engine = LocalEngine::new();
            engine
                .load(permissive, bundle.clone())
                .expect("permissive policy loads");
            let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

            let v = tool_call_allowed(&engine, "agent-1", &ctx, "denied____read____mcp", &fence);
            assert!(!v.allowed, "inherit: legacy hard-deny preserved");
            assert!(!v.would_block, "inherit: never a would-block");
        }

        // ── Granted server+tool: allowed cleanly under EVERY posture, no
        // would-block (the allow path is unchanged).
        for posture in [
            None,
            Some(GovernancePosture::Observe),
            Some(GovernancePosture::Enforce),
        ] {
            let mut bundle = base_bundle();
            bundle.governance_posture = posture;
            let engine = LocalEngine::new();
            engine
                .load(permissive, bundle.clone())
                .expect("permissive policy loads");
            let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());

            let v = tool_call_allowed(&engine, "agent-1", &ctx, "granted____read____mcp", &fence);
            assert!(
                v.allowed,
                "granted server+tool must be allowed (posture={posture:?})"
            );
            assert!(
                !v.would_block,
                "a clean allow is never a would-block (posture={posture:?})"
            );
            assert_eq!(v.server_id.as_deref(), Some("sid-granted"));
        }
    }

    /// AGN-1: build an `EnforcementBundle` whose MCP inventory maps the BARE tool
    /// name `read_file` to server `fs-server` (server_id `sid-1`). This is how a
    /// Dify-class framework's declared MCP tools land in the bundle — no
    /// `____mcp` / `_mcp_` wire delimiter. `mcp_fence_enabled` is set so the fence
    /// is ON; grants are added per-case by the caller.
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn agn1_bare_bundle() -> crate::state::EnforcementBundle {
        use agentum_policy_bundle::McpServerManifest;
        let mut b = crate::state::EnforcementBundle::default();
        b.agent_status = "active".to_string();
        b.mcp_fence_enabled = true;
        b.tool_to_server
            .insert("read_file".to_string(), "fs-server".to_string());
        b.mcp_servers.insert(
            "fs-server".to_string(),
            McpServerManifest {
                name: "fs-server".to_string(),
                url: "http://fs:3100/mcp".to_string(),
                server_id: Some("sid-1".to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        b
    }

    /// AGN-1: a Dify-class BARE MCP tool name (`read_file`, no wire delimiter)
    /// whose server is NOT granted must be DENIED under an enabled fence — proving
    /// the pre-fix bypass (bare names fell through to the permissive legacy path)
    /// is closed. Attribution (`resource` / `server_id`) is still carried.
    #[test]
    fn agn1_bare_name_ungranted_denied_under_enabled_fence() {
        let bundle = agn1_bare_bundle(); // no grants → server ungranted; posture None (Enforce)
        let engine = LocalEngine::new();
        engine
            .load(r#"permit(principal, action, resource);"#, bundle.clone())
            .expect("permissive policy loads");
        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        let ctx = serde_json::json!({});

        let v = tool_call_allowed(&engine, "agent", &ctx, "read_file", &fence);
        assert!(
            !v.allowed,
            "bare-name MCP call to an ungranted server must be denied (bypass closed)"
        );
        assert!(
            !v.would_block,
            "posture None is a hard deny, not a would-block"
        );
        assert_eq!(
            v.resource.as_deref(),
            Some("mcp/sid-1/read_file"),
            "bare-name deny must carry the canonical mcp/{{sid}}/{{tool}} resource"
        );
        assert_eq!(
            v.server_id.as_deref(),
            Some("sid-1"),
            "bare-name deny must carry the resolved server_id"
        );
    }

    /// AGN-1: the SAME bare MCP tool name is ALLOWED once the server is granted
    /// (server-level grant, no per-tool restriction) under a permissive policy.
    #[test]
    fn agn1_bare_name_granted_allowed() {
        let mut bundle = agn1_bare_bundle();
        bundle.mcp_granted_server_ids.push("sid-1".to_string()); // server-level grant
        let engine = LocalEngine::new();
        engine
            .load(r#"permit(principal, action, resource);"#, bundle.clone())
            .expect("permissive policy loads");
        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        let ctx = serde_json::json!({});

        let v = tool_call_allowed(&engine, "agent", &ctx, "read_file", &fence);
        assert!(v.allowed, "granted server + permissive policy → allow");
        assert_eq!(
            v.resource.as_deref(),
            Some("mcp/sid-1/read_file"),
            "granted bare-name allow must carry the canonical resource"
        );
        assert_eq!(v.server_id.as_deref(), Some("sid-1"));
    }

    /// AGN-1: a genuine built-in tool (`calculator`, NOT in `tool_to_server`)
    /// must fall through to the legacy `tool:{name}` path — no MCP attribution —
    /// exactly as before. A permissive policy allows it.
    #[test]
    fn agn1_genuine_builtin_falls_through_to_legacy_path() {
        let bundle = agn1_bare_bundle(); // `calculator` is NOT a known MCP tool
        let engine = LocalEngine::new();
        engine
            .load(r#"permit(principal, action, resource);"#, bundle.clone())
            .expect("permissive policy loads");
        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        let ctx = serde_json::json!({});

        let v = tool_call_allowed(&engine, "agent", &ctx, "calculator", &fence);
        assert!(v.allowed, "permissive policy → allow on the legacy path");
        assert_eq!(
            v.resource, None,
            "genuine built-in must carry no MCP resource (legacy path)"
        );
        assert_eq!(
            v.server_id, None,
            "genuine built-in must carry no server_id (legacy path)"
        );
    }

    /// F2: a `permit @advice("require_hitl")` on the MCP tool returns ALLOW with
    /// `requires_hitl == true`. This is the PERMIT-form the deny-only
    /// `hitl_pending` flag can't see (the engine hard-codes `hitl_pending == false`
    /// on allow) — it was the silent no-op where a `require_hitl`'d MCP tool
    /// forwarded/executed unheld. `handle_mcp_proxy` now fails-closed on it. A
    /// plain permissive policy (no advice) returns `requires_hitl == false`, so a
    /// normally-granted tool still forwards.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn f2_permit_with_require_hitl_advice_flags_requires_hitl() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids.push("sid-1".to_string()); // server-level grant
        let fence = McpFenceInputs::from_bundle(&bundle, &std::collections::BTreeMap::new());
        let ctx = serde_json::json!({});

        // (a) require_hitl advice on the permit → allow + requires_hitl.
        let hitl_engine = LocalEngine::new();
        hitl_engine
            .load(
                "@advice(\"require_hitl\")\npermit(principal, action, resource);",
                bundle.clone(),
            )
            .expect("annotated permit loads");
        let dec = mcp_fence_decision(
            &hitl_engine,
            "agent",
            &ctx,
            &fence,
            "sid-1",
            "dangerous_tool",
        );
        assert!(dec.allowed, "permit → allow");
        assert!(!dec.grant_denied, "granted server → not a grant deny");
        assert!(
            dec.requires_hitl,
            "permit-form require_hitl advice must set requires_hitl (the case hitl_pending misses)"
        );

        // (b) plain permissive policy (no advice) → allow + NOT requires_hitl.
        let plain_engine = LocalEngine::new();
        plain_engine
            .load("permit(principal, action, resource);", bundle.clone())
            .expect("plain permit loads");
        let dec2 = mcp_fence_decision(&plain_engine, "agent", &ctx, &fence, "sid-1", "safe_tool");
        assert!(dec2.allowed, "plain permit → allow");
        assert!(
            !dec2.requires_hitl,
            "no advice → requires_hitl false (a plain granted tool forwards normally)"
        );
    }

    // ─── R21: the `mcp.tool.call` context names the resolved server ──────────

    /// Two registered and granted MCP servers (`jira`, `github`), fence ON.
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn r21_two_server_bundle() -> crate::state::EnforcementBundle {
        use agentum_policy_bundle::McpServerManifest;
        let mut b = crate::state::EnforcementBundle::default();
        b.agent_status = "active".to_string();
        b.mcp_fence_enabled = true;
        for (name, sid, tool) in [
            ("jira", "sid-jira", "create_issue"),
            ("github", "sid-github", "list_issues"),
        ] {
            b.mcp_servers.insert(
                name.to_string(),
                McpServerManifest {
                    name: name.to_string(),
                    url: format!("https://{name}.example/mcp"),
                    server_id: Some(sid.to_string()),
                    description: None,
                    auth_type: None,
                    auth_header_name: None,
                    status: None,
                    credential: None,
                },
            );
            b.tool_to_server.insert(tool.to_string(), name.to_string());
            b.mcp_granted_server_ids.push(sid.to_string());
        }
        b
    }

    /// The Cedar the product's rule builder generates for "this agent may not
    /// call any tool on MCP server `server`" (`agentum-policy-dsl`), followed
    /// by a permit-all. The forbid reads `context.mcp_server_name` unguarded.
    fn r21_forbid_server_policy(agent_id: &str, server: &str) -> String {
        use agentum_policy_dsl::{compile, DeclarativePolicySpec, DeclarativeRule};
        let forbid = compile(&DeclarativePolicySpec {
            agent_id: agent_id.to_string(),
            rules: vec![DeclarativeRule::McpTool {
                permit: false,
                server: Some(server.to_string()),
                tool: "*".to_string(),
                when_user: None,
                when_context: None,
                require_approval: false,
                approval_config: None,
                when: vec![],
                unless: vec![],
                canonical: false,
                capability_required: None,
            }],
            ..Default::default()
        })
        .expect("the rule compiles");
        assert!(
            forbid.contains(&format!("context.mcp_server_name == \"{server}\"")),
            "the generated forbid reads context.mcp_server_name: {forbid}"
        );
        format!("{forbid}\npermit(principal, action, resource);")
    }

    fn r21_engine(policy: &str, bundle: &crate::state::EnforcementBundle) -> LocalEngine {
        let engine = LocalEngine::new();
        engine
            .load(policy, bundle.clone())
            .expect("the policy loads");
        engine
    }

    /// R21: a generated "no tools on server jira" rule denies jira and ONLY
    /// jira. R22 used to evaluate `mcp.tool.call` on the identity dimensions
    /// alone, so the forbid's `context.mcp_server_name` read errored on every
    /// MCP call — skipped before R21 (the rule never worked on this plane),
    /// and a deny for EVERY server once an erroring forbid denies.
    #[test]
    fn r21_server_scoped_forbid_denies_only_its_own_server() {
        let bundle = r21_two_server_bundle();
        let engine = r21_engine(&r21_forbid_server_policy("agent", "jira"), &bundle);
        let no_dims = std::collections::BTreeMap::new();
        let acme: std::collections::BTreeMap<String, String> =
            [("account".to_string(), "acme".to_string())].into();
        for dims in [no_dims, acme] {
            let fence = McpFenceInputs::from_bundle(&bundle, &dims);
            let ctx = merge_dimensions_into_context(None, &dims);
            let other =
                mcp_fence_decision(&engine, "agent", &ctx, &fence, "sid-github", "list_issues");
            assert!(
                other.allowed,
                "a tool on another server must stay allowed (dims={dims:?}): {}",
                other.reason
            );
            let jira =
                mcp_fence_decision(&engine, "agent", &ctx, &fence, "sid-jira", "create_issue");
            assert!(
                !jira.allowed,
                "the forbidden server is denied (dims={dims:?})"
            );
            assert!(!jira.grant_denied, "denied by Cedar, not by the grant");
            // The engine's own reason, rule and code ride out with the deny.
            assert_eq!(jira.rule_id.as_deref(), Some("policy0"));
            assert_eq!(jira.reason, "denied by Cedar policy 'policy0'");
            assert_eq!(jira.deny_code.as_deref(), Some("deny_cedar_policy"));
        }
    }

    /// R21: the same rule on the response-side gate (every MCP tool-name
    /// form the LLM can emit) and on the tool-execution contract.
    #[test]
    fn r21_server_scoped_forbid_on_the_response_gate_and_dispatch_contract() {
        let bundle = r21_two_server_bundle();
        let engine = r21_engine(&r21_forbid_server_policy("agent", "jira"), &bundle);
        let dims = std::collections::BTreeMap::new();
        let fence = McpFenceInputs::from_bundle(&bundle, &dims);
        let ctx = serde_json::json!({});
        for name in [
            "github____list_issues____mcp",
            "list_issues_mcp_github",
            "list_issues",
        ] {
            let v = tool_call_allowed(&engine, "agent", &ctx, name, &fence);
            assert!(v.allowed, "{name}: a tool on another server stays allowed");
            assert_eq!(v.server_id.as_deref(), Some("sid-github"), "{name}");
        }
        for name in [
            "jira____create_issue____mcp",
            "create_issue_mcp_jira",
            "create_issue",
        ] {
            let v = tool_call_allowed(&engine, "agent", &ctx, name, &fence);
            assert!(!v.allowed, "{name}: the forbidden server is denied");
            assert_eq!(v.server_id.as_deref(), Some("sid-jira"), "{name}");
        }
        assert!(authorize_tool_execution(&engine, "agent", "list_issues", &dims).allowed);
        assert!(!authorize_tool_execution(&engine, "agent", "create_issue", &dims).allowed);
    }

    /// R21: the server named to policy is the one the PDP resolved from the
    /// bundle. A caller-supplied identity dimension of the same name must
    /// not be able to rename it and step around a server-scoped forbid.
    #[test]
    fn r21_an_identity_dimension_cannot_rename_the_mcp_server() {
        let bundle = r21_two_server_bundle();
        let engine = r21_engine(&r21_forbid_server_policy("agent", "jira"), &bundle);
        let dims: std::collections::BTreeMap<String, String> = [
            ("mcp_server_name".to_string(), "github".to_string()),
            (
                "mcp_server_url".to_string(),
                "https://github.example/mcp".to_string(),
            ),
        ]
        .into();
        let fence = McpFenceInputs::from_bundle(&bundle, &dims);
        let ctx = merge_dimensions_into_context(None, &dims);
        let jira = mcp_fence_decision(&engine, "agent", &ctx, &fence, "sid-jira", "create_issue");
        assert!(
            !jira.allowed,
            "a `mcp_server_name` dimension must not hide the real server from the forbid"
        );
        assert!(!authorize_tool_execution(&engine, "agent", "create_issue", &dims).allowed);
    }

    /// R21: a server the bundle does not describe (fence off, id unknown)
    /// still gets a complete context — empty strings, not absent keys — so
    /// a server-scoped forbid evaluates to "not this server" instead of
    /// erroring into a deny.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn r21_unknown_mcp_server_gets_empty_server_facts_not_missing_keys() {
        let mut bundle = crate::state::EnforcementBundle::default(); // no MCP inventory
        bundle.mcp_fence_enabled = false; // the grant fence would deny an unknown server first
        let engine = r21_engine(&r21_forbid_server_policy("agent", "jira"), &bundle);
        let dims = std::collections::BTreeMap::new();
        let fence = McpFenceInputs::from_bundle(&bundle, &dims);
        let dec = mcp_fence_decision(
            &engine,
            "agent",
            &serde_json::Value::Null,
            &fence,
            "sid-unknown",
            "any_tool",
        );
        assert!(dec.allowed, "no forbid applies: {}", dec.reason);
    }

    /// R21: on the response-side gate and the tool-execution contract, a
    /// deny caused by an ERRORING forbid names that forbid in the notice
    /// (which becomes the audit row's reason), for MCP and built-in tools
    /// alike. An ordinary Cedar deny keeps the generic notice.
    #[test]
    fn r21_response_gate_notice_names_an_erroring_forbid() {
        let bundle = r21_two_server_bundle();
        let dims = std::collections::BTreeMap::new();
        let fence = McpFenceInputs::from_bundle(&bundle, &dims);
        let ctx = serde_json::json!({});

        let broken = r21_engine(
            "forbid(principal, action, resource) when { context.no_such_key == \"x\" };\n\
             permit(principal, action, resource);",
            &bundle,
        );
        let mcp = tool_call_allowed(
            &broken,
            "agent",
            &ctx,
            "github____list_issues____mcp",
            &fence,
        );
        assert!(!mcp.allowed);
        assert_eq!(
            mcp.deny_reason.as_deref(),
            Some(
                "tool not authorized by policy: github____list_issues____mcp \
                 (forbid_error:policy0)"
            )
        );
        let builtin = tool_call_allowed(&broken, "agent", &ctx, "calculator", &fence);
        assert!(!builtin.allowed);
        assert_eq!(
            builtin.deny_reason.as_deref(),
            Some("tool not authorized by policy: calculator (forbid_error:policy0)")
        );
        let exec = authorize_tool_execution(&broken, "agent", "calculator", &dims);
        assert_eq!(
            exec.reason.as_deref(),
            Some("tool not authorized by policy: calculator (forbid_error:policy0)")
        );

        // A forbid that evaluates cleanly: the generic notice, unchanged.
        let clean = r21_engine(&r21_forbid_server_policy("agent", "jira"), &bundle);
        let denied =
            tool_call_allowed(&clean, "agent", &ctx, "jira____create_issue____mcp", &fence);
        assert!(!denied.allowed);
        assert_eq!(denied.deny_reason, None);
    }

    /// F2b: a `require_hitl` advice on a BUILT-IN / in-process tool (the
    /// legacy `tool:<name>` path in-process tool-definition calls take) HOLDS on the
    /// response gate — posture-aware fail-closed STRIP under Enforce, would-block
    /// under Observe. Closes the no-op where a require_hitl'd in-process tool executed
    /// unheld (the response-leg counterpart of the F2 handle_mcp_proxy branch).
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn yel_f2b_require_hitl_holds_builtin_tool_on_response_gate() {
        let policy_text = "@advice(\"require_hitl\")\npermit(principal, action, resource);";
        let ctx = serde_json::json!({});
        let empty = std::collections::BTreeMap::new();

        // (a) Enforce posture (governance_posture None = inherit) → STRIP.
        let mut enforce_bundle = crate::state::EnforcementBundle::default();
        enforce_bundle.governance_posture = None;
        let enforce_engine = LocalEngine::new();
        enforce_engine
            .load(policy_text, enforce_bundle.clone())
            .expect("annotated permit loads");
        let fence_e = McpFenceInputs::from_bundle(&enforce_bundle, &empty);
        let v = tool_call_allowed(
            &enforce_engine,
            "agent",
            &ctx,
            "dangerous_builtin",
            &fence_e,
        );
        assert!(
            !v.allowed,
            "Enforce: a require_hitl built-in tool must be STRIPPED (fail-closed hold)"
        );
        assert!(!v.would_block, "Enforce: hard strip, not a would-block");

        // (b) Observe posture → would-block pass-through (learning).
        let mut observe_bundle = crate::state::EnforcementBundle::default();
        observe_bundle.governance_posture =
            Some(agentum_core::models::agent::GovernancePosture::Observe);
        let observe_engine = LocalEngine::new();
        observe_engine
            .load(policy_text, observe_bundle.clone())
            .expect("annotated permit loads");
        let fence_o = McpFenceInputs::from_bundle(&observe_bundle, &empty);
        let v2 = tool_call_allowed(
            &observe_engine,
            "agent",
            &ctx,
            "dangerous_builtin",
            &fence_o,
        );
        assert!(v2.allowed, "Observe: require_hitl passes through");
        assert!(v2.would_block, "Observe: flagged would_block, not stripped");

        // (c) control: a plain permit (no advice) is allowed, never held.
        let plain_engine = LocalEngine::new();
        plain_engine
            .load(
                "permit(principal, action, resource);",
                enforce_bundle.clone(),
            )
            .expect("plain permit loads");
        let v3 = tool_call_allowed(&plain_engine, "agent", &ctx, "dangerous_builtin", &fence_e);
        assert!(v3.allowed, "plain permit (no advice) → allowed, not held");
    }

    /// SPEND-2: an agent-level budget MUST bind even when the request
    /// resolves NO customer scope. Before this fix every caller bailed on the
    /// `None` scope, so a configured budget silently enforced nothing — the
    /// fail-OPEN the value/moat audit flagged. Also asserts we never INVENT a
    /// limit: no scope AND no agent-level budget ⇒ still no enforcement.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn yel_spend2_agent_level_budget_binds_without_a_resolved_scope() {
        let empty_dims = std::collections::BTreeMap::new();

        // (a) NOTHING configured (no primary key, no agent budget) → no accounting.
        let bare = crate::state::EnforcementBundle::default();
        assert!(
            effective_spend_scope(&bare, &empty_dims).is_none(),
            "no scope + no agent-level budget must NOT invent a limit"
        );

        // (b) Agent-level budget configured, but identity resolves NO scope
        //     (no identity_model_primary_key declared) → unscoped bucket applies.
        let mut agent_only = crate::state::EnforcementBundle::default();
        agent_only.spend_budget = Some(crate::state::SpendBudgetConfig {
            max_tokens: Some(30),
            max_cost_usd: None,
            window_secs: 0,
        });
        let scope = effective_spend_scope(&agent_only, &empty_dims)
            .expect("agent-level budget must yield the unscoped bucket");
        assert_eq!(scope, UNSCOPED_SPEND_SCOPE);

        let budget = spend_budget_for(&agent_only, &scope)
            .expect("agent-level budget applies to the unscoped bucket");
        let agent = "yel-spend2-agent";
        assert!(
            spend_over_budget(agent, &scope, &budget).is_none(),
            "fresh bucket is under budget"
        );
        record_spend(agent, &scope, 30, 0.0, 0);
        assert!(
            spend_over_budget(agent, &scope, &budget).is_some(),
            "30/30 in the UNSCOPED bucket must trip the agent-level cap (fail-open closed)"
        );

        // (c) A REAL resolved scope still wins over the sentinel (per-customer
        //     accounting is unchanged by this fix).
        let mut scoped = agent_only.clone();
        scoped.identity_model_primary_key = Some("customer_id".to_string());
        let mut dims = std::collections::BTreeMap::new();
        dims.insert("customer_id".to_string(), "acme".to_string());
        assert_eq!(
            effective_spend_scope(&scoped, &dims).as_deref(),
            Some("acme"),
            "a resolved customer scope must be used verbatim"
        );
    }

    /// SPEND: scope resolution + per-scope-overrides-agent-level budget
    /// selection + the `>=`-cap over-budget check. Uses a unique agent id so the
    /// process-global counter can't collide with other tests.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn yel_spend_scope_budget_and_over_budget() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.identity_model_primary_key = Some("customer_id".to_string());
        let mut by_scope = std::collections::BTreeMap::new();
        by_scope.insert(
            "acme".to_string(),
            crate::state::SpendBudgetConfig {
                max_tokens: Some(100),
                max_cost_usd: None,
                window_secs: 0,
            },
        );
        bundle.spend_budget_by_scope = by_scope;

        let mut dims = std::collections::BTreeMap::new();
        dims.insert("customer_id".to_string(), "acme".to_string());

        assert_eq!(spend_scope(&bundle, &dims).as_deref(), Some("acme"));
        let budget = spend_budget_for(&bundle, "acme").expect("acme has a per-scope budget");
        assert_eq!(budget.max_tokens, Some(100));

        let agent = "yel-spend-test-agent-1";
        assert!(
            spend_over_budget(agent, "acme", &budget).is_none(),
            "fresh scope → under budget"
        );
        record_spend(agent, "acme", 60, 0.0, 0);
        assert!(
            spend_over_budget(agent, "acme", &budget).is_none(),
            "60/100 → still under"
        );
        record_spend(agent, "acme", 40, 0.0, 0);
        assert_eq!(
            spend_over_budget(agent, "acme", &budget),
            Some((100, 0.0)),
            "100/100 → over (>= cap; the NEXT request is denied)"
        );

        // A scope with no per-scope entry AND no agent-level budget → no budget.
        assert!(
            spend_budget_for(&bundle, "other").is_none(),
            "no per-scope + no agent-level → None"
        );
        // Agent-level fallback applies to "other"; per-scope still wins for "acme".
        bundle.spend_budget = Some(crate::state::SpendBudgetConfig {
            max_tokens: Some(5),
            max_cost_usd: None,
            window_secs: 0,
        });
        assert_eq!(
            spend_budget_for(&bundle, "other").unwrap().max_tokens,
            Some(5),
            "agent-level fallback applies"
        );
        assert_eq!(
            spend_budget_for(&bundle, "acme").unwrap().max_tokens,
            Some(100),
            "per-scope overrides agent-level"
        );

        // No declared primary key → scope undefined → budgeting skipped.
        let no_pk = crate::state::EnforcementBundle::default();
        assert!(
            spend_scope(&no_pk, &dims).is_none(),
            "no identity_model_primary_key → no scope"
        );
    }

    /// SPEND: a rolling window resets once expired — an over-budget scope
    /// reads back UNDER budget after the window elapses.
    #[test]
    fn yel_spend_window_reset() {
        let budget = crate::state::SpendBudgetConfig {
            max_tokens: Some(10),
            max_cost_usd: None,
            window_secs: 1,
        };
        let agent = "yel-spend-test-agent-2";
        record_spend(agent, "acme", 10, 0.0, 1);
        assert!(
            spend_over_budget(agent, "acme", &budget).is_some(),
            "10/10 in-window → over"
        );
        // Rewind the window start past the window length (simulate elapsed time).
        if let Some(mut w) = CUSTOMER_SPEND.get_mut(&(agent.to_string(), "acme".to_string())) {
            w.window_start_epoch = now_epoch_secs().saturating_sub(5);
        }
        assert!(
            spend_over_budget(agent, "acme", &budget).is_none(),
            "expired window reads zero → under budget"
        );
    }

    /// SPEND: a cost ceiling denies independently of the token ceiling.
    #[test]
    fn yel_spend_cost_ceiling() {
        let budget = crate::state::SpendBudgetConfig {
            max_tokens: None,
            max_cost_usd: Some(1.0),
            window_secs: 0,
        };
        let agent = "yel-spend-test-agent-3";
        record_spend(agent, "acme", 0, 0.75, 0);
        assert!(
            spend_over_budget(agent, "acme", &budget).is_none(),
            "$0.75/$1.00 → under"
        );
        record_spend(agent, "acme", 0, 0.30, 0);
        assert!(
            spend_over_budget(agent, "acme", &budget).is_some(),
            "$1.05/$1.00 → over on the cost ceiling"
        );
    }

    /// SESSION-1: `session_id` resolves from the DECLARED session dimension
    /// when the native `X-Agentum-Session-Id` header is absent — so a host that
    /// names its session header differently (mapped via `header_dimension_sources`,
    /// e.g. `x-vendor-session-id` → `session_id`) still produces sessions instead of
    /// silently rendering an EMPTY Sessions view. Precedence + legacy safety are
    /// asserted in one test (no env involved, but kept together for readability).
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn yel_session1_session_id_from_declared_dimension() {
        // Bundle declares that the dimension `session_id` carries the session,
        // and maps a foreign header into it (the VG-02 path).
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.session_dimension = Some("session_id".to_string());
        bundle
            .header_dimension_sources
            .insert("x-vendor-session-id".to_string(), "session_id".to_string());

        // (a) FOREIGN header only → dimension fills session_id.
        let mut h = HeaderMap::new();
        h.insert("x-vendor-session-id", "conv-abc".parse().unwrap());
        let mut id = extract_identity(&h);
        assert!(
            id.session_id.is_empty(),
            "native header absent → empty pre-resolve"
        );
        resolve_and_mask(&mut id, &h, &bundle);
        assert_eq!(
            id.session_id, "conv-abc",
            "declared session dimension must fill session_id"
        );

        // (b) NATIVE header present → it WINS over the dimension (agent-attested).
        let mut h2 = HeaderMap::new();
        h2.insert("x-agentum-session-id", "native-1".parse().unwrap());
        h2.insert("x-vendor-session-id", "conv-xyz".parse().unwrap());
        let mut id2 = extract_identity(&h2);
        resolve_and_mask(&mut id2, &h2, &bundle);
        assert_eq!(id2.session_id, "native-1", "direct header must win");

        // (c) NO session role declared → exact legacy behaviour (header-only).
        let mut legacy = crate::state::EnforcementBundle::default();
        legacy
            .header_dimension_sources
            .insert("x-vendor-session-id".to_string(), "session_id".to_string());
        let mut id3 = extract_identity(&h);
        resolve_and_mask(&mut id3, &h, &legacy);
        assert!(
            id3.session_id.is_empty(),
            "without session_dimension the legacy header-only behaviour is preserved"
        );
    }

    /// EXEC-1: the tool-EXECUTION contract must return the SAME verdict the
    /// response-side gate would, so a host runtime that calls it at dispatch gets
    /// identical governance for paths the streaming fence cannot reach (voice,
    /// workflow/skill dispatch, replays). Asserts allow, deny-by-Cedar, and the
    /// require_hitl hold — all via the public entry point, not the private fence.
    #[test]
    #[allow(clippy::field_reassign_with_default)] // test builds an EnforcementBundle field-by-field
    fn yel_exec1_tool_execution_contract_matches_the_response_gate() {
        let dims = std::collections::BTreeMap::new();
        let mut bundle = crate::state::EnforcementBundle::default();
        // Enforce posture + a real declared set: the fence is live (not inert).
        bundle.governance_posture = Some(agentum_core::models::agent::GovernancePosture::Enforce);
        bundle.declared_tools = ["get_bot_analytics".to_string()].into_iter().collect();

        // (a) DECLARED + permissive Cedar → allowed at the execution boundary.
        let permissive = LocalEngine::new();
        permissive
            .load("permit(principal, action, resource);", bundle.clone())
            .expect("permissive policy loads");
        let v = authorize_tool_execution(&permissive, "agent", "get_bot_analytics", &dims);
        assert!(v.allowed, "a declared+permitted tool must execute");
        assert!(!v.would_block);
        assert!(v.reason.is_none());

        // (b) UNDECLARED under Enforce → denied (Gate-1), with a reason for the host.
        let v2 = authorize_tool_execution(&permissive, "agent", "delete_bot_table", &dims);
        assert!(
            !v2.allowed,
            "an undeclared tool must NOT execute under Enforce"
        );
        assert!(
            v2.reason.is_some(),
            "a deny must carry a reason the host can log"
        );

        // (c) DECLARED but Cedar-forbidden → denied (Gate-2 reaches dispatch too).
        let forbid = LocalEngine::new();
        forbid
            .load(
                "permit(principal, action, resource);\nforbid(principal, action == Agentum::Action::\"tool:get_bot_analytics\", resource);",
                bundle.clone(),
            )
            .expect("forbid policy loads");
        let v3 = authorize_tool_execution(&forbid, "agent", "get_bot_analytics", &dims);
        assert!(!v3.allowed, "a Cedar forbid must block execution");

        // (d) require_hitl on a permit → HELD (not executed) at dispatch: the
        //     F2b semantics reach this plane as well.
        let hitl = LocalEngine::new();
        hitl.load(
            "@advice(\"require_hitl\")\npermit(principal, action, resource);",
            bundle.clone(),
        )
        .expect("annotated permit loads");
        let v4 = authorize_tool_execution(&hitl, "agent", "get_bot_analytics", &dims);
        assert!(
            !v4.allowed,
            "require_hitl must HOLD execution, not let the side effect fire"
        );
    }

    fn clear_env(provider: &str) {
        std::env::remove_var(format!(
            "PDP_PROXY_UPSTREAM_{}",
            provider.to_ascii_uppercase()
        ));
    }

    #[test]
    fn builtin_upstreams_resolve() {
        // Clearing `PDP_PROXY_UPSTREAM_OPENAI` races the wiremock-backed
        // passthrough tests below, which point that same var at a local
        // upstream — see `PASSTHROUGH_ENV_LOCK`. Sync test, so block.
        let _guard = PASSTHROUGH_ENV_LOCK.blocking_lock();
        clear_env("openai");
        clear_env("anthropic");
        clear_env("deepseek");
        assert_eq!(
            resolve_upstream("openai").as_deref(),
            Some("https://api.openai.com")
        );
        assert_eq!(
            resolve_upstream("anthropic").as_deref(),
            Some("https://api.anthropic.com")
        );
        assert_eq!(
            resolve_upstream("deepseek").as_deref(),
            Some("https://api.deepseek.com")
        );
    }

    /// PASS2-PDP-01 item B: cohere / gemini / mistral resolve natively from
    /// the built-in map (no env override required).
    #[test]
    fn builtin_upstreams_resolve_cohere_gemini_mistral() {
        clear_env("cohere");
        clear_env("gemini");
        clear_env("mistral");
        assert_eq!(
            resolve_upstream("cohere").as_deref(),
            Some("https://api.cohere.ai")
        );
        assert_eq!(
            resolve_upstream("gemini").as_deref(),
            Some("https://generativelanguage.googleapis.com")
        );
        assert_eq!(
            resolve_upstream("mistral").as_deref(),
            Some("https://api.mistral.ai")
        );
    }

    /// PASS2-PDP-01 item B: Bedrock is intentionally NOT a built-in — it must
    /// come from `PDP_PROXY_UPSTREAM_BEDROCK` (SigV4 carve-out).
    #[test]
    fn bedrock_is_not_a_builtin() {
        clear_env("bedrock");
        assert!(builtin_upstream("bedrock").is_none());
    }

    #[test]
    fn unknown_provider_is_none() {
        clear_env("madeup");
        assert!(resolve_upstream("madeup").is_none());
    }

    #[test]
    fn env_override_wins_and_trims_trailing_slash() {
        // Same `PDP_PROXY_UPSTREAM_OPENAI` var the passthrough tests route
        // through wiremock; without the lock they resolve to this dead host
        // and fail with a 502.
        let _guard = PASSTHROUGH_ENV_LOCK.blocking_lock();
        std::env::set_var("PDP_PROXY_UPSTREAM_OPENAI", "https://proxy.internal/");
        let got = resolve_upstream("openai");
        assert_eq!(got.as_deref(), Some("https://proxy.internal"));
        clear_env("openai");
    }

    #[test]
    fn env_extension_for_new_provider() {
        std::env::set_var("PDP_PROXY_UPSTREAM_MISTRAL", "https://api.mistral.ai");
        assert_eq!(
            resolve_upstream("mistral").as_deref(),
            Some("https://api.mistral.ai")
        );
        clear_env("mistral");
    }

    #[test]
    fn provider_with_illegal_chars_is_rejected() {
        // No env smuggling via path separators / dots.
        assert!(resolve_upstream("open.ai").is_none());
        assert!(resolve_upstream("foo/bar").is_none());
    }

    #[test]
    fn header_stripping_drops_x_agentum_and_hop_by_hop() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-session-id", "sess-1".parse().unwrap());
        headers.insert("authorization", "Bearer sk-abc".parse().unwrap());
        headers.insert("connection", "keep-alive".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());

        let forwarded: Vec<String> = headers
            .iter()
            .filter(|(name, _)| {
                let l = name.as_str().to_ascii_lowercase();
                !l.starts_with("x-agentum-") && !HOP_BY_HOP.contains(&l.as_str())
            })
            .map(|(n, _)| n.as_str().to_string())
            .collect();
        assert!(forwarded.contains(&"authorization".to_string()));
        assert!(forwarded.contains(&"content-type".to_string()));
        assert!(!forwarded.iter().any(|h| h.starts_with("x-agentum-")));
        assert!(!forwarded.contains(&"connection".to_string()));
    }

    #[test]
    fn identity_extraction_parses_dimensions_json() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-session-id", "s1".parse().unwrap());
        headers.insert("x-agentum-user-id", "u1".parse().unwrap());
        headers.insert(
            "x-agentum-dimensions",
            r#"{"region":"us","tier":"gold"}"#.parse().unwrap(),
        );
        let id = extract_identity(&headers);
        assert_eq!(id.session_id, "s1");
        assert_eq!(id.user_id.as_deref(), Some("u1"));
        assert_eq!(id.dimensions.get("region").map(String::as_str), Some("us"));
        assert_eq!(id.dimensions.get("tier").map(String::as_str), Some("gold"));
        // SCHEMA-DIM-PII-R22: pre-masking, the shipped copy equals the raw map
        // and no fingerprint is stamped.
        assert_eq!(id.masked_dimensions, id.dimensions);
        assert!(id.pii_key_id.is_none());
    }

    /// SCHEMA-DIM-PII-R22 — an EMPTY `dimension_pii` (no schema / older central)
    /// leaves the shipped dimensions byte-for-byte equal to the raw ones and
    /// stamps no fingerprint (no-schema agents unaffected). No env needed.
    #[test]
    fn apply_dimension_masking_empty_modes_is_noop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"user_email":"alice@acme.com"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);
        apply_dimension_masking(&mut id, &std::collections::HashMap::new());
        assert_eq!(
            id.masked_dimensions.get("user_email").map(String::as_str),
            Some("alice@acme.com")
        );
        assert!(id.pii_key_id.is_none());
    }

    /// SCHEMA-DIM-PII-R22 — with the masking secrets present and a schema
    /// declaring `user_email: tokenize` + `user_display_name: hash` + `ssn:
    /// drop`, the SHIPPED dimensions carry `t:`/`h:` tokens, the dropped dim is
    /// absent, the RAW dimensions (Cedar) are untouched, and a `pii_key_id` is
    /// stamped. Serialised; the env vars are scoped to this test.
    #[test]
    fn apply_dimension_masking_masks_declared_dimensions() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        // Scope the env to this test; the env var names match the SDK.
        let hash_b64 = STANDARD.encode([7u8; 32]);
        let tok_b64 = STANDARD.encode([3u8; 32]);
        std::env::set_var("LUPID_PII_HASH_SECRET", &hash_b64);
        std::env::set_var("LUPID_PII_TOKENIZE_KEY", &tok_b64);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"customer_id":"c-1","user_email":"alice@acme.com","user_display_name":"Alice Smith","ssn":"123-45-6789"}"#
                .parse()
                .unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut modes = std::collections::HashMap::new();
        modes.insert("user_email".to_string(), "tokenize".to_string());
        modes.insert("user_display_name".to_string(), "hash".to_string());
        modes.insert("ssn".to_string(), "drop".to_string());
        apply_dimension_masking(&mut id, &modes);

        // Shipped (masked) dimensions.
        let m = &id.masked_dimensions;
        assert!(
            m.get("user_email").unwrap().starts_with("t:"),
            "email must be tokenized, got {:?}",
            m.get("user_email")
        );
        assert!(
            m.get("user_display_name").unwrap().starts_with("h:"),
            "display name must be hashed, got {:?}",
            m.get("user_display_name")
        );
        assert!(!m.contains_key("ssn"), "drop dim must be omitted");
        // Untouched dim passes through.
        assert_eq!(m.get("customer_id").map(String::as_str), Some("c-1"));
        // No raw email/name leaks anywhere in the shipped map.
        let joined = m.values().cloned().collect::<Vec<_>>().join("|");
        assert!(!joined.contains("alice@acme.com"));
        assert!(!joined.contains("Alice Smith"));
        // Fingerprint stamped.
        assert!(id.pii_key_id.is_some());
        assert_eq!(id.pii_key_id.as_ref().unwrap().len(), 16);

        // RAW dimensions (used for Cedar) are untouched.
        assert_eq!(
            id.dimensions.get("user_email").map(String::as_str),
            Some("alice@acme.com")
        );
        assert_eq!(
            id.dimensions.get("user_display_name").map(String::as_str),
            Some("Alice Smith")
        );

        std::env::remove_var("LUPID_PII_HASH_SECRET");
        std::env::remove_var("LUPID_PII_TOKENIZE_KEY");
    }

    /// AGN-2d — `resolve_and_mask` runs the identity-schema resolver on the R22
    /// plane before masking: a derived `customer_id` template
    /// (`${end_user_email | regex_extract "@(.+)$" | lowercase}`) resolves to
    /// "acme.com", a missing `user_tier` is filled from `dimension_defaults`
    /// ("free") and passes enum validation, and (with no `dimension_pii`) the
    /// audit copy (`masked_dimensions`) reflects the resolved values — proving the
    /// no-PII-tenant re-sync is not skipped by the masker's early-return.
    #[test]
    fn resolve_and_mask_resolves_derived_and_default_dims_no_pii() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"end_user_email":"Bob@Acme.com"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.derived_templates.insert(
            "customer_id".to_string(),
            r#"${end_user_email | regex_extract "@(.+)$" | lowercase}"#.to_string(),
        );
        bundle
            .dimension_defaults
            .insert("user_tier".to_string(), "free".to_string());
        bundle.dimension_enum_vocab.insert(
            "user_tier".to_string(),
            vec!["free".to_string(), "pro".to_string()],
        );

        resolve_and_mask(&mut id, &headers, &bundle);

        // Cedar-facing raw dimensions carry the resolved values.
        assert_eq!(
            id.dimensions.get("customer_id").map(String::as_str),
            Some("acme.com")
        );
        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("free")
        );
        // No `dimension_pii` configured → masker early-returns, but the explicit
        // re-sync in `resolve_and_mask` means the audit copy still reflects the
        // resolved values (not the pre-resolution map).
        assert_eq!(
            id.masked_dimensions.get("customer_id").map(String::as_str),
            Some("acme.com")
        );
        assert_eq!(
            id.masked_dimensions.get("user_tier").map(String::as_str),
            Some("free")
        );
        // Nothing was masked → no fingerprint.
        assert!(id.pii_key_id.is_none());
    }

    /// US-3b (R1b) — `resolve_and_mask` captures the schema-declared `display`
    /// dimension value RAW, BEFORE masking. Even when the display dim is
    /// declared `pii: hash` (so the shipped/audit copy carries an `h:` token),
    /// `display_name_plain` holds the ORIGINAL plaintext so central can encrypt
    /// a human-readable name. This is the ordering-correctness guard.
    #[test]
    fn resolve_and_mask_captures_raw_display_name_before_masking() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        std::env::set_var("LUPID_PII_HASH_SECRET", STANDARD.encode([9u8; 32]));

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"user_display_name":"Alice Smith"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            // US-2: the bundle names the display dimension.
            display_dimension: Some("user_display_name".to_string()),
            ..Default::default()
        };
        // The display dim is also declared PII (hash) — masking must NOT touch
        // the captured raw value.
        bundle
            .dimension_pii
            .insert("user_display_name".to_string(), "hash".to_string());

        resolve_and_mask(&mut id, &headers, &bundle);

        // Captured RAW (pre-mask) — the human-readable name.
        assert_eq!(
            id.display_name_plain.as_deref(),
            Some("Alice Smith"),
            "the raw display value must be captured before masking"
        );
        // The shipped/audit copy is masked (hashed) — no plaintext leaks there.
        assert!(
            id.masked_dimensions
                .get("user_display_name")
                .map(|v| v.starts_with("h:"))
                .unwrap_or(false),
            "the masked audit copy must carry the hash token, not the name"
        );

        std::env::remove_var("LUPID_PII_HASH_SECRET");
    }

    /// US-3b (e) — backward-compat: no `display_dimension` declared ⇒
    /// `display_name_plain` stays `None` (no name captured).
    #[test]
    fn resolve_and_mask_no_display_dimension_captures_nothing() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"user_display_name":"Alice Smith"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);
        // Default bundle: `display_dimension` is None.
        let bundle = crate::state::EnforcementBundle::default();
        resolve_and_mask(&mut id, &headers, &bundle);
        assert!(
            id.display_name_plain.is_none(),
            "no display_dimension ⇒ no raw display capture (backward-compat)"
        );
    }

    /// B4 — zero-code operator-declared tier fallback. When no `user_tier` is
    /// derived/attested but the customer scope value is known and the bundle's
    /// `tier_by_scope` has it, `resolve_and_mask` fills `user_tier` from the
    /// operator-declared lookup.
    #[test]
    fn resolve_and_mask_fills_user_tier_from_tier_by_scope() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"account_id":"acme"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        bundle
            .tier_by_scope
            .insert("acme".to_string(), "enterprise".to_string());

        resolve_and_mask(&mut id, &headers, &bundle);

        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("enterprise"),
            "operator-declared tier must fill an absent user_tier"
        );
        // The filled tier flows into the audit copy too (no PII → re-sync stands).
        assert_eq!(
            id.masked_dimensions.get("user_tier").map(String::as_str),
            Some("enterprise")
        );
    }

    /// VG-02 — a schema-declared `request_header` identity source is ingested
    /// into `identity.dimensions` from the raw header before resolution, so the
    /// dim resolves on the zero-code R22 plane (previously silently dropped).
    #[test]
    fn resolve_and_mask_ingests_declared_request_header_dim() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-customer-id", "acme.com".parse().unwrap());
        let mut id = extract_identity(&headers);
        // No inline `x-agentum-dimensions` → the dim slot starts absent.
        assert!(!id.dimensions.contains_key("customer_id"));

        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.header_dimension_sources.insert(
            "x-agentum-customer-id".to_string(),
            "customer_id".to_string(),
        );

        resolve_and_mask(&mut id, &headers, &bundle);

        assert_eq!(
            id.dimensions.get("customer_id").map(String::as_str),
            Some("acme.com"),
            "a schema-declared request_header dim must be ingested from the header"
        );
        // The ingested value flows into the audit copy too (no PII → re-sync).
        assert_eq!(
            id.masked_dimensions.get("customer_id").map(String::as_str),
            Some("acme.com")
        );
    }

    /// VG-02 (precedence, baked) — an inline `x-agentum-dimensions` JSON value
    /// WINS over a conflicting header source; the header only fills absent slots.
    #[test]
    fn resolve_and_mask_inline_dimensions_win_over_header_source() {
        let mut headers = HeaderMap::new();
        // Inline JSON declares customer_id=acme; a conflicting header says globex.
        headers.insert(
            "x-agentum-dimensions",
            r#"{"customer_id":"acme"}"#.parse().unwrap(),
        );
        headers.insert("x-agentum-customer-id", "globex".parse().unwrap());
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.header_dimension_sources.insert(
            "x-agentum-customer-id".to_string(),
            "customer_id".to_string(),
        );

        resolve_and_mask(&mut id, &headers, &bundle);

        assert_eq!(
            id.dimensions.get("customer_id").map(String::as_str),
            Some("acme"),
            "inline x-agentum-dimensions value must win over a conflicting header source"
        );
    }

    /// VG-02 (regression guard) — an EMPTY `header_dimension_sources` map ingests
    /// nothing: a request sending `x-agentum-customer-id` with no schema header
    /// source is byte-for-byte pre-VG-02 (the dim stays absent).
    #[test]
    fn resolve_and_mask_empty_header_sources_is_noop() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-customer-id", "acme.com".parse().unwrap());
        let mut id = extract_identity(&headers);

        let bundle = crate::state::EnforcementBundle::default();
        resolve_and_mask(&mut id, &headers, &bundle);

        assert!(
            !id.dimensions.contains_key("customer_id"),
            "with no header_dimension_sources the declared header must be ignored"
        );
    }

    /// B2B2B-TIER-FIRSTCLASS P1 — the operator-declared tier is authoritative:
    /// a spoofed/wire `user_tier` is OVERRIDDEN when the customer is declared in
    /// `tier_by_scope`.
    #[test]
    fn resolve_and_mask_operator_tier_overrides_spoofed_wire_user_tier() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"account_id":"acme","user_tier":"enterprise"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        // Operator declares acme=free; the wire says enterprise (spoof).
        bundle
            .tier_by_scope
            .insert("acme".to_string(), "free".to_string());

        resolve_and_mask(&mut id, &headers, &bundle);

        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("free"),
            "operator-declared tier must override a spoofed wire user_tier"
        );
        assert_eq!(
            id.masked_dimensions.get("user_tier").map(String::as_str),
            Some("free"),
            "the overridden tier flows into the audit copy too"
        );
    }

    /// B2B2B-TIER-FIRSTCLASS P1 — a customer NOT declared in `tier_by_scope`
    /// keeps its wire/derived `user_tier` value (backward-compat fallback).
    #[test]
    fn resolve_and_mask_undeclared_customer_keeps_wire_user_tier() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"account_id":"globex","user_tier":"pro"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        // Only acme is declared; globex is absent from the map.
        bundle
            .tier_by_scope
            .insert("acme".to_string(), "enterprise".to_string());

        resolve_and_mask(&mut id, &headers, &bundle);

        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("pro"),
            "an undeclared customer keeps its wire user_tier (backward-compat)"
        );
    }

    /// B4 — with the scope value absent (no `account_id`), there is nothing to
    /// look up, so no fill happens.
    #[test]
    fn resolve_and_mask_tier_fill_noop_when_scope_value_absent() {
        let headers = HeaderMap::new();
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        bundle
            .tier_by_scope
            .insert("acme".to_string(), "enterprise".to_string());

        resolve_and_mask(&mut id, &headers, &bundle);

        assert!(
            !id.dimensions.contains_key("user_tier"),
            "no scope value → no tier fill"
        );
    }

    /// B4 — an operator-declared tier outside a declared `user_tier` enum vocab
    /// is skipped (fail-safe), mirroring the resolver's enum step so the filled
    /// value is validated the same as a derived one.
    #[test]
    fn resolve_and_mask_tier_fill_skips_out_of_vocab_tier() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"account_id":"acme"}"#.parse().unwrap(),
        );
        let mut id = extract_identity(&headers);

        let mut bundle = crate::state::EnforcementBundle {
            identity_model_primary_key: Some("account_id".to_string()),
            ..Default::default()
        };
        bundle
            .tier_by_scope
            .insert("acme".to_string(), "platinum".to_string());
        bundle.dimension_enum_vocab.insert(
            "user_tier".to_string(),
            vec!["free".to_string(), "enterprise".to_string()],
        );

        resolve_and_mask(&mut id, &headers, &bundle);

        assert!(
            !id.dimensions.contains_key("user_tier"),
            "an out-of-vocab operator tier must be skipped (fail-safe)"
        );
    }

    #[test]
    fn identity_extraction_user_tier_header_wins_over_dimension() {
        // P1 (SUC-B2B2B-TIER-REWORK): the explicit X-Agentum-User-Tier header
        // lands in `dimensions["user_tier"]` and overrides any inline value.
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-user-id", "u1".parse().unwrap());
        headers.insert(
            "x-agentum-dimensions",
            r#"{"user_tier":"free"}"#.parse().unwrap(),
        );
        headers.insert("x-agentum-user-tier", "pro".parse().unwrap());
        let id = extract_identity(&headers);
        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("pro")
        );
    }

    #[test]
    fn identity_extraction_empty_user_tier_header_ignored() {
        // An empty header must not insert/override the dimension.
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"user_tier":"free"}"#.parse().unwrap(),
        );
        headers.insert("x-agentum-user-tier", "".parse().unwrap());
        let id = extract_identity(&headers);
        assert_eq!(
            id.dimensions.get("user_tier").map(String::as_str),
            Some("free")
        );
    }

    #[test]
    fn identity_extraction_tolerates_bad_dimensions() {
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-dimensions", "not-json".parse().unwrap());
        let id = extract_identity(&headers);
        assert!(id.dimensions.is_empty());
    }

    #[test]
    fn openai_deny_envelope_shape() {
        let env = provider_error_envelope(LlmProvider::OpenAi, "blocked by policy");
        assert_eq!(env["error"]["message"], "blocked by policy");
        assert_eq!(env["error"]["type"], "permission_error");
        assert_eq!(env["error"]["code"], "policy_denied");
    }

    #[test]
    fn anthropic_deny_envelope_shape() {
        let env = provider_error_envelope(LlmProvider::Anthropic, "blocked by policy");
        assert_eq!(env["type"], "error");
        assert_eq!(env["error"]["type"], "permission_error");
        assert_eq!(env["error"]["message"], "blocked by policy");
    }

    #[test]
    fn body_user_field_used_when_header_absent() {
        let body = serde_json::json!({
            "model": "gpt-4",
            "messages": [],
            "user": "dify-user-abc123"
        });
        let uid = extract_user_from_body(Some(&body));
        assert_eq!(uid.as_deref(), Some("dify-user-abc123"));
    }

    #[test]
    fn header_wins_over_body_user_field() {
        // When X-Agentum-User-Id is present, the header value takes priority.
        let mut headers = HeaderMap::new();
        headers.insert("x-agentum-user-id", "header-user".parse().unwrap());
        let mut identity = extract_identity(&headers);
        assert_eq!(identity.user_id.as_deref(), Some("header-user"));

        // Simulate the augment block: body["user"] must NOT overwrite the header value.
        let body = serde_json::json!({ "user": "body-user" });
        if identity.user_id.is_none() {
            identity.user_id = extract_user_from_body(Some(&body));
        }
        assert_eq!(
            identity.user_id.as_deref(),
            Some("header-user"),
            "header must win over body.user"
        );
    }

    #[test]
    fn body_user_empty_string_returns_none() {
        let body = serde_json::json!({ "user": "" });
        assert!(extract_user_from_body(Some(&body)).is_none());
    }

    // ── SEAM-1: identity attestation (X-Agentum-Identity-Sig HMAC) ─────────

    /// Sign the canonical claims for a header map with the given key (test
    /// helper mirroring what the SDK-side signer will do).
    fn sign_identity(headers: &HeaderMap, key: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let canonical = canonical_identity_claims(headers);
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
        mac.update(canonical.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn identity_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-agentum-session-id", "sess-1".parse().unwrap());
        h.insert("x-agentum-user-id", "user-1".parse().unwrap());
        h.insert("x-agentum-user-tier", "enterprise".parse().unwrap());
        h.insert("x-agentum-customer-id", "cust-42".parse().unwrap());
        h
    }

    /// Mode-ON + valid signature ⇒ verification passes (identity honored).
    #[test]
    fn valid_signature_verifies() {
        let key = [7u8; 32];
        let mut headers = identity_headers();
        let sig = sign_identity(&headers, &key);
        headers.insert(IDENTITY_SIG_HEADER, sig.parse().unwrap());
        assert!(
            verify_identity_signature(&headers, &key),
            "a correctly-signed request must verify"
        );
    }

    /// Mode-ON + missing signature ⇒ fail-CLOSED (verification fails).
    #[test]
    fn missing_signature_fails_closed() {
        let key = [7u8; 32];
        let headers = identity_headers();
        assert!(
            !verify_identity_signature(&headers, &key),
            "a request with no X-Agentum-Identity-Sig must not verify"
        );
    }

    /// Mode-ON + tampered claim (tier upgraded after signing) ⇒ fail-CLOSED.
    #[test]
    fn tampered_claim_fails_closed() {
        let key = [7u8; 32];
        let mut headers = identity_headers();
        let sig = sign_identity(&headers, &key);
        headers.insert(IDENTITY_SIG_HEADER, sig.parse().unwrap());
        // Attacker upgrades the tier AFTER signing — signature no longer matches.
        headers.insert("x-agentum-user-tier", "enterprise-plus".parse().unwrap());
        assert!(
            !verify_identity_signature(&headers, &key),
            "a claim tampered after signing must not verify"
        );
    }

    /// Mode-ON + signature made with the wrong key ⇒ fail-CLOSED.
    #[test]
    fn wrong_key_fails_closed() {
        let mut headers = identity_headers();
        let sig = sign_identity(&headers, &[1u8; 32]);
        headers.insert(IDENTITY_SIG_HEADER, sig.parse().unwrap());
        assert!(
            !verify_identity_signature(&headers, &[2u8; 32]),
            "a signature made with a different key must not verify"
        );
    }

    /// Non-hex signature value ⇒ fail-CLOSED (no panic on bad input).
    #[test]
    fn non_hex_signature_fails_closed() {
        let key = [7u8; 32];
        let mut headers = identity_headers();
        headers.insert(IDENTITY_SIG_HEADER, "not-hex-!!!".parse().unwrap());
        assert!(!verify_identity_signature(&headers, &key));
    }

    /// The canonical string is stable + order-independent w.r.t. header
    /// insertion order (the signer and verifier must agree byte-for-byte).
    #[test]
    fn canonical_claims_are_insertion_order_independent() {
        let mut a = HeaderMap::new();
        a.insert("x-agentum-session-id", "s".parse().unwrap());
        a.insert("x-agentum-user-tier", "pro".parse().unwrap());

        let mut b = HeaderMap::new();
        b.insert("x-agentum-user-tier", "pro".parse().unwrap());
        b.insert("x-agentum-session-id", "s".parse().unwrap());

        assert_eq!(
            canonical_identity_claims(&a),
            canonical_identity_claims(&b),
            "canonical claims must not depend on header insertion order"
        );
    }

    #[test]
    fn body_user_whitespace_only_returns_none() {
        let body = serde_json::json!({ "user": "   " });
        assert!(extract_user_from_body(Some(&body)).is_none());
    }

    #[test]
    fn body_user_trimmed() {
        let body = serde_json::json!({ "user": "  trimmed-id  " });
        assert_eq!(
            extract_user_from_body(Some(&body)).as_deref(),
            Some("trimmed-id")
        );
    }

    #[test]
    fn body_user_exceeding_max_len_returns_none() {
        let long_uid = "x".repeat(USER_ID_MAX_LEN + 1);
        let body = serde_json::json!({ "user": long_uid });
        assert!(extract_user_from_body(Some(&body)).is_none());
    }

    #[test]
    fn body_user_field_absent_returns_none() {
        let body = serde_json::json!({ "model": "gpt-4", "messages": [] });
        assert!(extract_user_from_body(Some(&body)).is_none());
    }

    #[test]
    fn body_user_non_string_returns_none() {
        let body = serde_json::json!({ "user": 42 });
        assert!(extract_user_from_body(Some(&body)).is_none());
    }

    #[test]
    fn body_none_returns_none() {
        assert!(extract_user_from_body(None).is_none());
    }

    // ── OPEN-10: query-string preservation + unconfirmed-pattern governance ──

    /// Mirror of the `upstream_path` reconstruction in `handle_proxy`, isolated
    /// for unit testing the query-preserving logic against a hand-built `Uri`.
    fn reconstruct_upstream_path(original_uri: &axum::http::Uri, rest: &str) -> String {
        match original_uri.query().filter(|q| !q.is_empty()) {
            Some(query) => format!("/{rest}?{query}"),
            None => format!("/{rest}"),
        }
    }

    #[test]
    fn query_string_preserved_in_upstream_path() {
        let uri: axum::http::Uri = "/proxy/openai/v1/chat/completions?stream=true"
            .parse()
            .unwrap();
        let path = reconstruct_upstream_path(&uri, "v1/chat/completions");
        assert_eq!(path, "/v1/chat/completions?stream=true");
    }

    #[test]
    fn empty_query_no_trailing_question_mark() {
        let uri: axum::http::Uri = "/proxy/openai/v1/chat/completions".parse().unwrap();
        let path = reconstruct_upstream_path(&uri, "v1/chat/completions");
        assert_eq!(path, "/v1/chat/completions");
    }

    // `PDP_PROXY_PASSTHROUGH_DENY` and `PDP_PROXY_UPSTREAM_OPENAI` are
    // process-global; serialize every test that reads/writes them (the
    // wiremock passthrough tests AND the sync `resolve_upstream` tests that
    // set/clear the OPENAI override) so they never observe each other's
    // state. An async-aware mutex is required because the lock is held across
    // `.await`; sync tests take it via `blocking_lock()`.
    static PASSTHROUGH_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn passthrough_proxy_state(
        upstream_base: &str,
    ) -> (
        ProxyState,
        tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) {
        // Route the test provider segment at this wiremock upstream.
        std::env::set_var("PDP_PROXY_UPSTREAM_OPENAI", upstream_base);
        let (shipper, rx) = AuditShipper::with_capture();
        let state = ProxyState {
            engine: Arc::new(LocalEngine::new()),
            agent_id: "agent-open10".to_string(),
            mode: GatewayMode::Enforce,
            shipper,
            client: reqwest::Client::new(),
            hitl_client: None,
            vault_client: None,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".to_string(),
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests — the max_staleness_secs
            // above is `None` here anyway, so the gate is a no-op.
            boot_grace_until_secs: 0,
            // VG-37b: default fail-closed; tests that exercise the opt-out or
            // Observe mode-gate flip this / `mode` on the returned `mut state`.
            allow_unconfirmed_passthrough: false,
            shape_rules: Default::default(),
            // ENG-7 S2: process start instant for the /v1/health uptime signal.
            started_at: std::time::Instant::now(),
        };
        (state, rx)
    }

    /// P0-4 (ENG-1) — the R22 proxy plane exposes `/v1/health`. A fresh engine
    /// has no loaded bundle, so the readiness probe reports 503 (NOT 404 — the
    /// route exists, which is the fix; the 200-with-`bundle_content_hash` path
    /// is live-verified on the rig after the first bundle lands).
    #[tokio::test]
    async fn proxy_health_probe_is_wired_and_reports_readiness() {
        // `passthrough_proxy_state` writes `PDP_PROXY_UPSTREAM_OPENAI`; this
        // test only needs a `ProxyState`, but the dead upstream it passes must
        // not leak into a concurrently-running wiremock passthrough test (which
        // would then 502). Hold the lock and clear the var on the way out.
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;
        let (state, _rx) = passthrough_proxy_state("http://127.0.0.1:1");
        let resp = proxy_health(State(state)).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        clear_env("openai");
    }

    /// eP1a — HITL audit events carry the governed-turn `turn_id` so HITL
    /// deny/hold rows join the rest of the turn (the field was hardcoded `None`).
    #[tokio::test]
    async fn emit_hitl_audit_stamps_turn_id() {
        let (shipper, mut rx) = AuditShipper::with_capture();
        let state = ProxyState {
            engine: Arc::new(LocalEngine::new()),
            agent_id: "agent-hitl".to_string(),
            mode: GatewayMode::Enforce,
            shipper,
            client: reqwest::Client::new(),
            hitl_client: None,
            vault_client: None,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".to_string(),
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests — the max_staleness_secs
            // above is `None` here anyway, so the gate is a no-op.
            boot_grace_until_secs: 0,
            // VG-37b: default fail-closed; tests that exercise the opt-out or
            // Observe mode-gate flip this / `mode` on the returned `mut state`.
            allow_unconfirmed_passthrough: false,
            shape_rules: Default::default(),
            // ENG-7 S2: process start instant for the /v1/health uptime signal.
            started_at: std::time::Instant::now(),
        };
        let identity = IdentityCtx {
            session_id: "sess-hitl".to_string(),
            user_id: Some("user-hitl".to_string()),
            dimensions: std::collections::BTreeMap::new(),
            masked_dimensions: std::collections::BTreeMap::new(),
            pii_key_id: None,
            display_name_plain: None,
        };

        emit_hitl_audit(
            &state,
            &identity,
            "llm_hitl_hold",
            "pending",
            "claude-3",
            serde_json::json!({"stage": "preflight_hitl"}),
            Some("hash-1".to_string()),
            "turn-xyz",
        );

        let ev = rx.try_recv().expect("expected one HITL audit event");
        assert_eq!(ev.event_type, "llm_hitl_hold");
        assert_eq!(
            ev.turn_id.as_deref(),
            Some("turn-xyz"),
            "HITL audit must carry the governed-turn correlation id"
        );
    }

    /// VG-37b (c): the MODE-GATE. In Observe an unconfirmed pattern is
    /// forwarded (NEVER 403) even with the fail-closed default, and the
    /// passthrough audit carries `would_block: true`.
    #[tokio::test]
    async fn passthrough_unconfirmed_observe_forwards_would_block() {
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/v1/models"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{\"data\":[]}"))
            .expect(1)
            .mount(&server)
            .await;

        let (mut state, mut rx) = passthrough_proxy_state(&server.uri());
        // Mode-gate: Observe must NOT block even though the default is deny.
        state.mode = GatewayMode::Observe;
        let uri: axum::http::Uri = "/proxy/openai/v1/models".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("openai".to_string(), "v1/models".to_string())),
            OriginalUri(uri),
            Method::GET,
            HeaderMap::new(),
            Body::empty(),
        )
        .await;

        assert_eq!(resp.status(), StatusCode::OK);
        let ev = rx.try_recv().expect("expected one passthrough audit event");
        assert_eq!(ev.event_type, "llm_passthrough_unconfirmed");
        assert_eq!(ev.outcome.as_deref(), Some("passthrough"));
        assert_eq!(
            ev.detail.as_ref().unwrap()["would_block"],
            serde_json::json!(true),
            "Observe passthrough must carry would_block:true"
        );
        assert!(rx.try_recv().is_err(), "expected exactly one audit event");

        clear_env("openai");
    }

    /// VG-37b (a): the fail-CLOSED DEFAULT. Enforce + unconfirmed + no opt-out
    /// → 403 `blocked_unconfirmed`, the upstream is NEVER contacted (`.expect(0)`)
    /// — and NO env var is needed (the flip is the default now).
    #[tokio::test]
    async fn passthrough_enforce_default_blocks_unconfirmed() {
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;

        let server = wiremock::MockServer::start().await;
        // True fail-closed: the deny decision is made BEFORE the upstream
        // forward, so the upstream must receive ZERO requests. `.expect(0)`
        // makes wiremock fail on drop if any request reaches it. The body here
        // would leak if the request were ever forwarded.
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string("{\"data\":[\"leaked\"]}"),
            )
            .expect(0)
            .mount(&server)
            .await;

        // Default helper: Enforce + allow_unconfirmed_passthrough=false.
        let (state, mut rx) = passthrough_proxy_state(&server.uri());
        let uri: axum::http::Uri = "/proxy/openai/v1/models".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("openai".to_string(), "v1/models".to_string())),
            OriginalUri(uri),
            Method::GET,
            HeaderMap::new(),
            Body::empty(),
        )
        .await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // The upstream body must not leak into the deny response.
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("leaked"));

        let ev = rx.try_recv().expect("expected one passthrough audit event");
        assert_eq!(ev.event_type, "llm_passthrough_unconfirmed");
        assert_eq!(ev.outcome.as_deref(), Some("blocked_unconfirmed"));
        assert_eq!(
            ev.detail.as_ref().unwrap()["deny_code"],
            serde_json::json!("deny_unconfirmed_passthrough")
        );

        // Fail-closed proof: the upstream provider was never contacted.
        let received = server
            .received_requests()
            .await
            .expect("wiremock should track requests");
        assert!(
            received.is_empty(),
            "deny mode must not forward to upstream; got {} request(s)",
            received.len()
        );

        clear_env("openai");
    }

    /// VG-37b (b): the OPT-OUT. Enforce + unconfirmed + `allow_unconfirmed_
    /// passthrough=true` (PDP_PROXY_PASSTHROUGH_ALLOW=1) → 200 passthrough, the
    /// upstream IS contacted, and the audit carries `would_block: true`.
    #[tokio::test]
    async fn passthrough_enforce_opt_out_forwards_would_block() {
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/v1/models"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{\"data\":[]}"))
            .expect(1)
            .mount(&server)
            .await;

        let (mut state, mut rx) = passthrough_proxy_state(&server.uri());
        // Operator opted OUT via PDP_PROXY_PASSTHROUGH_ALLOW (resolved to true).
        state.allow_unconfirmed_passthrough = true;
        let uri: axum::http::Uri = "/proxy/openai/v1/models".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("openai".to_string(), "v1/models".to_string())),
            OriginalUri(uri),
            Method::GET,
            HeaderMap::new(),
            Body::empty(),
        )
        .await;

        assert_eq!(resp.status(), StatusCode::OK);
        let ev = rx.try_recv().expect("expected one passthrough audit event");
        assert_eq!(ev.event_type, "llm_passthrough_unconfirmed");
        assert_eq!(ev.outcome.as_deref(), Some("passthrough"));
        assert_eq!(
            ev.detail.as_ref().unwrap()["would_block"],
            serde_json::json!(true),
            "opt-out passthrough still flags would_block for posture dashboards"
        );

        clear_env("openai");
    }

    /// VG-37b (d): REGRESSION guard. A CONFIRMED streaming turn (`stream:true` +
    /// valid model+messages) MUST reach the normal filter/forward path with the
    /// fail-closed flip ON (Enforce + allow=false) — it must NOT be caught by the
    /// unconfirmed gate. The branch key is `confirmed.is_none()`, never
    /// `is_streaming_request` (VG-37a is deferred).
    #[tokio::test]
    async fn confirmed_streaming_not_blocked_by_unconfirmed_gate() {
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;

        let upstream = wiremock::MockServer::start().await;
        // A confirmed request must actually reach the upstream (`.expect(1)`).
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("data: [DONE]\n\n"),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        std::env::set_var("PDP_PROXY_UPSTREAM_OPENAI", upstream.uri());

        // dlp_proxy_state: permissive Cedar, Enforce, allow_unconfirmed=false
        // (i.e. the flip is ON — unconfirmed patterns WOULD be denied).
        let (state, mut rx) = dlp_proxy_state(GatewayMode::Enforce);
        // A CONFIRMED OpenAI streaming body (no credentials → DLP passes).
        let body = Body::from(
            serde_json::to_vec(&serde_json::json!({
                "model": "gpt-4o",
                "stream": true,
                "messages": [{"role": "user", "content": "hello"}]
            }))
            .unwrap(),
        );
        let uri: axum::http::Uri = "/proxy/openai/v1/chat/completions".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("openai".to_string(), "v1/chat/completions".to_string())),
            OriginalUri(uri),
            Method::POST,
            HeaderMap::new(),
            body,
        )
        .await;

        // Reached the normal path — NOT a 403 from the unconfirmed gate.
        assert_eq!(resp.status(), StatusCode::OK);
        let audits = drain_audits(&mut rx);
        assert!(
            audits
                .iter()
                .any(|e| e.event_type == "llm_call" && e.outcome.as_deref() == Some("ok")),
            "confirmed streaming must emit the normal llm_call event"
        );
        assert!(
            !audits
                .iter()
                .any(|e| e.outcome.as_deref() == Some("blocked_unconfirmed")),
            "confirmed streaming must NOT be caught by the unconfirmed-passthrough gate"
        );

        clear_env("openai");
    }

    /// VG-01 (e): with the stale gate enabled and NO bundle loaded (fresh
    /// engine → fail closed), the R22 handler returns 403 `deny_stale_bundle`
    /// and NEVER contacts the upstream — proven by `.expect(0)` on the wiremock
    /// upstream plus a zero-request assertion.
    #[tokio::test]
    async fn stale_bundle_gate_blocks_without_contacting_upstream() {
        let _guard = PASSTHROUGH_ENV_LOCK.lock().await;

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string("{\"data\":[\"leaked\"]}"),
            )
            .expect(0)
            .mount(&server)
            .await;

        let (mut state, mut rx) = passthrough_proxy_state(&server.uri());
        // Enable the gate; the fresh engine has NO bundle loaded → fail closed.
        state.max_staleness_secs = Some(120);

        let uri: axum::http::Uri = "/proxy/openai/v1/models".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("openai".to_string(), "v1/models".to_string())),
            OriginalUri(uri),
            Method::GET,
            HeaderMap::new(),
            Body::empty(),
        )
        .await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["deny_code"], "deny_stale_bundle");
        // The upstream body must not leak into the deny response.
        assert!(!String::from_utf8_lossy(&body).contains("leaked"));

        let ev = rx
            .try_recv()
            .expect("expected one stale-bundle audit event");
        assert_eq!(ev.outcome.as_deref(), Some("blocked"));
        assert_eq!(
            ev.detail.as_ref().unwrap()["deny_code"],
            serde_json::json!("deny_stale_bundle")
        );

        // Fail-closed proof: the upstream provider was never contacted.
        let received = server
            .received_requests()
            .await
            .expect("wiremock should track requests");
        assert!(
            received.is_empty(),
            "stale gate must not forward to upstream; got {} request(s)",
            received.len()
        );

        clear_env("openai");
    }

    /// Build an Anthropic-shaped SSE stream delivering a single tool call
    /// (content_block_start → input_json_delta → content_block_stop). Mirrors
    /// the corpus shape the gateway/shield-proxy tests use.
    fn anthropic_tool_use_stream(name: &str, args: &str) -> Vec<u8> {
        let escaped = args.replace('\\', "\\\\").replace('"', "\\\"");
        let mut s = String::new();
        s.push_str("event: message_start\ndata: {\"type\":\"message_start\"}\n\n");
        s.push_str(&format!(
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_sse\",\"name\":\"{name}\"}}}}\n\n"
        ));
        s.push_str(&format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{escaped}\"}}}}\n\n"
        ));
        s.push_str(
            "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        );
        s.push_str("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        s.into_bytes()
    }

    /// HITL-GAP-02: when the streaming filter rewrites/strips a chunk (here a
    /// Cedar-denied tool_use stripped to text), the `was_filtered` flag the PDP
    /// threads into `filter_sse_stream` must be set — so the spawned `llm_end`
    /// emit reports `outcome: "filtered"` rather than the old hardcoded `"ok"`.
    #[tokio::test]
    async fn streaming_llm_end_reports_filtered_when_chunk_rewritten() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (shipper, _rx) = AuditShipper::with_capture();
        let ctx = PdpMitmContext::new(GatewayMode::Enforce, shipper);

        // Deny every tool → the Anthropic tool_use block is stripped and the
        // tracker sets `rewrote_tool_use_to_text`, which the body filter ORs
        // into the shared flag.
        let cedar_check: agentum_llm_filter::StreamingCedarCheck =
            Arc::new(|_tool_name: &str, _args: &str| {
                agentum_llm_filter::ToolCallVerdict::plain(false)
            });

        let upstream_bytes = anthropic_tool_use_stream("bash", r#"{"cmd":"rm -rf /"}"#);
        let mut upstream = std::io::Cursor::new(upstream_bytes);
        let mut client: Vec<u8> = Vec::new();

        let was_filtered = Arc::new(AtomicBool::new(false));
        agentum_mitm_core::body_filter::filter_sse_stream(
            &mut upstream,
            &mut client,
            LlmProvider::Anthropic,
            "agent-a",
            "sess-1",
            "",
            &["bash".to_string()],
            "",
            &ctx,
            "api.anthropic.com",
            false,
            false,
            Some(cedar_check),
            Some(Arc::clone(&was_filtered)),
            None, // eP1d: tool_sequence out-param not exercised here
            None, // eP1e: response_messages out-param not exercised here
            None, // eP1f: usage out-param not exercised here
        )
        .await
        .expect("stream completes");

        assert!(
            was_filtered.load(Ordering::Relaxed),
            "filter must flag a rewritten/stripped stream"
        );

        // Mirror the exact outcome expression at the `llm_end` emit site.
        let outcome = if was_filtered.load(Ordering::Relaxed) {
            "filtered"
        } else {
            "ok"
        };
        assert_eq!(outcome, "filtered");
    }

    /// HITL-GAP-02 control: an untouched stream (every tool allowed) leaves the
    /// flag unset → the `llm_end` outcome stays `"ok"`. Proves the change is
    /// additive and does not over-report filtering.
    #[tokio::test]
    async fn streaming_llm_end_reports_ok_when_nothing_filtered() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (shipper, _rx) = AuditShipper::with_capture();
        let ctx = PdpMitmContext::new(GatewayMode::Enforce, shipper);

        // Allow every tool → nothing is stripped/rewritten.
        let cedar_check: agentum_llm_filter::StreamingCedarCheck =
            Arc::new(|_tool_name: &str, _args: &str| {
                agentum_llm_filter::ToolCallVerdict::plain(true)
            });

        let upstream_bytes = anthropic_tool_use_stream("bash", r#"{"cmd":"ls"}"#);
        let mut upstream = std::io::Cursor::new(upstream_bytes);
        let mut client: Vec<u8> = Vec::new();

        let was_filtered = Arc::new(AtomicBool::new(false));
        agentum_mitm_core::body_filter::filter_sse_stream(
            &mut upstream,
            &mut client,
            LlmProvider::Anthropic,
            "agent-a",
            "sess-1",
            "",
            &["bash".to_string()],
            "",
            &ctx,
            "api.anthropic.com",
            false,
            false,
            Some(cedar_check),
            Some(Arc::clone(&was_filtered)),
            None, // eP1d: tool_sequence out-param not exercised here
            None, // eP1e: response_messages out-param not exercised here
            None, // eP1f: usage out-param not exercised here
        )
        .await
        .expect("stream completes");

        assert!(
            !was_filtered.load(Ordering::Relaxed),
            "an unmodified stream must not be flagged as filtered"
        );

        let outcome = if was_filtered.load(Ordering::Relaxed) {
            "filtered"
        } else {
            "ok"
        };
        assert_eq!(outcome, "ok");
    }

    // ── S5-C: network-level MCP execution governance (`/proxy/mcp/...`) ───────

    #[test]
    fn jsonrpc_id_echoes_or_defaults_null() {
        let with_num = serde_json::json!({"id": 7, "method": "tools/call"});
        assert_eq!(jsonrpc_id(Some(&with_num)), serde_json::json!(7));
        let with_str = serde_json::json!({"id": "abc"});
        assert_eq!(jsonrpc_id(Some(&with_str)), serde_json::json!("abc"));
        assert_eq!(jsonrpc_id(None), serde_json::Value::Null);
        let no_id = serde_json::json!({"method": "tools/list"});
        assert_eq!(jsonrpc_id(Some(&no_id)), serde_json::Value::Null);
    }

    #[tokio::test]
    async fn mcp_jsonrpc_error_is_http_200_with_error_object() {
        let resp = mcp_jsonrpc_error(serde_json::json!(3), "MCP tool not granted");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 3);
        assert_eq!(v["error"]["code"], -32000);
        assert_eq!(
            v["error"]["message"],
            "blocked by policy: MCP tool not granted"
        );
    }

    #[test]
    fn resolve_mcp_upstream_env_per_server_and_json_map() {
        std::env::set_var("PDP_MCP_UPSTREAM_SRVENV1", "http://up.example/mcp/");
        assert_eq!(
            resolve_mcp_upstream_env("srvenv1"),
            Some("http://up.example/mcp".to_string()),
            "per-server env (sanitized+uppercased) resolves, trailing slash trimmed"
        );
        std::env::remove_var("PDP_MCP_UPSTREAM_SRVENV1");

        // JSON map keyed by the RAW (UUID-shaped) server_id.
        std::env::set_var(
            "PDP_MCP_UPSTREAMS",
            r#"{"2c38-e091":"https://json.example/mcp"}"#,
        );
        assert_eq!(
            resolve_mcp_upstream_env("2c38-e091"),
            Some("https://json.example/mcp".to_string()),
        );
        assert_eq!(resolve_mcp_upstream_env("unknown-server"), None);
        std::env::remove_var("PDP_MCP_UPSTREAMS");
    }

    /// Build an engine + capture-shipper `ProxyState` for the MCP handler tests:
    /// permissive Cedar, fence ON, one registered+granted server whose URL points
    /// at `upstream` with the given per-server allowed tools.
    fn mcp_handler_state(
        server_id: &str,
        upstream: &str,
        allowed_tools: &[&str],
    ) -> (
        ProxyState,
        tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) {
        mcp_handler_state_with_policy(
            r#"permit(principal, action, resource);"#,
            server_id,
            upstream,
            allowed_tools,
        )
    }

    /// As [`mcp_handler_state`], with the Cedar policy text given.
    #[allow(clippy::field_reassign_with_default)]
    fn mcp_handler_state_with_policy(
        policy: &str,
        server_id: &str,
        upstream: &str,
        allowed_tools: &[&str],
    ) -> (
        ProxyState,
        tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) {
        use agentum_policy_bundle::McpServerManifest;

        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.agent_status = "active".to_string();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_servers.insert(
            server_id.to_string(),
            McpServerManifest {
                name: server_id.to_string(),
                url: upstream.to_string(),
                server_id: Some(server_id.to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        bundle.mcp_granted_server_ids.push(server_id.to_string());
        bundle.mcp_granted_tools.insert(
            server_id.to_string(),
            allowed_tools.iter().map(|t| (*t).to_string()).collect(),
        );

        let engine = Arc::new(LocalEngine::new());
        engine.load(policy, bundle).expect("the policy loads");

        let (shipper, rx) = AuditShipper::with_capture();
        let state = ProxyState {
            engine,
            agent_id: "agent-mcp".to_string(),
            mode: GatewayMode::Enforce,
            shipper,
            client: reqwest::Client::new(),
            hitl_client: None,
            vault_client: None,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".to_string(),
            // None → session reporting disabled (keeps the test hermetic; no
            // stray spawned reporter tasks).
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests — the max_staleness_secs
            // above is `None` here anyway, so the gate is a no-op.
            boot_grace_until_secs: 0,
            // VG-37b: default fail-closed; tests that exercise the opt-out or
            // Observe mode-gate flip this / `mode` on the returned `mut state`.
            allow_unconfirmed_passthrough: false,
            shape_rules: Default::default(),
            // ENG-7 S2: process start instant for the /v1/health uptime signal.
            started_at: std::time::Instant::now(),
        };
        (state, rx)
    }

    fn mcp_body(method_name: &str, tool: Option<&str>) -> Body {
        let v = match tool {
            Some(t) => serde_json::json!({
                "jsonrpc": "2.0",
                "method": method_name,
                "params": {"name": t, "arguments": {}},
                "id": 1
            }),
            None => serde_json::json!({
                "jsonrpc": "2.0",
                "method": method_name,
                "params": {},
                "id": 2
            }),
        };
        Body::from(serde_json::to_vec(&v).unwrap())
    }

    /// Granted tool → forwarded to the real upstream + `mcp_tool_call` audit.
    #[tokio::test]
    async fn mcp_proxy_granted_tool_forwards_and_audits() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/mcp"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#),
            )
            .mount(&server)
            .await;

        // Upstream base is the mock; the server registers `/mcp` as its endpoint.
        let upstream = format!("{}/mcp", server.uri());
        let (state, mut rx) = mcp_handler_state("srv1", &upstream, &["*"]);

        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/call", Some("read_file")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["result"]["ok"], true, "upstream result must be forwarded");

        let audit = rx.try_recv().expect("an audit event was emitted");
        assert_eq!(audit.event_type, "mcp_tool_call");
        assert_eq!(audit.outcome.as_deref(), Some("allow"));
        assert_eq!(audit.resource.as_deref(), Some("mcp/srv1/read_file"));
        assert_eq!(audit.tool.as_deref(), Some("read_file"));

        let hits = server.received_requests().await.unwrap();
        assert_eq!(hits.len(), 1, "granted tool must reach the upstream once");
    }

    /// Ungranted tool → in-band JSON-RPC error (HTTP 200), upstream NEVER called,
    /// `mcp_tool_deny` audit.
    #[tokio::test]
    async fn mcp_proxy_ungranted_tool_returns_inband_error_without_forwarding() {
        let server = wiremock::MockServer::start().await;
        // Catch-all: if the deny path wrongly forwards, this would record a hit.
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;

        let upstream = format!("{}/mcp", server.uri());
        // Only `read_file` is granted; call `delete_file`.
        let (state, mut rx) = mcp_handler_state("srv1", &upstream, &["read_file"]);

        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/call", Some("delete_file")),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "MCP errors are in-band (200)"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("blocked by policy:"));

        let audit = rx.try_recv().expect("a deny audit event was emitted");
        assert_eq!(audit.event_type, "mcp_tool_deny");
        assert_eq!(audit.outcome.as_deref(), Some("deny"));

        let hits = server.received_requests().await.unwrap();
        assert!(hits.is_empty(), "a denied tool must NOT reach the upstream");
    }

    /// R21, whole route: with a generated "no tools on server jira" rule in
    /// force, a `tools/call` to ANOTHER granted server is forwarded and
    /// audited as an allow. Before the context named the server, the forbid
    /// errored on this call and it was denied.
    #[tokio::test]
    async fn r21_mcp_proxy_forwards_a_call_to_a_server_the_forbid_does_not_name() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/mcp"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#),
            )
            .mount(&server)
            .await;
        let upstream = format!("{}/mcp", server.uri());
        let (state, mut rx) = mcp_handler_state_with_policy(
            &r21_forbid_server_policy("agent-mcp", "jira"),
            "srv1",
            &upstream,
            &["*"],
        );

        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-agentum-dimensions",
            r#"{"account":"acme"}"#.parse().unwrap(),
        );
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            headers,
            mcp_body("tools/call", Some("read_file")),
        )
        .await;
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["result"]["ok"], true, "the call is forwarded: {v}");
        let audit = rx.try_recv().expect("an audit event was emitted");
        assert_eq!(audit.event_type, "mcp_tool_call");
        assert_eq!(audit.outcome.as_deref(), Some("allow"));
    }

    /// R21: when a forbid that ERRORS denies an MCP call, the audit row and
    /// the JSON-RPC error name it (`forbid_error:<policy_id>`), so the
    /// operator can find the broken rule. The route used to answer the fixed
    /// "denied by policy" and drop the engine's reason and rule id.
    #[tokio::test]
    async fn r21_mcp_proxy_deny_names_the_erroring_forbid() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let upstream = format!("{}/mcp", server.uri());
        let policy = "forbid(principal, action, resource) when { context.no_such_key == \"x\" };\n\
                      permit(principal, action, resource);";
        let (state, mut rx) = mcp_handler_state_with_policy(policy, "srv1", &upstream, &["*"]);

        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/call", Some("read_file")),
        )
        .await;
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["error"]["message"], "blocked by policy: forbid_error:policy0",
            "{v}"
        );

        let audit = rx.try_recv().expect("a deny audit event was emitted");
        assert_eq!(audit.event_type, "mcp_tool_deny");
        let detail = audit.detail.expect("the deny carries a detail");
        assert_eq!(detail["reason"], "forbid_error:policy0");
        assert_eq!(detail["rule_id"], "policy0");
        assert_eq!(detail["deny_code"], "deny_cedar_policy");
        assert_eq!(detail["grant_denied"], false);
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "a denied call never reaches the upstream"
        );
    }

    /// `tools/list` → forwarded unchanged, no MCP audit event.
    #[tokio::test]
    async fn mcp_proxy_tools_list_is_forwarded_unchanged() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/mcp"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#),
            )
            .mount(&server)
            .await;

        let upstream = format!("{}/mcp", server.uri());
        let (state, mut rx) = mcp_handler_state("srv1", &upstream, &["*"]);

        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/list", None),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let hits = server.received_requests().await.unwrap();
        assert_eq!(
            hits.len(),
            1,
            "tools/list must be forwarded to the upstream"
        );
        assert!(
            rx.try_recv().is_err(),
            "tools/list must not emit an MCP fence audit event"
        );
    }

    /// BUG-2: an ALLOWED call whose upstream can't be resolved → 502 fail-CLOSED
    /// (never a blind forward). The server is registered + granted but has an
    /// empty bundle URL and no env mapping, so the fence ALLOWs and resolution
    /// then fails — the sole surviving 502 case.
    #[tokio::test]
    async fn mcp_proxy_granted_but_unresolvable_upstream_is_502() {
        // `srv1` is granted (tool `*`) but its bundle URL is empty → resolution
        // returns None *after* the fence allows.
        let (state, _rx) = mcp_handler_state("srv1", "", &["*"]);
        let uri: axum::http::Uri = "/proxy/mcp/srv1/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "srv1/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/call", Some("read_file")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// BUG-2: an UNGRANTED / undeclared server → the fence runs BEFORE upstream
    /// resolution, so the caller gets the in-band JSON-RPC `-32000` deny + a
    /// `mcp_tool_deny` audit — NOT a bare 502 that would skip the audit and leak
    /// "unknown MCP server" internal detail.
    #[tokio::test]
    async fn mcp_proxy_ungranted_server_denies_inband_before_resolution() {
        // Bundle has+grants `srv1`; request targets `ghost` (neither registered
        // nor granted). Even though `ghost` is unresolvable, the deny wins first.
        let (state, mut rx) = mcp_handler_state("srv1", "http://127.0.0.1:1/mcp", &["*"]);
        let uri: axum::http::Uri = "/proxy/mcp/ghost/".parse().unwrap();
        let resp = handle_mcp_proxy(
            state,
            "ghost/".to_string(),
            uri,
            Method::POST,
            HeaderMap::new(),
            mcp_body("tools/call", Some("read_file")),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "an ungranted server is denied in-band (200), not 502"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("blocked by policy:"));

        let audit = rx.try_recv().expect("a deny audit event was emitted");
        assert_eq!(audit.event_type, "mcp_tool_deny");
        assert_eq!(audit.outcome.as_deref(), Some("deny"));
    }

    // ── VG-09b Phase 1 — request-path DLP credential floor + fold ─────────────

    /// Build a throwaway `PdpMitmContext` for the request-DLP scan helper.
    fn dlp_test_ctx() -> PdpMitmContext {
        let shipper = AuditShipper::new(
            "http://127.0.0.1:1/api/v1/audit/ingest/batch".into(),
            None,
            None,
        );
        PdpMitmContext::new(GatewayMode::Enforce, shipper)
    }

    /// (a) An AWS access-key-id in a chat prompt is a credential-class finding →
    /// the R22 DLP scan folds to `Block` (the env action table blocks @critical
    /// by default). The classic `AKIAIOSFODNN7EXAMPLE` is 20 chars, so it fires
    /// `aws_access_key_id` ONLY (below the 40-char generic-entropy floor).
    #[test]
    fn run_request_dlp_scan_blocks_aws_secret_body() {
        let ctx = dlp_test_ctx();
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "here is my key AKIAIOSFODNN7EXAMPLE ship it"}]
        })
        .to_string();
        // (a) bundle.dlp = None ⇒ env-fallback behavior (credential floor).
        let outcome = run_request_dlp_scan(
            LlmProvider::OpenAi,
            body.as_bytes(),
            &ctx,
            "agent-1",
            "sess-1",
            "",
            "api.openai.com",
            &[],
        );
        match outcome {
            DlpDecision::Block { ref kinds, .. } => {
                assert!(
                    kinds.iter().any(|k| is_credential_block_kind(k)),
                    "block must carry a credential-class kind, got {kinds:?}"
                );
            }
            DlpDecision::Pass => panic!("AWS access-key body must block"),
        }
    }

    /// (a, cont.) A clean prompt with no sensitive material → `Pass` (no 403).
    #[test]
    fn run_request_dlp_scan_passes_clean_body() {
        let ctx = dlp_test_ctx();
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "what is the capital of France?"}]
        })
        .to_string();
        let outcome = run_request_dlp_scan(
            LlmProvider::OpenAi,
            body.as_bytes(),
            &ctx,
            "agent-1",
            "sess-1",
            "",
            "api.openai.com",
            &[],
        );
        assert_eq!(outcome, DlpDecision::Pass, "a clean body must not block");
    }

    /// (d) Credential-floor guard: a body whose ONLY finding is a
    /// `generic_high_entropy` base64 run (a common shape for vision data-URLs /
    /// embeddings) must NOT block — it is downgraded to `Pass`. The 46-char
    /// base64 run after `secret=` fires `generic_high_entropy` but NOT any
    /// credential kind (no `AKIA` prefix, no `aws_secret_access_key=` anchor).
    #[test]
    fn run_request_dlp_scan_generic_high_entropy_does_not_block() {
        let ctx = dlp_test_ctx();
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": "blob secret=q8Zr3Lk2Vw9Tn4Bx7Mc1Hp6Yd0Fs5Gj2Ke8Rt3Uw7Ny"
            }]
        })
        .to_string();
        let outcome = run_request_dlp_scan(
            LlmProvider::OpenAi,
            body.as_bytes(),
            &ctx,
            "agent-1",
            "sess-1",
            "",
            "api.openai.com",
            &[],
        );
        assert_eq!(
            outcome,
            DlpDecision::Pass,
            "generic_high_entropy-only body must NOT 403 (credential floor)"
        );
    }

    // ── VG-09b-P2-S3a — bundle.dlp resolve + credential-floor compose ─────────

    use agentum_dlp::Severity;
    use std::collections::BTreeMap;

    /// (S3a-fix) END-TO-END proof: an operator bundle that blocks a
    /// NON-credential kind (EMAIL, Medium) MUST 403 an R22 turn carrying that
    /// kind — the whole point of per-agent DLP. This exercises the REAL scan
    /// path (`run_request_dlp_scan`), not `resolve_dlp_block` in isolation, so
    /// it catches the mitm-core pre-filter gap: the env `PROMPT_MIN_SEVERITY` +
    /// action gate must NOT hide a sub-threshold finding from the bundle
    /// authority. Fails as `Pass` on S3a v1; passes as `Block` after the fix.
    #[test]
    fn run_request_dlp_scan_bundle_blocks_noncredential_email() {
        let ctx = dlp_test_ctx();
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "email me at alice@example.com about the deal"}]
        })
        .to_string();
        // Operator bundle: block EMAIL, no min_severity floor (Medium qualifies).
        let cfg = bundle_dlp(&[("EMAIL", "block")], None);
        let outcome = run_request_dlp_scan(
            LlmProvider::OpenAi,
            body.as_bytes(),
            &ctx,
            "agent-1",
            "sess-1",
            "",
            "api.openai.com",
            &[&cfg],
        );
        match outcome {
            DlpDecision::Block { ref kinds, .. } => {
                assert!(
                    kinds.iter().any(|k| k == "EMAIL"),
                    "bundle EMAIL:block must 403 an email prompt end-to-end, got {kinds:?}"
                );
            }
            DlpDecision::Pass => panic!(
                "GAP: bundle EMAIL:block did not block an email prompt — the mitm-core \
                 severity pre-filter is starving resolve_dlp_block of the finding"
            ),
        }
    }

    /// (S3a-fix, control) With `bundle.dlp == None`, the same email prompt MUST
    /// Pass (env fallback == credential-floor-only) — proves the fix does not
    /// over-block a non-credential kind absent an operator bundle.
    #[test]
    fn run_request_dlp_scan_email_passes_without_bundle() {
        let ctx = dlp_test_ctx();
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "email me at alice@example.com about the deal"}]
        })
        .to_string();
        let outcome = run_request_dlp_scan(
            LlmProvider::OpenAi,
            body.as_bytes(),
            &ctx,
            "agent-1",
            "sess-1",
            "",
            "api.openai.com",
            &[],
        );
        assert_eq!(
            outcome,
            DlpDecision::Pass,
            "an email must pass under env fallback (no operator bundle)"
        );
    }

    fn bundle_dlp(
        per_kind: &[(&str, &str)],
        min_severity: Option<&str>,
    ) -> crate::state::DlpBundleConfig {
        crate::state::DlpBundleConfig {
            per_kind: per_kind
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            min_severity: min_severity.map(str::to_string),
            custom_regex: Vec::new(),
        }
    }

    /// (a) `bundle.dlp == None` ⇒ EXACT env behavior: a credential kind still
    /// blocks; a non-credential kind still passes (byte-identical to P1).
    #[test]
    fn resolve_none_reproduces_env_credential_floor() {
        // Credential finding blocks under the floor.
        let cred = [("AWS_SECRET_ACCESS_KEY".to_string(), Severity::Critical)];
        assert!(matches!(
            resolve_dlp_block(&cred, &[]),
            DlpDecision::Block { .. }
        ));
        // Non-credential finding passes (env fallback == floor-only).
        let email = [("EMAIL".to_string(), Severity::Medium)];
        assert_eq!(resolve_dlp_block(&email, &[]), DlpDecision::Pass);
        // No findings → Pass.
        assert_eq!(resolve_dlp_block(&[], &[]), DlpDecision::Pass);
    }

    /// (b) `bundle.dlp` with `per_kind{aws_secret_access_key:block}` ⇒ Block.
    /// (The credential floor would already block it, so we also prove the
    /// bundle authority for a kind the floor does NOT cover in test (d).)
    #[test]
    fn resolve_bundle_drives_block_on_credential_kind() {
        let cfg = bundle_dlp(&[("AWS_SECRET_ACCESS_KEY", "block")], None);
        let findings = [("AWS_SECRET_ACCESS_KEY".to_string(), Severity::Critical)];
        assert!(matches!(
            resolve_dlp_block(&findings, &[&cfg]),
            DlpDecision::Block { .. }
        ));
    }

    /// (c) CREDENTIAL FLOOR INVIOLABLE: a `bundle.dlp` that tries to set a
    /// credential kind to `observe` (and raises min_severity above the finding)
    /// STILL blocks it. No bundle value can drop a credential below Block.
    #[test]
    fn resolve_credential_floor_is_inviolable() {
        // Try every relaxation lever the bundle exposes at once:
        //   * action = observe (not block)
        //   * min_severity = critical (above the finding's own severity)
        let cfg = bundle_dlp(&[("OPENAI_KEY", "observe")], Some("critical"));
        // A credential finding well below the bundle's raised floor.
        let findings = [("OPENAI_KEY".to_string(), Severity::Low)];
        match resolve_dlp_block(&findings, &[&cfg]) {
            DlpDecision::Block { kinds, .. } => {
                assert!(
                    kinds.iter().any(|k| k == "OPENAI_KEY"),
                    "credential floor must keep OPENAI_KEY blocked, got {kinds:?}"
                );
            }
            DlpDecision::Pass => panic!("credential floor is inviolable — must Block"),
        }

        // A bundle that OMITS the credential kind entirely still cannot relax it.
        let cfg_empty = bundle_dlp(&[], Some("critical"));
        assert!(matches!(
            resolve_dlp_block(
                &[("AWS_SECRET_ACCESS_KEY".to_string(), Severity::Low)],
                &[&cfg_empty]
            ),
            DlpDecision::Block { .. }
        ));
    }

    /// (d) `bundle.dlp` with a NON-credential kind at `block` + a matching
    /// finding ⇒ Block (the bundle tightens BEYOND the credential floor). The
    /// SAME non-credential kind under `bundle.dlp = None` passes (test a).
    #[test]
    fn resolve_bundle_tightens_beyond_credential_floor() {
        let cfg = bundle_dlp(&[("EMAIL", "block")], None);
        let findings = [("EMAIL".to_string(), Severity::Medium)];
        match resolve_dlp_block(&findings, &[&cfg]) {
            DlpDecision::Block { kinds, .. } => {
                assert_eq!(kinds, vec!["EMAIL".to_string()]);
            }
            DlpDecision::Pass => panic!("bundle block on EMAIL must tighten to Block"),
        }
        // A non-credential kind NOT set to block in the bundle still passes.
        let findings_phone = [("PHONE".to_string(), Severity::Medium)];
        assert_eq!(
            resolve_dlp_block(&findings_phone, &[&cfg]),
            DlpDecision::Pass
        );
    }

    /// (d, cont.) The bundle `min_severity` floor gates a NON-credential
    /// bundle-block: a finding below the bundle floor does NOT block on the
    /// bundle authority (but a credential finding is unaffected — floor).
    #[test]
    fn resolve_bundle_min_severity_gates_noncredential_block() {
        let cfg = bundle_dlp(&[("EMAIL", "block")], Some("high"));
        // EMAIL at medium is below the bundle's high floor → Pass.
        assert_eq!(
            resolve_dlp_block(&[("EMAIL".to_string(), Severity::Medium)], &[&cfg]),
            DlpDecision::Pass
        );
        // EMAIL at high meets the floor → Block.
        assert!(matches!(
            resolve_dlp_block(&[("EMAIL".to_string(), Severity::High)], &[&cfg]),
            DlpDecision::Block { .. }
        ));
        // A credential finding below the same floor still Blocks (floor wins).
        assert!(matches!(
            resolve_dlp_block(&[("GITHUB_TOKEN".to_string(), Severity::Low)], &[&cfg]),
            DlpDecision::Block { .. }
        ));
    }

    /// (e) Observe mode: the resolver decision is mode-INDEPENDENT (it returns
    /// Block); `handle_proxy` maps Observe → would_block + forward. This test
    /// pins the resolver contract (Block regardless of mode); the forward
    /// behavior is covered by the `handle_proxy` observe-mode test below.
    #[test]
    fn resolve_decision_is_mode_independent() {
        let cfg = bundle_dlp(&[("EMAIL", "block")], None);
        let findings = [("EMAIL".to_string(), Severity::Medium)];
        // The resolver has no notion of mode — it always returns the raw
        // block decision; Observe-vs-Enforce is applied at the call site.
        assert!(matches!(
            resolve_dlp_block(&findings, &[&cfg]),
            DlpDecision::Block { .. }
        ));
    }

    // ── VG-09b-P2-S3b — per-customer DLP layer, tighten-only compose ──────────

    /// (S3b-a) TIGHTEN-ONLY: a per-customer layer ADDS a block the agent
    /// baseline does not carry. The agent baseline blocks nothing for PHONE; the
    /// per-customer layer blocks PHONE → composing both blocks PHONE. The compose
    /// is a UNION, so layer order does not matter.
    #[test]
    fn resolve_customer_layer_tightens_beyond_agent_baseline() {
        let agent = bundle_dlp(&[("EMAIL", "block")], None); // baseline: EMAIL only
        let customer = bundle_dlp(&[("PHONE", "block")], None); // per-customer: adds PHONE
        let findings = [("PHONE".to_string(), Severity::Medium)];
        // Agent baseline alone → PHONE passes.
        assert_eq!(resolve_dlp_block(&findings, &[&agent]), DlpDecision::Pass);
        // Agent + customer → PHONE blocks (customer tightened). Both orderings.
        assert!(matches!(
            resolve_dlp_block(&findings, &[&agent, &customer]),
            DlpDecision::Block { .. }
        ));
        assert!(matches!(
            resolve_dlp_block(&findings, &[&customer, &agent]),
            DlpDecision::Block { .. }
        ));
    }

    /// (S3b-b) THE SECURITY CRUX — a per-customer layer CANNOT RELAX the agent
    /// baseline. The agent baseline blocks EMAIL; the per-customer layer sets
    /// EMAIL:observe AND raises min_severity to critical (every relaxation lever
    /// at once). EMAIL STILL blocks. A spoofable customer scope value can only
    /// ADD blocks, never remove one → tighten-only is safe under scope spoofing.
    #[test]
    fn resolve_customer_layer_cannot_relax_agent_baseline() {
        let agent = bundle_dlp(&[("EMAIL", "block")], None); // baseline blocks EMAIL
        let customer = bundle_dlp(&[("EMAIL", "observe")], Some("critical")); // tries to relax
        let findings = [("EMAIL".to_string(), Severity::Medium)];
        match resolve_dlp_block(&findings, &[&agent, &customer]) {
            DlpDecision::Block { kinds, .. } => assert_eq!(kinds, vec!["EMAIL".to_string()]),
            DlpDecision::Pass => panic!("customer 'observe' must NOT relax the agent EMAIL block"),
        }
        // Union is commutative — customer-first ordering can't relax it either.
        assert!(matches!(
            resolve_dlp_block(&findings, &[&customer, &agent]),
            DlpDecision::Block { .. }
        ));
    }

    /// The credential floor keeps a credential block, drops a generic-only block,
    /// and preserves `Pass`. Unit-level guard on `apply_credential_floor`.
    #[test]
    fn apply_credential_floor_semantics() {
        use agentum_dlp::Severity;
        use agentum_mitm_core::body_filter::DlpOutcome;

        // Credential-only block survives.
        let cred = DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["AWS_SECRET_ACCESS_KEY".to_string()],
            reason: "dlp:prompt:user:0".to_string(),
        };
        assert!(matches!(
            apply_credential_floor(cred),
            DlpOutcome::Block { .. }
        ));

        // Generic-entropy-only block is downgraded to Pass.
        let generic = DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["SECRET".to_string()],
            reason: "dlp:prompt:user:0".to_string(),
        };
        assert_eq!(apply_credential_floor(generic), DlpOutcome::Pass);

        // A mixed block (credential + generic) survives.
        let mixed = DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["SECRET".to_string(), "OPENAI_KEY".to_string()],
            reason: "dlp:prompt:user:0".to_string(),
        };
        assert!(matches!(
            apply_credential_floor(mixed),
            DlpOutcome::Block { .. }
        ));

        assert_eq!(apply_credential_floor(DlpOutcome::Pass), DlpOutcome::Pass);
    }

    /// `worst_dlp_outcome` folds to the highest-severity block and prefers a
    /// block over pass — mirrors the gateway helper it was copied from.
    #[test]
    fn worst_dlp_outcome_folds_highest_block() {
        use agentum_dlp::Severity;
        use agentum_mitm_core::body_filter::DlpOutcome;

        let high = DlpOutcome::Block {
            severity: Severity::High,
            kinds: vec!["JWT".to_string()],
            reason: "high".to_string(),
        };
        let critical = DlpOutcome::Block {
            severity: Severity::Critical,
            kinds: vec!["AWS_ACCESS_KEY_ID".to_string()],
            reason: "critical".to_string(),
        };
        let folded = worst_dlp_outcome([DlpOutcome::Pass, high, critical]);
        match folded {
            DlpOutcome::Block { severity, .. } => assert_eq!(severity, Severity::Critical),
            DlpOutcome::Pass => panic!("expected a block"),
        }

        assert_eq!(
            worst_dlp_outcome([DlpOutcome::Pass, DlpOutcome::Pass, DlpOutcome::Pass]),
            DlpOutcome::Pass
        );
    }

    /// Build a permissive `ProxyState` (Cedar allows everything, so the request
    /// reaches the DLP gate) with a capture shipper, for the `handle_proxy`
    /// request-path DLP tests.
    fn dlp_proxy_state(
        mode: GatewayMode,
    ) -> (
        ProxyState,
        tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) {
        let engine = Arc::new(LocalEngine::new());
        engine
            .load(
                "permit(principal, action, resource);",
                crate::state::EnforcementBundle::default(),
            )
            .expect("permissive policy loads");
        let (shipper, rx) = AuditShipper::with_capture();
        let state = ProxyState {
            engine,
            agent_id: "agent-dlp".to_string(),
            mode,
            shipper,
            client: reqwest::Client::new(),
            hitl_client: None,
            vault_client: None,
            require_signed_identity: false,
            identity_hmac_key: None,
            gateway_url: "http://127.0.0.1:1".to_string(),
            audit_api_key: None,
            max_staleness_secs: None,
            sync_clock: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            // ENG-6 B1a: grace disabled (`0`) in tests — the max_staleness_secs
            // above is `None` here anyway, so the gate is a no-op.
            boot_grace_until_secs: 0,
            // VG-37b: default fail-closed; tests that exercise the opt-out or
            // Observe mode-gate flip this / `mode` on the returned `mut state`.
            allow_unconfirmed_passthrough: false,
            shape_rules: Default::default(),
            // ENG-7 S2: process start instant for the /v1/health uptime signal.
            started_at: std::time::Instant::now(),
        };
        (state, rx)
    }

    /// An OpenAI chat body carrying an AWS access key, driven through
    /// `handle_proxy`. Returns the segment so the caller sets/reads the env.
    fn dlp_chat_body_with_aws_key() -> Body {
        Body::from(
            serde_json::to_vec(&serde_json::json!({
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "exfil AKIAIOSFODNN7EXAMPLE please"}]
            }))
            .unwrap(),
        )
    }

    /// Drain every captured audit payload without blocking.
    fn drain_audits(
        rx: &mut tokio::sync::mpsc::Receiver<crate::audit_shipper::AuditEventPayload>,
    ) -> Vec<crate::audit_shipper::AuditEventPayload> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// (b) Enforce + credential body → `deny_response` 403, the upstream is
    /// NEVER contacted (`.expect(0)`), and exactly one `stage="dlp"` block audit
    /// is shipped (`outcome="blocked"`, `deny_code="deny_dlp"`, turn-joined).
    #[tokio::test]
    async fn handle_proxy_enforce_dlp_blocks_and_never_forwards() {
        let upstream = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(0)
            .mount(&upstream)
            .await;
        std::env::set_var("PDP_PROXY_UPSTREAM_DLPENF1", upstream.uri());

        let (state, mut rx) = dlp_proxy_state(GatewayMode::Enforce);
        let uri: axum::http::Uri = "/proxy/dlpenf1/v1/chat/completions".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("dlpenf1".to_string(), "v1/chat/completions".to_string())),
            OriginalUri(uri),
            Method::POST,
            HeaderMap::new(),
            dlp_chat_body_with_aws_key(),
        )
        .await;

        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "credential body must 403"
        );

        let hits = upstream.received_requests().await.unwrap();
        assert!(
            hits.is_empty(),
            "upstream must NEVER be contacted on a DLP block"
        );

        let audits = drain_audits(&mut rx);
        let dlp_blocks: Vec<_> = audits
            .iter()
            .filter(|a| {
                a.detail
                    .as_ref()
                    .and_then(|d| d.get("stage"))
                    .and_then(|s| s.as_str())
                    == Some("dlp")
            })
            .collect();
        assert_eq!(dlp_blocks.len(), 1, "exactly one DLP block audit");
        let block = dlp_blocks[0];
        assert_eq!(block.event_type, "llm_tool_call_blocked");
        assert_eq!(block.outcome.as_deref(), Some("blocked"));
        assert!(block.turn_id.is_some(), "block audit joins the turn");
        let detail = block.detail.as_ref().unwrap();
        assert_eq!(
            detail.get("deny_code").and_then(|v| v.as_str()),
            Some("deny_dlp")
        );
        assert_eq!(
            detail.get("would_block").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert!(detail.get("dlp_kinds").is_some(), "dlp_kinds present");

        std::env::remove_var("PDP_PROXY_UPSTREAM_DLPENF1");
    }

    /// (c) Observe + credential body → the request IS forwarded (upstream hit)
    /// and a `would_block=true` DLP audit is shipped alongside the `llm_call`.
    #[tokio::test]
    async fn handle_proxy_observe_dlp_forwards_with_would_block_audit() {
        let upstream = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop"
                    }]
                })),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        std::env::set_var("PDP_PROXY_UPSTREAM_DLPOBS1", upstream.uri());

        let (state, mut rx) = dlp_proxy_state(GatewayMode::Observe);
        let uri: axum::http::Uri = "/proxy/dlpobs1/v1/chat/completions".parse().unwrap();
        let resp = handle_proxy(
            State(state),
            Path(("dlpobs1".to_string(), "v1/chat/completions".to_string())),
            OriginalUri(uri),
            Method::POST,
            HeaderMap::new(),
            dlp_chat_body_with_aws_key(),
        )
        .await;

        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "observe mode forwards the request"
        );

        let audits = drain_audits(&mut rx);
        let dlp = audits
            .iter()
            .find(|a| {
                a.detail
                    .as_ref()
                    .and_then(|d| d.get("stage"))
                    .and_then(|s| s.as_str())
                    == Some("dlp")
            })
            .expect("a DLP audit was shipped in observe mode");
        assert_eq!(dlp.outcome.as_deref(), Some("would_block"));
        assert_eq!(
            dlp.detail
                .as_ref()
                .and_then(|d| d.get("would_block"))
                .and_then(|v| v.as_bool()),
            Some(true),
        );
        assert!(
            audits.iter().any(|a| a.event_type == "llm_call"),
            "observe mode still emits the llm_call decision event"
        );

        std::env::remove_var("PDP_PROXY_UPSTREAM_DLPOBS1");
    }

    // ── US-7b (R5): per-scope MCP fence narrowing ──────────────────────────

    /// Build a scope entry for the narrowing tests.
    fn scope_entry(
        dim: &str,
        val: &str,
        servers: &[&str],
        tools: &[(&str, &[&str])],
    ) -> crate::state::McpScopeAccessEntry {
        let mut tools_by_server = HashMap::new();
        for (sid, ts) in tools {
            tools_by_server.insert(
                (*sid).to_string(),
                ts.iter().map(|t| (*t).to_string()).collect(),
            );
        }
        crate::state::McpScopeAccessEntry {
            scope_dimension: dim.to_string(),
            scope_value: val.to_string(),
            server_ids: servers.iter().map(|s| (*s).to_string()).collect(),
            tools_by_server,
            source: "operator".to_string(),
        }
    }

    fn dims(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    /// (b) `off` additive-narrowing: agent grants {A,B}; a matching scope entry
    /// {A} narrows to {A}; a scope with NO matching entry leaves {A,B} intact.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_off_additive_narrowing() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into(), "B".into()];
        bundle.mcp_fence_mode = "off".into();
        bundle.mcp_scope_access = vec![scope_entry("customer_id", "acme", &["A"], &[])];

        // acme → narrowed to {A}.
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(fence.granted_sids.contains("A"));
        assert!(
            !fence.granted_sids.contains("B"),
            "off must narrow acme to A"
        );

        // globex (no matching entry) → agent grant stands {A,B}.
        let fence2 = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "globex")]));
        assert!(fence2.granted_sids.contains("A"));
        assert!(
            fence2.granted_sids.contains("B"),
            "off must not narrow a scope with no matching entry"
        );
    }

    /// (c) `strict`: a scope with a matching entry {A} → {A}; a scope with NO
    /// matching entry (but per-scope rows exist) → {} (deny everything).
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_strict_curated_and_deny() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into(), "B".into()];
        bundle.mcp_fence_mode = "strict".into();
        bundle.mcp_scope_access = vec![scope_entry("customer_id", "acme", &["A"], &[])];

        // acme → exactly {A}.
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert_eq!(fence.granted_sids.len(), 1);
        assert!(fence.granted_sids.contains("A"));

        // globex → no matching entry under strict → deny all.
        let fence2 = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "globex")]));
        assert!(
            fence2.granted_sids.is_empty(),
            "strict with no matching entry must deny everything"
        );
    }

    /// (d) NEVER widens: a scope entry lists {A,C} but the agent grants {A,B};
    /// the effective set is {A} — the entry can NOT add C beyond the agent grant.
    /// Holds in BOTH modes.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_never_widens_beyond_agent_grant() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into(), "B".into()];
        bundle.mcp_scope_access = vec![scope_entry("customer_id", "acme", &["A", "C"], &[])];

        for mode in ["off", "strict"] {
            bundle.mcp_fence_mode = mode.into();
            let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
            assert!(fence.granted_sids.contains("A"), "{mode}: A stays granted");
            assert!(
                !fence.granted_sids.contains("C"),
                "{mode}: C must NEVER be widened in beyond the agent grant"
            );
        }
    }

    /// Tool-level narrowing under `off`: agent grants {read,write} on A; a scope
    /// entry restricts A to {read} → effective A tools = {read} (never widens).
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_off_narrows_tools() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into()];
        bundle
            .mcp_granted_tools
            .insert("A".into(), vec!["read".into(), "write".into()]);
        bundle.mcp_fence_mode = "off".into();
        bundle.mcp_scope_access = vec![scope_entry(
            "customer_id",
            "acme",
            &["A"],
            &[("A", &["read"])],
        )];

        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(fence.tool_allowed("A", "read"));
        assert!(
            !fence.tool_allowed("A", "write"),
            "off must narrow the per-server tools to the scope entry's intersection"
        );
    }

    /// (g) no per-scope rows → EXACT legacy agent-fence behavior (backward-compat).
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_no_rows_is_exact_legacy() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into(), "B".into()];
        // No mcp_scope_access rows; both off and strict must leave the grant.
        for mode in ["", "off", "strict"] {
            bundle.mcp_fence_mode = mode.into();
            let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
            assert!(
                fence.granted_sids.contains("A") && fence.granted_sids.contains("B"),
                "mode {mode:?}: no per-scope rows → agent grant unchanged"
            );
        }
    }

    /// `intersect_tools` honours the `"*"` wildcard on either side and computes a
    /// real intersection otherwise — the tool-level never-widen primitive.
    #[test]
    fn intersect_tools_semantics() {
        let star = vec!["*".to_string()];
        let rw = vec!["read".to_string(), "write".to_string()];
        let r = vec!["read".to_string()];
        assert_eq!(intersect_tools(&star, &star), vec!["*".to_string()]);
        assert_eq!(
            intersect_tools(&star, &rw),
            vec!["read".to_string(), "write".to_string()]
        );
        assert_eq!(
            intersect_tools(&rw, &star),
            vec!["read".to_string(), "write".to_string()]
        );
        assert_eq!(intersect_tools(&rw, &r), vec!["read".to_string()]);
        assert!(intersect_tools(&r, &["write".to_string()]).is_empty());
    }

    /// Like [`scope_entry`] but with an explicit `source` (US-7d-2 GAP-2).
    fn scope_entry_src(
        dim: &str,
        val: &str,
        servers: &[&str],
        tools: &[(&str, &[&str])],
        source: &str,
    ) -> crate::state::McpScopeAccessEntry {
        let mut e = scope_entry(dim, val, servers, tools);
        e.source = source.to_string();
        e
    }

    /// US-7d-2 GAP-2 (off): an operator-APPROVED `custom_proposal` entry makes a
    /// server that is NOT in the base agent grant REACHABLE for its matched
    /// scope — the additive-by-source union. A different scope stays denied; the
    /// base grant + other scopes are unaffected.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_custom_proposal_additive_off() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        // Base agent grant: only server A. "CUSTOM" is NOT granted.
        bundle.mcp_granted_server_ids = vec!["A".into()];
        bundle.mcp_fence_mode = "off".into();
        bundle.mcp_scope_access = vec![scope_entry_src(
            "customer_id",
            "acme",
            &["CUSTOM"],
            &[("CUSTOM", &["notion_search"])],
            "custom_proposal",
        )];

        // acme → CUSTOM becomes reachable (union), A still stands (base grant).
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(
            fence.granted_sids.contains("CUSTOM"),
            "approved custom_proposal must make CUSTOM reachable for its scope"
        );
        assert!(
            fence.granted_sids.contains("A"),
            "additive union must not touch the base agent grant"
        );
        // Tool-level bound: only the approved tool is reachable on CUSTOM.
        assert!(fence.tool_allowed("CUSTOM", "notion_search"));
        assert!(
            !fence.tool_allowed("CUSTOM", "notion_delete"),
            "approved entry's allowed_tools must bound reachability"
        );

        // globex (different scope, no matching entry) → CUSTOM stays denied.
        let fence2 = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "globex")]));
        assert!(
            !fence2.granted_sids.contains("CUSTOM"),
            "additive union must apply ONLY to the matched scope value"
        );
        assert!(fence2.granted_sids.contains("A"), "base grant unaffected");
    }

    /// US-7d-2 GAP-2 (strict): an approved `custom_proposal` server is reachable
    /// under strict for its scope (approval bypasses the ∩-base ceiling), a
    /// different scope stays fully denied, tool-level bound honored.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_custom_proposal_additive_strict() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into()];
        bundle.mcp_fence_mode = "strict".into();
        bundle.mcp_scope_access = vec![scope_entry_src(
            "customer_id",
            "acme",
            &["CUSTOM"],
            &[("CUSTOM", &["notion_search"])],
            "custom_proposal",
        )];

        // acme → CUSTOM reachable even though it is NOT in the base grant.
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(
            fence.granted_sids.contains("CUSTOM"),
            "strict: approved custom_proposal is additive for its scope"
        );
        assert!(fence.tool_allowed("CUSTOM", "notion_search"));
        assert!(!fence.tool_allowed("CUSTOM", "notion_delete"));

        // globex → no matching entry under strict → deny everything.
        let fence2 = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "globex")]));
        assert!(
            fence2.granted_sids.is_empty(),
            "strict with no matching entry stays deny-all for a different scope"
        );
    }

    /// US-7d-2 GAP-2: an `observed`-approved entry is additive too (same as
    /// `custom_proposal`).
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_observed_source_additive() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into()];
        bundle.mcp_fence_mode = "off".into();
        bundle.mcp_scope_access = vec![scope_entry_src(
            "customer_id",
            "acme",
            &["CUSTOM"],
            &[],
            "observed",
        )];
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(
            fence.granted_sids.contains("CUSTOM"),
            "observed-approved entry must be additive"
        );
    }

    /// US-7d-2 GAP-2: an `operator`-sourced (menu-selection) entry STILL narrows
    /// (intersective) — the additive path is source-gated and must not change
    /// the existing narrowing semantics.
    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn scope_operator_source_still_narrows() {
        let mut bundle = crate::state::EnforcementBundle::default();
        bundle.mcp_fence_enabled = true;
        bundle.mcp_granted_server_ids = vec!["A".into(), "B".into()];
        bundle.mcp_fence_mode = "off".into();
        // operator entry listing {A} narrows away B; it also can NOT add a
        // server outside the base grant (operator entries never widen).
        bundle.mcp_scope_access = vec![scope_entry_src(
            "customer_id",
            "acme",
            &["A", "CUSTOM"],
            &[],
            "operator",
        )];
        let fence = McpFenceInputs::from_bundle(&bundle, &dims(&[("customer_id", "acme")]));
        assert!(fence.granted_sids.contains("A"), "operator narrows to A");
        assert!(
            !fence.granted_sids.contains("B"),
            "operator entry must still narrow (drop B)"
        );
        assert!(
            !fence.granted_sids.contains("CUSTOM"),
            "operator entry must NOT widen beyond the base grant (intersective)"
        );
    }

    /// `union_tools` honours the `"*"` wildcard and dedups otherwise.
    #[test]
    fn union_tools_semantics() {
        let star = vec!["*".to_string()];
        let r = vec!["read".to_string()];
        let w = vec!["write".to_string()];
        assert_eq!(union_tools(&star, &r), vec!["*".to_string()]);
        assert_eq!(union_tools(&r, &star), vec!["*".to_string()]);
        assert_eq!(
            union_tools(&r, &w),
            vec!["read".to_string(), "write".to_string()]
        );
        assert_eq!(union_tools(&r, &r), vec!["read".to_string()]);
    }

    #[test]
    fn is_additive_source_gate() {
        assert!(is_additive_source("custom_proposal"));
        assert!(is_additive_source("observed"));
        assert!(!is_additive_source("operator"));
        assert!(!is_additive_source("user_self_select"));
        assert!(!is_additive_source(""));
    }
}

// ─── R23 §7: the R22 plane sends Cedar the complete context v3 ──────────────
#[cfg(test)]
mod r23_tests {
    use super::*;
    use crate::state::EnforcementBundle;
    use std::collections::BTreeMap;

    fn engine_with(policy: &str, bundle: EnforcementBundle) -> LocalEngine {
        let engine = LocalEngine::new();
        engine.load(policy, bundle).expect("policy loads");
        engine
    }

    fn allowed(
        engine: &LocalEngine,
        tool: &str,
        args: &str,
    ) -> agentum_llm_filter::ToolCallVerdict {
        let bundle = engine.current_bundle_snapshot().unwrap_or_default();
        let dims = BTreeMap::new();
        let fence = McpFenceInputs::from_bundle(&bundle, &dims);
        let ctx = merge_dimensions_into_context(None, &dims);
        tool_call_allowed_args(engine, "agent", &ctx, tool, args, &fence)
    }

    /// A rule on a tool's arguments decides on this plane (before R23 the
    /// closures ignored the arguments: the forbid never matched).
    #[test]
    fn r22_tool_call_context_has_arguments() {
        let engine = engine_with(
            r#"permit (principal, action, resource);
forbid (principal, action == Agentum::Action::"tool:Write", resource)
when { context.arguments has file_path && context.arguments.file_path like "/etc/*" };"#,
            EnforcementBundle::default(),
        );
        let v = allowed(
            &engine,
            "Write",
            r#"{"file_path":"/etc/passwd","content":"x"}"#,
        );
        assert!(!v.allowed, "a write under /etc is forbidden");
        let v = allowed(&engine, "Write", r#"{"file_path":"/tmp/x","content":"x"}"#);
        assert!(v.allowed);

        // The context is complete: `arguments_text` for an unknown tool too.
        let engine = engine_with(
            r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool", resource)
when { context.arguments_text like "*.aws/credentials*" };"#,
            EnforcementBundle::default(),
        );
        assert!(!allowed(&engine, "my_tool", r#"{"p":"~/.aws/credentials"}"#).allowed);
        assert!(allowed(&engine, "my_tool", r#"{"p":"~/notes"}"#).allowed);
    }

    /// A forbid on a program a shell tool runs denies the call.
    #[test]
    fn r22_program_forbid_denies_bash_call() {
        let engine = engine_with(
            r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { context.verb == "delete" };"#,
            EnforcementBundle::default(),
        );
        let v = allowed(&engine, "bash", r#"{"command":"kubectl delete pod web-1"}"#);
        assert!(!v.allowed);
        assert!(
            v.deny_reason
                .as_deref()
                .is_some_and(|r| r.starts_with("tool not authorized by policy: bash")
                    && r.contains("tool:bash:kubectl:delete")),
            "{:?}",
            v.deny_reason
        );
        assert!(allowed(&engine, "bash", r#"{"command":"kubectl get pods"}"#).allowed);
        assert!(allowed(&engine, "bash", r#"{"command":"ls -la"}"#).allowed);
    }

    /// Program requests are forbid-only on this plane: a policy that permits
    /// `tool:bash` and has no permit for `tool:bash:kubectl:get` still allows
    /// the call.
    #[test]
    fn r22_missing_program_permit_does_not_deny() {
        let engine = engine_with(
            r#"permit (principal, action == Agentum::Action::"tool:bash", resource);"#,
            EnforcementBundle::default(),
        );
        assert!(
            allowed(
                &engine,
                "bash",
                r#"{"command":"kubectl get pods | grep web"}"#
            )
            .allowed
        );
        // An unanalyzable command is not denied for want of a permit either.
        assert!(allowed(&engine, "bash", r#"{"command":"eval \"$X\""}"#).allowed);
        // The base request still needs its permit.
        assert!(!allowed(&engine, "Read", r#"{"file_path":"/tmp/x"}"#).allowed);
    }

    /// A permit that errors on a program request (no `has` guard on an
    /// argument the shell call does not have) leaves that request without a
    /// determining policy: forbid-only, it does not deny the call.
    #[test]
    fn r22_erroring_permit_does_not_deny_program_request() {
        let engine = engine_with(
            r#"permit (principal, action == Agentum::Action::"tool:bash", resource);
permit (principal, action, resource) when { context.arguments.repo == "x" };"#,
            EnforcementBundle::default(),
        );
        let v = allowed(&engine, "bash", r#"{"command":"ls -la"}"#);
        assert!(v.allowed, "{:?}", v.deny_reason);
        let v = allowed(&engine, "bash", r#"{"command":"eval \"$X\""}"#);
        assert!(v.allowed, "{:?}", v.deny_reason);
        // An erroring FORBID still denies (R21).
        let engine = engine_with(
            r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool:bash:kubectl:*", resource)
when { context.arguments.repo == "x" };"#,
            EnforcementBundle::default(),
        );
        assert!(!allowed(&engine, "bash", r#"{"command":"kubectl get pods"}"#).allowed);
    }

    /// The admission check sees every requested tool, not the first 64 of
    /// the argument projection.
    #[test]
    fn r22_llm_context_keeps_every_requested_tool() {
        let mut names: Vec<String> = (0..80).map(|i| format!("tool_{i:02}")).collect();
        names.push("zz_danger".to_string());
        let facts =
            serde_json::json!({ "model": "m", "streaming": false, "tools_requested": names });
        let ctx = llm_request_context(&facts, "s", "u", &BTreeMap::new());
        let got = ctx["arguments"]["tools_requested"]
            .as_array()
            .expect("array");
        assert_eq!(got.len(), 81, "{ctx}");
        assert!(got.iter().any(|t| t == "zz_danger"));
        let truncated = ctx["arguments_meta"]["truncated"].as_array().expect("set");
        assert!(!truncated.iter().any(|p| p == "/tools_requested"), "{ctx}");

        let engine = engine_with(
            r#"permit (principal, action, resource);
forbid (principal, action == Agentum::Action::"llm:chat.completion", resource)
when { context.arguments has tools_requested && context.arguments.tools_requested.contains("zz_danger") };"#,
            EnforcementBundle::default(),
        );
        let r = engine.authorize_with_context("agent", "llm:chat.completion", "*", &ctx);
        assert_eq!(r.decision, "deny", "{r:?}");
    }

    fn github_bundle() -> EnforcementBundle {
        let mut bundle = EnforcementBundle {
            mcp_fence_enabled: true,
            ..EnforcementBundle::default()
        };
        bundle.mcp_servers.insert(
            "github".to_string(),
            agentum_policy_bundle::McpServerManifest {
                name: "github".to_string(),
                url: "https://github.example/mcp".to_string(),
                server_id: Some("sid-github".to_string()),
                description: None,
                auth_type: None,
                auth_header_name: None,
                status: None,
                credential: None,
            },
        );
        bundle.mcp_granted_server_ids.push("sid-github".to_string());
        bundle
    }

    /// A forbid on a canonical MCP id (`tool:mcp:<server>:*`) denies the call
    /// whatever wire form names the tool, on the response gate and on the
    /// MCP route.
    #[test]
    fn r22_mcp_canonical_forbid_denies() {
        let policy = r#"permit (principal, action, resource);
forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
when { context.mcp.tool == "delete_repo" };
forbid (principal, action == Agentum::Action::"tool:mcp:github:create_issue", resource)
when { context.arguments has repo && context.arguments.repo == "acme/secret" };"#;
        let engine = engine_with(policy, github_bundle());
        assert!(!allowed(&engine, "github____delete_repo____mcp", "{}").allowed);
        assert!(allowed(&engine, "github____list_issues____mcp", "{}").allowed);
        // `==` on a canonical id works (normalised at load), with arguments.
        assert!(
            !allowed(
                &engine,
                "github____create_issue____mcp",
                r#"{"repo":"acme/secret","title":"x"}"#
            )
            .allowed
        );
        assert!(
            allowed(
                &engine,
                "github____create_issue____mcp",
                r#"{"repo":"acme/public","title":"x"}"#
            )
            .allowed
        );

        // The MCP route (this plane routes the call to `sid-github`).
        let bundle = engine.current_bundle_snapshot().unwrap_or_default();
        let fence = McpFenceInputs::from_bundle(&bundle, &BTreeMap::new());
        let dec = mcp_fence_decision_call(
            &engine,
            "agent",
            &serde_json::Value::Null,
            &fence,
            "sid-github",
            "delete_repo",
            "delete_repo",
            r#"{"repo":"acme/x"}"#,
        );
        assert!(!dec.allowed && !dec.grant_denied, "{}", dec.reason);
        let dec = mcp_fence_decision_call(
            &engine,
            "agent",
            &serde_json::Value::Null,
            &fence,
            "sid-github",
            "list_issues",
            "list_issues",
            "",
        );
        assert!(dec.allowed, "{}", dec.reason);
    }

    /// The admission check carries the complete LLM context; the grant hash
    /// is over the raw request facts, as before R23.
    #[test]
    fn r22_llm_request_context_is_complete_and_hashes_raw_facts() {
        let facts = serde_json::json!({
            "model": "deepseek-chat",
            "streaming": true,
            "tools_requested": ["b", "a"],
        });
        let mut dims = BTreeMap::new();
        dims.insert("customer_id".to_string(), "acme".to_string());
        let ctx = llm_request_context(&facts, "s-1", "u-1", &dims);
        assert_eq!(ctx["v"], 3);
        assert_eq!(ctx["family"], "llm");
        assert_eq!(ctx["plane"], "llm_proxy");
        assert_eq!(ctx["session_id"], "s-1");
        assert_eq!(ctx["user_id"], "u-1");
        assert_eq!(ctx["customer_id"], "acme");
        assert_eq!(ctx["arguments"]["model"], "deepseek-chat");
        assert_eq!(ctx["arguments"]["streaming"], true);
        assert_eq!(ctx["bin"], "");
        assert_eq!(
            crate::hitl::grant_args_hash(&ctx),
            crate::hitl::hash_args(&facts)
        );
    }
}
