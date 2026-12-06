use moka::future::Cache;
use moka::sync::Cache as SyncCache;
use std::sync::Arc;
use std::time::Duration;

/// Entry stored in [`AppState::policy_cache`].  Preserves
/// the original Cedar `rule_id` so cache-served responses are
/// byte-identical to fresh ones (which is what keeps the simulate ETag
/// stable across identical requests).
#[derive(Clone, Debug)]
pub struct CachedDecision {
    pub allowed: bool,
    pub rule_id: Option<String>,
    /// Hex form of the policy bundle's SHA-256 at decision time
    /// (`agentum_authz::policy_hash_hex`). `None` for entries written by
    /// paths that did not observe a `policy_hash` (e.g. legacy callers).
    /// Preserved across cache hits so the simulate response is
    /// byte-identical to a fresh evaluation, keeping the ETag stable.
    pub policy_hash: Option<String>,
    /// Wire-vocabulary `DecisionSource::as_str()` value. Per ADR-0014 the
    /// in-process central evaluator now emits the single canonical plane id
    /// `"inproc"` (the legacy `central_*` / `local_pdp_*` strings were retired
    /// in PASS2-CLEAN-01; cache-hit semantics moved to the `cache_hit` flag).
    pub decision_source: Option<String>,
}

use metrics_exporter_prometheus::PrometheusHandle;

use crate::middleware::auth::DbApiKeyCache;
use crate::rate_limit::{AgentRateLimiter, SignupRateLimiter};
use crate::tenant_webhooks::TenantWebhookDispatcher;
use crate::webhooks::ProposalWebhookDispatcher;

use crate::anomaly_resolver::DbAnomalyTenantResolver;
use crate::compliance_provider::DbCompliancePolicyProvider;
use crate::custom_classifications_provider::DbCustomClassifications;
use crate::retention_resolver::DbRetentionPolicyResolver;
use agentum_audit::{
    AnchorKeyring, AnomalyEngine, AuditEmitter, AuditPipeline, AuditStore, ClickHouseAuditStore,
    DbIntegritySigner, DbIntegrityStore, DbTenantKeyProvider, ErasureEngine, FlightRecorder,
    IntegritySigner, IntegrityStore, NoGeoResolver, RetentionConfig, RetentionEngine,
    SigningKekCipher, TrustedAnchor,
};
use agentum_authn::{
    DelegationIssuer, JwtVerifier, OidcVerifier, RevocationBlocklist, SessionManager,
};
use agentum_authz::{
    CapabilityTokenIssuer, DataClassifier, HumanApprovalGate, PgPolicyStore, PolicyEngine,
};
use agentum_cache::{JwtRevocationCache, RedisCache, RouteCache};
use agentum_capabilities::{toggle::AuditEmit, EffectiveSetCache};
use agentum_core::{
    config::{AgentumConfig, ApiKeyConfig},
    AgentumError,
};
use agentum_identity::{
    build_kms_provider_from_spec, AgentRegistry, CredentialEncryptor, JwksCache, KmsProviderSpec,
    PgAgentSchemaStore, PgScopeIndexStore, ScopeAuditQuery, ShadowDetector, UserTokenVerifier,
};
use agentum_lifecycle::{
    siem::{delivery::SIEMMetrics, SIEMDispatcher},
    AccessReviewer, AlertNotifier, AlertSink, CredentialRotator, KillSwitch, RuleEngine,
    RuleRegistry, SuppressionEvaluator,
};
use agentum_mcp::{McpServerStore, McpSessionStore};
use agentum_revisions::encryption::PiiCipher;
use agentum_revisions::webauthn::{WebauthnEngine, WebauthnRpConfig};
use agentum_scylla::ScyllaPool;
use agentum_vault::{LeaseTracker, StaticFallbackProvider, VaultService};
use dashmap::DashMap;
use std::path::PathBuf;

/// All shared application state. Passed to every Axum handler via `State<Arc<AppState>>`.
pub struct AppState {
    pub registry: Arc<AgentRegistry>,
    /// Postgres-backed `agent_schemas` DAO.
    /// Owns the parsed declarative identity-schema rows uploaded per
    /// `(tenant, agent)`. Every identity-schema follow-up (parser, SDK
    /// upload, validate, etc.) reads/writes via this DAO; nothing
    /// else in the repo touches the `agent_schemas` table directly. See
    /// `crates/agentum-identity/src/tenant_schema/store.rs`.
    pub tenant_schema_store: Arc<PgAgentSchemaStore>,
    /// Transactional install DAO for `agent_schemas`. Distinct
    /// from `tenant_schema_store` because the install handler composes
    /// (a) `FOR UPDATE` version allocation, (b) `INSERT ... ON CONFLICT
    /// DO NOTHING`, (c) `mark_applied`, (d) `retire_previous`, and (e)
    /// a ClickHouse `ALTER TABLE` round-trip within a single Postgres
    /// transaction. The threading of `&mut Transaction<'_, sqlx::Any>`
    /// through method signatures requires a DAO that owns the
    /// transactional protocol; the simpler single-statement store
    /// continues to serve every other caller.
    pub tenant_schema_dao: Arc<crate::dao::tenant_schema::PgAgentSchemaDao>,
    /// Postgres-backed `scope_index` DAO. Owns the searchable
    /// directory of known scope-dimension values per tenant (the
    /// read-side companion to `tenant_schemas`). Refreshed by the
    /// `scope_index_populator` background task; read by embed UI scope
    /// dropdowns via `GET /v1/scopes`. Nothing else in the repo
    /// touches the `scope_index` table directly. See
    /// `crates/agentum-identity/src/scope_index/store.rs`.
    pub scope_index_store: Arc<PgScopeIndexStore>,
    pub blocklist: Arc<RevocationBlocklist>,
    pub sessions: Arc<SessionManager>,
    pub verifier: Arc<JwtVerifier>,
    /// JWKS-fetching OIDC verifier for the second auth path
    /// on `POST /api/v1/auth/revision-push-token` (CI flow) and for the
    /// console operator `X-Agentum-Oidc-Token` check (OPEN-18). Configured
    /// by [`agentum_authn::OidcVerifierConfig::from_env`]
    /// (`AGENTUM_OIDC_ALLOWED_ISSUERS` et al.). When the allowlist
    /// is empty, the verifier still constructs but every `verify()` call
    /// fast-fails with `issuer_not_allowed`.
    pub oidc_verifier: Arc<OidcVerifier>,
    pub policy: Arc<PolicyEngine>,
    pub capability_issuer: Arc<CapabilityTokenIssuer>,
    pub classifier: Arc<DataClassifier>,
    /// Y07 — canonical DLP detector (loads the 14 patterns from
    /// `pii-patterns/default.yaml`) used by the server-side redaction-
    /// health sampler in `routes/audit_ingest.rs`. Constructed once at
    /// startup; cloned (`Arc`) into spawned per-event sampler tasks.
    pub dlp_detector: Arc<agentum_dlp::Detector>,
    /// OPEN-06 — env-driven DLP policy (`AGENTUM__DLP_MODE` / `_MIN_SEVERITY`
    /// / `_BLOCK_KINDS`). Consulted by the audit-ingest `sanitize_detail_json`
    /// path to decide per-kind redact-vs-warn. Constructed once at startup.
    pub dlp_policy: agentum_dlp::DlpPolicy,
    pub hitl: Arc<HumanApprovalGate>,
    pub recorder: Arc<FlightRecorder>,
    /// Single audit-emit facade. Wraps `recorder` with
    /// pre-emit validation. New emit sites should use this; existing
    /// `recorder.emit(...)` sites are being migrated incrementally.
    /// Same allocation backing as `recorder`.
    pub audit_emitter: Arc<AuditEmitter>,
    pub audit_store: Arc<dyn AuditStore>,
    /// Concrete `Arc<ClickHouseAuditStore>` so the schema-install
    /// handler can call inherent methods (`apply_tenant_schema`) that
    /// aren't on the `AuditStore` trait. Same allocation as
    /// [`audit_store`]; this is a typed view (mirrors the
    /// [`scope_audit_query`] pattern).
    pub audit_ch_store: Arc<ClickHouseAuditStore>,
    /// `ScopeAuditQuery` view onto the same `ClickHouseAuditStore`
    /// allocation as [`audit_store`]. Wired into the
    /// `scope_index_populator` background task. Both `Arc`s share one
    /// allocation; the field exists so the populator does not need to
    /// downcast `Arc<dyn AuditStore>` at the use site.
    pub scope_audit_query: Arc<dyn ScopeAuditQuery>,
    /// Durable backend for endpoint audit events shipped via
    /// `/api/v1/logs`. Production wires this to the same `ClickHouseAuditStore`
    /// instance backing `audit_store`; tests can swap a mock to assert
    /// route-layer behaviour without touching live ClickHouse.
    pub endpoint_durable: Arc<dyn agentum_audit::EndpointDurableStore>,
    /// R12b (issue #4) — the unified events query over `audit_events` +
    /// `endpoint_audit_events` (same ClickHouse store instance).
    pub unified_events: Arc<dyn agentum_audit::unified::UnifiedEventStore>,
    /// Hash-chained integrity log. Written by the flush
    /// loop after each batch succeeds against `audit_store`; read by the
    /// `GET /api/v1/audit/verify` route to walk the per-tenant chain.
    pub audit_integrity: Arc<dyn IntegrityStore>,
    /// Ed25519 signer behind `audit_integrity`. Exposed so non-batch surfaces
    /// (e.g. the compliance evidence-pack `manifest.sig`) can sign arbitrary
    /// bytes with the same per-tenant key the integrity chain uses, instead of
    /// emitting a placeholder hash.
    pub integrity_signer: Arc<dyn IntegritySigner>,
    /// M1-A1: config-pinned trust anchor for the audit-integrity verifying
    /// keys. Built at boot from Vault-else-env — NEVER the DB (a DBA with
    /// Postgres R/W must not be able to add a trusted anchor). INERT in this
    /// slice: unread by live paths until M1-A2 wires cert emission at
    /// mint/rotate + the config-gated fail-closed verify. `is_configured()` is
    /// false on an unanchored deploy (transition-degrade; owner decision D2).
    pub audit_anchor_keyring: Arc<AnchorKeyring>,
    pub kill_switch: Arc<KillSwitch>,
    pub rotator: Arc<CredentialRotator>,
    pub reviewer: Arc<AccessReviewer>,
    pub shadow_detector: Arc<ShadowDetector>,
    pub notifier: Arc<AlertNotifier>,
    pub delegation_issuer: Arc<DelegationIssuer>,
    pub mcp_sessions: Arc<McpSessionStore>,
    pub mcp_server_store: Arc<McpServerStore>,
    pub vault: Arc<VaultService>,
    pub pool: sqlx::AnyPool,
    /// Postgres-typed pool used by the addon resolver
    /// (`agentum_core::addons::resolver::effective_*`). The resolver issues
    /// PG-specific SQL (`unnest($1::text[])`) and binds typed `Uuid` /
    /// `Vec<String>` parameters that `sqlx::AnyPool` cannot encode. Borrowed
    /// from the same database URL as `pool`; capacity is intentionally small
    /// because addon resolution is a low-volume operator path (~1 query per
    /// PATCH × the resolver's two-call contract).
    pub addon_pg_pool: sqlx::PgPool,
    /// Process-local cache of effective add-on enable state (R38). Read by
    /// enforcement consumers (the alert rule engine, the SIEM dispatcher, the
    /// enforcement-bundle builder) so toggling an add-on actually gates
    /// behaviour at runtime — not just console tab visibility. Warmed by the
    /// `run_addon_state_reload_bridge` PgListener loop and on first read.
    /// `is_enabled` is fail-OPEN on a cold entry (`None` → treat as enabled).
    pub addon_state_cache: Arc<agentum_core::addons::AddonStateCache>,
    /// Postgres-typed pool for workspace/project/group cascade
    /// reads. `sqlx::AnyPool` cannot decode Postgres `BOOL` columns at
    /// runtime (`AnyDriverError("Any driver does not support the Postgres
    /// type PgTypeInfo(Bool)")`), so every hot-path helper that reads
    /// `workspaces.cascade_tenant_admins` (`migrations/107_workspaces.sql:12`)
    /// routes through this pool instead of `pool`. Borrowed from the same
    /// database URL as `pool`; capacity is higher than `addon_pg_pool`
    /// because cascade lookups fire on every workspace/project HTTP
    /// request (vs. the addon PATCH path which is operator-paced).
    pub workspaces_pg_pool: sqlx::PgPool,
    /// Postgres-typed pool for audit-management read paths that
    /// decode `BOOLEAN` columns (currently `audit_capture_triggers.active`,
    /// `migrations/071_audit_capture_triggers.sql:34`). `sqlx::AnyPool`
    /// cannot decode Postgres `BOOL` at runtime; before this pool existed,
    /// `routes/audit.rs::list_capture_triggers` read the `active` column via
    /// `state.pool` (`AnyPool`) and the `try_get::<bool>` error was silently
    /// swallowed by `.unwrap_or(false)`, returning `"active": false` for
    /// every row regardless of the actual DB value (silent data corruption).
    ///
    /// `max_connections=2` because audit-management routes are admin-only
    /// and low-frequency. Borrowed from the same database URL as `pool`.
    ///
    /// TODO: retire this sidecar when the workspace-wide PgPool
    /// migration lands and `state.pool` becomes a typed Postgres pool.
    pub audit_pg_pool: sqlx::PgPool,
    pub prometheus: PrometheusHandle,
    pub rate_limiter: Arc<AgentRateLimiter>,
    /// Per-operator rate limiter for audit log query endpoints
    /// (`GET /audit`, `GET /audit/:id`, `GET /audit/timeline`, etc.).
    /// Prevents insider exfiltration via looped reads. Keyed by
    /// `"tenant_id:operator_email"`. Default quota: 120 queries/minute.
    pub audit_query_limiter: Arc<AgentRateLimiter>,
    /// Per-operator rate limiter for the privileged `/vault/resolve` oracle.
    /// `/vault/resolve` returns a plaintext secret, so a leaked operator key
    /// must not be able to bulk-drain every active lease for its tenant.
    /// Keyed by `"tenant_id:operator_email"`. Default quota: 60 resolves/minute.
    pub vault_resolve_limiter: Arc<AgentRateLimiter>,
    /// Broadcast channel for HITL real-time notifications (SSE clients subscribe to this).
    pub hitl_tx: tokio::sync::broadcast::Sender<()>,
    /// Broadcast channel for alerts real-time notifications (SSE clients subscribe to this).
    pub alerts_tx: tokio::sync::broadcast::Sender<()>,
    /// Broadcast channel for audit-event arrivals (SSE clients subscribe via
    /// `GET /api/v1/audit/events` to know when to invalidate their cache).
    /// Notification-only (no payload), same shape as the
    /// hitl/alerts channels — keeps PII out of the SSE stream and lets the
    /// frontend do a tenant-scoped query for the actual events.
    pub audit_tx: tokio::sync::broadcast::Sender<()>,
    /// Typed broadcast channel for tenant-schema install events.
    /// Fires once per successful `POST /tenants/:tid/schema` strictly AFTER
    /// the Postgres commit succeeds, so SDK subscribers that race a refetch
    /// never observe a phantom version. Tenant filtering happens in the
    /// `schema_stream` handler (path `:tid` must match the event's
    /// `tenant_id`); the channel itself is shared process-wide. Capacity 64
    /// mirrors the policy SSE plane.
    pub schema_tx: tokio::sync::broadcast::Sender<crate::routes::schema::SchemaInstalledEvent>,
    /// Decoded HMAC-SHA256 key for verifying X-Agentum-Operator header.
    pub operator_secret: Vec<u8>,
    /// Decoded HMAC-SHA256 key for verifying the **service-principal** header
    /// (PDPC-B2), populated from `AGENTUM_SERVICE_SECRET_HEX`. Cryptographically
    /// distinct from [`Self::operator_secret`] so a service credential cannot be
    /// replayed as an operator credential (and vice-versa). Empty when the env
    /// var is unset/invalid — `verify_service_header` then rejects every service
    /// credential, leaving only the PDPC-B2 dual-accept legacy operator path.
    pub service_secret: Vec<u8>,
    /// Pre-configured management API keys mapped to operator identities.
    pub api_keys: Vec<ApiKeyConfig>,
    /// Deployment-wide default for whether scoped admin keys can be minted.
    /// Per-tenant rows in `tenant_settings.allow_scoped_admin` override this
    /// when present.  See [`AgentumConfig::scoped_admin_keys_enabled`] and
    /// migration 040 for the resolution order.
    pub scoped_admin_keys_enabled: bool,
    /// When `false` (default), the `X-Agentum-Operator` HMAC verifier rejects
    /// any non-SuperAdmin identity that claims the system tenant (GR-14 fence).
    /// Single-tenant/dev deployments operate under the system tenant by design
    /// and set this `true` (`AGENTUM__ALLOW_SYSTEM_TENANT_OPERATORS=1`);
    /// multi-tenant SaaS must leave this `false`.
    /// See [`AgentumConfig::allow_system_tenant_operators`].
    pub allow_system_tenant_operators: bool,
    /// OPEN-18 — strict mode for console operator OIDC verification. When
    /// `true` (`AGENTUM_REQUIRE_OIDC_FOR_OPERATOR=1`), an `X-Agentum-Operator`
    /// HMAC header with no accompanying `X-Agentum-Oidc-Token` is rejected,
    /// so a compromised BFF cannot mint operator identities purely from the
    /// shared HMAC secret. Default `false` (migration window): the HMAC path
    /// keeps working until the BFF forwards the Zitadel token (N05).
    pub require_oidc_for_operator: bool,
    /// PDPC-B6 — when `true` (`AGENTUM_SERVICE_AUTH_STRICT=1`), the
    /// `service_auth_middleware` CLOSES the PDPC-B2 dual-accept window on the
    /// bundle/manifest pull plane: only a valid service credential (an
    /// `X-Agentum-Operator` HMAC signed with `AGENTUM_SERVICE_SECRET_HEX` and
    /// carrying the reserved `service` role) authenticates; a legacy
    /// operator/`X-API-Key` credential is rejected with 401. Default `false`
    /// (window OPEN — the PDPC-B2 dual-accept behavior is unchanged) so a
    /// not-yet-migrated fleet keeps pulling. Operator-/`live_stream` routes are
    /// untouched by this flag.
    pub service_auth_strict: bool,
    /// Deployment-wide enforcement mode for tier quota / feature gates.
    /// `Advisory` logs + audits + adds warning header but allows the op;
    /// `Strict` returns 429/403 on breach. See `tier_limits` module.
    pub quota_enforcement_mode: agentum_core::QuotaEnforcementMode,
    /// Deployment-wide license mode. `Licensed` (default) enforces all tier
    /// caps; `PilotUnlimited` bypasses quota gates and leaves the audit TTL
    /// uncapped. See `tier_limits::LicenseMode` and N04.
    pub license_mode: agentum_core::tier_limits::LicenseMode,
    /// Gate for the public `POST /signup` endpoint.
    /// `false` (default) makes the endpoint return 404; `true` enables it.
    pub self_service_signup: bool,
    /// Dashboard URL returned verbatim in the signup response
    /// so new tenants know where to log in.  `None` → field omitted.
    pub dashboard_url: Option<String>,
    /// Per-IP rate limiter (5/hour) for `POST /signup`.
    pub signup_rate_limiter: Arc<SignupRateLimiter>,
    /// Global gateway enforcement mode — `"observe"` or `"enforce"`.
    /// Validated at startup by `AgentumConfig::validate()`.
    ///
    /// Consumed by `register_agent` to gate the default-observe starter
    /// policy: in `enforce` mode, writing a blanket
    /// `permit(principal == agent, action, resource);` would silently shadow
    /// any tighter per-agent policy the tenant installs later (a HITL-threshold
    /// policy, for example, would never fire because the blanket permit
    /// returns Allow first). So in enforce mode, auto-apply is suppressed and
    /// a warning is logged; operators opt in explicitly via `PUT /policies/:id`.
    pub gateway_mode: String,
    /// Two-level response cache for list endpoints (agents, audit, alerts).
    ///
    /// L1: moka (in-process, ~200ns, 5s TTL, 500 entries)
    /// L2: Redis (cross-process, ~500µs, 10s TTL) — present only when redis_url is set
    ///
    /// Any agent write calls `route_cache.invalidate_all()` to purge stale entries.
    pub route_cache: Arc<RouteCache>,
    /// Redis-backed JWT revocation L2 cache — `None` when redis_url is not configured.
    /// When present, revocation checks hit Redis before falling back to the DB blocklist.
    pub jwt_revocation_cache: Option<Arc<JwtRevocationCache>>,
    /// Raw Redis handle shared by background workers (SimHash dedup, etc.).
    /// `None` when redis_url is not configured; workers fall back to in-memory only.
    pub redis: Option<RedisCache>,
    /// ScyllaDB pool for high-throughput agent data (sessions, credential_leases hot path).
    /// `None` when `scylla_nodes` is empty in config — Scylla is write-only (no
    /// reader outside `crates/agentum-scylla`; Postgres remains authoritative),
    /// so a single-tenant / on-prem deployment may disable it entirely. When
    /// `scylla_nodes` IS configured, a connect/schema failure still fails boot.
    pub scylla: Option<Arc<ScyllaPool>>,
    /// In-process LRU cache mapping `plaintext X-API-Key -> OperatorIdentity`
    /// for DB-backed API keys. Argon2 verification is ~25 ms uncached, so
    /// without this cache every SDK request would spend tens of ms in KDF.
    /// Entries expire after 60s; any create/revoke on `/admin/api-keys`
    /// invalidates the whole cache to ensure revocations take effect within
    /// one request.
    pub db_api_key_cache: Arc<DbApiKeyCache>,
    /// JWKS cache shared across all tenants. 24h TTL, stale-on-error fallback.
    /// See `SDK_E2E_DESIGN_DECISIONS.md` §D4a.
    pub jwks_cache: Arc<JwksCache>,
    /// End-user JWT verifier for the "verified" session-user-binding mode.
    pub user_token_verifier: Arc<UserTokenVerifier>,
    /// In-process Cedar policy decision cache (moka, 1s TTL, 4096 entries).
    ///
    /// Upgraded from `Cache<String, bool>` to store the
    /// outcome + matching `rule_id`.  Previously the cache served
    /// `{outcome: "Allow", rule_id: None, reason: "cached"}` on hit, which
    /// made the simulate ETag flap across identical requests (fresh eval
    /// carries the real rule_id; cached path overwrote it with `None`).
    /// Storing the rule_id alongside the outcome keeps cache-served
    /// responses byte-identical to fresh responses.
    pub policy_cache: Cache<String, CachedDecision>,
    /// In-process cache for `(operator, scope_kind, scope_id) →
    /// HashSet<Action>` resolver results. Capacity 10_000, TTL 30 s.
    /// Coarsely invalidated by the `agentum_role_grants_reload`
    /// pg_notify bridge in `policy_reload_bridge::run_role_grants_reload_bridge`.
    pub effective_actions_cache: crate::middleware::scope_access::EffectiveActionsCache,
    /// SDK-flat `agent_id → (project_id, workspace_id, tenant_id)`
    /// resolver. Capacity 50_000, TTL 300 s.
    /// Backed by `workspaces_pg_pool` (Postgres-typed, since the resolver
    /// SQL reads `agents` + `projects`). Invalidated per-agent by the
    /// `agentum_agent_project_change` pg_notify bridge in
    /// `agent_resolver_bridge::run_agent_resolver_bridge`.
    pub agent_resolver: Arc<agentum_core::agent_resolver::AgentResolver>,
    /// `lease_id → (project_id, workspace_id, tenant_id)` resolver.
    pub vault_lease_resolver: Arc<agentum_core::resource_resolvers::VaultLeaseResolver>,
    /// `session_id → (tenant_id, workspace_id, project_id)` resolver.
    pub session_resolver: Arc<agentum_core::resource_resolvers::SessionResolver>,
    /// `alert_id → (tenant_id, workspace_id, project_id)` resolver.
    pub alert_resolver: Arc<agentum_core::resource_resolvers::AlertResolver>,
    /// `proposal_id → (tenant_id, workspace_id, project_id)` resolver.
    pub policy_proposal_resolver: Arc<agentum_core::resource_resolvers::PolicyProposalResolver>,
    /// Endpoint-plane `device_id → (project_id, workspace_id, tenant_id)` resolver.
    pub device_resolver: Arc<agentum_core::device_resolver::DeviceResolver>,
    /// Three-tier cache (L1 DashMap, L2 pluggable, L3 Postgres
    /// `customer_effective_capabilities`) for materialised capability
    /// effective-sets. Constructed at startup with `l2 = None` (v1 ships
    /// without the Scylla L2). The S3-12 read routes intentionally do NOT
    /// consult this cache — at reference scale (~200 caps × 1 read/sec) the
    /// recompute-on-read cost is fine and avoids a cache/freshness
    /// dependency on S3-11/S3-17. Wiring `list_for_scope` through the
    /// cache is tracked as a follow-up.
    pub capability_cache: Arc<EffectiveSetCache>,
    /// Fire-and-forget audit channel for capability toggle events
    /// (S3-11 + S3-13). Wraps `recorder` via a thin adapter that maps
    /// `CapabilityToggledEvent` onto an `AuditEvent` and pushes it onto
    /// the shared in-process flight recorder. Kept as a trait object so
    /// `agentum-capabilities` does not depend on `agentum-audit`.
    pub audit_emit: Arc<dyn AuditEmit>,
    /// `usage_events` emitter (billing
    /// foundation). Constructed once in `AppState::from_config` against
    /// `workspaces_pg_pool` and shared with `PolicyEngine`
    /// (`policy.evaluation` emissions via `.with_usage_emitter`) and
    /// `ClickHouseAuditStore` (`audit.event` emissions). Route handlers
    /// (`sdk.rs`, `hitl.rs`, `workspaces.rs`, `projects.rs`, `addons.rs`)
    /// emit through this handle directly.
    pub usage_emitter: Arc<agentum_core::UsageEmitter>,
    /// Monotonic generation counter exposed on
    /// `/policies/simulate` responses via `X-Agentum-Policy-Generation`.
    /// Bumps whenever the server-side policy state changes so that SDK-side
    /// caches can detect a policy reload / update and evict their entries.
    /// Incremented by the same code paths that call
    /// `policy_cache.invalidate_all()`: policy reload, inline load, direct
    /// PUT to `/policies/:agent_id`, `/policies/declarative/:agent_id`,
    /// and proposal approval.  Never decreases; wraparound is not a concern
    /// at 1 bump/ms for 500M years.
    pub policy_generation: Arc<std::sync::atomic::AtomicU64>,
    /// `Cache-Control: max-age` value advertised on
    /// `/policies/simulate` responses. Copied from
    /// `AgentumConfig::simulate_cache_max_age_seconds`.
    pub simulate_cache_max_age_seconds: u64,
    /// AES-256-GCM encryptor for proxy tokens and credential encryption.
    pub encryptor: Arc<CredentialEncryptor>,
    /// Per-row AES-256-GCM cipher used by the
    /// revisions DAOs (`actor_pseudonyms`, `approval_keys`). Constructed
    /// once at startup against the same KMS provider that backs
    /// `encryptor`; revision-API handlers wrap this in
    /// [`agentum_revisions::dao::actor_pseudonyms::ActorPseudonymsDao`] /
    /// [`agentum_revisions::dao::approval_keys::PgApprovalKeysDao`] per
    /// call. Keeping a single shared `Arc<PiiCipher>` avoids re-resolving
    /// the KMS root key on every approve / apply request.
    pub revisions_cipher: Arc<PiiCipher>,
    /// CAPSTONE-WEBAUTHN — the relying-party engine for client-attested
    /// revision approval. `None` when WebAuthn is not configured for this
    /// deployment (RP id/origin unset/invalid) — in which case
    /// `client_attested` approvals fail-closed with a 422 rather than
    /// silently degrading to a server-signed path. Built once at startup
    /// from env (`AGENTUM_WEBAUTHN_RP_ID` / `_RP_ORIGIN` / `_RP_NAME`); the
    /// inner engine is cheap to clone and shared via `Arc`.
    pub webauthn: Option<Arc<WebauthnEngine>>,
    /// Resolved certs directory — used by the gateway CA cert endpoint.
    pub certs_dir: PathBuf,
    /// Per-tenant SIEM delivery counters. Lives in AppState so every SIEM delivery code path (operator-
    /// triggered DLQ retry today; future enforcer-pipeline auto-deliver)
    /// records into the same set of atomic counters that
    /// `GET /api/v1/siem/metrics` reads. DashMap keyed by tenant_id; entries
    /// are lazily created via [`AppState::siem_metrics_for`] on first use.
    /// Tenants with no SIEM activity have no entry and surface zero counters
    /// to the metrics API.
    pub siem_metrics: Arc<DashMap<String, Arc<SIEMMetrics>>>,
    /// Outbound dispatcher for per-tenant proposal webhook
    /// deliveries (PolicyProposed / PolicyProposalApproved / …Rejected).
    /// Stateless from the caller's POV: `dispatch()` is fire-and-forget
    /// backed by `tokio::spawn`.  The dispatcher itself holds a shared
    /// `reqwest::Client` + an in-memory DLQ keyed by tenant_id.
    pub proposal_webhooks: Arc<ProposalWebhookDispatcher>,
    /// Per-tenant generic event webhook dispatcher.
    /// Fans every audit event through a bounded broadcast subscription on
    /// `FlightRecorder::subscribe()`. Per-tenant webhook rules are stored in
    /// the `tenant_webhooks` table (migration 050) and filter deliveries by
    /// `AuditEventType`. Delivery is fire-and-forget with bounded retries;
    /// terminal failures land in an in-memory per-tenant DLQ and emit
    /// `webhook_delivery_failed` audit events.
    pub tenant_webhooks: Arc<TenantWebhookDispatcher>,
    /// Per-tenant SIEM dispatcher — reads config from DB, builds a
    /// `SIEMDeliveryEngine` on first use, and caches it for 60 s.
    /// `dispatch()` is fire-and-forget: it spawns a tokio task and
    /// returns immediately. SIEM failures are logged but never propagated.
    pub siem_dispatcher: Arc<SIEMDispatcher>,
    /// Per-tenant HMAC salt + DEK provider feeding the
    /// audit masking pipeline. `rotate(tenant_id)` is invoked by
    /// `POST /admin/tenant-audit-keys/:tenant_id/rotate` to regenerate
    /// both and break pre-rotation HMAC correlations.
    pub tenant_audit_keys: Arc<DbTenantKeyProvider>,
    /// DB-backed compliance-profile policy provider
    /// feeding the audit masking pipeline. `invalidate_and_preload`
    /// is invoked by `PUT /admin/tenant-settings/:tenant_id` to rebuild
    /// a tenant's masking policy after a profile change. Also exposed
    /// here so the dashboard can query the currently-cached policy.
    pub compliance_policies: Arc<DbCompliancePolicyProvider>,
    /// DB-backed per-tenant custom classification
    /// rules feeding the Stage-1 audit annotator. `invalidate_and_reload`
    /// is invoked by the `tenant_classifications` CRUD routes after a
    /// rule create / update / delete so subsequent audit events see
    /// the change immediately.
    pub custom_classifications: Arc<DbCustomClassifications>,
    /// Tiered retention engine that transitions audit
    /// events from the hot tier (ClickHouse `audit_events`) to the
    /// cold tier (zstd-compressed JSONL files on the filesystem or a
    /// mounted bucket) and unlinks cold files past their retention
    /// horizon. Driven by a daily 02:00 UTC background task and by the
    /// `POST /api/v1/retention/run-now` admin route. Per-tenant policy
    /// flows from the compliance profile (migration 054) +
    /// `tenant_settings.retention_cold_storage_dir` (migration 056).
    pub retention: Arc<RetentionEngine>,
    /// Whether the retention tick fires once on startup in addition to
    /// the daily schedule. Tests and ops-on-demand runs set this to
    /// `true`; production leaves it `false` so boot is never blocked
    /// by a multi-hour tier transition.
    pub retention_run_on_startup: bool,
    /// Run the rekey migration on startup. Safe to leave on.
    pub rekey_on_startup: bool,
    /// GDPR Article 17 erasure engine. Pending
    /// erasures sit in `erasure_log` with a `grace_until` deadline; the
    /// sweeper spawned by `spawn_background_tasks` walks that table
    /// hourly and rewrites the subject's identity columns on matching
    /// `audit_events` rows to `[ERASED]`. Exposed here so the
    /// `POST /api/v1/data-subjects/erase` handler and tests can
    /// reference the same engine as the background sweeper.
    pub erasure: Arc<ErasureEngine>,
    /// Anomaly-detection engine. Subscribes to the
    /// `FlightRecorder` broadcast channel during `spawn_background_tasks`
    /// and folds each event into sliding-window counters.  When a rule
    /// triggers, emits a follow-up audit event whose `event_type` matches
    /// the rule name (e.g. `anomaly_bulk_access`); the `TenantWebhookDispatcher`
    /// then delivers that event to any subscribed tenant webhook.
    pub anomaly: Arc<AnomalyEngine>,
    /// Per-process user-defined alert-rule registry.
    /// Lock-free (`ArcSwap`); reloaded per-tenant via the
    /// `alert_rules_changed` PG `LISTEN/NOTIFY` channel.
    pub rule_registry: Arc<RuleRegistry>,
    /// The streaming rule engine. Subscribes to the
    /// `FlightRecorder` next to `AnomalyEngine` in `spawn_background_tasks`.
    pub rule_engine: Arc<RuleEngine>,
    /// In-memory alert-suppression evaluator (Z10 / R37). Consulted by
    /// `AlertSink::fire` on every fire; CRUD handlers in
    /// `routes::suppression_rules` mutate the backing table and call
    /// `reload_tenant` to refresh this cache.
    pub suppression_evaluator: Arc<SuppressionEvaluator>,
    /// Effective control-plane DB URL — used only to open the dedicated
    /// `PgListener` for the `alert_rules_changed` reload channel
    /// (`PgListener::connect` needs a URL, not an `AnyPool`). Mirrors the
    /// policy-listener wiring which threads `cfg.database_url`.
    pub rule_listener_db_url: String,
    /// Cumulative count of incident-snapshot auto-capture failures
    /// from the `spawn_anomaly_auto_snapshot` background task. Non-zero
    /// means a critical anomaly fired but the auto-snapshot insert hit
    /// a transient DB error or constraint violation — the anomaly
    /// itself is in audit_events, but no forensic snapshot was created.
    /// Surfaced via the SuperAdmin /flight-recorder snapshot endpoint
    /// so operators see it during incident triage. Mirrors the
    /// Prometheus counter
    /// `agentum_incident_snapshot_auto_capture_failures_total`.
    pub incident_snapshot_auto_capture_failures: Arc<std::sync::atomic::AtomicU64>,
    /// Backing resolver for the anomaly engine — invalidated by route
    /// handlers that edit `tenant_settings` (compliance profile or
    /// business hours) so the engine picks up the new config on the
    /// next event without waiting for the 60-second cache TTL.
    pub anomaly_resolver: Arc<DbAnomalyTenantResolver>,
    /// Puller for tenant GitOps bundles.  Wrapped in a
    /// `RwLock` (not `ArcSwap`) because `arc-swap`'s DST support is
    /// awkward for `dyn Trait`; the write path only fires from tests.
    /// Production reads a cloned Arc under a short read lock; writes
    /// happen once (test setup) and are not on any hot path.
    pub bundle_puller: parking_lot::RwLock<Arc<dyn agentum_policy_bundle::BundlePuller>>,
    /// Per-`(tenant_id, operator_email, endpoint_path)`
    /// dedup cache for `AuditAccessed` meta-log events. Coalesces dashboard
    /// refresh storms (20 queries within 30 seconds → 1 audit event) to
    /// satisfy PCI-DSS 10.2.1.3 ("log all access to audit logs") without
    /// flooding the log. 300-second (5 min) TTL; entries are `Instant`
    /// timestamps of the last emission for each key.
    pub audit_access_dedup: Cache<(String, String, String), std::time::Instant>,
    /// Per-tenant token-bucket rate limiters for `/audit/ingest`
    /// and `/audit/ingest/batch`. Keys are tenant_id; value is a `governor::RateLimiter`
    /// with a configured events-per-second quota (default 2000/sec, burst 5000).
    /// Per-tenant rates are lazily loaded from `tenant_settings.audit_ingest_rate_per_sec`
    /// on first ingest. Lazily initialized via `audit_ingest_limiter_for()` helper.
    // reason: governor's RateLimiter type is parameterized by (state, clock) and
    // the per-tenant DashMap value adds another Arc layer. Lifting to a type
    // alias spreads the same shape across module boundaries; keeping it inline
    // here scopes it to the only definition site.
    #[allow(clippy::type_complexity)]
    pub audit_ingest_limiters: Arc<
        DashMap<
            String,
            Arc<
                governor::RateLimiter<
                    governor::state::NotKeyed,
                    governor::state::InMemoryState,
                    governor::clock::DefaultClock,
                >,
            >,
        >,
    >,
    /// Mirrors `audit_ingest_limiters` — stores `(rate_per_sec, burst)` for each
    /// tenant so `AuditIngestThrottled` events can report the actual configured quota
    /// rather than a hardcoded default. Written alongside the limiter insertion.
    pub audit_ingest_quotas: Arc<DashMap<String, (u32, u32)>>,
    /// Per-tenant dedup cache for `AuditIngestThrottled` events.
    /// Keys are tenant_id; value is `Instant` of the last throttle event emission.
    /// 60-second TTL to prevent log flooding when a tenant sustains a high rate.
    pub audit_ingest_throttle_dedup: SyncCache<String, std::time::Instant>,
    /// Per-tenant nonce cache for replay-attack prevention.
    /// Outer key: tenant_id. Inner cache: nonce → Instant of first observation.
    /// 5-minute TTL on inner caches (matches the replay window). LRU eviction
    /// at 100k entries per tenant. Checked by the `/audit/ingest` handlers
    /// when `tenant_settings.audit_ingest_require_freshness = true`.
    pub audit_ingest_nonce_cache: Arc<DashMap<String, Cache<String, std::time::Instant>>>,
    /// GR-24 — (tenant_id, agent_id) → live revision (revision_id,
    /// manifest_hash hex). 30s TTL; negative results cached too (agents with
    /// no revisions must not hit Postgres per event). Invalidated eagerly by
    /// `routes/revisions.rs::apply_revision` on a successful apply.
    pub live_revision_cache: Cache<(uuid::Uuid, uuid::Uuid), Option<(uuid::Uuid, String)>>,
    /// JSON Schema validator for canonical audit detail schemas.
    /// Validates `detail` payload at ingest against the 14 compliance-critical
    /// event type schemas (LlmCall, PolicyDeny, ApprovalGranted, etc.). Soft-fails
    /// for legacy SDKs (schema_version absent or "0"), hard-fails for v1.0+ violations.
    pub audit_schema_registry: Arc<agentum_core::models::audit_schemas::SchemaRegistry>,
    /// LLM pricing book for cost attribution. Maps model IDs
    /// to input/output rates per million tokens (loaded from `agentum.yaml`).
    /// Gateway uses this to enrich `LlmCall` events with `cost_usd` at emission time.
    ///
    /// Wrapped in `ArcSwap` so `POST /api/v1/admin/pricing/reload` can hot-swap
    /// the book without a restart: readers take a lock-free `.load()` snapshot and
    /// the reload handler `.store()`s a fresh `Arc`. The swap is atomic and
    /// last-write-wins — an in-flight cost computation sees either the old or the
    /// new book, never a torn state (acceptable for infrequent pricing updates).
    pub pricing: Arc<arc_swap::ArcSwap<agentum_audit::PricingBook>>,
}

/// GR-24 — parse the string-typed ingest identifiers into the UUID key the
/// revisions schema uses. Non-UUID ids (legacy agent names) → None: the event
/// simply stays unstamped, never an error.
pub(crate) fn revision_cache_key(
    tenant_id: &str,
    agent_id: &str,
) -> Option<(uuid::Uuid, uuid::Uuid)> {
    Some((
        uuid::Uuid::parse_str(tenant_id).ok()?,
        uuid::Uuid::parse_str(agent_id).ok()?,
    ))
}

impl AppState {
    /// Swap the bundle puller in place.  Tests use this to
    /// inject a deterministic double; production callers use the
    /// `HttpsBundlePuller` default installed in `from_config`.
    pub fn set_bundle_puller(&self, puller: Arc<dyn agentum_policy_bundle::BundlePuller>) {
        *self.bundle_puller.write() = puller;
    }

    pub fn bundle_puller(&self) -> Arc<dyn agentum_policy_bundle::BundlePuller> {
        Arc::clone(&self.bundle_puller.read())
    }

    /// GR-24 — resolve the live revision governing `(tenant, agent)`, via the
    /// 30s-TTL cache. The value is `(revision_id, manifest_hash hex)`. DB
    /// errors degrade soft: warn + cache `None` for one TTL (the audit stamp
    /// stays NULL — same as before, never fails ingest). Non-UUID identifiers
    /// (legacy agent names) skip the lookup entirely.
    pub async fn live_revision_for(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Option<(uuid::Uuid, String)> {
        let key = revision_cache_key(tenant_id, agent_id)?;
        let tenant_owned = tenant_id.to_string();
        let agent_owned = agent_id.to_string();
        self.live_revision_cache
            .get_with(key, async move {
                match agentum_revisions::apply::read_live_revision(
                    &self.workspaces_pg_pool,
                    key.0,
                    key.1,
                )
                .await
                {
                    Ok(rev) => rev.map(|r| (r.revision_id, hex::encode(r.manifest_hash))),
                    Err(e) => {
                        tracing::warn!(
                            tenant_id = %tenant_owned,
                            agent_id = %agent_owned,
                            error = %e,
                            "GR-24: live-revision lookup failed; stamping NULL"
                        );
                        None
                    }
                }
            })
            .await
    }
}

impl AppState {
    /// Get-or-insert the SIEMMetrics for the given tenant.
    /// Cheap on the hot path: a single DashMap lookup; insertion happens
    /// at most once per tenant per process lifetime.
    pub fn siem_metrics_for(&self, tenant_id: &str) -> Arc<SIEMMetrics> {
        if let Some(m) = self.siem_metrics.get(tenant_id) {
            return Arc::clone(m.value());
        }
        let new = Arc::new(SIEMMetrics::new());
        // Race-safe: DashMap entry API will return the existing entry if
        // another thread inserted concurrently.
        self.siem_metrics
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::clone(&new));
        // We may have raced; fetch the canonical entry to return.
        Arc::clone(
            self.siem_metrics
                .get(tenant_id)
                .expect("just inserted")
                .value(),
        )
    }

    /// Default audit-ingest rate (events/sec) when a tenant has no
    /// `tenant_settings.audit_ingest_rate_per_sec` row, or the pre-load
    /// query failed at startup. Burst is `DEFAULT_AUDIT_INGEST_BURST`.
    const DEFAULT_AUDIT_INGEST_RATE: u32 = 2000;
    /// Default burst capacity (2.5× the default rate).
    const DEFAULT_AUDIT_INGEST_BURST: u32 = 5000;

    /// Build a `governor` direct rate limiter from a `(rate, burst)` pair.
    /// Both values are clamped to a minimum of `1` because `NonZeroU32`
    /// requires it; a configured `0` would otherwise panic.
    fn build_audit_ingest_limiter(
        rate: u32,
        burst: u32,
    ) -> Arc<
        governor::RateLimiter<
            governor::state::NotKeyed,
            governor::state::InMemoryState,
            governor::clock::DefaultClock,
        >,
    > {
        let rate_nz = std::num::NonZeroU32::new(rate.max(1)).unwrap_or(std::num::NonZeroU32::MIN);
        let burst_nz = std::num::NonZeroU32::new(burst.max(1)).unwrap_or(std::num::NonZeroU32::MIN);
        let quota = governor::Quota::per_second(rate_nz).allow_burst(burst_nz);
        Arc::new(governor::RateLimiter::direct(quota))
    }

    /// Pre-populate the rate-limiter for `tenant_id` by actually awaiting
    /// the DB query. Safe to call from an async context (background task,
    /// startup, or a future tenant-settings-update route). Returns the
    /// `(rate, burst)` pair that is installed.
    ///
    /// OPEN-03: the sync `audit_ingest_limiter_for` cannot issue a DB query
    /// (a pool acquire never resolves under `now_or_never`), so per-tenant
    /// quotas must be loaded from an async context. The startup pre-load in
    /// `spawn_background_tasks` walks every tenant with a configured rate and
    /// calls this; tenants without a configured row keep the deployment
    /// default.
    pub async fn preload_audit_ingest_rate(&self, tenant_id: &str) -> (u32, u32) {
        // Fast path: already loaded.
        if self.audit_ingest_limiters.contains_key(tenant_id) {
            return self.audit_ingest_quota_for(tenant_id);
        }
        let rate_per_sec: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT audit_ingest_rate_per_sec FROM tenant_settings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten()
        .flatten();

        let rate = rate_per_sec
            .map(|r| r as u32)
            .unwrap_or(Self::DEFAULT_AUDIT_INGEST_RATE);
        let burst = (rate as f64 * 2.5) as u32;
        let new = Self::build_audit_ingest_limiter(rate, burst);
        // Race-safe insert — the winner sets both maps; the loser's values are identical.
        self.audit_ingest_limiters
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::clone(&new));
        self.audit_ingest_quotas
            .entry(tenant_id.to_string())
            .or_insert((rate, burst));
        self.audit_ingest_quota_for(tenant_id)
    }

    /// Get or create a rate limiter for the given tenant.
    ///
    /// OPEN-03: this is a sync accessor and CANNOT issue a DB query (the prior
    /// `now_or_never` approach always returned `None`, silently forcing the
    /// 2000/s default for every tenant). Per-tenant quotas are loaded from the
    /// async context via [`AppState::preload_audit_ingest_rate`] at startup, so
    /// pre-loaded tenants hit the fast path below. A brand-new tenant whose
    /// `tenant_settings` row was inserted after startup falls back to the
    /// deployment default until the next pre-load (restart or settings-update
    /// route) — same behaviour as before for unconfigured tenants.
    pub fn audit_ingest_limiter_for(
        &self,
        tenant_id: &str,
    ) -> Arc<
        governor::RateLimiter<
            governor::state::NotKeyed,
            governor::state::InMemoryState,
            governor::clock::DefaultClock,
        >,
    > {
        if let Some(lim) = self.audit_ingest_limiters.get(tenant_id) {
            return Arc::clone(lim.value());
        }
        // Not yet pre-loaded — install the deployment default and return it.
        let rate = Self::DEFAULT_AUDIT_INGEST_RATE;
        let burst = Self::DEFAULT_AUDIT_INGEST_BURST;
        let new = Self::build_audit_ingest_limiter(rate, burst);
        // Race-safe insert — the winner sets both maps; the loser's values are identical.
        self.audit_ingest_limiters
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::clone(&new));
        self.audit_ingest_quotas
            .entry(tenant_id.to_string())
            .or_insert((rate, burst));
        Arc::clone(
            self.audit_ingest_limiters
                .get(tenant_id)
                .expect("just inserted")
                .value(),
        )
    }

    /// Return the `(rate_per_sec, burst)` quota for a tenant.
    /// Falls back to the deployment default if the tenant hasn't ingested yet.
    pub fn audit_ingest_quota_for(&self, tenant_id: &str) -> (u32, u32) {
        self.audit_ingest_quotas
            .get(tenant_id)
            .map(|v| *v)
            .unwrap_or((2000, 5000))
    }

    /// M1-A1: build the audit-integrity trust anchor keyring from Vault-else-env.
    ///
    /// The anchor private key is a SECRET Agentum *resolves* (no new write
    /// surface): from Vault via the existing read-only backend fetch when
    /// `AGENTUM_AUDIT_ANCHOR_VAULT_REF` is set AND a real `vault_backend` is
    /// configured; else from env `AGENTUM_AUDIT_ANCHOR_KEY` (Ed25519 seed as
    /// hex or PEM — mirrors the `AGENTUM_SERVICE_SECRET_HEX` pattern). The
    /// public half + `anchor_key_id` are derived at boot. Retired verify-only
    /// anchors + their `[not_before, not_after]` windows come from config env
    /// (`AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS`, `id:pem_base64[:nb][:na]`
    /// semicolon-separated) — NEVER the DB.
    ///
    /// Returns an empty (unanchored) keyring when no anchor material is
    /// present — this is NOT an error (owner decision D2 = transition-degrade).
    /// Returns `Err` only when supplied material is malformed (fail-closed:
    /// the caller WARNs + degrades rather than trusting a bad anchor).
    ///
    /// INERT: nothing calls the returned keyring in this slice.
    async fn build_audit_anchor_keyring(
        cfg: &AgentumConfig,
        vault: &VaultService,
    ) -> Result<AnchorKeyring, agentum_audit::AnchorKeyError> {
        use agentum_audit::AnchorKeyError;

        let mut anchors: Vec<TrustedAnchor> = Vec::new();

        // 1) Sign-eligible (current) anchor — Vault-if-configured-else-env.
        let signing_material: Option<String> = {
            let vault_ref = std::env::var("AGENTUM_AUDIT_ANCHOR_VAULT_REF")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match vault_ref {
                Some(reference) if cfg.vault_backend != "static" => {
                    // Map the configured backend to its credential-source token
                    // for the read-only `fetch_external` façade.
                    let source = match cfg.vault_backend.as_str() {
                        "aws" => "aws_sm",
                        "hashicorp" => "hashicorp",
                        "azure" => "azure_kv",
                        "gcp" => "gcp_sm",
                        other => other,
                    };
                    match vault.fetch_external(source, &reference).await {
                        Ok(v) => Some(v),
                        Err(e) => {
                            // Fail-closed on a Vault miss for a CONFIGURED ref:
                            // do not silently fall through to env, or a DBA-less
                            // operator could be surprised by which key is trusted.
                            return Err(AnchorKeyError::Config(format!(
                                "audit anchor Vault ref '{reference}' fetch failed: {e}"
                            )));
                        }
                    }
                }
                _ => std::env::var("AGENTUM_AUDIT_ANCHOR_KEY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            }
        };

        if let Some(material) = signing_material {
            let signing_key = agentum_audit::parse_anchor_signing_key(&material)?;
            let anchor_key_id = std::env::var("AGENTUM_AUDIT_ANCHOR_KEY_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    agentum_audit::derive_anchor_key_id(&signing_key.verifying_key())
                });
            // M1-F: optional per-tenant/BYOK scope for the sign-eligible anchor.
            // `AGENTUM_AUDIT_ANCHOR_TENANT_SCOPE` unset or empty → global anchor
            // (`None`, the common backward-compatible case); a tenant id makes
            // this a BYOK signer that only certs/verifies that tenant's keys.
            let tenant_scope = std::env::var("AGENTUM_AUDIT_ANCHOR_TENANT_SCOPE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            anchors.push(TrustedAnchor::sign_eligible_scoped(
                anchor_key_id,
                signing_key,
                None,
                None,
                tenant_scope,
            ));
        }

        // 2) Retired verify-only anchors + windows, from config env. Format:
        // `id:pem_base64[:not_before_rfc3339[:not_after_rfc3339[:tenant_scope]]]`,
        // entries separated by ';'. `pem_base64` is base64 of the PEM text so ':'
        // and newlines don't collide with the field separators. The optional 5th
        // field is the M1-F per-tenant/BYOK scope: absent or empty → global anchor
        // (backward compat); a tenant id → a per-tenant verify-only anchor that
        // only verifies that tenant's certs. To scope an anchor without a window,
        // leave the window fields empty, e.g. `id:pem::: tenantX`.
        if let Ok(raw) = std::env::var("AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS") {
            for entry in raw.split(';').map(str::trim).filter(|e| !e.is_empty()) {
                let fields: Vec<&str> = entry.splitn(5, ':').collect();
                if fields.len() < 2 {
                    return Err(AnchorKeyError::Config(format!(
                        "AGENTUM_AUDIT_ANCHOR_VERIFY_KEYS entry '{entry}' needs id:pem_base64"
                    )));
                }
                let id = fields[0].to_string();
                let pem_bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, fields[1])
                        .map_err(|e| {
                        AnchorKeyError::Config(format!("verify-key '{id}' pem base64: {e}"))
                    })?;
                let pem = String::from_utf8(pem_bytes).map_err(|e| {
                    AnchorKeyError::Config(format!("verify-key '{id}' pem utf8: {e}"))
                })?;
                let public_key = agentum_audit::parse_anchor_public_key_pem(&pem)?;
                let not_before = fields
                    .get(2)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse::<chrono::DateTime<chrono::Utc>>())
                    .transpose()
                    .map_err(|e| {
                        AnchorKeyError::Config(format!("verify-key '{id}' not_before: {e}"))
                    })?;
                let not_after = fields
                    .get(3)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.parse::<chrono::DateTime<chrono::Utc>>())
                    .transpose()
                    .map_err(|e| {
                        AnchorKeyError::Config(format!("verify-key '{id}' not_after: {e}"))
                    })?;
                // M1-F: optional per-tenant/BYOK scope (5th field). Empty → global.
                let tenant_scope = fields
                    .get(4)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                anchors.push(TrustedAnchor::verify_only_scoped(
                    id,
                    public_key,
                    not_before,
                    not_after,
                    tenant_scope,
                ));
            }
        }

        AnchorKeyring::new(anchors)
    }

    /// M1-D: resolve the non-DB **KEK** that envelope-encrypts the persisted
    /// per-tenant audit signing keys, mirroring the anchor-key pattern.
    ///
    /// Resolved Vault-if-configured-else-env: from Vault via the read-only
    /// `fetch_external` when `AGENTUM_AUDIT_SIGNING_KEK_VAULT_REF` is set AND a
    /// real `vault_backend` is configured; else from env
    /// `AGENTUM_AUDIT_SIGNING_KEK` (32-byte KEK as 64-char hex).
    ///
    /// Returns `Ok(None)` when NO KEK material is present — this is NOT an error
    /// (backward compat): the signer then keeps TODAY's ephemeral behavior (mint
    /// a fresh key per restart, `signing_key_enc` stays NULL) and the caller
    /// WARNs once at boot. Returns `Err` only when supplied material is malformed
    /// (fail-closed) so a mis-configured KEK does not silently disable persistence.
    ///
    /// CUSTODY TRADE-OFF (documented; not in `.env.example`): the env-KEK path is
    /// WEAKER custody than a Vault-Transit-native key that never leaves the vault
    /// — the env KEK is readable from the process environment / a memory dump, so
    /// it reduces to app-process security. Vault-Transit-native sealing is a
    /// stronger future posture but needs a Vault write/transit surface
    /// `agentum-vault` does not yet expose; env/Vault-resolved-KEK + local AES-GCM
    /// is the v1 that works on every deploy shape.
    async fn build_audit_signing_kek(
        cfg: &AgentumConfig,
        vault: &VaultService,
    ) -> Result<Option<SigningKekCipher>, agentum_audit::SigningKeyCipherError> {
        use agentum_audit::SigningKeyCipherError;

        let material: Option<String> = {
            let vault_ref = std::env::var("AGENTUM_AUDIT_SIGNING_KEK_VAULT_REF")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match vault_ref {
                Some(reference) if cfg.vault_backend != "static" => {
                    let source = match cfg.vault_backend.as_str() {
                        "aws" => "aws_sm",
                        "hashicorp" => "hashicorp",
                        "azure" => "azure_kv",
                        "gcp" => "gcp_sm",
                        other => other,
                    };
                    match vault.fetch_external(source, &reference).await {
                        Ok(v) => Some(v),
                        Err(e) => {
                            // Fail-closed on a Vault miss for a CONFIGURED ref: do
                            // not fall through to env, or an operator could be
                            // surprised by which KEK seals the signing keys.
                            return Err(SigningKeyCipherError::Kek(format!(
                                "audit signing-KEK Vault ref '{reference}' fetch failed: {e}"
                            )));
                        }
                    }
                }
                _ => std::env::var("AGENTUM_AUDIT_SIGNING_KEK")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            }
        };

        match material {
            Some(hex_kek) => Ok(Some(SigningKekCipher::from_hex(&hex_kek)?)),
            None => Ok(None),
        }
    }
}

/// Boot-time migration: move flat-dir `<uuid>.cedar` policy files into the
/// correct tenant subdirectory based on the `agents.tenant_id` DB column.
///
/// **Why this migration exists:** pre-fix, the PUT `/policies/{agent_id}`
/// handler wrote to `policies_dir/<agent_id>.cedar` (flat) while
/// `PolicyEngine::reload_tenant()` reads from `policies_dir/<tenant_id>/…`
/// (subdir). For non-system tenants, the two paths never met and writes
/// were silently lost (simulate returned Deny because the tenant engine
/// saw an empty PolicySet). The fix is to standardize on the subdir
/// layout; this function moves existing files into place so upgrades are
/// non-disruptive.
///
/// **Invariants:**
/// - Idempotent: second call finds no flat files to move and does nothing.
/// - Non-destructive: uses rename, not copy. If the destination already
///   exists the source is left in place and a WARN is logged so an
///   operator resolves manually.
/// - System tenant files stay in the flat dir — the global
///   `PolicyEngine::reload()` path reads from there.
/// - Files whose `agent_id` has no row in `agents` (e.g. a decommissioned
///   agent whose row was purged but whose policy was never deleted) are
///   moved to `policies_dir/orphaned/<uuid>.cedar` — out of the active
///   load path but preserved for forensic review, never silently deleted.
/// - Non-UUID-named files are left alone; the loader rejects them with a
///   separate warning.
///
/// Returns `(moved_to_tenant, moved_to_orphaned, left_system, skipped_conflict)`.
pub async fn migrate_flat_policies_to_tenant_subdirs(
    policies_dir: &std::path::Path,
    pool: &sqlx::AnyPool,
) -> (u32, u32, u32, u32) {
    use agentum_core::SYSTEM_TENANT_ID_STR;

    let mut moved_to_tenant = 0u32;
    let mut moved_to_orphaned = 0u32;
    let mut left_system = 0u32;
    let mut skipped_conflict = 0u32;

    let entries = match std::fs::read_dir(policies_dir) {
        Ok(e) => e,
        Err(_) => return (0, 0, 0, 0), // dir missing → nothing to migrate
    };

    // Collect (agent_id, src_path, src_meta_path) for each UUID-named flat file.
    // Collect first, mutate second — read_dir + rename in the same loop races
    // on some filesystems (the freshly-renamed entry can re-appear in iteration).
    let mut candidates: Vec<(String, std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue; // skip existing tenant subdirs / orphaned/
        }
        if path.extension().is_none_or(|e| e != "cedar") {
            continue;
        }
        let stem = match path.file_stem().and_then(|s| s.to_str()) {
            Some(s) => s,
            None => continue,
        };
        // Only act on UUID-named files — bundled non-UUID names are handled
        // separately by the loader's rejection warning.
        if uuid::Uuid::parse_str(stem).is_err() {
            continue;
        }
        let meta_path = policies_dir.join(format!("{stem}.meta.json"));
        candidates.push((stem.to_string(), path, meta_path));
    }

    if candidates.is_empty() {
        return (0, 0, 0, 0);
    }

    for (agent_id, src, src_meta) in candidates {
        // Look up tenant_id for this agent. Null result means the agent row
        // is gone — treat as orphan rather than silently assuming system.
        let row: Option<(String,)> = sqlx::query_as("SELECT tenant_id FROM agents WHERE agent_id = $1")
            .bind(&agent_id)
            .fetch_optional(pool)
            .await
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, agent_id = %agent_id, "migrate: tenant lookup failed; treating as orphan");
                None
            });

        let target_dir = match row.as_ref().map(|(t,)| t.as_str()) {
            None => policies_dir.join("orphaned"),
            Some(t) if t == SYSTEM_TENANT_ID_STR => {
                left_system += 1;
                continue; // Leave system-tenant files in place.
            }
            Some(t) => policies_dir.join(t),
        };

        if let Err(e) = std::fs::create_dir_all(&target_dir) {
            tracing::error!(
                error = %e,
                target = %target_dir.display(),
                "migrate: could not create target dir; leaving file in place"
            );
            skipped_conflict += 1;
            continue;
        }

        let dst = target_dir.join(format!("{agent_id}.cedar"));
        if dst.exists() {
            tracing::warn!(
                src = %src.display(),
                dst = %dst.display(),
                "migrate: destination already exists; leaving source in place — resolve manually"
            );
            skipped_conflict += 1;
            continue;
        }

        if let Err(e) = std::fs::rename(&src, &dst) {
            tracing::error!(
                error = %e,
                src = %src.display(),
                dst = %dst.display(),
                "migrate: rename failed; leaving file in place"
            );
            skipped_conflict += 1;
            continue;
        }

        // Move sidecar metadata if present. Best-effort — if it fails the
        // .cedar move already committed and the sidecar will be regenerated
        // on the next PUT.
        if src_meta.exists() {
            let dst_meta = target_dir.join(format!("{agent_id}.meta.json"));
            if !dst_meta.exists() {
                if let Err(e) = std::fs::rename(&src_meta, &dst_meta) {
                    tracing::warn!(
                        error = %e,
                        src = %src_meta.display(),
                        dst = %dst_meta.display(),
                        "migrate: sidecar rename failed; .cedar was moved successfully"
                    );
                }
            }
        }

        if row.is_none() {
            moved_to_orphaned += 1;
        } else {
            moved_to_tenant += 1;
        }
    }

    (
        moved_to_tenant,
        moved_to_orphaned,
        left_system,
        skipped_conflict,
    )
}

impl AppState {
    /// Build the shared handler state from a validated config + the primary
    /// `sqlx::AnyPool`.
    ///
    /// Note: `cfg.database_url` MAY carry libpq query parameters
    /// (e.g. `?options=-c%20search_path%3D<schema>%2Cpublic`) that the test
    /// harness uses to pin every sidecar `PgPool` constructed inside this
    /// method to a per-test schema. All sidecar pools constructed below
    /// (`addon_pg_pool`, `workspaces_pg_pool`, `audit_pg_pool`, the anomaly
    /// and rule-engine pools) connect against `cfg.database_url` verbatim and
    /// thus inherit the same `search_path`. Production deployments do not
    /// rely on this, but must not strip the URL's query params or the
    /// schema-pinning integration tests
    /// will start reading from `public` instead of the per-test schema.
    pub async fn from_config(
        cfg: &AgentumConfig,
        pool: sqlx::AnyPool,
    ) -> Result<Self, AgentumError> {
        // Install the Prometheus recorder BEFORE anything that could emit
        // metrics. The policy engine's pre-warm loop below calls
        // `record_reload_metrics` for every tenant subdir as it's loaded
        // (`agentum_authz_policy_reloads_total`, `active_policy_info`
        // gauge); the agent registry's `warm_all_active` and the auth
        // blocklist loader emit counters too. Without this early install,
        // those calls hit a global recorder that doesn't exist yet and are
        // silently dropped — leaving operators with an empty
        // `agentum_authz_active_policy_info` gauge on a fresh boot until
        // the first runtime reload triggers a fresh emission.
        //
        // `init_prometheus()` is `OnceCell`-backed and idempotent; the
        // later call at the bottom of this function still works (it just
        // returns the cached handle to stash on `AppState::prometheus`).
        let _ = crate::metrics::init_prometheus();

        // Fail fast if config is invalid — prevents starting with a broken encryption key.
        cfg.validate()?;

        // Fail-fast schema verification: probe the tables this binary
        // depends on at startup. If `make migrate` was skipped on deploy
        // the API would otherwise serve normally until the first request
        // hit a missing table, returning 500 with no operational hint.
        // The probe is one cheap `LIMIT 0` read per table — does not
        // load rows, just validates the table + column exist.
        verify_required_schema(&pool).await?;

        // Guarantee the system tenant row exists before anything that
        // FK-references `tenants(tenant_id)` (e.g. `tenant_audit_keys`,
        // `audit_integrity_keys`). Without it, the audit key-provisioning path
        // hits a foreign-key violation every flush cycle and the integrity
        // chain records a spurious gap (WD1 Defect 2). Idempotent + non-fatal:
        // a fresh DB mid-migration shouldn't block boot.
        ensure_system_tenant(&pool).await;

        // Resolve KMS once, yielding both the credential
        // encryptor and the `PiiCipher` shared with the revisions
        // DAOs. Avoids a second KMS round-trip at startup.
        let (encryptor_value, revisions_cipher_value) = build_root_crypto(cfg).await?;
        let encryptor = Arc::new(encryptor_value);
        let revisions_cipher = Arc::new(revisions_cipher_value);

        // CAPSTONE-WEBAUTHN — build the relying-party engine from env. RP id
        // + origin are browser-origin-bound deployment config, NOT
        // per-request. Dev defaults (`localhost` / `http://localhost:3000`)
        // let a local console work out of the box; production MUST set
        // `AGENTUM_WEBAUTHN_RP_ID` / `AGENTUM_WEBAUTHN_RP_ORIGIN` to the real
        // console origin behind the BFF. A misconfigured RP (id not a
        // registrable suffix of the origin, or a malformed origin URL) yields
        // `None` here so `client_attested` approvals fail-closed (422) rather
        // than silently degrading — never a server-signed fallback.
        let webauthn = build_webauthn_engine();
        let registry = Arc::new(AgentRegistry::new(pool.clone(), (*encryptor).clone()));
        // agent_schemas DAO. Constructor
        // returns Arc<Self> per PgPolicyStore precedent; do not wrap in
        // Arc::new.
        let tenant_schema_store = PgAgentSchemaStore::new(pool.clone());
        // Transactional install DAO. Owns the multi-statement
        // install protocol (FOR UPDATE + ON CONFLICT + mark_applied +
        // retire_previous) so the handler can sandwich the CH ALTER
        // between (c) and tx.commit(). Borrows the same pool — no
        // additional connections.
        let tenant_schema_dao = crate::dao::tenant_schema::PgAgentSchemaDao::new(pool.clone());
        // scope_index DAO. Constructor returns Arc<Self> per the
        // PgAgentSchemaStore precedent; do not wrap in Arc::new.
        let scope_index_store = PgScopeIndexStore::new(pool.clone());

        // Pre-warm the in-process moka agent cache so the first request for any active
        // agent hits the ~200 ns cache path instead of a 1–2 ms DB round-trip.
        // Non-fatal — a failure is logged and the server starts normally with a cold cache.
        match registry.warm_all_active().await {
            Ok(n) => tracing::info!(count = n, "agent cache pre-warmed at startup"),
            Err(e) => tracing::warn!(error = %e, "agent cache pre-warm failed (non-fatal)"),
        }

        let blocklist = Arc::new(RevocationBlocklist::load_from_db(pool.clone()).await?);
        // Spawn background pruning to evict expired JTI entries and prevent unbounded growth.
        Arc::clone(&blocklist).spawn_pruning_task();
        let sessions = Arc::new(SessionManager::new(pool.clone()));

        let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist.clone()));

        // OIDC JWKS verifier shared by the revision-push-token CI path and
        // the console operator path (OPEN-18 / RBAC-03d). Task K: the
        // documented `AGENTUM_OIDC_ALLOWED_ISSUERS` env var is now actually
        // read (it overrides `oidc_allowed_issuers` from agentum.yaml; both
        // unset → GitHub Actions default), alongside the insecure-issuer
        // opt-in, the in-cluster fetch override and the operator audiences
        // (see `agentum_authn::oidc_verifier` module docs).
        let oidc_config = agentum_authn::OidcVerifierConfig::from_env(&cfg.oidc_allowed_issuers)?;
        tracing::info!(
            allowed_issuers = ?oidc_config.allowed_issuers,
            insecure_issuers = ?oidc_config.insecure_issuers,
            operator_audiences = oidc_config.operator_audiences.len(),
            operator_audience_files = oidc_config.operator_audience_files.len(),
            "OIDC verifier configured"
        );
        let oidc_verifier = Arc::new(OidcVerifier::with_config(oidc_config)?);

        // Cedar policies live exclusively in
        // Postgres. The legacy flat-dir migrator and the
        // enforce-mode default-observe FS scanner used to run here;
        // both are gone.
        let certs_dir = PathBuf::from(&cfg.certs_dir);
        // Hoist `workspaces_pg_pool` above `PolicyEngine`
        // construction so the `UsageEmitter` (which writes
        // `usage_events` via the typed PgPool) can be wired into the
        // engine via `.with_usage_emitter`. Subsequent construction
        // sites (`ClickHouseAuditStore`, `agent_resolver`) reuse the
        // same pool; this keeps the per-replica connection budget
        // unchanged. `max_connections=4` matches the historical
        // default (cascade reads + resolver reads share the same
        // domain).
        let workspaces_pg_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .connect(&cfg.database_url)
            .await
            .map_err(|e| {
                AgentumError::Config(format!("PgPool for workspaces cascade reads failed: {e}"))
            })?;
        // Single emitter shared across `PolicyEngine`,
        // `ClickHouseAuditStore`, and route-handler call sites
        // (`AppState::usage_emitter`). Endpoint binaries that link
        // `agentum-audit` but have no API pool pass
        // `Arc::new(UsageEmitter::disabled())`.
        let usage_emitter = Arc::new(agentum_core::UsageEmitter::new(Some(
            workspaces_pg_pool.clone(),
        )));
        // Postgres is the only Cedar policy backend.
        // The engine pre-loads every tenant via `reload_all_from_store`
        // inside `PolicyEngine::new`, so there's no separate pre-warm
        // step here. Failures bubble up as `AgentumError::Gateway`.
        let policy_store = PgPolicyStore::new(pool.clone());
        // OPEN-31 — install the dimension-aware warm-up provider so the
        // engine's four cache warm-up sites fan out over each agent's top-N
        // active scope values (keyed to the same context_hash a live
        // dimension-bearing request hashes to) instead of writing a single
        // dimension-unaware entry. Reads existing `agent_schemas` +
        // `scope_index`; no migration. Agents with no S1 schema fall through
        // to the legacy empty-dimension warm-up.
        let scope_value_provider =
            agentum_authz::cache_warmup::PgScopeValueProvider::new(pool.clone());
        // R23 §6.4: stored rows are validated against the policy schema
        // with each agent's overlay (identity dimensions + tool
        // descriptors) and the tenant's mode on every reload. The rows
        // `PolicyEngine::new` pre-loaded were read before the provider
        // existed, so reload once to validate them.
        let policy = Arc::new(
            PolicyEngine::new(policy_store)
                .await?
                .with_usage_emitter(Arc::clone(&usage_emitter))
                .with_scope_value_provider(scope_value_provider)
                .with_schema_overlay_provider(agentum_authz::PgSchemaOverlayProvider::new(
                    pool.clone(),
                )),
        );
        if let Err(e) = policy.reload().await {
            // The pre-loaded (unvalidated) set stays in force: startup is
            // never made to fail by the validation pass itself.
            tracing::warn!(error = %e, "policy schema: startup re-validation reload failed");
        }

        let capability_issuer =
            Arc::new(CapabilityTokenIssuer::from_hex(&cfg.capability_secret_hex)?);
        let classifier = Arc::new(DataClassifier::new());

        // Y07 — canonical DLP detector for the server-side redaction-
        // health sampler. Loads the 14 patterns from `default.yaml` once;
        // cloned into spawned per-event sampler tasks at audit-ingest.
        let dlp_detector = Arc::new(agentum_dlp::Detector::default_builtins());

        // OPEN-06 — env-driven DLP policy. Wires the previously-dead
        // `DlpPolicy::from_env()` so credential families resolve to `Block`
        // and operators can tune via `AGENTUM__DLP_*`. Consulted by the
        // audit-ingest `sanitize_detail_json` path.
        let dlp_policy = agentum_dlp::DlpPolicy::from_env();

        let hitl = Arc::new(HumanApprovalGate::with_pool(
            Duration::from_secs(cfg.hitl_timeout_seconds),
            pool.clone(),
        ));
        // Restore pending approval requests that survived a server restart.
        hitl.load_pending_from_db().await;
        // clickhouse_url is guaranteed non-None by AgentumConfig::validate().
        let ch_url = cfg
            .clickhouse_url
            .as_ref()
            .expect("clickhouse_url required — validated at startup");
        tracing::info!(
            url = %ch_url,
            database = %cfg.clickhouse_database,
            "audit backend: ClickHouse"
        );
        // The audit store needs an `AgentResolver` handle so
        // `write_batch` and `insert_endpoint_batch` can populate the
        // new `workspace_id` / `project_id` columns. `workspaces_pg_pool`
        // was hoisted further up so the `usage_emitter` can be
        // wired into the `PolicyEngine` constructed before this point;
        // the resolver reuses that same pool.
        let agent_resolver = agentum_core::agent_resolver::AgentResolver::new(
            workspaces_pg_pool.clone(),
            50_000,
            Duration::from_secs(300),
        );

        // `lease_id → ProjectScope` resolver,
        // chained on top of `agent_resolver`.
        let vault_lease_resolver = agentum_core::resource_resolvers::VaultLeaseResolver::new(
            workspaces_pg_pool.clone(),
            agent_resolver.clone(),
            10_000,
            Duration::from_secs(300),
        );

        // `session_id → ProjectScope` resolver.
        let session_resolver = agentum_core::resource_resolvers::SessionResolver::new(
            workspaces_pg_pool.clone(),
            10_000,
            Duration::from_secs(300),
        );

        // `alert_id → ProjectScope` resolver.
        let alert_resolver = agentum_core::resource_resolvers::AlertResolver::new(
            workspaces_pg_pool.clone(),
            1024,
            Duration::from_secs(300),
        );

        // `proposal_id → ProjectScope` resolver.
        let policy_proposal_resolver =
            agentum_core::resource_resolvers::PolicyProposalResolver::new(
                workspaces_pg_pool.clone(),
                agent_resolver.clone(),
                10_000,
                Duration::from_secs(300),
            );

        // Endpoint-plane `device_id → ProjectScope` resolver.
        let device_resolver = agentum_core::device_resolver::DeviceResolver::new(
            workspaces_pg_pool.clone(),
            25_000,
            Duration::from_secs(300),
        );

        // TB1-followup — `tenant_id → tier` resolver. Owned solely by the
        // audit store so `write_batch` can stamp `tenant_tier` on every row,
        // making the per-tier ClickHouse TTL (free=30d / starter=90d) fire.
        let tier_resolver = agentum_core::tenant_tier_resolver::TenantTierResolver::new(
            workspaces_pg_pool.clone(),
            10_000,
            Duration::from_secs(300),
        );

        // Build a single `Arc<ClickHouseAuditStore>` so we can
        // erase it to two trait-object views (`AuditStore` and
        // `ScopeAuditQuery`) without duplicating the allocation.
        // The audit store also carries the shared `UsageEmitter`
        // so `write_batch` can emit one `audit.event` row per
        // (tenant, workspace, project) scope tuple per batch.
        let ch_store: Arc<ClickHouseAuditStore> = Arc::new(ClickHouseAuditStore::new(
            ch_url,
            &cfg.clickhouse_database,
            tenant_schema_store.clone(),
            agent_resolver.clone(),
            // Device-keyed scope resolution for the
            // endpoint audit writer. Same `device_resolver` the
            // pg_notify bridge invalidates; shared cache across the
            // audit-write path and any other endpoint-plane consumer.
            device_resolver.clone(),
            Arc::clone(&usage_emitter),
            tier_resolver,
        ));
        // Best-effort schema + analytics MV init at startup — idempotent DDL.
        // Non-fatal: server boots normally if ClickHouse is unreachable; the
        // FlightRecorder's DLQ will buffer events until connectivity is restored.
        if let Err(e) = ch_store.ensure_schema().await {
            tracing::warn!("ClickHouse schema init failed (non-fatal): {e}");
        } else if let Err(e) = ch_store.ensure_analytics_schema().await {
            tracing::warn!("ClickHouse analytics MV init failed (non-fatal): {e}");
        } else {
            tracing::info!("ClickHouse schema + analytics MV ready");
        }
        // Best-effort init of the endpoint audit durability table.
        // Non-fatal: route layer's insert path tolerates a missing table
        // (logs + metric, falls back to in-memory ring) so server boot is
        // never blocked on ClickHouse availability.
        if let Err(e) = ch_store.ensure_endpoint_audit_schema().await {
            tracing::warn!("ClickHouse endpoint_audit_events init failed (non-fatal): {e}");
        }
        let scope_audit_query: Arc<dyn ScopeAuditQuery> = ch_store.clone();
        // Typed view of the same allocation so the schema-install
        // handler can call inherent methods. Trait-erase below.
        let audit_ch_store: Arc<ClickHouseAuditStore> = ch_store.clone();
        // Same allocation, erased to the EndpointDurableStore trait.
        let endpoint_durable: Arc<dyn agentum_audit::EndpointDurableStore> = ch_store.clone();
        let unified_events: Arc<dyn agentum_audit::unified::UnifiedEventStore> = ch_store.clone();
        let audit_store: Arc<dyn AuditStore> = ch_store;

        // Wire the masking pipeline with a
        // DB-backed per-tenant key provider. The bootstrap salt is only
        // consulted on DB outage; under normal operation every event
        // picks up its tenant's provisioned salt.
        let tenant_audit_keys = Arc::new(DbTenantKeyProvider::new(pool.clone(), encryptor.clone()));
        // Bootstrap salt derived from the root encryption key. Static
        // across the process lifetime — only used if DB provisioning
        // temporarily fails. Derived via the encryptor's
        // purpose-key helper so the salt is identical whether the root
        // came from `AGENTUM_ENCRYPTION_KEY_HEX` or a KMS Decrypt call.
        let bootstrap_salt = encryptor.derive_purpose_key(b"agentum-audit-bootstrap-salt-v1");
        // Profile-driven masking policy. Warm every
        // tenant row that already has a profile so the first event
        // after boot already uses the right floor. Warm failure is
        // logged; provider falls back to `standard` on cache miss.
        let compliance_policies = Arc::new(DbCompliancePolicyProvider::new(pool.clone()));
        match compliance_policies.warm_all().await {
            Ok(n) => tracing::info!(count = n, "compliance policy cache pre-warmed at startup"),
            Err(e) => tracing::warn!(
                error = %e,
                "compliance policy warm-up failed (non-fatal; using standard default)"
            ),
        }
        // Per-tenant custom classification rules. Warm
        // every tenant that has at least one rule configured so the first
        // audit event after boot already sees the right per-label tags.
        let custom_classifications = Arc::new(DbCustomClassifications::new(pool.clone()));
        match custom_classifications.warm_all().await {
            Ok(n) => tracing::info!(
                count = n,
                "custom classifications cache pre-warmed at startup"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "custom classifications warm-up failed (non-fatal; tenants \
                 will only see the built-in PII scanner until a CRUD write \
                 reloads their rules)"
            ),
        }
        let pricing_book = Arc::new(arc_swap::ArcSwap::from_pointee(
            agentum_audit::PricingBook::from_models(cfg.pricing_models.clone()),
        ));
        let audit_pipeline = Arc::new(
            AuditPipeline::new(
                bootstrap_salt,
                compliance_policies.clone(),
                tenant_audit_keys.clone(),
            )
            .with_custom_classifications(custom_classifications.clone())
            .with_pricing(pricing_book.clone()),
        );
        // Hash-chained integrity writer is a sibling of the
        // audit store. Uses the same PG pool we already have (migration 053
        // created audit_integrity on PG). Wired into the FlightRecorder so
        // every successful batch emits its merkle commitment.
        // Ed25519 signer for integrity rows. Cloned onto
        // AppState (`integrity_signer`) so the evidence-pack exporter can sign
        // its manifest with the same per-tenant key.
        // Build vault service — default to static fallback provider. Constructed
        // BEFORE the integrity signer (moved up for M1-A2) so the anchor keyring
        // can fetch its Vault-backed key here.
        let lease_tracker = Arc::new(LeaseTracker::new(pool.clone()));
        Arc::clone(&lease_tracker).spawn_eviction_task();
        let vault_provider: Arc<dyn agentum_vault::CredentialProvider> = {
            match cfg.vault_backend.as_str() {
                "hashicorp" => {
                    let addr = cfg
                        .vault_hashicorp_addr
                        .clone()
                        .unwrap_or_else(|| "http://localhost:8200".into());
                    let token = cfg.vault_hashicorp_token.clone().unwrap_or_default();
                    let mount = cfg.vault_hashicorp_mount.clone();
                    Arc::new(agentum_vault::HashiCorpVaultProvider::new(
                        addr,
                        token,
                        mount,
                        lease_tracker.clone(),
                        cfg.vault_credential_ttl_seconds,
                    ))
                }
                "aws" => {
                    let region = cfg
                        .vault_aws_region
                        .clone()
                        .unwrap_or_else(|| "us-east-1".into());
                    let access_key = cfg.vault_aws_access_key_id.clone().unwrap_or_default();
                    let secret_key = cfg.vault_aws_secret_access_key.clone().unwrap_or_default();
                    let session_token = cfg.vault_aws_session_token.clone();
                    Arc::new(agentum_vault::AwsSecretsManagerProvider::new(
                        region,
                        access_key,
                        secret_key,
                        session_token,
                        lease_tracker.clone(),
                        cfg.vault_credential_ttl_seconds,
                    ))
                }
                "azure" => {
                    let url = cfg
                        .vault_azure_url
                        .clone()
                        .unwrap_or_else(|| "https://vault.vault.azure.net".into());
                    let tenant_id = cfg.vault_azure_tenant_id.clone().unwrap_or_default();
                    let client_id = cfg.vault_azure_client_id.clone().unwrap_or_default();
                    let client_secret = cfg.vault_azure_client_secret.clone().unwrap_or_default();
                    Arc::new(agentum_vault::AzureKeyVaultProvider::new(
                        url,
                        tenant_id,
                        client_id,
                        client_secret,
                        lease_tracker.clone(),
                        cfg.vault_credential_ttl_seconds,
                    ))
                }
                "gcp" => {
                    let project = cfg.vault_gcp_project.clone().unwrap_or_default();
                    // Inline JSON takes precedence; otherwise read the key file
                    // at the configured path. When neither is present, fall
                    // back to GCE/GKE workload identity.
                    let sa_json = match cfg.vault_gcp_sa_key_json.clone() {
                        Some(json) if !json.trim().is_empty() => Some(json),
                        _ => match cfg.vault_gcp_sa_key_path.as_deref() {
                            Some(path) if !path.trim().is_empty() => {
                                Some(std::fs::read_to_string(path).map_err(|e| {
                                    AgentumError::Config(format!(
                                        "failed to read vault_gcp_sa_key_path '{path}': {e}"
                                    ))
                                })?)
                            }
                            _ => None,
                        },
                    };
                    match sa_json {
                        Some(json) => Arc::new(
                            agentum_vault::GcpSecretsManagerProvider::new_with_service_account(
                                project,
                                &json,
                                lease_tracker.clone(),
                                cfg.vault_credential_ttl_seconds,
                            )?,
                        ),
                        None => Arc::new(
                            agentum_vault::GcpSecretsManagerProvider::new_with_workload_identity(
                                project,
                                lease_tracker.clone(),
                                cfg.vault_credential_ttl_seconds,
                            ),
                        ),
                    }
                }
                _ => {
                    // "static" or any other value — fall back to static provider
                    Arc::new(StaticFallbackProvider::new(
                        registry.clone(),
                        encryptor.clone(),
                        lease_tracker.clone(),
                        cfg.vault_credential_ttl_seconds,
                    ))
                }
            }
        };
        let vault = Arc::new(VaultService::new(vault_provider, lease_tracker));

        // M1-A2: build the audit-integrity trust anchor keyring from
        // Vault-else-env BEFORE the integrity signer, so the signer can emit an
        // anchor cert on every freshly-minted verifying-key row. Never panics on
        // a missing anchor (owner decision D2 = transition-degrade): an
        // unanchored deploy yields `is_configured() == false` and verify degrades.
        let audit_anchor_keyring = Arc::new(
            Self::build_audit_anchor_keyring(cfg, vault.as_ref())
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        error = %e,
                        "M1 audit anchor keyring failed to build; running UNANCHORED \
                         (verify degrades). Configure AGENTUM_AUDIT_ANCHOR_KEY \
                         or the Vault anchor ref to anchor this deploy."
                    );
                    AnchorKeyring::empty()
                }),
        );
        if !audit_anchor_keyring.is_configured() {
            tracing::warn!(
                "M1: no audit-integrity trust anchor configured — deploy is UNANCHORED. \
                 The audit verifying-key trust root remains the DBA-writable \
                 audit_integrity_keys table until an anchor is provisioned."
            );
        }
        // M1-D: resolve the non-DB KEK that envelope-encrypts the persisted
        // per-tenant signing keys. No KEK → None → the signer keeps today's
        // ephemeral behavior (mint fresh per restart) with a one-time boot WARN
        // (backward compat — never hard-fail an unconfigured deploy). A malformed
        // KEK is fatal to persistence and surfaces as an Err → WARN + degrade to
        // ephemeral rather than silently trusting a bad KEK.
        let audit_signing_kek = Self::build_audit_signing_kek(cfg, vault.as_ref())
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    error = %e,
                    "M1-D audit signing-key KEK failed to resolve; audit signing keys \
                     stay EPHEMERAL (re-minted per restart). Fix AGENTUM_AUDIT_SIGNING_KEK \
                     or the Vault signing-KEK ref to enable persistent signing keys."
                );
                None
            });
        if audit_signing_kek.is_none() {
            tracing::warn!(
                "M1-D: no audit signing-key KEK configured — per-tenant audit signing \
                 keys are EPHEMERAL (re-minted on every restart; signing_key_enc stays \
                 NULL). Configure AGENTUM_AUDIT_SIGNING_KEK (32-byte hex) or the Vault \
                 signing-KEK ref to persist + reuse signing keys across restarts."
            );
        }
        let integrity_signer: Arc<dyn IntegritySigner> =
            Arc::new(DbIntegritySigner::with_signing_kek(
                pool.clone(),
                audit_anchor_keyring.clone(),
                audit_signing_kek,
            ));
        let audit_integrity: Arc<dyn IntegrityStore> = Arc::new(DbIntegrityStore::new(
            pool.clone(),
            integrity_signer.clone(),
        ));
        let recorder = Arc::new(FlightRecorder::with_pipeline_and_integrity(
            audit_store.clone(),
            audit_pipeline,
            audit_integrity.clone(),
        ));
        // Facade wrapper around the recorder. Same Arc backing.
        let audit_emitter = Arc::new(AuditEmitter::new(recorder.clone()));

        // Wire the PolicyEngine reload callback to the FlightRecorder
        // so every MEANINGFUL reload — regardless of trigger (route
        // handler, FS watcher, PG LISTEN peer, default-policy writer,
        // bundle puller) — emits a `PoliciesReloaded` audit event with
        // the hash transition. Set-once via `OnceLock` (subsequent calls
        // no-op), so we can safely call this even if AppState::new ever
        // runs more than once in tests.
        //
        // **Noise suppression at the emit boundary** (catches the
        // user-reported "many policies reloaded events flooding audit"
        // case): if `notice.old_hash == Some(notice.new_hash)`, the
        // reload was a no-op — same content before and after. The
        // engine's content-hash check in `reload()` is supposed to
        // short-circuit these (file_hashes Mutex compare at policy.rs
        // line ~847), but `reload_tenant` and `load_inline` don't
        // have the same short-circuit, and a future caller might
        // bypass the check entirely. Suppressing here is the audit-
        // trail backstop. Bootstrap events (old_hash = None) are
        // ALWAYS emitted regardless because they represent the
        // engine's initial state, which auditors do want.
        //
        // A second-layer defense (`bootstrap_emitted` flag on
        // PolicyEngine itself) prevents the bootstrap path from
        // firing twice for the same engine. Both fixes ship together
        // — either alone is sufficient to stop the specific flood
        // the user caught.
        {
            let recorder_for_cb = Arc::clone(&audit_emitter);
            let pool_for_cb = pool.clone();
            policy.set_reload_callback(Arc::new(move |notice| {
                // No-op reload guard: suppress audit emit when the
                // reload didn't actually change anything. Skipping the
                // pg_notify on no-ops terminates the self-NOTIFY ring:
                // a LISTEN handler that triggered the reload sees the
                // same hash on its own engine, the callback short-
                // circuits, and we don't re-broadcast.
                if notice.old_hash == Some(notice.new_hash) {
                    tracing::trace!(
                        tenant_id = %notice.tenant_id,
                        "policy reload callback: no-op (old_hash == new_hash); suppressing audit event"
                    );
                    return;
                }
                let old_hex = notice
                    .old_hash
                    .map(|h| agentum_authz::policy_hash_hex(&h))
                    .unwrap_or_default();
                let new_hex = agentum_authz::policy_hash_hex(&notice.new_hash);
                recorder_for_cb.emit_blocking(agentum_core::models::audit::AuditEvent {
                    event_type:
                        agentum_core::models::audit::AuditEventType::PoliciesReloaded,
                    tenant_id: notice.tenant_id.clone(),
                    actor: "system:policy-engine".to_string(),
                    outcome: "reloaded".to_string(),
                    policy_hash: new_hex.clone(),
                    detail: serde_json::json!({
                        "old_policy_hash": old_hex,
                        "new_policy_hash": new_hex,
                        "generation": notice.generation,
                        "policy_count": notice.policy_count,
                        "trigger": "engine_reload_callback",
                    }),
                    ..agentum_core::models::audit::AuditEvent::default()
                });

                // Fan out the reload to peer replicas (other
                // API workers + the gateway) via PG NOTIFY. The callback
                // itself runs synchronously inside the reload path; the
                // notify is fire-and-forget on a tokio task so the
                // origin's reload latency stays unchanged.
                //
                // Payload is the tenant id for per-tenant reloads. The
                // engine's reload() (system tenant) carries the system
                // tenant id, which peers reload-tenant on naturally.
                let pool = pool_for_cb.clone();
                let payload = notice.tenant_id.clone();
                tokio::spawn(async move {
                    agentum_authz::notify_policy_peers(&pool, &payload).await;
                });
            }));
        }

        // Backfill the audit trail for every tenant the pre-warm loop
        // loaded above. Pre-warm runs BEFORE `set_reload_callback` here
        // (the recorder it captures doesn't exist yet at that point),
        // so without this reconciliation pass the audit log shows zero
        // `PoliciesReloaded` events for a freshly booted process. Emits
        // one synthetic event per loaded tenant with `old_hash=None`,
        // marking it as a bootstrap snapshot rather than a delta. See
        // `PolicyEngine::emit_bootstrap_observation` for full semantics.
        // Metric counters are not re-emitted (they already ran during
        // pre-warm, now that `init_prometheus` is installed at the top
        // of this function).
        policy.emit_bootstrap_observation();

        let kill_switch = Arc::new(KillSwitch::new(
            registry.clone(),
            blocklist.clone(),
            recorder.clone(),
            pool.clone(),
        ));

        // Pass blocklist + verifier so rotation atomically revokes old sessions and
        // invalidates the stale DecodingKey — closing the 10-min claim-cache bypass window.
        // The rotator no longer takes a FlightRecorder; audit emission
        // for `rotate_credentials` is owned by the API layer
        // (`routes/agents.rs::rotate_credentials`). See
        // `crates/agentum-lifecycle/src/credential_rotator.rs` for the rationale.
        let rotator = Arc::new(CredentialRotator::new(
            registry.clone(),
            encryptor.clone(),
            blocklist.clone(),
            verifier.clone(),
        ));
        // The AppState-level reviewer uses the system tenant as default.
        // Per-request tenant scoping is applied at the route handler level.
        let reviewer = Arc::new(AccessReviewer::new(
            registry.clone(),
            cfg.access_review_days,
            agentum_core::SYSTEM_TENANT_ID_STR,
        ));

        let shadow_detector = Arc::new(ShadowDetector::new(pool.clone()));

        // F-27: build the suppression evaluator BEFORE the notifier so
        // operator-direct (system-bridge) alerts written via the notifier's
        // `insert_with_dedup` path are gated by suppression too — not just the
        // AlertSink/rule-engine path. (The same Arc is reused for the AlertSink
        // wiring + the AppState field below.)
        let suppression_evaluator = Arc::new(SuppressionEvaluator::new(pool.clone()));
        let notifier = Arc::new(
            AlertNotifier::new(pool.clone(), cfg.alert_webhook_url.clone())
                .with_suppression(suppression_evaluator.clone()),
        );

        let delegation_issuer = Arc::new(DelegationIssuer::new(3));

        let mcp_sessions = Arc::new(McpSessionStore::new(pool.clone()));
        let mcp_server_store = Arc::new(McpServerStore::new(pool.clone(), (*encryptor).clone()));

        // (vault service is now constructed earlier — before the integrity signer
        // — so the M1-A2 anchor keyring, which may fetch its key from Vault, is
        // available at signer-construction time.)

        // Build Redis client if configured — used for L2 route cache and JWT revocation.
        let redis_opt: Option<RedisCache> = if let Some(ref redis_url) = cfg.redis_url {
            match RedisCache::connect(redis_url, cfg.redis_password.as_deref()).await {
                Ok(r) => {
                    tracing::info!(url = %redis_url, "Redis L2 cache connected");
                    Some(r)
                }
                Err(e) => {
                    tracing::warn!("Redis connection failed, falling back to moka-only cache: {e}");
                    None
                }
            }
        } else {
            None
        };

        let route_cache = Arc::new(match redis_opt.as_ref() {
            Some(r) => RouteCache::new_with_redis(r.clone()),
            None => RouteCache::new_local(),
        });

        let jwt_revocation_cache = redis_opt
            .as_ref()
            .map(|r| Arc::new(JwtRevocationCache::new(r.clone())));
        // Keep a raw Redis handle for background workers (SimHash dedup, etc.)
        let redis = redis_opt;

        // scylla_nodes is optional — ScyllaDB is write-only with no reader outside
        // `crates/agentum-scylla` (Postgres remains authoritative). When nodes ARE
        // configured, connect + schema failure still fails boot (today's behaviour).
        let scylla = if cfg.scylla_nodes.is_empty() {
            tracing::info!("scylla disabled — scylla_nodes is empty");
            None
        } else {
            let scylla_pool = ScyllaPool::connect(&cfg.scylla_nodes, &cfg.scylla_keyspace)
                .await
                .map_err(|e| AgentumError::Config(format!("ScyllaDB connection failed: {e}")))?;
            tracing::info!(
                nodes = ?cfg.scylla_nodes,
                keyspace = %cfg.scylla_keyspace,
                "ScyllaDB pool connected"
            );
            scylla_pool
                .apply_schema()
                .await
                .map_err(|e| AgentumError::Config(format!("ScyllaDB schema setup failed: {e}")))?;
            Some(Arc::new(scylla_pool))
        };

        // Shared JWKS cache — the verifier borrows a clone so AppState-level
        // invalidation (dashboard / CLI "Refresh JWKS") and hot-path
        // verification both hit the same entries. `JwksCache::clone` shares
        // the underlying moka cache via `Arc` internally, so both handles
        // see the same key set. TTL is driven by the deployment config.
        let jwks_cache = JwksCache::with_ttl(cfg.jwks_cache_ttl_seconds);
        let user_token_verifier = Arc::new(UserTokenVerifier::new(jwks_cache.clone()));
        let jwks_cache = Arc::new(jwks_cache);

        // Build the proposal webhook dispatcher before the struct literal so
        // we can share the `recorder` Arc with it and still `recorder` into
        // the struct below without fighting the borrow checker.
        let proposal_webhooks = Arc::new(ProposalWebhookDispatcher::new(recorder.clone()));
        // Generic per-tenant event webhook dispatcher.
        // `spawn()` is called by `spawn_background_tasks` *after* the Arc
        // lands in AppState so tests that build AppState without calling
        // `spawn_background_tasks` don't start the subscriber task.
        let tenant_webhooks =
            Arc::new(TenantWebhookDispatcher::new(pool.clone(), recorder.clone()));

        // R38 — process-local effective add-on enable-state cache. Starts
        // empty; warmed by `run_addon_state_reload_bridge` (PgListener) and on
        // first read. Reads are fail-OPEN on a cold entry so enforcement is
        // never silently disabled before the cache warms. Constructed here so
        // the SIEM dispatcher and (below) the rule engine can share it.
        let addon_state_cache = Arc::new(agentum_core::addons::AddonStateCache::new());

        let siem_dispatcher = Arc::new(
            SIEMDispatcher::new(pool.clone(), encryptor.clone())
                .with_addon_state_cache(addon_state_cache.clone()),
        );

        // Tiered retention engine. The cold directory
        // defaults to `./retention` so on-prem single-tenant
        // deployments work with zero config; the per-tenant override
        // lives in `tenant_settings.retention_cold_storage_dir`
        // (migration 056).
        let default_cold_dir = cfg
            .retention_cold_storage_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("./retention"));
        // Create the directory eagerly; if permissions are wrong we'd
        // rather surface it at startup than mid-tick.
        if let Err(e) = std::fs::create_dir_all(&default_cold_dir) {
            tracing::warn!(
                dir = %default_cold_dir.display(),
                error = %e,
                "retention: cold-tier directory create failed (non-fatal); run_tick will retry"
            );
        }
        let retention_config = RetentionConfig::new(default_cold_dir.clone());
        let retention_resolver = Arc::new(DbRetentionPolicyResolver::new(
            pool.clone(),
            retention_config.clone(),
        ));
        let retention = Arc::new(RetentionEngine::new(
            audit_store.clone(),
            retention_resolver,
            recorder.clone(),
            retention_config,
            tenant_audit_keys.clone(), // cold-tier encryption
            pool.clone(),              // legal-hold checks
        ));

        // GDPR Article 17 erasure engine.  Dispatches
        // the destructive UPDATE through the same `audit_store` that
        // writes new events, so the sweeper is backend-agnostic
        // (DbAuditStore = PG, ClickHouseAuditStore = CH).
        //
        // W4 B4: enable the cold-tier pass so an approved erasure also reaches
        // the subject's events that have aged into the encrypted cold JSONL.
        // Uses the SAME per-tenant DEK provider + cold directory the retention
        // engine writes with, so the crypto path is bit-identical.
        let erasure = Arc::new(
            ErasureEngine::new(pool.clone(), audit_store.clone(), recorder.clone()).with_cold_tier(
                agentum_audit::ColdSweepConfig {
                    key_provider: tenant_audit_keys.clone(),
                    cold_dir: default_cold_dir.clone(),
                },
            ),
        );

        // Anomaly-detection engine. `spawn()` is deferred
        // to `spawn_background_tasks` so tests that construct AppState
        // don't leak a long-lived subscriber task. `NoGeoResolver` keeps
        // the `new_geo` rule dormant until an operator configures a
        // real geo provider.
        let anomaly_resolver = Arc::new(DbAnomalyTenantResolver::new(pool.clone()));
        // Anomaly state persistence requires a PgPool (not
        // AnyPool) because sqlx 0.7's chrono::DateTime bindings are
        // Postgres-specific. Connect a separate pool from the same URL.
        let pg_pool_for_anomaly = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2) // Anomaly persistence uses 1 conn every 60s.
            .connect(&cfg.database_url)
            .await
            .map_err(|e| {
                AgentumError::Config(format!("PgPool for anomaly persistence failed: {e}"))
            })?;
        let anomaly = Arc::new(
            AnomalyEngine::new(
                recorder.clone(),
                anomaly_resolver.clone(),
                Arc::new(NoGeoResolver),
            )
            .with_persistence(pg_pool_for_anomaly),
        );

        // Alert-rule registry + streaming engine. `spawn()`
        // is deferred to `spawn_background_tasks` (mirrors `anomaly`) so
        // AppState-only test fixtures don't leak a subscriber task. The
        // registry's full load + the engine's `restore_state()` run there
        // too. A dedicated PgPool (typed chrono bindings) backs the
        // slice-ring state-snapshot/restore path (migration 103).
        let rule_registry = Arc::new(RuleRegistry::new());
        let pg_pool_for_rules = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&cfg.database_url)
            .await
            .map_err(|e| {
                AgentumError::Config(format!("PgPool for alert-rule state failed: {e}"))
            })?;
        // Suppression evaluator (Z10 / R37). Built before the AlertSink so
        // the streaming-plane sink consults it on every fire. Warmed once
        // here so the first fire does not pay the cold-cache SELECT; a
        // warm failure is logged but non-fatal (the next CRUD reload
        // converges, and an empty cache simply suppresses nothing).
        // (F-27: the evaluator is constructed earlier now so the notifier
        // shares the same Arc — its system-bridge alerts get suppressed too.)
        if let Err(e) = suppression_evaluator.reload_all().await {
            tracing::warn!(error = %e, "Z10: initial suppression-rule warm failed; starting empty");
        }
        let rule_engine = Arc::new(
            RuleEngine::new(
                rule_registry.clone(),
                AlertSink::new(notifier.clone(), recorder.clone())
                    .with_pool(pool.clone())
                    .with_suppression(suppression_evaluator.clone())
                    // OPEN-45 (S04): route fired alerts to per-rule named sinks.
                    .with_sink_dispatcher(siem_dispatcher.clone()),
            )
            .with_persistence(pg_pool_for_rules)
            .with_addon_state_cache(addon_state_cache.clone()),
        );

        // Postgres-typed pool for the addon resolver. The resolver
        // uses PG-specific `unnest($1::text[])` and binds typed `Uuid` /
        // `Vec<String>` params that AnyPool's runtime encoder rejects.
        // Capacity 2 matches `pg_pool_for_anomaly` / `pg_pool_for_rules`
        // — each PATCH issues two resolver calls and the resolver itself
        // is a single CTE round trip, so two connections covers concurrency.
        let addon_pg_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&cfg.database_url)
            .await
            .map_err(|e| AgentumError::Config(format!("PgPool for addon resolver failed: {e}")))?;

        // `workspaces_pg_pool` + `agent_resolver` were
        // hoisted above the `ch_store` construction so
        // the audit store can borrow the resolver. Both bindings are in
        // scope here.

        // Postgres-typed pool for audit-management reads that
        // decode `BOOLEAN` columns (`audit_capture_triggers.active`). Audit
        // routes are admin-only and low-frequency, so `max_connections=2`
        // is sufficient. Total pool budget per replica: `pool` (max=20
        // default) + 4 sidecars (2+2+4+2) = ~30, well under Postgres
        // `max_connections=100`.
        //
        // TODO: retire when state.pool becomes a typed PgPool.
        let audit_pg_pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&cfg.database_url)
            .await
            .map_err(|e| {
                AgentumError::Config(format!("PgPool for audit-management reads failed: {e}"))
            })?;

        // S3-12 — capability effective-set cache. L2 (Scylla-backed) is
        // deferred; v1 runs L1 + L3 only. The read routes don't consult
        // this yet (recompute-on-read at reference scale), but the toggle
        // write path (S3-11) + SSE invalidator (S3-17) will.
        let capability_cache = Arc::new(EffectiveSetCache::new(None, workspaces_pg_pool.clone()));

        // S3-13 — audit channel adapter for the capability toggle write
        // path. The `agentum-capabilities` crate exposes a local
        // `AuditEmit` trait so it doesn't depend on `agentum-audit`; the
        // adapter wraps the shared `AuditEmitter` facade (OPEN-39) and maps
        // each `CapabilityToggledEvent` onto an `AuditEvent` push.
        let audit_emit: Arc<dyn AuditEmit> = Arc::new(
            crate::routes::capabilities::CapabilityAuditAdapter::new(audit_emitter.clone()),
        );

        // RBAC-03d (R-HIGH1) — open-window WARN. When operator-OIDC
        // verification is disabled but platform operators (support/auditor/
        // superadmin) exist, a holder of `operator_secret` (or a compromised
        // BFF) could mint a platform HMAC that no OIDC token has to back.
        // Surface that as a one-time startup warning. Best-effort: never fail
        // boot on the probe query.
        let require_oidc_for_operator = std::env::var("AGENTUM_REQUIRE_OIDC_FOR_OPERATOR")
            .map(|v| {
                let v = v.trim();
                v == "1" || v.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false);
        if !require_oidc_for_operator {
            warn_if_platform_operators_unverified(&pool).await;
        }

        Ok(Self {
            registry,
            tenant_schema_store,
            tenant_schema_dao,
            scope_index_store,
            blocklist,
            sessions,
            verifier,
            oidc_verifier,
            policy,
            capability_issuer,
            classifier,
            dlp_detector,
            dlp_policy,
            hitl,
            recorder,
            audit_emitter,
            audit_store,
            audit_ch_store,
            scope_audit_query,
            endpoint_durable,
            unified_events,
            audit_integrity,
            integrity_signer,
            audit_anchor_keyring,
            kill_switch,
            rotator,
            reviewer,
            shadow_detector,
            notifier,
            delegation_issuer,
            mcp_sessions,
            mcp_server_store,
            vault,
            pool,
            addon_pg_pool,
            addon_state_cache,
            workspaces_pg_pool,
            audit_pg_pool,
            prometheus: crate::metrics::init_prometheus(),
            rate_limiter: Arc::new(AgentRateLimiter::new(1000)),
            audit_query_limiter: Arc::new(AgentRateLimiter::new(120)),
            vault_resolve_limiter: Arc::new(AgentRateLimiter::new(60)),
            hitl_tx: tokio::sync::broadcast::channel::<()>(16).0,
            alerts_tx: tokio::sync::broadcast::channel::<()>(16).0,
            // Capacity 64: audit emits more frequently than HITL/alerts and
            // a slow consumer should still see most ticks before lagging.
            // Lagged subscribers are coalesced (we send one Event::default
            // per recv whether the rx saw a single tick or N missed ticks),
            // so a higher capacity just smooths bursts.
            audit_tx: tokio::sync::broadcast::channel::<()>(64).0,
            // Typed schema-install broadcast. Capacity 64 mirrors
            // the policy SSE plane; lagged SDK subscribers receive an
            // `event: lagged` notification and force-refetch via REST.
            schema_tx:
                tokio::sync::broadcast::channel::<crate::routes::schema::SchemaInstalledEvent>(64).0,
            operator_secret: hex::decode(&cfg.operator_secret_hex)
                .map_err(|e| AgentumError::Config(format!("operator_secret_hex: {e}")))?,
            // PDPC-B2: the service-principal secret is env-driven and MUST be
            // distinct from the operator secret. Decode best-effort: an
            // unset/invalid value yields an empty key, and an empty key makes
            // `verify_service_header` reject every service credential — the
            // dual-accept legacy operator path keeps pullers working until the
            // service secret is provisioned. We do not fail boot on it during
            // the rollout window.
            service_secret: std::env::var("AGENTUM_SERVICE_SECRET_HEX")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .and_then(|s| hex::decode(&s).ok())
                .unwrap_or_default(),
            api_keys: cfg.api_keys.clone(),
            scoped_admin_keys_enabled: cfg.scoped_admin_keys_enabled,
            allow_system_tenant_operators: cfg.allow_system_tenant_operators,
            // OPEN-18 — strict-mode flag is env-driven (default off so the
            // HMAC-only migration window keeps working). `1` / `true` enable it.
            // Computed above so the RBAC-03d open-window WARN can reuse it.
            require_oidc_for_operator,
            // PDPC-B6 — env-driven flag (read the same way as
            // AGENTUM_SERVICE_SECRET_HEX / AGENTUM_REQUIRE_OIDC_FOR_OPERATOR).
            // Default off keeps the PDPC-B2 dual-accept window OPEN so an
            // un-migrated fleet is not broken; `1` / `true` closes it.
            service_auth_strict: std::env::var("AGENTUM_SERVICE_AUTH_STRICT")
                .map(|v| {
                    let v = v.trim();
                    v == "1" || v.eq_ignore_ascii_case("true")
                })
                .unwrap_or(false),
            quota_enforcement_mode: cfg.quota_enforcement_mode,
            license_mode: cfg.license_mode,
            self_service_signup: cfg.self_service_signup,
            dashboard_url: cfg.dashboard_url.clone(),
            signup_rate_limiter: Arc::new(SignupRateLimiter::new()),
            gateway_mode: cfg.gateway_mode.clone(),
            route_cache,
            jwt_revocation_cache,
            redis,
            scylla,
            db_api_key_cache: Arc::new(DbApiKeyCache::new()),
            jwks_cache,
            user_token_verifier,
            policy_cache: Cache::builder()
                .max_capacity(4096)
                .time_to_live(Duration::from_secs(1))
                .build(),
            effective_actions_cache: crate::middleware::scope_access::EffectiveActionsCache::new(),
            agent_resolver,
            vault_lease_resolver,
            session_resolver,
            alert_resolver,
            policy_proposal_resolver,
            device_resolver,
            capability_cache,
            audit_emit,
            usage_emitter,
            policy_generation: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            simulate_cache_max_age_seconds: cfg.simulate_cache_max_age_seconds,
            encryptor,
            revisions_cipher,
            webauthn,
            certs_dir,
            siem_metrics: Arc::new(DashMap::new()),
            proposal_webhooks,
            tenant_webhooks,
            siem_dispatcher,
            tenant_audit_keys,
            compliance_policies,
            custom_classifications,
            retention,
            retention_run_on_startup: cfg.retention_run_on_startup,
            rekey_on_startup: cfg.rekey_on_startup,
            erasure,
            anomaly,
            rule_registry,
            rule_engine,
            suppression_evaluator,
            rule_listener_db_url: cfg.database_url.clone(),
            incident_snapshot_auto_capture_failures: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            anomaly_resolver,
            bundle_puller: parking_lot::RwLock::new(Arc::new(
                agentum_policy_bundle::HttpsBundlePuller::new(),
            )),
            audit_access_dedup: Cache::builder()
                .max_capacity(1024)
                .time_to_live(Duration::from_secs(300))
                .build(),
            audit_ingest_limiters: Arc::new(DashMap::new()),
            audit_ingest_quotas: Arc::new(DashMap::new()),
            audit_ingest_throttle_dedup: SyncCache::builder()
                .max_capacity(1024)
                .time_to_live(Duration::from_secs(60))
                .build(),
            audit_ingest_nonce_cache: Arc::new(DashMap::new()),
            live_revision_cache: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(30))
                .build(),
            audit_schema_registry: Arc::new(
                agentum_core::models::audit_schemas::SchemaRegistry::new(),
            ),
            pricing: pricing_book,
        })
    }
}

/// Resolve the root `CredentialEncryptor` via the configured
/// KMS provider. `kms_provider = "local"` (default) reads the hex key from
/// config exactly as before. Non-local backends unwrap a wrapped data key at
/// boot; the unwrapped bytes feed `CredentialEncryptor::from_bytes` and never
/// leave this function in plaintext form.
/// Boot-time schema probe. Asserts that the tables this binary depends
/// on exist with the columns we touch. The probe is a `LIMIT 0` read per
/// table — sub-millisecond per check, no row data fetched.
///
/// Why this exists
/// ---------------
/// The repo ships a `migrations/` directory (Postgres, applied by `make
/// migrate` → `sqlx migrate run`). If a deploy skips that step, every
/// CREATE TABLE in `migrations/082+` is missing, and the affected API
/// endpoint will 500 the first time it's called — sometimes hours after
/// startup, with no operational hint about what went wrong.
///
/// Failing fast with a clear "run `make migrate`" message at boot
/// surfaces the misconfiguration in CI / canary / k8s-readiness logs
/// where it can be fixed before any real traffic arrives.
///
/// The probe is intentionally narrow: only tables this codebase OWNS
/// and depends on. We do not validate every column — that is what the
/// migration files themselves are for. The goal is "did the migration
/// runner run at all?" not "is every column shape exactly what we
/// expect?"
pub(crate) async fn verify_required_schema(pool: &sqlx::AnyPool) -> Result<(), AgentumError> {
    // (table, marker_column) — we SELECT the marker column to also
    // catch the case where someone applied an old migration that
    // created the table with a different column set.
    const REQUIRED_TABLES: &[(&str, &str)] = &[
        // Migration 082 — incident snapshot pointer rows.
        ("incident_snapshots", "snapshot_id"),
        // Migration 072 — chain-of-thought capture triggers.
        ("audit_capture_triggers", "trigger_id"),
        // Migration 067 — anomaly engine state persistence.
        ("audit_anomaly_state", "rule_id"),
        // Migration 159 — alert suppression rules (Z10 / R37).
        ("suppression_rules", "is_active"),
    ];

    for (table, column) in REQUIRED_TABLES {
        // `LIMIT 0` returns no rows but still exercises the table /
        // column lookup at the planner stage — failure surfaces as a
        // sqlx error before any rows are scanned.
        let probe = format!("SELECT {column} FROM {table} LIMIT 0");
        if let Err(e) = sqlx::query(&probe).execute(pool).await {
            tracing::error!(
                table,
                column,
                error = %e,
                "boot-time schema probe failed: required table missing or has unexpected schema. \
                 Run `make migrate` (or `sqlx migrate run --database-url ...`) before starting the API."
            );
            return Err(AgentumError::Database(e));
        }
    }
    tracing::info!(
        tables = REQUIRED_TABLES.len(),
        "boot-time schema probe ok — required tables present"
    );
    Ok(())
}

/// Idempotently insert the system tenant row so the many tables that
/// FK-reference `tenants(tenant_id)` (notably `tenant_audit_keys` and
/// `audit_integrity_keys`) can be provisioned for system-tenant traffic
/// without tripping a foreign-key violation (WD1 Defect 2).
///
/// Non-fatal: a transient failure (e.g. a DB still mid-migration that hasn't
/// created `tenants` yet) is logged and boot continues — the audit
/// key-provisioning path already degrades gracefully for a missing tenant.
pub(crate) async fn ensure_system_tenant(pool: &sqlx::AnyPool) {
    let res = sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) \
         VALUES ($1, 'system', 'enterprise') \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(agentum_core::SYSTEM_TENANT_ID_STR)
    .execute(pool)
    .await;
    match res {
        Ok(_) => tracing::debug!(
            tenant_id = agentum_core::SYSTEM_TENANT_ID_STR,
            "system tenant row ensured"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            tenant_id = agentum_core::SYSTEM_TENANT_ID_STR,
            "could not ensure system tenant row (non-fatal); audit key provisioning may skip system-tenant rows this boot"
        ),
    }
}

/// RBAC-03d (R-HIGH1) open-window probe. Emits a one-time `tracing::warn!`
/// when platform operators exist while operator-OIDC verification is disabled
/// (`AGENTUM_REQUIRE_OIDC_FOR_OPERATOR` unset/false) — the window in which a
/// holder of `operator_secret` (or a compromised BFF) can mint a
/// `support`/`auditor`/`superadmin` HMAC without an OIDC token having to back
/// it. Best-effort: any query failure is logged at debug and boot continues.
///
/// `operators.platform_role` is added in migration 172; the probe queries it
/// alongside `role` so it catches both the pre-migration superadmin rows
/// (`role='superadmin'`) and the post-migration platform markers. If the
/// column does not yet exist (pre-172), the query falls back to `role` alone.
pub(crate) async fn warn_if_platform_operators_unverified(pool: &sqlx::AnyPool) {
    const RISK_HINT: &str = "platform operators exist but operator-OIDC verification is disabled; \
         set AGENTUM_REQUIRE_OIDC_FOR_OPERATOR=1 and ensure the BFF forwards X-Agentum-Oidc-Token \
         (RBAC-03d / GR-45)";

    // Post-migration form: also catch platform_role markers.
    let full = "SELECT 1 FROM operators \
                WHERE role IN ('support','auditor','superadmin') \
                   OR platform_role IN ('support','auditor','superadmin') \
                LIMIT 1";
    match sqlx::query(full).fetch_optional(pool).await {
        Ok(Some(_)) => {
            tracing::warn!("{RISK_HINT}");
            return;
        }
        Ok(None) => return,
        Err(_) => {
            // Likely the platform_role column doesn't exist yet (pre-172) or
            // the operators table is absent. Fall back to role-only.
        }
    }

    let role_only =
        "SELECT 1 FROM operators WHERE role IN ('support','auditor','superadmin') LIMIT 1";
    match sqlx::query(role_only).fetch_optional(pool).await {
        Ok(Some(_)) => tracing::warn!("{RISK_HINT}"),
        Ok(None) => {}
        Err(e) => tracing::debug!(
            error = %e,
            "RBAC-03d open-window probe skipped (operators table unavailable)"
        ),
    }
}

pub async fn build_root_encryptor(
    cfg: &AgentumConfig,
) -> Result<CredentialEncryptor, AgentumError> {
    let (encryptor, _cipher) = build_root_crypto(cfg).await?;
    Ok(encryptor)
}

/// CAPSTONE-WEBAUTHN — build the relying-party engine from env.
///
/// Env vars (deployment config; documented here, NOT in `.env.example`
/// per the cardinal rule):
///
/// - `AGENTUM_WEBAUTHN_RP_ID` — the WebAuthn RP id = effective domain of the
///   console origin (e.g. `localhost`, `console.example.com`). Default:
///   `localhost`.
/// - `AGENTUM_WEBAUTHN_RP_ORIGIN` — the full browser origin (scheme + host +
///   optional port), e.g. `https://console.example.com`. Default:
///   `http://localhost:3000`. NOTE: this is the *browser* origin (Next.js
///   console host behind the BFF / `proxy.ts`), NOT the Rust API host.
/// - `AGENTUM_WEBAUTHN_RP_NAME` — display name. Default: `Lupid`.
///
/// Returns `None` (engine disabled, `client_attested` fails-closed 422) when
/// the RP id is not a registrable suffix of the origin or the origin is not a
/// valid URL. A non-default-but-valid config builds successfully.
fn build_webauthn_engine() -> Option<Arc<WebauthnEngine>> {
    fn env_or(key: &str, default: &str) -> String {
        std::env::var(key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default.to_string())
    }
    let defaults = WebauthnRpConfig::dev_default();
    let cfg = WebauthnRpConfig {
        rp_id: env_or("AGENTUM_WEBAUTHN_RP_ID", &defaults.rp_id),
        rp_origin: env_or("AGENTUM_WEBAUTHN_RP_ORIGIN", &defaults.rp_origin),
        rp_name: env_or("AGENTUM_WEBAUTHN_RP_NAME", &defaults.rp_name),
    };
    match WebauthnEngine::new(&cfg) {
        Ok(engine) => {
            tracing::info!(
                rp_id = %cfg.rp_id,
                rp_origin = %cfg.rp_origin,
                "WebAuthn relying party configured (client-attested approval enabled)"
            );
            Some(Arc::new(engine))
        }
        Err(e) => {
            tracing::warn!(
                rp_id = %cfg.rp_id,
                rp_origin = %cfg.rp_origin,
                error = %e,
                "WebAuthn RP misconfigured — client-attested approval is DISABLED \
                 (such approvals will fail-closed with 422). Set valid \
                 AGENTUM_WEBAUTHN_RP_ID / AGENTUM_WEBAUTHN_RP_ORIGIN."
            );
            None
        }
    }
}

/// Resolve the KMS root key once and yield both
/// the credential encryptor (used everywhere today) and a `PiiCipher`
/// instance used by the revisions DAOs (`actor_pseudonyms`,
/// `approval_keys`). Sharing the resolution avoids talking to a remote
/// KMS twice at startup; the resulting cipher is wrapped in `Arc` on
/// the caller side and threaded onto `AppState::revisions_cipher`.
pub async fn build_root_crypto(
    cfg: &AgentumConfig,
) -> Result<(CredentialEncryptor, PiiCipher), AgentumError> {
    let spec = KmsProviderSpec {
        backend: cfg.kms_provider.clone(),
        local_hex_key: Some(cfg.encryption_key_hex.clone()),
        aws_region: cfg.kms_aws_region.clone(),
        aws_access_key_id: cfg.kms_aws_access_key_id.clone(),
        aws_secret_access_key: cfg.kms_aws_secret_access_key.clone(),
        aws_session_token: cfg.kms_aws_session_token.clone(),
        aws_encrypted_data_key_b64: cfg.kms_encrypted_data_key_b64.clone(),
        azure_vault_url: cfg.kms_azure_vault_url.clone(),
        azure_key_name: cfg.kms_azure_key_name.clone(),
        azure_client_id: cfg.kms_azure_client_id.clone(),
        azure_client_secret: cfg.kms_azure_client_secret.clone(),
        azure_aad_tenant_id: cfg.kms_azure_aad_tenant_id.clone(),
        azure_wrapped_key_b64: cfg.kms_azure_wrapped_key_b64.clone(),
        gcp_key_name: cfg.kms_gcp_key_name.clone(),
        gcp_project: cfg.kms_gcp_project.clone(),
        gcp_location: cfg.kms_gcp_location.clone(),
        gcp_key_ring: cfg.kms_gcp_key_ring.clone(),
        gcp_crypto_key: cfg.kms_gcp_crypto_key.clone(),
        gcp_service_account_json: cfg.kms_gcp_service_account_json.clone(),
        gcp_wrapped_key_b64: cfg.kms_gcp_wrapped_key_b64.clone(),
    };
    let provider = build_kms_provider_from_spec(spec)?;
    tracing::info!(
        backend = provider.backend_name(),
        "resolving root encryption key"
    );
    let encryptor = CredentialEncryptor::from_bytes(&provider.resolve_root_key().await?)?;
    let cipher = PiiCipher::from_kms(provider.as_ref()).await?;
    Ok((encryptor, cipher))
}

#[cfg(test)]
mod schema_check_tests {
    use super::verify_required_schema;

    /// Build an isolated Postgres schema with whichever subset of the
    /// required tables the caller asks for. Returns the pool. Caller
    /// uses `verify_required_schema(&pool)` to assert behaviour.
    async fn pool_with_tables(create: &[&str]) -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        // Each test builds its own schema so they don't observe each
        // other's CREATE / DROP.
        let schema = format!("test_schema_check_{}", uuid::Uuid::new_v4().simple());
        let bootstrap = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
            .execute(&bootstrap)
            .await
            .unwrap();
        bootstrap.close().await;

        let url_with_schema = if db_url.contains('?') {
            format!("{db_url}&options=-csearch_path%3D{schema}")
        } else {
            format!("{db_url}?options=-csearch_path%3D{schema}")
        };
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(2)
            .connect(&url_with_schema)
            .await
            .unwrap();

        // Minimal column shapes — verify_required_schema only checks
        // that the marker column SELECT-with-LIMIT-0 plans, so we just
        // need each named column to exist.
        let ddl: &[(&str, &str)] = &[
            ("incident_snapshots",
             "CREATE TABLE incident_snapshots (snapshot_id TEXT PRIMARY KEY)"),
            ("audit_capture_triggers",
             "CREATE TABLE audit_capture_triggers (trigger_id TEXT PRIMARY KEY)"),
            ("audit_anomaly_state",
             "CREATE TABLE audit_anomaly_state (rule_id TEXT, tenant_id TEXT, principal TEXT DEFAULT '', PRIMARY KEY (rule_id, tenant_id, principal))"),
            ("suppression_rules",
             "CREATE TABLE suppression_rules (id TEXT PRIMARY KEY, is_active BOOLEAN NOT NULL DEFAULT true)"),
        ];
        for (name, sql) in ddl {
            if create.contains(name) {
                sqlx::query(sql).execute(&pool).await.unwrap();
            }
        }
        pool
    }

    /// V1 happy path: when every required table exists, the probe
    /// succeeds without raising an error.
    #[tokio::test]
    async fn schema_check_succeeds_when_all_tables_present() {
        let pool = pool_with_tables(&[
            "incident_snapshots",
            "audit_capture_triggers",
            "audit_anomaly_state",
            "suppression_rules",
        ])
        .await;
        let result = verify_required_schema(&pool).await;
        assert!(
            result.is_ok(),
            "expected Ok with all required tables present, got: {result:?}"
        );
    }

    /// V1 fail-fast contract: a missing table produces Err so the
    /// binary exits with non-zero on startup. Without this assertion
    /// the schema check could silently fail-open and operators would
    /// only learn about the missing migration when traffic hits a
    /// 500 hours later.
    #[tokio::test]
    async fn schema_check_errors_when_incident_snapshots_missing() {
        // Missing the migration-082 table; the other two are present.
        let pool = pool_with_tables(&["audit_capture_triggers", "audit_anomaly_state"]).await;
        let result = verify_required_schema(&pool).await;
        assert!(
            result.is_err(),
            "expected Err when incident_snapshots is missing; got Ok"
        );
    }

    /// V1: also verify the failure path for the OTHER required tables,
    /// not just incident_snapshots — protects against a future edit that
    /// only checks the first table in the list and short-circuits.
    #[tokio::test]
    async fn schema_check_errors_when_audit_capture_triggers_missing() {
        let pool = pool_with_tables(&["incident_snapshots", "audit_anomaly_state"]).await;
        let result = verify_required_schema(&pool).await;
        assert!(
            result.is_err(),
            "expected Err when audit_capture_triggers is missing; got Ok"
        );
    }

    #[tokio::test]
    async fn schema_check_errors_when_audit_anomaly_state_missing() {
        let pool = pool_with_tables(&["incident_snapshots", "audit_capture_triggers"]).await;
        let result = verify_required_schema(&pool).await;
        assert!(
            result.is_err(),
            "expected Err when audit_anomaly_state is missing; got Ok"
        );
    }
}

#[cfg(test)]
mod audit_ingest_rate_tests {
    use super::AppState;

    /// OPEN-03 — a configured low rate must actually rate-limit. The prior
    /// `now_or_never` path silently forced 2000/s for every tenant; this
    /// asserts the limiter built from a `(rate, burst)` pair enforces the
    /// pair. With rate=1, burst=1 the bucket holds a single permit: the
    /// first check passes, the second (immediate) check fails.
    #[test]
    fn configured_low_rate_actually_limits() {
        let limiter = AppState::build_audit_ingest_limiter(1, 1);
        assert!(
            limiter.check().is_ok(),
            "first request fits the 1-permit burst"
        );
        assert!(
            limiter.check().is_err(),
            "second immediate request must be rejected at rate=1, burst=1"
        );
    }

    /// OPEN-03 — the 2.5× burst headroom (matching the production default of
    /// 2000/s → 5000 burst) absorbs a short spike before throttling. With
    /// rate=10, burst=25 the first 25 immediate checks pass and the 26th
    /// fails.
    #[test]
    fn burst_headroom_absorbs_spike_then_throttles() {
        let rate = 10u32;
        let burst = (rate as f64 * 2.5) as u32; // 25
        assert_eq!(burst, 25);
        let limiter = AppState::build_audit_ingest_limiter(rate, burst);
        for i in 0..burst {
            assert!(
                limiter.check().is_ok(),
                "request {i} should fit within the burst of {burst}"
            );
        }
        assert!(
            limiter.check().is_err(),
            "request beyond the burst must be throttled"
        );
    }

    /// OPEN-03 — a configured `0` (or any sub-1 value) clamps to 1 rather
    /// than panicking on `NonZeroU32::new(0)`.
    #[test]
    fn zero_rate_clamps_to_one_without_panic() {
        let limiter = AppState::build_audit_ingest_limiter(0, 0);
        assert!(limiter.check().is_ok(), "clamped 1-permit burst admits one");
        assert!(limiter.check().is_err(), "and throttles the next");
    }
}
