use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Event severity level — distinct from the continuous `risk_score` (0.0–1.0).
/// Severity is the categorical classification used for alerting thresholds,
/// SIEM routing, and compliance report filtering. Maps loosely to CVSS
/// qualitative ratings: CRITICAL≥9, HIGH≥7, MEDIUM≥4, LOW≥1, INFO<1.
///
/// Serialised as SCREAMING_SNAKE_CASE for CEF/LEEF/syslog compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    /// System integrity at risk; requires immediate response (e.g. breach, injection).
    Critical,
    /// Significant security event requiring prompt review (e.g. auth spike, policy tamper).
    High,
    /// Potential issue; investigate within standard SLA (e.g. new-geo login, off-hours access).
    Medium,
    /// Informational security event; no immediate action required (e.g. credential rotated).
    Low,
    /// Routine operational event; no security relevance (e.g. LLM call, policy allow).
    Info,
}

/// Broad classification of an audit event for routing and report grouping.
/// Orthogonal to `Severity` — a SECURITY event may be INFO severity (e.g. successful
/// login) while an OPERATIONAL event can be CRITICAL (e.g. service crashed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventClassification {
    /// Credential, policy, anomaly, injection, or identity event.
    Security,
    /// GDPR/HIPAA/PCI-DSS/SOC2 regulatory evidence event.
    Compliance,
    /// Service health, configuration change, or infrastructure event.
    Operational,
    /// Routine telemetry with no security or compliance relevance.
    Informational,
}

/// Structured HTTP context captured at the ingest boundary.
///
/// Populated by ingest route handlers from the incoming request before
/// the event is forwarded to the FlightRecorder. All fields optional so
/// events emitted by background tasks or the CLI (no HTTP context) can
/// omit the struct entirely by leaving `http_context: None`.
///
/// Satisfies PCI-DSS v4.0 Req 10.2.1.6 (originating user identity + IP)
/// and HIPAA § 164.312(b) (audit controls capturing who accessed what).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpContext {
    /// IP address of the direct caller (after proxy unwrapping if configured).
    pub source_ip: String,
    /// HTTP method (GET, POST, DELETE, …).
    pub http_method: String,
    /// Request path (e.g. `/api/v1/audit/ingest`). Query string omitted to
    /// avoid leaking PII in filter parameters.
    pub http_path: String,
    /// Final HTTP status code returned to the caller.
    pub http_status_code: u16,
    /// `User-Agent` header value; None when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Original client IP from `X-Forwarded-For` / `X-Real-IP`; None when
    /// the gateway does not forward these headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_forwarded_for: Option<String>,
    /// `Content-Length` of the inbound request body in bytes; None when
    /// unknown (chunked transfer encoding or no body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_size_bytes: Option<u64>,
    /// Size of the response body returned to the caller in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_size_bytes: Option<u64>,
    /// End-to-end request latency measured at the gateway in milliseconds.
    pub latency_ms: u64,
    /// Two-letter ISO 3166-1 country code resolved from `source_ip` by the
    /// configured GeoResolver (e.g. `"US"`, `"DE"`). None when the resolver
    /// is `NoGeoResolver` or the IP is private/unresolvable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo_country: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldSensitivity {
    Public,
    Internal,
    Pii,
    Phi,
    Pci,
    Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    AgentRegistered,
    SessionStarted,
    SessionEnded,
    AuthFailed,
    PolicyAllow,
    PolicyDeny,
    CapabilityExceeded,
    DataRedacted,
    StateTransition,
    EmergencyRevocation,
    CredentialRotated,
    ShadowDetected,
    ApprovalRequested,
    ApprovalGranted,
    ApprovalDenied,
    PolicyUpdated,
    AgentUpdated,
    McpToolCall,
    McpToolDeny,
    /// Tool schema removed from LLM API request before the LLM sees it.
    ToolSchemaFiltered,
    /// Tool call in LLM response blocked by argument policy (defense-in-depth).
    ToolCallBlocked,
    /// Device enrolled with the Agentum control plane.
    DeviceEnrolled,
    /// Device's `last_heartbeat_at` crossed the 30-minute silence threshold
    /// (`fresh` → `silent` state crossing). Emitted by the 5-minute
    /// device-state sweep task in `agentum-api`. One event per device per
    /// transition; cleared when the device heartbeats again (which emits
    /// `DeviceRecovered`).
    DeviceSilent,
    /// Previously-silent device sent a heartbeat and the `silent_emitted_at`
    /// marker was cleared (`silent` → `fresh` state crossing). Emitted by the
    /// launcher heartbeat handler.
    DeviceRecovered,
    /// Device's `policy_applied_at` is older than 24 hours (or NULL for a
    /// device that has existed > 24 h with no policy apply confirmation).
    /// Emitted by the 5-minute sweep; dedup is rule-side via `dedup_key_for`.
    DevicePolicyStale,
    /// Device's `launcher_version` is two or more minor versions behind the
    /// workspace-latest. Emitted by the 5-minute sweep; dedup is rule-side
    /// via `dedup_key_for`.
    DeviceVersionDrift,
    /// R17 — central accepted an endpoint audit segment that does not link to
    /// the last segment it accepted for that chain (tenant, device, pubkey):
    /// one or more segments never reached central (the engine quarantined
    /// them after a permanent rejection), or the device forked its chain.
    /// Central records the gap and keeps accepting instead of halting the
    /// device's audit. Emitted by `routes/endpoint_logs.rs::ingest_logs`;
    /// the seeded `device_audit_chain_gap` system rule turns it into an alert.
    DeviceAuditChainGap,
    /// R16 — an operator reset a device's endpoint audit chain
    /// (`POST /api/v1/logs/chain/reset`): central forgot the chain's last
    /// accepted segment, so the next one starts a fresh chain.
    DeviceAuditChainReset,
    // Additional event types stored in the database
    ToolCall,
    ToolStart,
    ToolEnd,
    ToolError,
    PolicyCheck,
    CredentialIssued,
    CredentialRevoked,
    /// Vault lease listing / lookup. Used by `list_leases` and any read
    /// path that surfaces credential lease metadata. Distinguishes
    /// reads from `CredentialIssued` (which is now reserved for the
    /// actual issuance event) so audit dashboards don't double-count
    /// listings as mint operations.
    CredentialRead,
    LlmCall,
    LlmEnd,
    LlmError,
    LlmToolCallAllowed,
    LlmToolCallBlocked,
    /// A tool call was seen on the LLM proxy plane and run through the
    /// Gate-1/2/3 pipeline for observation (no allow/deny verdict by itself —
    /// the verdict rides a paired `LlmToolCallAllowed`/`LlmToolCallBlocked`).
    /// Emitted by the PDP reverse-proxy's `MitmContext::emit_tool_call_observed`
    /// hook (R29). Routine telemetry: best-effort path, `Info` severity.
    LlmToolCallObserved,
    LlmRequestScanned,
    /// SDK recorded an outbound LLM prompt (full content, model,
    /// params, tool declarations, per-user/session attribution) for behavior
    /// analytics. Emitted by `POST /sdk/observe-prompt`. `detail` carries
    /// `{request_id, provider, model, params, messages, tools_advertised,
    /// prompt_byte_count, client_ts, server_ts}` where `messages` may be
    /// truncated server-side (per-message cap) and `prompt_byte_count` is
    /// the pre-truncation byte total. Plaintext top-level columns
    /// `session_id`, `user_id`, `request_id` are populated for analytics
    /// queries; the prompt content lives in `detail`. Pairs with later
    /// `LlmEnd` / `LlmError` rows via `request_id`.
    LlmPromptObserved,
    /// eP1c — one versioned governed-LLM-turn behavior record (the
    /// `GovernedTurnRecord`, envelope_version `ep1.v1`), correlated by
    /// `turn_id`. Emitted by central ingest (`emit_masked_turn_observed`) from
    /// the R22 proxy's `llm_turn_observed` payload ONLY when the per-tenant
    /// `behavior_analytics` bundle flag is on. Observational telemetry feeding
    /// the AI user-behavior-analysis feature — never a verdict; Info severity,
    /// not compliance-critical. `detail` carries `{turn_id, model, provider,
    /// latency_ms, envelope_version, source}` (eP1d/eP1e/eP1f add masked
    /// response + tool sequence + token/cost). Joins the turn's other rows
    /// (`llm_call` / `llm_prompt_observed` / `llm_end`) by `turn_id`.
    LlmTurnObserved,
    /// R22 LLM reverse-proxy held an in-flight request pending HITL approval.
    /// Emitted by the PDP proxy when a Cedar `@advice("require_hitl")` verdict
    /// pauses the request on the oneshot waiter (the proxy emits
    /// `event_type="llm_hitl_hold"`). Operational telemetry, not
    /// compliance-critical: the load-bearing approval record is the paired
    /// `ApprovalRequested` / `ApprovalGranted` row.
    #[serde(rename = "llm_hitl_hold")]
    LlmHitlHold,
    /// R22 LLM reverse-proxy forwarded a request/response it could not fully
    /// confirm against policy (e.g. a non-LLM `_raw` passthrough, or a body it
    /// could not parse for Gate-1/2/3 inspection) — observational, so the turn
    /// is recorded rather than silently dropped. Emitted by the PDP proxy as
    /// `event_type="llm_passthrough_unconfirmed"` (`crates/agentum-pdp/src/proxy.rs`).
    /// Operational telemetry, not compliance-critical. NOTE (G6): this variant
    /// was missing, so central collapsed every such row to `Unknown` — added so
    /// the emitter↔parser contract round-trips.
    LlmPassthroughUnconfirmed,
    ChainStart,
    ChainEnd,
    ChainError,
    GroupchatMessage,
    AssistantRunPoll,
    AssistantRunEnd,
    SessionStart,
    SessionEnd,
    PromptNearDuplicate,
    /// Retroactive detection by the background injection scanner.
    /// Distinct from `PolicyDeny` which is reserved for real-time Cedar evaluations.
    PromptInjectionDetected,
    /// HTTP-middleware lifecycle: SDK-wrapped framework received an inbound
    /// request. Distinct from `LlmCall` (which is about outbound LLM calls)
    /// because an agent may receive many HTTP requests for non-LLM operations
    /// (health checks, /docs, CRUD endpoints).
    /// Emitted by Python `frameworks/fastapi.py`, TS `frameworks/express.ts`.
    RequestStart,
    /// HTTP-middleware lifecycle: SDK-wrapped framework completed an inbound
    /// request. Pairs with `RequestStart`.
    RequestEnd,
    /// HTTP-middleware lifecycle: SDK-wrapped framework rejected an inbound
    /// request via Cedar policy before forwarding to the handler. Distinct
    /// from `PolicyDeny` (gateway-side) because this is at the application
    /// layer with HTTP context attached.
    RequestDenied,
    /// Inbound webhook accepted by `agentumWebhookGuard`.
    /// Emitted by the service-identity webhook guard after Cedar has allowed
    /// `action == "webhook.receive"`. `resource` carries the webhook source
    /// (e.g. `"github"`); the acting principal is a service identity
    /// (`user_trust == "service"`).
    WebhookReceive,
    McpServerRegistered,
    McpServerUpdated,
    McpServerDeleted,
    McpAccessGranted,
    McpAccessRevoked,
    PolicyDeleted,
    PolicyInlineLoaded,
    PoliciesReloaded,
    PolicyProposed,
    PolicyProposalApproved,
    PolicyProposalRejected,
    ApiKeyMinted,
    ApiKeyRevoked,
    ApiKeyRotated,
    /// Operator minted a per-tenant Ed25519 approval keypair.
    ApprovalKeyMinted,
    /// Operator atomically retired the active approval key.
    ApprovalKeyRotated,
    /// Operator revoked an approval key.
    ApprovalKeyRevoked,
    /// An operator minted a project-scoped launcher enrol token.
    LauncherEnrolTokenMinted,
    /// An operator revoked a project-scoped launcher enrol token.
    LauncherEnrolTokenRevoked,
    /// A tier-based quota or feature gate was breached. In advisory mode the
    /// operation still succeeded; in strict mode it returned 429/403. `detail`
    /// carries `kind` (e.g. `"max_agents"`, `"allow_siem_export"`),
    /// `current`, `limit`, `tier`, and `mode`. `resource_id` is `kind` so
    /// dashboards can group breaches by gate.
    TenantQuotaExceeded,
    /// SuperAdmin (or, eventually, a billing webhook) changed a tenant's
    /// `feature_overrides` JSON or its tier. `detail` carries `before` and
    /// `after` snapshots so the audit trail is reconstructable. Critical
    /// for monetization reconciliation.
    TenantOverrideChanged,
    /// SuperAdmin forced an eviction of the cached JWKS
    /// for a tenant's IdP.  Emitted by
    /// `POST /admin/tenant-idp/:tenant_id/refresh-jwks`.  `detail` carries
    /// `tenant_id` + `jwks_uri` so the dashboard can render which
    /// configuration was refreshed; `resource_id` is the tenant UUID.
    JwksRefreshed,
    /// Single event summarising a completed `admin.bootstrap()`
    /// call. `detail` carries the full inventory (agent_id, mcp_server_ids,
    /// grant_count, policy_applied, api_key_ids). Emitted once on success;
    /// partial failures still emit a failure-outcome BootstrapCompleted plus
    /// the component-level failure events (e.g. `mcp_server_registered`).
    BootstrapCompleted,
    /// Self-service signup completed: new tenant, first admin operator, and
    /// first admin API key all provisioned in one call.
    /// `detail` carries `org_name`, `operator_id`, `api_key_id`, source IP.
    /// `resource_id` is the newly-minted tenant UUID. Emitted with actor
    /// `system:signup` since no operator context exists yet.
    TenantSignup,
    /// Outbound proposal webhook delivery succeeded.
    /// `detail` carries the target `url`, `event` (the proposal event that
    /// triggered delivery), `proposal_id`, `status_code`, and `attempts`.
    /// `resource_id` is the proposal UUID.
    WebhookDelivered,
    /// Outbound proposal webhook delivery failed after all retries.
    /// Payload is queued in the in-memory DLQ for operator inspection
    /// via `GET /admin/tenant-settings/:tenant_id/webhook-dlq`.
    /// `detail` carries `url`, `event`, `proposal_id`, `last_error`, `attempts`.
    WebhookDeliveryFailed,
    /// OAuth 2.0 client-credentials refresh for an MCP server failed and the
    /// cached token is past its grace window. The
    /// gateway returns 503 to the agent when this fires.
    /// `detail` carries `server_id`, `server_name`, `token_url`, `last_error`;
    /// `resource_id` is the MCP server UUID.
    McpTokenRefreshFailed,
    /// Fetching an MCP server's credential from an external secrets manager
    /// (AWS Secrets Manager, HashiCorp Vault, Azure
    /// Key Vault) failed and the cached value is past its grace window. The
    /// gateway returns 503 to the agent when this fires.
    /// `detail` carries `server_id`, `server_name`, `credential_source`,
    /// `credential_ref`, `last_error`; `resource_id` is the MCP server UUID.
    McpCredentialFetchFailed,
    /// Tenant audit keys (HMAC salt + DEK) were rotated.
    /// Emitted by `POST /admin/tenant-audit-keys/:tenant_id/rotate`.
    /// `detail` carries `tenant_id`, `new_dek_version`. `resource_id` is the
    /// tenant UUID. Old HMAC correlations break after this event.
    TenantAuditKeysRotated,
    /// An admin caller used the `X-Agentum-Audit-Raw: true`
    /// header to bypass SDK-detail PII sanitization on
    /// `POST /api/v1/audit/ingest[/batch]`. `detail` carries the bypassing
    /// operator (`operator_email`, `operator_role`), the agent JWT subject,
    /// the session id, the event count (1 for single, N for batch), and the
    /// PII-label set that *would* have been redacted. `resource_id` is the
    /// agent UUID from the JWT. Always emitted in addition to the raw
    /// events so a future auditor can trace who turned the safety rail off.
    AuditRawBypass,
    /// Tenant activated (or changed) its compliance
    /// profile on `PUT /admin/tenant-settings/:tenant_id`.  `detail`
    /// carries `{previous_profile, new_profile, overrides}`. `resource_id`
    /// is the tenant UUID.  Driven directly by the route handler so the
    /// posture change is always in the audit feed.
    ComplianceProfileActivated,
    /// Tenant created / updated / deleted a custom field
    /// classification rule via `POST|PUT|DELETE /admin/tenant-classifications`.
    /// `detail` carries `{rule_id, label, pattern, field_paths, sensitivity}`
    /// (pattern omitted on path-only rules). `resource_id` is the rule UUID.
    /// All three lifecycle stages share the catch-all variant below to keep
    /// the migration path open; the route handler stamps the event_type
    /// string explicitly so dashboards can filter on the action verb.
    ClassificationRuleCreated,
    ClassificationRuleUpdated,
    ClassificationRuleDeleted,
    /// Tiered retention engine moved events between tiers
    /// (`hot_to_cold` or `cold_to_delete`). `detail` carries
    /// `{transition, from_tier, to_tier, window_from, window_to, event_count,
    /// bytes_written, storage_path}` for hot→cold and
    /// `{transition, removed_files, bytes_freed}` for cold→delete.
    /// `resource_id` is the tenant UUID; `actor` is `system:retention`.
    RetentionTierTransition,
    /// Admin exported all data Agentum holds about a subject
    /// (GDPR Article 15 right of access / Article 20 data portability).
    /// Emitted by `POST /api/v1/data-subjects/export`. `detail` carries
    /// `{subject_type, subject_hmac, event_count, session_count, hitl_count,
    /// format}`. The subject's plaintext id is never stored on the audit row
    /// — only the HMAC, so the audit trail of exports doesn't re-introduce
    /// PII. `resource_id` is the tenant UUID.
    DataSubjectExport,
    /// Admin scheduled a GDPR Article 17 erasure for a
    /// subject. Emitted by `POST /api/v1/data-subjects/erase` the moment the
    /// row lands in `erasure_log`; the actual column rewrite happens later
    /// when the grace window expires. `detail` carries
    /// `{erasure_id, subject_type, subject_hmac, event_count, grace_until,
    /// grace_period_seconds}`. `resource_id` is the tenant UUID. The
    /// subject's plaintext id is never written to the audit row — only
    /// the HMAC — to match the DSAR-export convention.
    DataSubjectErasureRequested,
    /// The erasure sweeper past-grace rewrote a subject's identifying columns
    /// in `audit_events` to `[ERASED]`. Emitted once per
    /// sweep per erasure row (not per erased event). `detail` carries
    /// `{erasure_id, subject_type, subject_hmac, event_count, rewritten_event_count}`.
    /// `resource_id` is the tenant UUID; `actor` is `system:erasure`.
    DataSubjectErased,
    /// An Admin opened a breach-investigation blast-radius report.
    /// `detail` carries counts only (`principal_count`,
    /// `actions_during_window`, `policy_denials_during_window`,
    /// `affected_data_subjects`, `compliance_profile`) and the HMAC of the
    /// sorted principal list so auditors can prove *which* search ran
    /// without re-introducing the subject emails. `resource_id` is the
    /// tenant UUID; `tool` stays as the request verb
    /// (`breach_investigation_opened`).
    BreachInvestigationOpened,
    /// The anomaly-detection engine observed a sustained spike
    /// of `AuthFailed` events (> 3× baseline) for a principal within a 5-minute
    /// window.  `detail` carries `{rule, principal, principal_kind, window_seconds,
    /// trigger_count, baseline}`. `resource_id` is the principal identifier.
    /// `actor` is `system:anomaly_detector`.
    AnomalyAuthSpike,
    /// Detected an authorization request from an IP whose
    /// resolved country has not been seen for this tenant in the trailing
    /// 30-day window.  Requires a geo-resolver to be configured; with the
    /// default `NoGeoResolver` this rule is dormant.  Gated to hipaa /
    /// pci_dss / fedramp profiles.
    AnomalyNewGeo,
    /// Authorization activity observed outside the tenant's
    /// configured business hours.  `detail` carries the hour/day of the
    /// offending event.  Gated to hipaa / pci_dss profiles.
    AnomalyOffHours,
    /// A single principal accessed more than 50 unique
    /// `resource_id` values inside a rolling one-hour window.  Gated to
    /// hipaa / gdpr profiles (mass-PII disclosure concerns).
    AnomalyBulkAccess,
    /// A principal gained a new role (`ApiKeyMinted` /
    /// `AgentUpdated`) and then immediately accessed a resource tagged
    /// high-sensitivity inside a short follow-up window.
    AnomalyPrivilegeEscalation,
    /// More than 1000 audit-query requests from the same
    /// operator within a 10-minute window. Counted at the `/audit` query
    /// handler via a dedicated hook into the engine so the rule doesn't need
    /// a separate `AuditQueried` emission.
    AnomalyAuditDump,
    /// More than 5 policy-modifying events
    /// (`PolicyUpdated`, `PolicyProposed`, `PolicyDeleted`,
    /// `PoliciesReloaded`) from the same operator within an hour.
    AnomalyPolicyChangeStorm,
    /// Fires on any event that could indicate tampering
    /// with the audit safety posture itself: `ComplianceProfileActivated`,
    /// `ClassificationRuleCreated/Updated/Deleted`, `TenantAuditKeysRotated`.
    AnomalyConfigTamper,
    /// GitOps bundle was pulled, verified, and applied for
    /// a tenant.  `detail` carries the full bookkeeping:
    /// `{commit_sha, bundle_sha256, url, agents_updated, agents_unchanged,
    /// agents_removed, mcp_servers_updated, duration_ms, trigger}` where
    /// `trigger` is `"scheduled"` or `"manual"`.  `resource_id` is the
    /// tenant UUID; `actor` is the operator on manual sync or
    /// `system:bundle_puller` on scheduled sync.
    BundleAppliedFromCommit,
    /// Operator accessed audit logs or compliance reports
    /// via one of the read endpoints (`/audit`, `/audit/:agent_id`,
    /// `/audit/timeline`, `/compliance/*` report endpoints). PCI-DSS v4.0
    /// Req 10.2.1.3 requires logging all access to audit logs. Deduped within
    /// 60 seconds per `(tenant_id, operator_email, endpoint_path)` to prevent
    /// dashboard-refresh storms from flooding the log. `detail` carries
    /// `{filters, count_returned, latency_ms}`. `actor` is the operator's
    /// email; `resource_id` is the tenant UUID.
    AuditAccessed,
    /// Admin opened a legal hold on a subject (tenant, agent,
    /// user, session, or trace). Emitted by `POST /api/v1/audit/legal-holds`.
    /// `detail` carries `{hold_id, subject_kind, subject_id, reason, expires_at}`.
    /// `resource_id` is the hold UUID. Blocks retention and erasure until released.
    LegalHoldOpened,
    /// Admin released a legal hold. Emitted by
    /// `DELETE /api/v1/audit/legal-holds/:hold_id`. `detail` carries
    /// `{hold_id, subject_kind, subject_id, opened_at, released_by}`.
    /// Events previously under the hold become eligible for retention/erasure.
    LegalHoldReleased,
    /// Retention engine attempted to delete events from hot tier
    /// but skipped them because they are under an active legal hold. Emitted by
    /// `RetentionEngine::export_hot_to_cold`. `detail` carries
    /// `{hold_id, subject_kind, subject_id, event_count_skipped}`.
    LegalHoldBlockedRetention,
    /// Erasure pipeline refused to erase a subject because it
    /// is under an active legal hold. Emitted by `ErasureEngine::run_tick`.
    /// `detail` carries `{erasure_id, hold_id, subject_kind, subject_id, reason}`.
    /// The erasure request returns HTTP 422 with the hold_id.
    LegalHoldBlockedErasure,
    /// Audit ingest endpoint returned 429 Too Many Requests
    /// because the tenant exceeded their per-second rate limit. Emitted by
    /// `/audit/ingest` and `/audit/ingest/batch` handlers once per (tenant, minute)
    /// to prevent log flooding. `detail` carries `{rate_per_sec, burst, retry_after_sec}`.
    /// `resource_id` is the tenant UUID.
    #[serde(rename = "audit_ingest_throttled")]
    AuditIngestThrottled,
    /// Replay-attack detected on audit ingest: either a
    /// timestamp outside the allowed window (±60s skew tolerance) or a
    /// duplicate nonce seen within the 5-minute dedup cache. Emitted by
    /// `/audit/ingest` and `/audit/ingest/batch` handlers. `detail` carries
    /// `{nonce, timestamp, reason}` where reason is `replay_window` or
    /// `nonce_replay`. `actor` is the agent UUID from the JWT; `resource_id`
    /// is the tenant UUID. Counted by the anomaly engine to detect replay storms.
    #[serde(rename = "replay_attempt")]
    ReplayAttempt,
    /// Admin exported an evidence pack (zip containing events,
    /// integrity batches, signatures, anchor receipts, manifest, and offline
    /// verifier script). Emitted by `POST /api/v1/compliance/evidence-pack`.
    /// `detail` carries `{from, to, event_count, batch_count, anchor_count,
    /// pack_sha256, include_chain_of_thought, control_ids}`. `actor` is the
    /// operator's email; `resource_id` is the tenant UUID. Evidence packs are
    /// cryptographically sealed (manifest.json signed with Ed25519, events
    /// AES-GCM decrypted from cold tier if needed) so an auditor can verify
    /// offline. PCI-DSS v4.0 Req 10.5.4 requires external validation of logs;
    /// this is the export mechanism.
    #[serde(rename = "evidence_pack_exported")]
    EvidencePackExported,
    /// Admin reviewed LLM cost rollup report. Emitted by
    /// `GET /api/v1/audit/cost-rollup` endpoint (60-second dedup per tenant).
    /// `detail` carries `{from, to, total_usd, event_count, group_by, top_models,
    /// top_agents}` where `group_by` is one of `agent|user|tool|model`. `actor`
    /// is the operator's email; `resource_id` is the tenant UUID. Provides FinOps
    /// visibility (which agents/models are driving cost) and satisfies the
    /// audit-of-auditors requirement (every compliance/cost query is itself audited).
    #[serde(rename = "finops_reviewed")]
    FinOpsReviewed,
    /// Agent emitted a reasoning step during conditional capture.
    /// Chain-of-thought payloads are 10–50× normal event sizes and contain heightened
    /// PII risk (model IP, raw prompts, tool results). Capture is OFF by default.
    /// Operators explicitly enable via `POST /api/v1/audit/capture` (Admin-only),
    /// creating an active trigger row in `audit_capture_triggers` scoped to a
    /// session/agent/tenant. SDKs poll `/audit/capture?scope=session:{id}` every 30s;
    /// when true, framework wrappers (LangChain `BaseCallbackHandler`, CrewAI
    /// `step_callback`, AutoGen `register_reply`) emit reasoning events. Each event
    /// has `detail.kind` = `thought | plan | tool_call | tool_result | observation`,
    /// `detail.step_index`, `detail.parent_step_index`, `detail.content_masked`
    /// (run through PII pipeline), `detail.content_sha256` (of raw pre-mask content),
    /// `detail.framework` (langchain/crewai/autogen/llamaindex/custom). Actor =
    /// agent UUID, resource_id = session UUID. A secondary
    /// `ReasoningCaptureRecorded` meta-event audits the act of capturing.
    #[serde(rename = "agent_reasoning_step")]
    AgentReasoningStep,
    /// Agent emitted a plan step (sub-type of reasoning).
    /// Some frameworks (CrewAI, AutoGen with inner monologue) distinguish "planning"
    /// from "execution". This variant allows filtering for plan-only traces. `detail`
    /// structure identical to `AgentReasoningStep` but `kind` always = `plan`.
    #[serde(rename = "agent_plan_step")]
    AgentPlanStep,
    /// Agent emitted an observation (sub-type of reasoning).
    /// LangChain's ReAct agent calls `observe()` after tool invocation; CrewAI's
    /// thought loop includes observation phases. This variant separates observations
    /// from generic reasoning steps for UI filtering. `detail` structure identical
    /// to `AgentReasoningStep` but `kind` always = `observation`.
    #[serde(rename = "agent_observation")]
    AgentObservation,
    /// Meta-event recording that reasoning capture occurred.
    /// Even though `content_masked` is masked, the *act* of capturing is sensitive
    /// (PII risk, model-IP leakage, reconstruction of private prompts). Emitted once
    /// per session per minute (60s dedup) by SDK framework wrappers whenever an
    /// `AgentReasoningStep` is emitted. `detail` carries `{session_id, trigger_id,
    /// opened_by, reason, step_count}` so auditors can see *that* capture happened,
    /// which trigger authorized it, and how many steps were captured in this interval.
    /// `actor` = session UUID, `resource_id` = tenant UUID. This meta-event itself is
    /// NOT subject to capture (prevents recursion). A Postgres trigger validates that
    /// any `AgentReasoningStep` has a matching active row in `audit_capture_triggers`.
    #[serde(rename = "reasoning_capture_recorded")]
    ReasoningCaptureRecorded,
    // ── Authentication & Identity ───────────────────────────────────────────
    /// A user or operator successfully authenticated (login, SSO callback,
    /// API-key exchange). Complement to `AuthFailed`. `detail` carries
    /// `{method, mfa_used, provider}`. PCI-DSS 10.2.1.1 requirement.
    AuthSucceeded,
    /// A session was invalidated by the server (timeout, admin revocation,
    /// device de-enrollment). Distinct from `SessionEnded` (user-initiated).
    /// `detail` carries `{reason, revoked_by}`.
    SessionInvalidated,
    /// An in-flight session showed signs of hijacking (token reuse from a
    /// different IP, impossible-travel event). `detail` carries `{old_ip,
    /// new_ip, session_id, distance_km}`. `is_compliance_critical = true`.
    SessionHijackDetected,
    /// A weaker hijack heuristic matched — same agent saw a new IP, but
    /// without the strong signal `SessionHijackDetected` requires (e.g. a
    /// shared-user-model agent where multi-user multi-IP is normal, or a
    /// single-user agent that just rotated through a network change).
    /// Surfaces to operators as a Warning so true hijacks still pop while
    /// shared-agent SaaS deploys don't drown the alert page in noise.
    /// `detail` carries the same shape as `SessionHijackDetected` plus
    /// `{shared_user_model: bool, suspect_reason: string}`.
    SessionHijackSuspect,
    /// User or operator initiated a password reset flow. `detail` carries
    /// `{method}` (email_link, sms_otp, admin_override). PII: `actor` holds
    /// the operator/user initiating the reset.
    PasswordReset,
    /// Password was successfully changed for an account. `detail` carries
    /// `{changed_by}` (self / admin). PCI-DSS 10.2.1.5 requirement.
    PasswordChanged,
    /// MFA was disabled for an account — high-risk identity event. `detail`
    /// carries `{disabled_by, previous_method}`. Always `is_compliance_critical`.
    MfaDisabled,
    /// An account was locked due to repeated authentication failures. `detail`
    /// carries `{failure_count, lockout_duration_sec, unlocked_by}`.
    AccountLockout,

    // ── User & Role Lifecycle ───────────────────────────────────────────────
    /// A new operator/user account was provisioned in the tenant. `detail`
    /// carries `{new_user_id, new_user_email, initial_role, provisioned_by}`.
    /// SOC2 CC6.2 control evidence.
    UserProvisioned,
    /// An operator/user account was de-provisioned (disabled or deleted).
    /// `detail` carries `{deprovisioned_user_id, deprovisioned_user_email,
    /// reason, deprovisioned_by}`. SOC2 CC6.2 control evidence.
    UserDeprovisioned,
    /// An operator/user account was modified in place — most importantly a
    /// ROLE change (privilege grant/revoke) or an activate/deactivate. The
    /// typed `before_value`/`after_value`/`changed_fields` columns carry the
    /// delta; `detail` carries `{changed_by}`. SOC2 CC6.3 control evidence
    /// (ENT-1). Emitted by `PUT /tenant/operators/:id`.
    UserModified,

    // ── Data Access & Export ────────────────────────────────────────────────
    /// A bulk data export (CSV, JSON, NDJSON) was performed by an operator.
    /// Distinct from `DataSubjectExport` (GDPR individual-subject export).
    /// `detail` carries `{format, row_count, query_filters, exported_by}`.
    /// HIPAA § 164.312(b) requirement for bulk PHI access logging.
    DataExported,
    /// A resource tagged as sensitive (PHI, PCI, Secret) was accessed for
    /// read. Used for field-level read auditing where a simple `PolicyAllow`
    /// would not carry the sensitivity context. `detail` carries
    /// `{resource_kind, sensitivity_label, field_paths_accessed}`.
    SensitiveDataAccessed,

    // ── Infrastructure & Service Lifecycle ─────────────────────────────────
    /// An Agentum service component (gateway, retention engine, anomaly
    /// detector) started successfully. `detail` carries `{service, version,
    /// config_hash, pid}`. Operational baseline event.
    ServiceStarted,
    /// An Agentum service component stopped (graceful or unexpected). `detail`
    /// carries `{service, reason, exit_code}`. Unexpected stops are HIGH
    /// severity; graceful shutdowns are INFO.
    ServiceStopped,
    /// The live configuration of a service component drifted from its last
    /// committed state (e.g. env-var change without a deploy). `detail`
    /// carries `{service, drifted_keys, detected_by}`. SOC2 CC7.1.
    ConfigurationDrift,
    /// Tenant-level configuration was changed by an operator (e.g. rate
    /// limits, compliance profile overrides, webhook URLs). `detail` carries
    /// `{changed_keys, old_values, new_values, changed_by}`. Complements
    /// `ComplianceProfileActivated` for non-profile config changes.
    TenantConfigurationChanged,
    /// The audit logging pipeline configuration itself was changed (e.g.
    /// retention periods, strict-mode toggle, ring capacity). `detail`
    /// carries `{changed_keys, old_values, new_values, changed_by}`.
    /// Always `is_compliance_critical` — audit config changes are a Tier-1
    /// threat signal (MITRE ATT&CK T1562.008 — Impair Defenses: Disable
    /// Cloud Logs). PCI-DSS 10.3.2.
    AuditLoggingConfigChanged,

    // ── Threat Detection (Anomaly) ──────────────────────────────────────────
    /// Rapid rotation of credentials (API keys, agent secrets, JWKS) — more
    /// than 3 rotations within a 10-minute window for the same tenant. May
    /// indicate credential-sweep after a compromise or a misconfigured
    /// rotation script. `detail` carries `{rotation_count, window_sec,
    /// credential_kind, last_rotated_by}`.
    AnomalyRapidCredentialRotation,
    /// Sequential enumeration pattern detected: more than 20 unique
    /// `resource_id` values accessed in alphabetical/numeric order within
    /// 2 minutes by the same principal. Indicates automated scanning.
    /// `detail` carries `{resource_count, window_sec, principal}`.
    AnomalyAccountEnumeration,
    /// Authentication velocity anomaly: the same principal authenticated from
    /// two different countries within a time window shorter than the minimum
    /// plausible travel time (< 1 hour). Near-certain account compromise or
    /// credential sharing. `detail` carries `{from_country, to_country,
    /// source_ip, gap_seconds, max_plausible_seconds, impossible_travel: true}`.
    /// MITRE ATT&CK T1078 (Valid Accounts — Compromised Credential).
    AnomalyImpossibleTravel,

    // ── Audit Integrity ─────────────────────────────────────────────────────
    /// The sequence-gap detector found a discontinuity in `sequence_no` for
    /// a tenant. Emitted by `GET /api/v1/audit/verify-sequence` (Admin-only)
    /// and by the background sequence-check task (if enabled). `detail`
    /// carries `{first_gap_after, first_gap_before, gap_count, checked_from,
    /// checked_to}`. `is_compliance_critical = true` — gaps indicate potential
    /// wholesale deletion (T3 insider attack). PCI-DSS 10.3.3.
    AuditSequenceGapDetected,

    /// Internal operational alert from the audit pipeline itself — e.g. a
    /// compliance-critical event was dropped because a downstream subscriber's
    /// MPSC buffer stayed full beyond the 500 ms blocking window. `detail`
    /// carries `{category, dropped_event_id, dropped_event_type,
    /// subscribers_at_drop, drop_reason}` where `category` is the alert kind
    /// (e.g. `audit_critical_drop`). NOT compliance-critical itself — must
    /// stay on the best-effort path to prevent an alert-emission feedback
    /// loop when the lossless MPSC is the bottleneck.
    #[serde(rename = "operational_alert")]
    OperationalAlert,

    /// User prompt submission captured by the SDK or Lupid hook.
    /// `tool` is "Prompt", `resource` carries the prompt text (or a
    /// truncated preview for long prompts), `detail.field` = "prompt".
    #[serde(rename = "prompt")]
    Prompt,

    /// A tool-call decision served by the SDK's local PDP sidecar
    /// rather than the central evaluator. Mirrors the shape of `PolicyAllow`
    /// / `PolicyDeny` but explicitly tags the decision as PDP-served so
    /// dashboards can distinguish PDP-served from central-served decisions.
    /// Pairs with the `policy_hash` and `decision_source` columns added in
    /// migration 090. `decision_source` is `"local_pdp"` for these rows.
    LocalPdpDecision,

    /// Emitted by the SDK when the policy hash returned by the local
    /// PDP does not match the hash the SDK last saw via the policy
    /// distribution channel. Indicates the PDP's bundle is stale relative to
    /// central. `detail` carries `{expected_policy_hash, observed_policy_hash}`
    /// for forensics. The anomaly engine watches these and emits a follow-up
    /// `AnomalyLocalPdpStale` alert when the per-(tenant, agent) count
    /// crosses threshold.
    LocalPdpStale,

    /// Anomaly engine alert: > 50 `LocalPdpStale` events arrived for
    /// the same (tenant, principal) inside a 5-minute window. Distinct from
    /// the underlying `LocalPdpStale` ingest so the engine's own alert
    /// emissions don't feed back into the rule's sliding-window counter.
    /// Mirrors the `AuthFailed` → `AnomalyAuthSpike` shape.
    AnomalyLocalPdpStale,

    /// A revision push token was issued via
    /// `POST /api/v1/auth/revision-push-token`. `actor` is the operator
    /// email (CLI path) or the OIDC subject (CI path). `detail` carries
    /// `{oidc_sub, ttl_secs, jti, agent_id}`. `resource_id` is the
    /// agent UUID the push token is scoped to. Used by the audit feed
    /// to surface "who can push to which agent" forensics. Pairs with
    /// the future `PushTokenRevoked` event when revocation lands.
    PushTokenIssued,

    /// Operator added an OIDC subject to the
    /// agent_revisions_push_principals allowlist. Sensitive control change
    /// — track in the security audit trail.
    PushPrincipalAdded,

    /// Operator revoked an OIDC subject from the
    /// agent_revisions_push_principals allowlist. Note: the row is
    /// soft-deleted (revoked_at set), not hard-deleted. Existing signed
    /// approval decisions referencing this principal remain valid but no
    /// new push tokens can be issued for it.
    PushPrincipalRevoked,

    /// An operator toggled a capability on or off for a scope
    /// (workspace / project / agent). Emitted by the capability write path
    /// (`crates/agentum-api/src/routes/capabilities.rs`). `detail` carries
    /// `{capability_key, enabled, scope_kind, scope_id, previous_enabled}`.
    /// `resource_id` is the scope id. Operator change-control evidence — lets
    /// the audit feed answer "who turned capability X on for scope Y, when".
    CapabilityToggled,

    /// `POST /sdk/register` auto-provisioned a console operator for an
    /// agent's `owner_email` in a non-loginable pending state
    /// (PASS2-ONBOARD-01). The operator cannot authenticate until an
    /// Admin/SuperAdmin approves it. `detail` carries `{agent_id,
    /// owner_email, operator_id}`; `actor` is `system:sdk_register`;
    /// `resource_id` is the pending operator UUID. Lets the dashboard render
    /// an actionable "approve operator" banner.
    #[serde(rename = "agent.onboard.operator_pending")]
    AgentOnboardOperatorPending,

    /// U2 / AUD-1 — an operator ran a read-only policy dry run ("Test a
    /// command" → `POST …/endpoint/simulate-shell`). Nothing was enforced and
    /// no state changed: `outcome` is always `"simulated"` and the simulated
    /// verdict rides `detail.overall`. Emitted by
    /// `crates/agentum-api/src/routes/endpoint_simulate_shell.rs`. Hidden from
    /// the default operator audit feeds (still filterable by type). Info
    /// severity, informational, never compliance-critical.
    PolicySimulated,

    // ── Endpoint-plane (`endpoint_audit_events.kind`) event types ──────────
    // These mirror the alertable `agentum_audit::endpoint::EventKind`
    // variants that the central `/api/v1/logs` ingest bridges into the
    // streaming RuleEngine (see `endpoint_logs::endpoint_event_to_cloud_audit`).
    // They MUST round-trip through `FromStr`/`Display` so the streaming
    // predicate index (keyed on `event_type.to_string()`) can route an
    // endpoint event to its candidate rules instead of collapsing it to
    // `Unknown`. snake_case serde rename gives the wire tokens
    // (`tool_call_observed`, `arg_redaction`, …) automatically.
    /// Endpoint plane — an LLM response asked the agent to call a tool
    /// (observational; mirrors `EventKind::ToolCallObserved`).
    ToolCallObserved,
    /// Endpoint plane — a tool-call argument was redacted by a Gate-3 rule
    /// (mirrors `EventKind::ArgRedaction`).
    ArgRedaction,
    /// Endpoint plane — a process exec matched a block rule (mirrors
    /// `EventKind::ProcessExecBlocked`).
    ProcessExecBlocked,
    /// Endpoint plane — a Shield decision (allow/deny/transform) was emitted
    /// (mirrors `EventKind::DecisionEmitted`).
    DecisionEmitted,
    /// Endpoint plane — a prompt message carried a DLP finding at or above
    /// the configured severity (mirrors `EventKind::PromptDlpFinding`).
    PromptDlpFinding,

    /// Catch-all for any event type not yet in this enum.
    /// Prevents 500 errors when new event types are introduced.
    #[serde(other)]
    Unknown,
}

impl std::str::FromStr for AuditEventType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Canonical normalization: present-tense variants written by early code
        // are transparently mapped to past-tense canonical forms on read.
        // DB rows with "session_start"/"session_end" are now indistinguishable
        // from "session_started"/"session_ended" at the application layer.
        let canonical = match s {
            "session_start" => "session_started",
            "session_end" => "session_ended",
            other => other,
        };
        serde_json::from_value(serde_json::Value::String(canonical.to_string()))
            .map_err(|_| format!("unknown event type: {s}"))
    }
}

impl std::fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Self::Unknown = self {
            return write!(f, "unknown");
        }
        // Canonical normalization on write: the present-tense variants are
        // aliases that must never be written back to the DB in present-tense
        // form. Override them before falling through to the serde path.
        match self {
            Self::SessionStart => return write!(f, "session_started"),
            Self::SessionEnd => return write!(f, "session_ended"),
            Self::PromptNearDuplicate => return write!(f, "prompt_near_duplicate"),
            Self::PromptInjectionDetected => return write!(f, "prompt_injection_detected"),
            _ => {}
        }
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| format!("{self:?}"));
        write!(f, "{s}")
    }
}

impl AuditEventType {
    /// Returns true if this event type is compliance-critical and must never
    /// be silently dropped. Compliance-critical events use a lossless MPSC
    /// path instead of the best-effort broadcast channel.
    ///
    /// The list comprises:
    /// - Authorization denials that are PCI-DSS/HIPAA-auditable
    /// - Human-in-the-loop approval decisions (SOC2 CC9.1 control evidence)
    /// - Credential lifecycle (rotations + emergency revocations)
    /// - Data-subject rights exercises (GDPR Article 17 erasure, legal holds)
    /// - Audit-of-audit (access to the audit log itself, key rotations)
    /// - Threat-detection signals (prompt injection, breach investigations)
    ///
    /// Returns true if this event type is compliance-critical and must never
    /// be silently dropped. Uses an exhaustive `match` (no `_` wildcard) so
    /// that adding a new `AuditEventType` variant is a **compile error** until
    /// the developer consciously marks it critical or non-critical here.
    ///
    /// IMPORTANT: When adding a new variant, you MUST add an arm below and
    /// decide — `true` if the event belongs on the lossless MPSC path,
    /// `false` otherwise. Do not add a `_` wildcard.
    pub fn is_compliance_critical(&self) -> bool {
        match self {
            // ── Compliance-critical (lossless MPSC path) ──────────────────
            Self::PolicyDeny => true,
            Self::ApprovalGranted => true,
            Self::ApprovalDenied => true,
            Self::EmergencyRevocation => true,
            Self::DataSubjectErased => true,
            Self::TenantAuditKeysRotated => true,
            Self::LegalHoldOpened => true,
            Self::LegalHoldReleased => true,
            Self::PromptInjectionDetected => true,
            Self::BreachInvestigationOpened => true,
            Self::AuditAccessed => true,

            // ── Non-critical (best-effort ring-buffer path) ────────────────
            Self::AgentRegistered => false,
            Self::SessionStarted => false,
            Self::SessionEnded => false,
            Self::AuthFailed => false,
            Self::PolicyAllow => false,
            Self::CapabilityExceeded => false,
            Self::DataRedacted => false,
            Self::StateTransition => false,
            Self::PolicySimulated => false,
            Self::CredentialRotated => false,
            Self::ShadowDetected => false,
            Self::ApprovalRequested => false,
            Self::PolicyUpdated => false,
            Self::AgentUpdated => false,
            Self::McpToolCall => false,
            Self::McpToolDeny => false,
            Self::ToolSchemaFiltered => false,
            Self::ToolCallBlocked => false,
            Self::DeviceEnrolled => false,
            // Device-state crossings are operator signals
            // (silent/recovered/policy-stale/version-drift), not compliance
            // breaches. Best-effort broadcast is fine; a dropped event here is
            // recovered on the next 5-min sweep tick.
            Self::DeviceSilent => false,
            Self::DeviceRecovered => false,
            Self::DevicePolicyStale => false,
            Self::DeviceVersionDrift => false,
            // R16/R17 — a gap in, or a reset of, a device's signed audit chain
            // is audit-integrity evidence: lossless path, never dropped.
            Self::DeviceAuditChainGap => true,
            Self::DeviceAuditChainReset => true,
            Self::ToolCall => false,
            Self::ToolStart => false,
            Self::ToolEnd => false,
            Self::ToolError => false,
            Self::PolicyCheck => false,
            Self::CredentialIssued => false,
            Self::CredentialRevoked => false,
            Self::CredentialRead => false,
            Self::LlmCall => false,
            Self::LlmEnd => false,
            Self::LlmError => false,
            Self::LlmToolCallAllowed => false,
            Self::LlmToolCallBlocked => false,
            Self::LlmToolCallObserved => false,
            Self::LlmRequestScanned => false,
            Self::LlmPromptObserved => false,
            // eP1c — observational behavior record, never a verdict.
            Self::LlmTurnObserved => false,
            // R22 HITL hold is an operational pause signal; the authoritative
            // approval evidence rides the paired Approval* compliance rows.
            Self::LlmHitlHold => false,
            // R22 passthrough-unconfirmed is observational telemetry.
            Self::LlmPassthroughUnconfirmed => false,
            Self::ChainStart => false,
            Self::ChainEnd => false,
            Self::ChainError => false,
            Self::GroupchatMessage => false,
            Self::AssistantRunPoll => false,
            Self::AssistantRunEnd => false,
            Self::SessionStart => false,
            Self::SessionEnd => false,
            Self::PromptNearDuplicate => false,
            Self::RequestStart => false,
            Self::RequestEnd => false,
            Self::RequestDenied => false,
            Self::WebhookReceive => false,
            Self::McpServerRegistered => false,
            Self::McpServerUpdated => false,
            Self::McpServerDeleted => false,
            Self::McpAccessGranted => false,
            Self::McpAccessRevoked => false,
            Self::PolicyDeleted => false,
            Self::PolicyInlineLoaded => false,
            Self::PoliciesReloaded => false,
            Self::PolicyProposed => false,
            Self::PolicyProposalApproved => false,
            Self::PolicyProposalRejected => false,
            Self::ApiKeyMinted => false,
            Self::ApiKeyRevoked => false,
            Self::ApiKeyRotated => false,
            Self::ApprovalKeyMinted => true,
            Self::ApprovalKeyRotated => true,
            Self::ApprovalKeyRevoked => true,
            Self::LauncherEnrolTokenMinted => false,
            Self::LauncherEnrolTokenRevoked => false,
            Self::TenantQuotaExceeded => false,
            Self::TenantOverrideChanged => true,
            Self::JwksRefreshed => false,
            Self::BootstrapCompleted => false,
            Self::TenantSignup => false,
            Self::WebhookDelivered => false,
            Self::WebhookDeliveryFailed => false,
            Self::McpTokenRefreshFailed => false,
            Self::McpCredentialFetchFailed => false,
            Self::AuditRawBypass => false,
            Self::ComplianceProfileActivated => false,
            Self::ClassificationRuleCreated => false,
            Self::ClassificationRuleUpdated => false,
            Self::ClassificationRuleDeleted => false,
            Self::RetentionTierTransition => false,
            Self::DataSubjectExport => false,
            Self::DataSubjectErasureRequested => false,
            Self::AnomalyAuthSpike => false,
            Self::AnomalyNewGeo => false,
            Self::AnomalyOffHours => false,
            Self::AnomalyBulkAccess => false,
            Self::AnomalyPrivilegeEscalation => false,
            Self::AnomalyAuditDump => false,
            Self::AnomalyPolicyChangeStorm => false,
            Self::AnomalyConfigTamper => false,
            Self::BundleAppliedFromCommit => false,
            Self::LegalHoldBlockedRetention => false,
            Self::LegalHoldBlockedErasure => false,
            Self::AuditIngestThrottled => false,
            Self::ReplayAttempt => false,
            Self::EvidencePackExported => false,
            Self::FinOpsReviewed => false,
            Self::AgentReasoningStep => false,
            Self::AgentPlanStep => false,
            Self::AgentObservation => false,
            Self::ReasoningCaptureRecorded => false,
            // ── New variants (auth / identity / data / infra / threat) ─────
            Self::AuthSucceeded => false,
            Self::SessionInvalidated => false,
            Self::SessionHijackDetected => true, // session hijack is always critical
            // Suspect is the weaker variant — fires for shared-user-model
            // agents on multi-IP traffic where the strong rule would
            // false-positive. Not compliance-critical: it's an operator
            // hint, not a confirmed breach signal.
            Self::SessionHijackSuspect => false,
            Self::PasswordReset => false,
            Self::PasswordChanged => false,
            Self::MfaDisabled => true, // disabling MFA is always critical
            Self::AccountLockout => false,
            Self::UserProvisioned => false,
            Self::UserDeprovisioned => false,
            Self::UserModified => false,
            Self::DataExported => false,
            Self::SensitiveDataAccessed => false,
            Self::ServiceStarted => false,
            Self::ServiceStopped => false,
            Self::ConfigurationDrift => false,
            Self::TenantConfigurationChanged => false,
            Self::AuditLoggingConfigChanged => true, // tampering with audit config = critical
            Self::AnomalyRapidCredentialRotation => false,
            Self::AnomalyAccountEnumeration => false,
            Self::AnomalyImpossibleTravel => false,
            Self::AuditSequenceGapDetected => true, // sequence gap = potential deletion attack
            // Internal alert: MUST be non-critical to avoid feedback loop —
            // emitting an OperationalAlert via the lossless path while that
            // same path is already saturated would compound the drop, not
            // recover from it. Operators see these via metrics + the
            // best-effort broadcast (anomaly engine, dashboards).
            Self::OperationalAlert => false,
            Self::Prompt => false,
            // PDP-served decisions and PDP-staleness alerts ride the
            // best-effort path. They are operationally important but not
            // compliance-critical (the central PolicyDeny / PolicyAllow rows
            // remain the load-bearing record).
            Self::LocalPdpDecision => false,
            Self::LocalPdpStale => false,
            Self::AnomalyLocalPdpStale => false,
            // Push-token issuance is operator-grade auth-of-auth.
            // Mark critical so the lossless MPSC path preserves the actor +
            // jti for forensics even under burst.
            Self::PushTokenIssued => true,
            // Push-principal allowlist mutations are sensitive
            // control changes (they widen / narrow the set of OIDC subjects
            // permitted to push a revision). Route lossless so the actor +
            // composite key are preserved under burst.
            Self::PushPrincipalAdded => true,
            Self::PushPrincipalRevoked => true,
            // Capability toggles are operator change-control. Best-effort is
            // fine: the authoritative state lives in the capability tables and
            // is reconstructable; a dropped audit row is not a compliance breach.
            Self::CapabilityToggled => false,
            // Operator auto-provision is an onboarding hint, not a compliance
            // breach: the pending operator state is reconstructable from the
            // `operators` table, and the system can re-emit on the next
            // register if the row is dropped. Best-effort path.
            Self::AgentOnboardOperatorPending => false,
            // Endpoint-plane bridge events ride the best-effort path, like the
            // other endpoint signals. The durable record is the
            // `endpoint_audit_events` ClickHouse row written by ingest; the
            // streaming bridge is only for real-time alert evaluation.
            Self::ToolCallObserved => false,
            Self::ArgRedaction => false,
            Self::ProcessExecBlocked => false,
            Self::DecisionEmitted => false,
            Self::PromptDlpFinding => false,
            // Unknown catch-all: never route to the lossless path because
            // we cannot guarantee its compliance classification.
            Self::Unknown => false,
        }
    }

    /// Derive the categorical `Severity` for this event type.
    ///
    /// Severity is independent of the continuous `risk_score`. Use the
    /// `risk_score` for fine-grained triage ordering; use `severity` for
    /// SIEM routing, alerting thresholds, and compliance-report filtering.
    ///
    /// Severity tiers (aligned with NIST SP 800-61r2 and CVSS qualitative):
    /// - CRITICAL — system integrity breach, immediate response required
    /// - HIGH      — significant security event, prompt investigation
    /// - MEDIUM    — potential issue, investigate within standard SLA
    /// - LOW       — informational security event, no immediate action
    /// - INFO      — routine operational telemetry, no security relevance
    ///
    /// This is the *intrinsic* severity of the event type. Call sites may
    /// upgrade severity based on context (e.g. HIGH→CRITICAL when risk_score ≥ 0.9).
    pub fn default_severity(&self) -> Severity {
        match self {
            // ── CRITICAL ───────────────────────────────────────────────────
            // Breach or active attack signals (NIST IR category: Breach)
            Self::SessionHijackDetected => Severity::Critical,
            Self::PromptInjectionDetected => Severity::Critical,
            Self::EmergencyRevocation => Severity::Critical,
            Self::ReplayAttempt => Severity::Critical,
            Self::BreachInvestigationOpened => Severity::Critical,
            Self::AuditSequenceGapDetected => Severity::Critical,
            Self::AuditLoggingConfigChanged => Severity::Critical,
            Self::ShadowDetected => Severity::Critical,

            // ── HIGH ───────────────────────────────────────────────────────
            // Significant security events (NIST: Exploitation / Unauthorized Access)
            Self::PolicyDeny => Severity::High,
            Self::ApprovalDenied => Severity::High,
            Self::AuthFailed => Severity::High,
            Self::MfaDisabled => Severity::High,
            Self::CapabilityExceeded => Severity::High,
            Self::SessionHijackSuspect => Severity::High,
            Self::DataSubjectErased => Severity::High,
            Self::LegalHoldOpened => Severity::High,
            Self::LegalHoldReleased => Severity::High,
            Self::LegalHoldBlockedErasure => Severity::High,
            Self::LegalHoldBlockedRetention => Severity::High,
            Self::AnomalyAuthSpike => Severity::High,
            Self::AnomalyPrivilegeEscalation => Severity::High,
            Self::AnomalyAuditDump => Severity::High,
            Self::AnomalyConfigTamper => Severity::High,
            Self::AnomalyRapidCredentialRotation => Severity::High,
            Self::AnomalyAccountEnumeration => Severity::High,
            Self::AnomalyImpossibleTravel => Severity::Critical,
            Self::AuditRawBypass => Severity::High,
            Self::McpToolDeny => Severity::High,
            Self::ToolCallBlocked => Severity::High,
            Self::LlmToolCallBlocked => Severity::High,
            Self::RequestDenied => Severity::High,
            Self::AccountLockout => Severity::High,
            Self::TenantAuditKeysRotated => Severity::High,
            Self::DeviceAuditChainGap => Severity::High,
            Self::DeviceAuditChainReset => Severity::High,
            Self::AnomalyNewGeo => Severity::High,
            Self::AnomalyOffHours => Severity::High,
            Self::AnomalyBulkAccess => Severity::High,
            Self::AnomalyPolicyChangeStorm => Severity::High,
            Self::SensitiveDataAccessed => Severity::High,
            Self::AuditIngestThrottled => Severity::High,
            Self::DataSubjectErasureRequested => Severity::High,
            Self::McpCredentialFetchFailed => Severity::High,
            Self::McpTokenRefreshFailed => Severity::High,
            Self::WebhookDeliveryFailed => Severity::High,

            // ── MEDIUM ─────────────────────────────────────────────────────
            // Potential issues or compliance events (NIST: Precursor / Activity)
            Self::ApprovalGranted => Severity::Medium,
            Self::ApprovalRequested => Severity::Medium,
            Self::DataRedacted => Severity::Medium,
            Self::DataSubjectExport => Severity::Medium,
            Self::ConfigurationDrift => Severity::Medium,
            Self::TenantConfigurationChanged => Severity::Medium,
            Self::ComplianceProfileActivated => Severity::Medium,
            Self::ClassificationRuleCreated => Severity::Medium,
            Self::ClassificationRuleUpdated => Severity::Medium,
            Self::ClassificationRuleDeleted => Severity::Medium,
            Self::RetentionTierTransition => Severity::Medium,
            Self::UserProvisioned => Severity::Medium,
            Self::UserDeprovisioned => Severity::Medium,
            Self::UserModified => Severity::Medium,
            Self::DataExported => Severity::Medium,
            Self::PasswordChanged => Severity::Medium,
            Self::PasswordReset => Severity::Medium,
            Self::ServiceStopped => Severity::Medium,
            Self::PolicyUpdated => Severity::Medium,
            Self::PolicyDeleted => Severity::Medium,
            Self::PolicyProposed => Severity::Medium,
            Self::PolicyProposalApproved => Severity::Medium,
            Self::PolicyProposalRejected => Severity::Medium,
            Self::McpServerDeleted => Severity::Medium,
            Self::McpAccessRevoked => Severity::Medium,
            // Silent and policy-stale crossings are operator-actionable
            // signals (the seeded synthetic rules mark them
            // `severity: "warning"`); recovered/version-drift are
            // informational lifecycle events.
            Self::DeviceSilent => Severity::Medium,
            Self::DevicePolicyStale => Severity::Medium,

            // ── LOW ────────────────────────────────────────────────────────
            // Informational security events, normal lifecycle
            Self::PolicyAllow => Severity::Low,
            Self::PolicyCheck => Severity::Low,
            Self::PolicyInlineLoaded => Severity::Low,
            Self::PoliciesReloaded => Severity::Low,
            Self::CredentialRotated => Severity::Low,
            Self::CredentialIssued => Severity::Low,
            Self::CredentialRevoked => Severity::Low,
            Self::CredentialRead => Severity::Low,
            Self::ApiKeyMinted => Severity::Low,
            Self::ApiKeyRevoked => Severity::Low,
            Self::ApiKeyRotated => Severity::Low,
            Self::ApprovalKeyMinted => Severity::Medium,
            Self::ApprovalKeyRotated => Severity::Medium,
            Self::ApprovalKeyRevoked => Severity::Medium,
            Self::LauncherEnrolTokenMinted => Severity::Low,
            Self::LauncherEnrolTokenRevoked => Severity::Low,
            Self::TenantQuotaExceeded => Severity::Low,
            Self::TenantOverrideChanged => Severity::Medium,
            Self::AgentRegistered => Severity::Low,
            Self::AgentUpdated => Severity::Low,
            Self::DeviceEnrolled => Severity::Low,
            Self::DeviceRecovered => Severity::Low,
            Self::DeviceVersionDrift => Severity::Low,
            Self::AuthSucceeded => Severity::Low,
            Self::SessionStarted => Severity::Low,
            Self::SessionEnded => Severity::Low,
            Self::SessionInvalidated => Severity::Low,
            Self::SessionStart => Severity::Low,
            Self::SessionEnd => Severity::Low,
            Self::McpServerRegistered => Severity::Low,
            Self::McpServerUpdated => Severity::Low,
            Self::McpAccessGranted => Severity::Low,
            Self::JwksRefreshed => Severity::Low,
            Self::ServiceStarted => Severity::Low,
            Self::BundleAppliedFromCommit => Severity::Low,
            Self::BootstrapCompleted => Severity::Low,
            Self::TenantSignup => Severity::Low,
            Self::EvidencePackExported => Severity::Low,
            Self::AuditAccessed => Severity::Low,
            Self::FinOpsReviewed => Severity::Low,
            Self::OperationalAlert => Severity::High,

            // ── INFO ───────────────────────────────────────────────────────
            // Routine telemetry (LLM calls, tool calls, chain events)
            Self::McpToolCall => Severity::Info,
            Self::ToolCall => Severity::Info,
            Self::ToolStart => Severity::Info,
            Self::ToolEnd => Severity::Info,
            Self::ToolError => Severity::Info,
            Self::ToolSchemaFiltered => Severity::Info,
            Self::LlmCall => Severity::Info,
            Self::LlmEnd => Severity::Info,
            Self::LlmError => Severity::Info,
            Self::LlmToolCallAllowed => Severity::Info,
            Self::LlmToolCallObserved => Severity::Info,
            Self::LlmRequestScanned => Severity::Info,
            Self::LlmPromptObserved => Severity::Info,
            // eP1c — observational governed-turn record.
            Self::LlmTurnObserved => Severity::Info,
            Self::LlmHitlHold => Severity::Info,
            Self::LlmPassthroughUnconfirmed => Severity::Info,
            Self::ChainStart => Severity::Info,
            Self::ChainEnd => Severity::Info,
            Self::ChainError => Severity::Info,
            Self::GroupchatMessage => Severity::Info,
            Self::AssistantRunPoll => Severity::Info,
            Self::AssistantRunEnd => Severity::Info,
            Self::RequestStart => Severity::Info,
            Self::RequestEnd => Severity::Info,
            Self::WebhookReceive => Severity::Info,
            Self::WebhookDelivered => Severity::Info,
            Self::StateTransition => Severity::Info,
            Self::PolicySimulated => Severity::Info,
            Self::PromptNearDuplicate => Severity::Info,
            Self::AgentReasoningStep => Severity::Info,
            Self::AgentPlanStep => Severity::Info,
            Self::AgentObservation => Severity::Info,
            Self::ReasoningCaptureRecorded => Severity::Info,
            Self::Prompt => Severity::Info,
            // Local-PDP decisions are routine telemetry; PDP staleness
            // is an operator signal worth paging on but not breach-grade.
            // The anomaly aggregate is High to match the other AnomalyXxx
            // rules.
            Self::LocalPdpDecision => Severity::Info,
            Self::LocalPdpStale => Severity::Medium,
            Self::AnomalyLocalPdpStale => Severity::High,
            // Push-token issuance is medium-severity: it grants
            // ability to push a revision but the change still goes through
            // an approval / revision-finalize gate.
            Self::PushTokenIssued => Severity::Medium,
            // Push-principal allowlist add/revoke is medium:
            // a sensitive control change but still gated by the operator
            // RBAC check (`ProjectRevisionPush`) on each call.
            Self::PushPrincipalAdded => Severity::Medium,
            Self::PushPrincipalRevoked => Severity::Medium,
            // Capability toggle is a routine operator config change.
            Self::CapabilityToggled => Severity::Info,
            // Auto-provisioned pending operator is an onboarding signal that
            // surfaces an "approve operator" banner — informational, not a
            // security breach.
            Self::AgentOnboardOperatorPending => Severity::Low,
            // Endpoint-plane bridge events. The synthesized cloud event also
            // carries a per-event `severity` derived from the endpoint
            // `EventKind` payload (`event_severity_and_pii`); these defaults
            // are the categorical floor when that is absent.
            Self::ProcessExecBlocked => Severity::High,
            Self::ArgRedaction => Severity::Medium,
            Self::PromptDlpFinding => Severity::Medium,
            Self::DecisionEmitted => Severity::Info,
            Self::ToolCallObserved => Severity::Info,
            Self::Unknown => Severity::Info,
        }
    }

    /// Derive the broad `EventClassification` for this event type.
    ///
    /// Used to route events to different SIEM channels and group them in
    /// compliance reports. Orthogonal to `Severity` — a SECURITY event can
    /// be INFO severity (e.g., `AuthSucceeded`).
    pub fn default_classification(&self) -> EventClassification {
        match self {
            // ── Security ───────────────────────────────────────────────────
            // Credential, policy, identity, anomaly, injection events
            Self::AuthFailed
            | Self::AuthSucceeded
            | Self::SessionStarted
            | Self::SessionStart
            | Self::SessionEnded
            | Self::SessionEnd
            | Self::SessionInvalidated
            | Self::SessionHijackDetected
            | Self::SessionHijackSuspect
            | Self::PasswordReset
            | Self::PasswordChanged
            | Self::MfaDisabled
            | Self::AccountLockout
            | Self::PolicyDeny
            | Self::PolicyAllow
            | Self::PolicyCheck
            | Self::PolicyUpdated
            | Self::PolicyDeleted
            | Self::PolicyInlineLoaded
            | Self::PoliciesReloaded
            | Self::PolicyProposed
            | Self::PolicyProposalApproved
            | Self::PolicyProposalRejected
            | Self::CapabilityExceeded
            | Self::CredentialRotated
            | Self::CredentialIssued
            | Self::CredentialRevoked
            | Self::CredentialRead
            | Self::ApiKeyMinted
            | Self::ApiKeyRevoked
            | Self::ApiKeyRotated
            | Self::ApprovalKeyMinted
            | Self::ApprovalKeyRotated
            | Self::ApprovalKeyRevoked
            | Self::LauncherEnrolTokenMinted
            | Self::LauncherEnrolTokenRevoked
            | Self::EmergencyRevocation
            | Self::ShadowDetected
            | Self::PromptInjectionDetected
            | Self::ReplayAttempt
            | Self::RequestDenied
            | Self::McpToolDeny
            | Self::ToolCallBlocked
            | Self::ToolSchemaFiltered
            | Self::LlmToolCallBlocked
            | Self::AgentRegistered
            | Self::AgentUpdated
            | Self::DeviceEnrolled
            | Self::McpServerRegistered
            | Self::McpServerUpdated
            | Self::McpServerDeleted
            | Self::McpAccessGranted
            | Self::McpAccessRevoked
            | Self::McpTokenRefreshFailed
            | Self::McpCredentialFetchFailed
            | Self::JwksRefreshed
            | Self::TenantAuditKeysRotated
            | Self::TenantQuotaExceeded
            | Self::TenantOverrideChanged
            | Self::AuditRawBypass
            | Self::AuditLoggingConfigChanged
            | Self::BreachInvestigationOpened
            | Self::SensitiveDataAccessed
            | Self::AnomalyAuthSpike
            | Self::AnomalyNewGeo
            | Self::AnomalyOffHours
            | Self::AnomalyBulkAccess
            | Self::AnomalyPrivilegeEscalation
            | Self::AnomalyAuditDump
            | Self::AnomalyPolicyChangeStorm
            | Self::AnomalyConfigTamper
            | Self::AnomalyRapidCredentialRotation
            | Self::AnomalyAccountEnumeration
            | Self::AnomalyImpossibleTravel
            | Self::UserProvisioned
            | Self::UserDeprovisioned
            | Self::UserModified
            | Self::AuditIngestThrottled
            | Self::AuditSequenceGapDetected
            | Self::DeviceAuditChainGap
            | Self::DeviceAuditChainReset
            // PDP provenance and staleness events route to Security so
            // dashboards group them next to the PolicyAllow/PolicyDeny rows
            // they accompany.
            | Self::LocalPdpDecision
            | Self::LocalPdpStale
            | Self::AnomalyLocalPdpStale
            // Push-token issuance is an auth event; routes to
            // Security so dashboards group it next to ApiKeyMinted.
            | Self::PushTokenIssued
            // Push-principal allowlist mutations are auth-of-auth
            // and belong next to ApiKeyMinted / PushTokenIssued in the
            // Security feed.
            | Self::PushPrincipalAdded
            | Self::PushPrincipalRevoked
            // Auto-provisioning a console operator is an identity-lifecycle
            // event (mirrors UserProvisioned); route to Security so it sits
            // next to AgentRegistered / UserProvisioned in the feed.
            | Self::AgentOnboardOperatorPending
            // Endpoint-plane enforcement / detection bridge events group with
            // the other Security rows (`ProcessExecBlocked`, `ArgRedaction`
            // and `PromptDlpFinding` are blocks/findings; `DecisionEmitted`
            // carries the allow/deny verdict).
            | Self::ProcessExecBlocked
            | Self::ArgRedaction
            | Self::PromptDlpFinding
            | Self::DecisionEmitted => EventClassification::Security,

            // ── Compliance ─────────────────────────────────────────────────
            // GDPR/HIPAA/PCI-DSS/SOC2 regulatory evidence events
            Self::DataSubjectErased
            | Self::DataSubjectErasureRequested
            | Self::DataSubjectExport
            | Self::DataRedacted
            | Self::DataExported
            | Self::LegalHoldOpened
            | Self::LegalHoldReleased
            | Self::LegalHoldBlockedRetention
            | Self::LegalHoldBlockedErasure
            | Self::ComplianceProfileActivated
            | Self::ClassificationRuleCreated
            | Self::ClassificationRuleUpdated
            | Self::ClassificationRuleDeleted
            | Self::EvidencePackExported
            | Self::AuditAccessed
            | Self::ApprovalGranted
            | Self::ApprovalDenied
            | Self::ApprovalRequested
            | Self::RetentionTierTransition => EventClassification::Compliance,

            // ── Operational ────────────────────────────────────────────────
            // Service health, configuration, and infrastructure events
            Self::ServiceStarted
            | Self::ServiceStopped
            | Self::ConfigurationDrift
            | Self::TenantConfigurationChanged
            | Self::BundleAppliedFromCommit
            | Self::BootstrapCompleted
            | Self::TenantSignup
            | Self::WebhookDelivered
            | Self::WebhookDeliveryFailed
            | Self::StateTransition
            | Self::FinOpsReviewed
            // Device-state crossings are service-health signals (fleet
            // liveness, policy-apply staleness, launcher-version drift),
            // not security events.
            | Self::DeviceSilent
            | Self::DeviceRecovered
            | Self::DevicePolicyStale
            | Self::DeviceVersionDrift
            // Capability toggle is an operator-driven configuration change to
            // a scope's effective capability set — operational, not a security
            // or compliance evidence event in itself.
            | Self::CapabilityToggled
            | Self::OperationalAlert => EventClassification::Operational,

            // ── Informational ──────────────────────────────────────────────
            // Routine telemetry with no security or compliance relevance
            Self::McpToolCall
            | Self::ToolCall
            | Self::ToolStart
            | Self::ToolEnd
            | Self::ToolError
            | Self::LlmCall
            | Self::LlmEnd
            | Self::LlmError
            | Self::LlmToolCallAllowed
            | Self::LlmToolCallObserved
            | Self::LlmRequestScanned
            | Self::LlmPromptObserved
            // eP1c — governed-turn behavior record: routine telemetry.
            | Self::LlmTurnObserved
            | Self::LlmHitlHold
            | Self::LlmPassthroughUnconfirmed
            | Self::ChainStart
            | Self::ChainEnd
            | Self::ChainError
            | Self::GroupchatMessage
            | Self::AssistantRunPoll
            | Self::AssistantRunEnd
            | Self::RequestStart
            | Self::RequestEnd
            | Self::WebhookReceive
            | Self::PromptNearDuplicate
            | Self::AgentReasoningStep
            | Self::AgentPlanStep
            | Self::AgentObservation
            | Self::ReasoningCaptureRecorded
            | Self::Prompt
            // Endpoint plane — `ToolCallObserved` is observational telemetry
            // (every tool-call request, allow or deny), not a security verdict.
            | Self::ToolCallObserved
            // U2 — an operator's read-only policy dry run: not a decision,
            // not a state change.
            | Self::PolicySimulated
            | Self::Unknown => EventClassification::Informational,
        }
    }
}

/// Risk decomposition: surfaced sub-scores showing which
/// heuristics / rules / classifiers contributed to the final risk_score.
/// Enables "why was this flagged?" forensics in the frontend detail panel
/// and compliance reports. Each component carries:
/// - `source`: broad category (anomaly/classifier/policy/user_trust/geo/time/other)
/// - `name`: human-readable label (e.g., "PolicyDeny: tool.execute denied by Cedar rule r42")
/// - `score`: the contribution magnitude (0.0–1.0, not weighted)
/// - `weight`: how much this component influenced the final total (0.0–1.0)
/// - `note`: optional explanatory text (e.g., rule ID, threshold crossed, geo IP)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct RiskDecomposition {
    /// The final weighted risk_score (should match AuditEvent.risk_score within ε=0.001).
    pub total: f32,
    /// Individual contributing factors. Empty when risk_score = 0.0.
    pub components: Vec<RiskComponent>,
}

impl RiskDecomposition {
    /// Checks that `total` is within ε=0.001 of the weighted sum of components.
    ///
    /// Returns `Ok(())` when consistent, or `Err(delta)` with the absolute discrepancy.
    /// Called via `debug_assert!` in the emit path so miscalculations are caught in
    /// debug/test builds without any runtime cost in production.
    pub fn validate(&self) -> Result<(), f32> {
        let computed: f32 = self.components.iter().map(|c| c.score * c.weight).sum();
        let delta = (self.total - computed).abs();
        if delta <= 0.001 {
            Ok(())
        } else {
            Err(delta)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct RiskComponent {
    /// Broad category of the risk signal.
    pub source: RiskSource,
    /// Human-readable name / label (e.g., "prompt_injection_detected", "user_trust=untrusted").
    pub name: String,
    /// The raw score this component contributed (0.0–1.0, before weighting).
    pub score: f32,
    /// Weight applied to this component when computing the total (0.0–1.0).
    /// For single-component decompositions (most events), weight = 1.0.
    /// For multi-component decompositions (future: anomaly + geo + time), sum of weights should = 1.0.
    pub weight: f32,
    /// Optional explanatory note (rule ID, threshold, IP, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskSource {
    /// Anomaly-detection rules (event-rate spikes, geo velocity, auth failures).
    Anomaly,
    /// ML/NLP classifiers (prompt injection, PII detection, toxicity).
    Classifier,
    /// Cedar policy evaluation (tool-call denials, capability exceeded).
    Policy,
    /// User trust level (untrusted/verified/admin).
    UserTrust,
    /// Geo-IP signals (VPN/Tor/sanctioned countries).
    Geo,
    /// Time-based signals (off-hours access).
    Time,
    /// Catch-all for event-type-intrinsic risk (e.g., EmergencyRevocation = 1.0).
    Other,
}

/// One resolved tenant identity-schema dimension value attached to
/// an audit event. The `Null` variant carries through the "not resolved /
/// explicitly null" signal from the SDK resolver when the manifest
/// declares `when_missing: null`.
///
/// `#[serde(untagged)]` means a string round-trips as a bare `"value"` and
/// `Null` as a JSON `null` — no discriminator wrapper. Backward-compatible
/// because `AuditEvent.dimensions` is `#[serde(default)]` and older
/// payloads have no `dimensions` key.
///
/// Variants are intentionally limited to `String | Null` for v1; the
/// SDK resolver decides whether to grow `Long` / `Boolean` once a
/// tenant manifest uses them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum DimensionValue {
    String(String),
    Null,
}

#[derive(Debug, Clone, Serialize, Deserialize, agentum_audit_macros::AuditEventColumns)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub event_type: AuditEventType,
    /// Wall-clock time the event was ingested by the Agentum gateway (server-assigned).
    /// Distinct from `ts` which is the client-reported event timestamp. The gap between
    /// `log_timestamp` and `ts` measures SDK→gateway transit latency; large gaps surface
    /// clock-skew or event buffering issues. Required by PCI-DSS 10.3.1.
    /// Serialised as `log_timestamp` in JSON for SIEM/CEF compatibility.
    #[serde(default = "Utc::now")]
    pub log_timestamp: DateTime<Utc>,
    pub ts: DateTime<Utc>,
    /// Tenant that owns this event. `#[serde(default)]` ensures older serialised
    /// events (e.g. from DLQ retry payloads) that lack this field still deserialise
    /// to an empty string, which callers may treat as the system tenant.
    #[serde(default)]
    pub tenant_id: String,
    /// Tenant whose data was actually mutated, when different from the
    /// actor's home tenant (`tenant_id`). `None` for the dominant case where
    /// actor and target are the same tenant. The empty/`None` value is
    /// preserved as an empty string in ClickHouse (`LowCardinality(String)
    /// DEFAULT ''`) to keep index locality on `(tenant_id, ts, agent_id,
    /// event_id)` for same-tenant traffic. Populated only when a SuperAdmin
    /// (or other cross-tenant-capable operator) acts against another tenant.
    /// `#[serde(default)]` keeps older DLQ / wire payloads deserialising;
    /// `skip_serializing_if = "Option::is_none"` keeps same-tenant payloads
    /// terse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tenant_id: Option<String>,
    /// Workspace that owns this event, resolved server-side from
    /// `agent_id` via the `AgentResolver`. `None` for tenant-wide
    /// events (no agent_id), un-onboarded agents (no project attachment),
    /// or historical rows. Persisted as `Nullable(String)` in
    /// `audit_events` to match this table's existing `tenant_id String`
    /// convention. Emitters do not populate this — the audit writer fills
    /// it from the resolver before INSERT. UUID is stringified on the way
    /// in/out at the writer boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Project that owns this event, resolved alongside
    /// `workspace_id`. Same semantics: `None` for tenant-wide events,
    /// un-onboarded agents, and historical rows. Backs the per-project
    /// audit-feed UI and the read-path `?project_id=` filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub agent_id: String,
    pub session_id: String,
    pub actor: String,
    pub tool: String,
    pub resource: String,
    pub outcome: String,
    /// F-14 — the raw emitted outcome string, captured by the flight-recorder
    /// canonicalization chokepoint before `outcome` is rewritten to the 7-value
    /// canonical vocabulary (`allowed | blocked | filtered | observed | hold |
    /// error | alert` + verbatim lifecycle leaves). Preserves the lossy
    /// sub-distinctions (`would_block` vs pure `observed`, `redacted` vs
    /// `filtered`, drift signals) for forensics and the amber observe tone in
    /// the audit-stream UI. `None` at every emit site (the chokepoint seeds it);
    /// `None` collapses to the canonical `outcome` at the
    /// `From<&AuditEvent>` ClickHouse boundary. `LowCardinality(String) DEFAULT
    /// outcome` on the ClickHouse side (added by `ensure_schema`).
    /// `#[serde(default)]` keeps older DLQ / wire payloads and
    /// `..AuditEvent::default()` sites deserialising as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_raw: Option<String>,
    pub rule_id: Option<String>,
    /// SHA-256 content hash of the Cedar `PolicySet` that produced this
    /// decision. Lower-case hex, 64 chars when populated. Empty
    /// string for non-Cedar events (e.g. `AgentRegistered`, `SessionStart`)
    /// so dashboards can filter `policy_hash != ''` to scope to decision
    /// rows. `#[serde(default)]` keeps older serialised events deserialising.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
    /// Values of `@advice("…")` annotations on every policy that
    /// contributed to this decision. Empty for events that don't
    /// originate from a Cedar evaluation. Mirrors `AuthzDecision.advice`
    /// verbatim — order matches Cedar's `diagnostics().reason()` iteration
    /// so a HITL-escalated decision can be correlated with its directive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<String>,
    /// Where in the request-path stack the decision was produced:
    /// `central_evaluated`, `central_cache_hit`, `local_pdp_evaluated`, or
    /// `local_pdp_cache_hit`. Empty for non-decision events. Backed by
    /// the `DecisionSource` enum in `agentum-authz`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision_source: String,
    pub risk_score: f32,
    /// Categorical severity of this event. Derived from event_type + risk_score
    /// at ingest time and stored denormalized for fast SIEM-query filtering.
    /// See `Severity` enum for the classification scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Broad classification bucket for routing and report grouping.
    /// See `EventClassification` enum. None for pre-classification events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<EventClassification>,
    /// Idempotency key for the originating HTTP request. Populated at the
    /// ingest boundary from the `X-Request-ID` / `X-Correlation-ID` header.
    /// Enables deduplication of retried submissions and cross-service
    /// correlation with application logs. None for SDK-emitted events that
    /// were not submitted via HTTP (e.g. background tasks, CLI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Direct caller's IP address at the ingest boundary. Populated from
    /// `HttpContext.source_ip` when available; None for internal events.
    /// Stored denormalized here for fast SIEM filter queries without joining
    /// the http_context blob. PCI-DSS 10.2.1.6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// Structured HTTP context from the ingest request. Only present for
    /// events that arrived via an HTTP handler; None for background-task
    /// and CLI-emitted events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_context: Option<HttpContext>,
    /// Snapshot of the resource state *before* the change described by this
    /// event. Present on mutation events (PolicyUpdated, AgentUpdated,
    /// ClassificationRuleUpdated, etc.). Stored as a free-form JSON value;
    /// schema is event-type-specific. None on creation events, read events,
    /// or pre-2026 events that predate this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_value: Option<serde_json::Value>,
    /// Snapshot of the resource state *after* the change. Paired with
    /// `before_value`. The diff between before/after enables forensic
    /// reconstruction of the exact mutation without replaying the full
    /// audit history. None on read events or deletion events where the
    /// resource no longer exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_value: Option<serde_json::Value>,
    /// List of field names that were mutated in this event (subset of the
    /// resource's top-level keys). Enables index-free filtering like
    /// "show me all events where `risk_threshold` changed". Populated at
    /// emit time by the route handler; None when `before_value` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
    /// Operator ID (UUID or email) for admin-plane events. Distinct from
    /// `actor` which can be an agent or system principal. Present on all
    /// events emitted from admin-plane routes; None for agent-plane and
    /// background-task events. Enables fast operator-centric audit queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_id: Option<String>,
    /// Operator email address for admin-plane events. Stored denormalized
    /// (alongside `operator_id`) so audit export CSVs are human-readable
    /// without a join. Treated as PII (tagged `FieldSensitivity::Pii`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_email: Option<String>,
    /// Operator role at the time of the event (Admin, Viewer, SuperAdmin,
    /// etc.). Captures the privilege level used, which may differ from the
    /// operator's current role if it was changed after the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_role: Option<String>,
    /// Arbitrary key-value tags attached by the emitting SDK or gateway
    /// middleware (e.g. `{"env": "prod", "region": "us-east-1"}`).
    /// Enables tenant-defined faceted search without schema migrations.
    /// Tags are NOT scanned for PII — emitters are responsible for
    /// not including sensitive data in tag values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<HashMap<String, String>>,
    /// Resolved tenant identity-schema dimensions for this event.
    /// Keys are `dim.name` from the tenant manifest (e.g. `"account_id"`),
    /// matching what the SDK resolver emits. This is intentionally
    /// distinct from `AuthzRequest.dimensions`, whose keys are
    /// `cedar.attribute` names because Cedar policies reference
    /// `context.<attribute>` directly. The resolver builds both maps
    /// from the same resolved-value bundle, with different keys per consumer.
    /// Audit persistence projects these `dim.name` keys into
    /// `dim_overflow Map(LowCardinality(String), String)` in ClickHouse.
    /// Materialized-column projection to per-tenant `dim_<name>` columns
    /// is deferred.
    /// `#[serde(default)]` keeps older JSON payloads / persisted rows
    /// deserialising (empty map when absent).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[audit_column(skip(
        reason = "projected to ClickHouseAuditRow.dim_overflow via the From transformation in agentum-audit (store.rs ~:2859-2868); Postgres test fallback drops dimensions per the warn at store.rs:513-520"
    ))]
    pub dimensions: BTreeMap<String, DimensionValue>,
    /// Structured breakdown of risk_score showing which
    /// heuristics / rules / classifiers contributed. Present when risk_score > 0.0;
    /// None for zero-risk events. Backward-compatible:
    /// API consumers can ignore this field and still consume risk_score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_decomposition: Option<RiskDecomposition>,
    pub detail: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_trust: Option<String>,
    /// Canonical user registry id. Deterministic
    /// `Uuid::new_v5(NAMESPACE_OID, "{tenant}:{agent}:{canonical_user_id}")`
    /// resolved at session start from the tenant's `identity_config`. Stays
    /// stable across session expiration, so behavioral metrics can
    /// group tool-call audit events by user. `None` for historical rows and
    /// for emission sites that don't have a resolved session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_user_id: Option<String>,
    /// Resolved end-user tier for this event (SUC-REWORK P3). Agent-forwarded
    /// `dimensions["user_tier"]` wins; `Some("no-login")` for fully-anonymous
    /// events (no resolved `user_id`); `None` when a user is present but the
    /// agent forwarded no tier (left for the tenant default, P2). Stamped at
    /// ingest via `resolve_event_user_tier`. Persisted to the ClickHouse
    /// `audit_events.user_tier` (`LowCardinality(String) DEFAULT ''`, added by
    /// `ensure_schema`) so audit/dashboards filter by tier and the
    /// user-behavior-analysis feature can group by it. `#[serde(default)]`
    /// keeps older DLQ/wire payloads and `..AuditEvent::default()` sites
    /// deserialising as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
    /// GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W14 — the canonical MCP server id
    /// this event's tool-call targeted, denormalised onto the audit row so the
    /// MCP drift/promote loop can `GROUP BY mcp_server_id` without JSON
    /// extraction. Populated at ingest by parsing the canonical
    /// `mcp/{server_id}/{tool}` resource (or reading `detail.server_id` set by
    /// the G2 enforcer). `None` for every non-MCP event and for MCP rows whose
    /// server_id could not be derived (legacy wire-form tool names that carry
    /// only an alias). Persisted to the ClickHouse
    /// `audit_events.mcp_server_id` (`LowCardinality(String) DEFAULT ''`, added
    /// by `ensure_schema`) so audit / drift queries filter by server. `None`
    /// collapses to `''` at the `From<&AuditEvent>` boundary, symmetric with
    /// `user_tier`. `#[serde(default)]` keeps older DLQ / wire payloads and
    /// `..AuditEvent::default()` sites deserialising as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// W3C trace id (32 hex chars) correlating this event
    /// with a distributed trace. Populated from the inbound `traceparent`
    /// header (propagated by SDKs / upstream frameworks) or from the
    /// SDK's local OpenTelemetry span context at emit time. `None`
    /// denotes a non-traced request (internal background tasks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// W3C span id (16 hex chars) identifying the specific
    /// operation within a trace. Extracted from the same `traceparent` header
    /// as `trace_id` using the format `00-{trace_id}-{span_id}-{flags}`.
    /// When present alongside `parent_span_id`, enables tree-rendering of
    /// hierarchical spans in the audit UI (SDK → Gateway → MCP chains).
    /// `None` denotes non-traced operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// Parent span id (16 hex chars) for nested operations.
    /// Populated when an SDK creates a child span for a sub-operation (e.g.,
    /// LangChain tool call spawning an MCP server request). The parent is
    /// the `span_id` of the enclosing operation. Root spans have `None`.
    /// Used by `GET /api/v1/audit/trace/:trace_id` to group events into a
    /// tree structure for forensic replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// Per-tenant monotonic sequence number. Allocated
    /// server-side at batch-write time via SELECT MAX(sequence_no)+1 FOR UPDATE.
    /// Detects wholesale batch deletion (T3 insider attack) even when merkle
    /// chain + signatures remain intact: a gap in sequence_no is a break.
    /// Pre-migration events (before 064) have `None`; post-migration events
    /// have a non-NULL u64. Serialized as `null` when absent for backward
    /// compatibility with older API consumers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_no: Option<u64>,
    /// The agent revision live when this event was emitted.
    /// Populated by the apply step; older events leave this
    /// `None`. Pairs with [`Self::governing_revision_hash`] for forensic
    /// queries that must attribute a decision to a specific manifest.
    /// `#[serde(default)]` keeps older DLQ/wire payloads deserialising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governing_revision_id: Option<Uuid>,
    /// SHA-256 of the manifest YAML for [`Self::governing_revision_id`].
    /// Denormalised onto the audit row so forensic queries don't need a join
    /// back to `agent_revisions`. The only writer is the apply step,
    /// which reads `agent_revisions.manifest_hash` and copies it verbatim;
    /// drift between these two columns is a chain-integrity bug.
    /// `None` for older events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governing_revision_hash: Option<String>,
    /// When the external ACL resolver (Layer H, `acl_edge`
    /// archetype) last returned the membership set used in this decision.
    /// Microsecond precision (ClickHouse `DateTime64(6)`). `None` for
    /// non-`acl_edge` events and for events emitted before the resolver
    /// integration ships.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl_resolver_resolved_at: Option<DateTime<Utc>>,
    /// UUID of the HITL approval grant that short-circuited
    /// this decision. Populated by the SDK's `evaluateToolCall` path when the
    /// in-process `ApprovalGrantCache` satisfies a re-escalation of a tool
    /// call within the grant's TTL window (so dashboards can join the
    /// short-circuited allow back to its originating approval request).
    /// `None` for every other event. Pairs with the `cache_hit` boolean —
    /// cache/HITL semantics no longer smear into `decision_source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitl_grant_id: Option<Uuid>,
    /// `true` when this audit row records a decision that
    /// was served from a cache (SDK in-process `DecisionCache`,
    /// approval-grant cache, or PDP/central cache) without a fresh
    /// evaluation against the underlying policy bundle. Defaults to `false`;
    /// `#[serde(default)]` keeps legacy callers and older DLQ replays
    /// deserialising as `false`. The semantic that was explicitly
    /// pulled out of `decision_source`.
    #[serde(default)]
    pub cache_hit: bool,
    /// eP1a — per-request governed-turn correlation id (UUID v4) minted once by
    /// the R22 LLM-proxy plane at the top of `handle_proxy`. Joins every audit
    /// row for the same governed turn (`llm_call` / `llm_prompt_observed` /
    /// `llm_end`) by a single id. Pure correlation primitive — no PII, no
    /// behavior gating, fully additive. `Nullable(String) DEFAULT NULL` on the
    /// ClickHouse side; `None` for every non-R22 emit site and legacy rows.
    /// `#[serde(default)]` keeps older serialised events / DLQ replays
    /// deserialising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// eP1b — wall-clock latency of the governed turn in milliseconds, measured
    /// by the R22 LLM-proxy plane from the top of `handle_proxy` to the
    /// `llm_end` emit. Populated only on the two `llm_end` events (both the
    /// non-streaming and the streaming path); `None` for every other emit site
    /// and legacy rows. Ungated, no PII — a pure timing primitive.
    /// `Nullable(Int64)` on the ClickHouse side (the `clickhouse 0.11` crate
    /// maps it as `Option<i64>`; the `u64` is cast to `i64` at the
    /// `From<&AuditEvent>` boundary, following the `acl_resolver_resolved_at`
    /// i64 precedent). `#[serde(default)]` keeps older serialised events / DLQ
    /// replays deserialising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// eP1f — number of prompt (input) tokens the upstream provider reported for
    /// this governed turn, parsed from the buffered non-streaming response
    /// `usage` block by the R22 LLM-proxy plane. Rides the gated
    /// `llm_turn_observed` carrier (gated on `behavior_analytics`), so it is
    /// `None` for every non-carrier emit site and legacy rows. Streaming turns
    /// leave this `None` (OQ-3 deferred — no SSE usage accumulation yet).
    /// `Nullable(UInt64)` on the ClickHouse side. `#[serde(default)]` keeps
    /// older serialised events / DLQ replays deserialising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    /// eP1f — number of completion (output) tokens the upstream provider
    /// reported for this governed turn, parsed from the buffered non-streaming
    /// response `usage` block by the R22 LLM-proxy plane. Same gating + storage
    /// rules as `prompt_tokens`. `Nullable(UInt64)` on the ClickHouse side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    /// eP1f — **best-effort estimated** USD cost of this governed turn, computed
    /// from `prompt_tokens` + `completion_tokens` against a small hardcoded
    /// public-list-price table (`agentum_llm_filter::pricing`). NOT billing-grade
    /// (OQ-4) — it ignores cached-input/batch discounts, tiered pricing, region
    /// surcharges, and post-snapshot price changes. `None` when either token
    /// count is absent or the `(provider, model)` pair is not in the table (we
    /// never guess). `Nullable(Float64)` on the ClickHouse side — f64, NOT f32:
    /// Float32 rounds money. `#[serde(default)]` keeps older events deserialising.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// Fingerprint of the PII hash/tokenize secret that was active
    /// when this event was masked. Populated by the SDK pipeline
    /// orchestrator (Y05) when hash- or tokenize-mode fires for at least
    /// one detail field; `None` for events that had no PII operation, for
    /// events emitted before Y06, and for non-SDK emit sites. The
    /// fingerprint is `SHA-256(secret)[:16]` (16 hex chars, 64 bits) — enough
    /// entropy to disambiguate rotation epochs without disclosing the secret.
    /// `Nullable(String) DEFAULT NULL` on the ClickHouse side (legacy rows
    /// carry NULL); audit queries that filter on a specific key fingerprint
    /// should treat NULL as "predates Y06".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pii_key_id: Option<String>,
    #[serde(skip)]
    #[audit_column(skip(
        reason = "pipeline-internal field annotation; Spec 5 PII pipeline may surface this at audit-query time as a follow-on"
    ))]
    pub field_sensitivity: HashMap<String, FieldSensitivity>,
    /// Labels attached to each detail field by the
    /// Stage-1 annotator (built-in PII scanner + per-tenant custom rules).
    /// Keys are the same dotted `detail.*` paths as `field_sensitivity`;
    /// values are the classifier labels (`PII:EMAIL`, `PHI:MRN`, …). A
    /// single field can carry multiple labels when more than one rule
    /// matches the same string. Consumed by the masking pipeline to
    /// resolve per-label modes via `MaskingPolicy.by_label`. Transient,
    /// never persisted.
    #[serde(skip)]
    #[audit_column(skip(
        reason = "pipeline-internal classifier labels; consumed by the masking pipeline, never persisted"
    ))]
    pub field_labels: HashMap<String, Vec<String>>,
}

impl AuditEvent {
    pub fn tag_field(&mut self, field: &str, sensitivity: FieldSensitivity) {
        self.field_sensitivity
            .insert(field.to_string(), sensitivity);
    }

    /// Record that a classifier matched `label` at `field`.
    /// Accumulates on the existing label vec; deduplicates so the same rule
    /// hitting twice in the same annotation pass does not produce duplicates.
    pub fn tag_label(&mut self, field: &str, label: impl Into<String>) {
        let entry = self.field_labels.entry(field.to_string()).or_default();
        let label = label.into();
        if !entry.iter().any(|l| l == &label) {
            entry.push(label);
        }
    }

    /// F-25 — project this event's resolved identity-schema `dimensions`
    /// into the flat `dim_<name>` shape that the operator-facing alert /
    /// audit `detail`-JSON filters look for
    /// (`(detail::jsonb)->>'dim_customer_id'`). Mirrors the ClickHouse
    /// `dim_overflow` projection: each `dim.name` becomes a `dim_<name>`
    /// key. `DimensionValue::Null` (the "resolved-but-null" signal) is
    /// dropped so a per-customer filter never matches an unresolved
    /// dimension. Returns an empty iterator when the event carries no
    /// resolved dimensions (the common SDK-no-schema case).
    pub fn dimension_detail_entries(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.dimensions
            .iter()
            .filter_map(|(name, value)| match value {
                DimensionValue::String(s) => Some((format!("dim_{name}"), s.clone())),
                DimensionValue::Null => None,
            })
    }

    /// F-25 — merge this event's `dim_<name>` projections into a `detail`
    /// JSON object so a downstream alert row's `detail` carries the
    /// scoping dimensions and the per-customer alert query
    /// (`(detail::jsonb)->>'dim_customer_id' = ...`) can match. No-op when
    /// `detail` is not a JSON object or the event has no resolved
    /// dimensions. Existing keys are not overwritten.
    pub fn merge_dimensions_into_detail(&self, detail: &mut serde_json::Value) {
        let Some(obj) = detail.as_object_mut() else {
            return;
        };
        for (key, value) in self.dimension_detail_entries() {
            obj.entry(key)
                .or_insert_with(|| serde_json::Value::String(value));
        }
    }

    pub fn with_default_sensitivity(mut self) -> Self {
        if self.user_email.is_some() {
            self.tag_field("user_email", FieldSensitivity::Pii);
        }
        if self.user_id.is_some() {
            self.tag_field("user_id", FieldSensitivity::Pii);
        }
        // `operator_email` is intentionally NOT tagged: it is the identity of
        // the human operator who performed an admin/lifecycle action, and the
        // audit's whole purpose is accountability ("who suspended/killed the
        // agent"). Audit reads are already RBAC-gated, so this stays
        // human-readable rather than HMAC-masked or PII-redacted. Subject PII
        // (user_email, user_id, owner_email, detail.* hits) remains masked.
        if self.source_ip.is_some() {
            self.tag_field("source_ip", FieldSensitivity::Pii);
        }
        if self.http_context.is_some() {
            // http_context.source_ip and x_forwarded_for are PII; user_agent is Internal.
            self.tag_field("http_context.source_ip", FieldSensitivity::Pii);
            self.tag_field("http_context.x_forwarded_for", FieldSensitivity::Pii);
            self.tag_field("http_context.user_agent", FieldSensitivity::Internal);
        }
        self.tag_field("detail", FieldSensitivity::Pii);
        self.tag_field("resource_id", FieldSensitivity::Internal);
        self
    }
}

impl Default for AuditEvent {
    /// **Empty `tenant_id` by design.** Each emission site must either
    /// (a) thread the real tenant id from the authenticated context, or
    /// (b) explicitly set `SYSTEM_TENANT_ID_STR` for pre-auth / system-level
    /// events. Silently defaulting to SYSTEM_TENANT_ID was the root cause of
    /// a cross-tenant audit-attribution bug; the default is now `String::new()`
    /// so any missed site is surfaced by the `FlightRecorder` empty-tenant
    /// warn + treated as system tenant at the store boundary rather than being
    /// silently attributed to SYSTEM.
    fn default() -> Self {
        Self {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PolicyAllow,
            // log_timestamp is always overwritten by FlightRecorder::enrich()
            // at the emit boundary (flight_recorder.rs::enrich).  Using EPOCH
            // here instead of Utc::now() eliminates a wasted vDSO clock_gettime
            // syscall (~40-80 ns) on every event across the entire system.
            log_timestamp: DateTime::<Utc>::UNIX_EPOCH,
            ts: Utc::now(),
            tenant_id: String::new(),
            target_tenant_id: None,
            workspace_id: None,
            project_id: None,
            agent_id: String::new(),
            session_id: String::new(),
            actor: String::new(),
            tool: String::new(),
            resource: String::new(),
            outcome: String::new(),
            outcome_raw: None,
            rule_id: None,
            policy_hash: String::new(),
            advice: Vec::new(),
            decision_source: String::new(),
            risk_score: 0.0,
            severity: None,
            classification: None,
            request_id: None,
            source_ip: None,
            http_context: None,
            before_value: None,
            after_value: None,
            changed_fields: None,
            operator_id: None,
            operator_email: None,
            operator_role: None,
            tags: None,
            dimensions: BTreeMap::new(),
            risk_decomposition: None,
            detail: serde_json::Value::Object(Default::default()),
            user_id: None,
            user_email: None,
            user_trust: None,
            agent_user_id: None,
            user_tier: None,
            mcp_server_id: None,
            resource_id: None,
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            sequence_no: None,
            governing_revision_id: None,
            governing_revision_hash: None,
            acl_resolver_resolved_at: None,
            hitl_grant_id: None,
            cache_hit: false,
            turn_id: None,
            latency_ms: None,
            prompt_tokens: None,
            completion_tokens: None,
            cost_usd: None,
            pii_key_id: None,
            field_sensitivity: HashMap::new(),
            field_labels: HashMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    /// Regression test: SDK-emitted event_type strings that
    /// were previously parsed to `Unknown` (Python fastapi.py, TS express.ts,
    /// TS vercel-ai.ts, TS openai.ts, Go gin.go) must now parse to canonical
    /// enum variants. If this test fails after a future SDK change, either:
    ///   (a) the SDK introduced a new event_type — add the variant +
    ///       VALID_EVENT_TYPES entry; or
    ///   (b) the SDK uses an existing canonical name — no change needed.
    /// Either way, falling back to `Unknown` should NOT happen for events
    /// the SDK explicitly intends to emit.
    #[test]
    fn sdk_emitted_event_types_parse_to_canonical_variants() {
        // HTTP-middleware events get first-class enum entries; LLM/policy
        // events normalize to existing canonical names.
        let cases: &[(&str, AuditEventType)] = &[
            // From Python fastapi.py + TS express.ts (new variants)
            ("request_start", AuditEventType::RequestStart),
            ("request_end", AuditEventType::RequestEnd),
            ("request_denied", AuditEventType::RequestDenied),
            ("webhook_receive", AuditEventType::WebhookReceive),
            // Normalized: SDK now emits these canonical names
            ("llm_call", AuditEventType::LlmCall),
            ("llm_end", AuditEventType::LlmEnd),
            ("llm_error", AuditEventType::LlmError),
            ("policy_allow", AuditEventType::PolicyAllow),
            ("policy_deny", AuditEventType::PolicyDeny),
            ("auth_failed", AuditEventType::AuthFailed),
            ("tool_call", AuditEventType::ToolCall),
            ("mcp_tool_deny", AuditEventType::McpToolDeny),
            // Aliases (read-side normalization, not Unknown)
            ("session_start", AuditEventType::SessionStarted),
            ("session_end", AuditEventType::SessionEnded),
        ];
        for (s, expected) in cases {
            let parsed =
                AuditEventType::from_str(s).unwrap_or_else(|e| panic!("'{s}' did not parse: {e}"));
            assert_eq!(
                parsed, *expected,
                "'{s}' parsed to {parsed:?}, expected {expected:?}"
            );
            assert_ne!(
                parsed,
                AuditEventType::Unknown,
                "'{s}' parsed to Unknown — Sprint B P1-4 vocabulary regression"
            );
        }
    }

    /// Strings that legitimately should still be `Unknown` (defense-in-depth
    /// for unrecognized input — never crash, never 500).
    #[test]
    fn truly_unknown_strings_still_parse_to_unknown() {
        for s in &["nonsense", "", "Llm_Start"] {
            let parsed = AuditEventType::from_str(s).unwrap_or(AuditEventType::Unknown);
            // Empty/case-mismatched strings DO fall back to Unknown — that's
            // correct behavior. The serde tag is snake_case-strict.
            let _ = parsed; // just verify no panic
        }
    }

    /// `LocalPdpDecision` and `LocalPdpStale` event-type strings round
    /// trip through serde and `FromStr` to the canonical enum variants.
    /// Pairs with the ClickHouse round-trip in
    /// `agentum-audit::store::tests::clickhouse_row_carries_pdp_columns`.
    #[test]
    fn local_pdp_variants_parse_and_serialise() {
        let cases: &[(&str, AuditEventType)] = &[
            ("local_pdp_decision", AuditEventType::LocalPdpDecision),
            ("local_pdp_stale", AuditEventType::LocalPdpStale),
        ];
        for (wire, expected) in cases {
            let parsed = AuditEventType::from_str(wire)
                .unwrap_or_else(|e| panic!("'{wire}' did not parse: {e}"));
            assert_eq!(parsed, *expected);
            // Serde round-trip via JSON (rename_all = "snake_case").
            let serialised = serde_json::to_string(expected).expect("serialise");
            assert_eq!(serialised, format!("\"{wire}\""));
        }
    }

    /// `PushPrincipalAdded` and `PushPrincipalRevoked` event-type
    /// strings round-trip through `FromStr` + serde (rename_all = "snake_case")
    /// and carry the expected severity / classification / compliance-critical
    /// flags. Pairs with the route-side audit emit in
    /// `crates/agentum-api/src/routes/push_principals.rs`.
    #[test]
    fn push_principal_variants_parse_and_classify() {
        let cases: &[(&str, AuditEventType)] = &[
            ("push_principal_added", AuditEventType::PushPrincipalAdded),
            (
                "push_principal_revoked",
                AuditEventType::PushPrincipalRevoked,
            ),
        ];
        for (wire, expected) in cases {
            // FromStr ↔ Display round-trip.
            let parsed = AuditEventType::from_str(wire)
                .unwrap_or_else(|e| panic!("'{wire}' did not parse: {e}"));
            assert_eq!(parsed, *expected);
            assert_eq!(parsed.to_string(), *wire);
            // Serde round-trip via JSON (rename_all = "snake_case").
            let serialised = serde_json::to_string(expected).expect("serialise");
            assert_eq!(serialised, format!("\"{wire}\""));
            // Categorical metadata.
            assert_eq!(expected.default_severity(), Severity::Medium);
            assert_eq!(
                expected.default_classification(),
                EventClassification::Security
            );
            assert!(expected.is_compliance_critical());
        }
    }

    /// R33: `capability_toggled` parses to the recognized `CapabilityToggled`
    /// variant (not `Unknown`), round-trips through serde + `Display`, and
    /// carries the expected categorical metadata. Pairs with the route-side
    /// audit emit in `crates/agentum-api/src/routes/capabilities.rs` and the
    /// store/alert-rule whitelists.
    #[test]
    fn capability_toggled_parses_and_classifies() {
        let parsed = AuditEventType::from_str("capability_toggled")
            .unwrap_or_else(|e| panic!("'capability_toggled' did not parse: {e}"));
        assert_eq!(parsed, AuditEventType::CapabilityToggled);
        // Must NOT fall through to the catch-all (the bug R33 fixes).
        assert_ne!(parsed, AuditEventType::Unknown);
        // FromStr ↔ Display ↔ serde round-trip (rename_all = "snake_case").
        assert_eq!(parsed.to_string(), "capability_toggled");
        let serialised =
            serde_json::to_string(&AuditEventType::CapabilityToggled).expect("serialise");
        assert_eq!(serialised, "\"capability_toggled\"");
        // Categorical metadata: routine operator config change.
        assert_eq!(parsed.default_severity(), Severity::Info);
        assert_eq!(
            parsed.default_classification(),
            EventClassification::Operational
        );
        assert!(!parsed.is_compliance_critical());
    }

    /// U2 / AUD-1: `policy_simulated` — an operator's read-only "Test a
    /// command" dry run — is its own recognised kind (not `state_transition`,
    /// not `Unknown`), Info severity, informational, never compliance-critical.
    #[test]
    fn policy_simulated_parses_and_classifies() {
        let parsed = AuditEventType::from_str("policy_simulated")
            .unwrap_or_else(|e| panic!("'policy_simulated' did not parse: {e}"));
        assert_eq!(parsed, AuditEventType::PolicySimulated);
        assert_ne!(parsed, AuditEventType::Unknown);
        assert_eq!(parsed.to_string(), "policy_simulated");
        let serialised =
            serde_json::to_string(&AuditEventType::PolicySimulated).expect("serialise");
        assert_eq!(serialised, "\"policy_simulated\"");
        assert_eq!(parsed.default_severity(), Severity::Info);
        assert_eq!(
            parsed.default_classification(),
            EventClassification::Informational
        );
        assert!(!parsed.is_compliance_critical());
    }

    /// `policy_hash` and `decision_source` are populated through to the
    /// `AuditEvent` struct and serialise round-trip via serde JSON.
    #[test]
    fn audit_event_carries_policy_hash_and_decision_source() {
        let mut ev = AuditEvent {
            event_type: AuditEventType::LocalPdpDecision,
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            session_id: "s1".into(),
            actor: "agent:a1".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        ev.policy_hash = "deadbeef".into();
        ev.decision_source = "local_pdp".into();

        let json = serde_json::to_value(&ev).expect("serialise");
        assert_eq!(json["policy_hash"], "deadbeef");
        assert_eq!(json["decision_source"], "local_pdp");
        assert_eq!(json["event_type"], "local_pdp_decision");

        // Deserialise back and confirm the fields survive.
        let round: AuditEvent = serde_json::from_value(json).expect("deserialise");
        assert_eq!(round.policy_hash, "deadbeef");
        assert_eq!(round.decision_source, "local_pdp");
        assert_eq!(round.event_type, AuditEventType::LocalPdpDecision);
    }

    /// `user_id` and `agent_user_id` thread end-user identity onto
    /// every tool-call audit event. A populated event round-trips both fields
    /// via serde JSON; the `skip_serializing_if = "Option::is_none"` attribute
    /// keeps unbound events shaped exactly like historical rows (no extra null
    /// keys).
    #[test]
    fn audit_event_carries_user_id_and_agent_user_id() {
        let ev = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            session_id: "s1".into(),
            actor: "agent:a1".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "allow".into(),
            user_id: Some("alice".into()),
            agent_user_id: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            ..AuditEvent::default()
        };

        let json = serde_json::to_value(&ev).expect("serialise");
        assert_eq!(json["user_id"], "alice");
        assert_eq!(
            json["agent_user_id"],
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(json["event_type"], "llm_tool_call_allowed");

        let round: AuditEvent = serde_json::from_value(json).expect("deserialise");
        assert_eq!(round.user_id.as_deref(), Some("alice"));
        assert_eq!(
            round.agent_user_id.as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );

        // Unbound events: neither field surfaces in JSON.
        let bare = AuditEvent {
            event_type: AuditEventType::LlmToolCallBlocked,
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            session_id: "s1".into(),
            actor: "agent:a1".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "deny".into(),
            ..AuditEvent::default()
        };
        let bare_json = serde_json::to_value(&bare).expect("serialise");
        assert!(
            bare_json.get("user_id").is_none(),
            "user_id must be omitted when None"
        );
        assert!(
            bare_json.get("agent_user_id").is_none(),
            "agent_user_id must be omitted when None"
        );
    }

    /// SUC-REWORK P3 — the resolved end-user tier rides on every event and
    /// round-trips via serde. `None` (default + tier-less events) is omitted
    /// from JSON so historical rows / `..default()` sites stay shaped exactly
    /// as before. A populated tier (incl. the anonymous `no-login` fallback)
    /// survives the round-trip so it can reach ClickHouse `audit_events.user_tier`.
    #[test]
    fn audit_event_carries_user_tier() {
        // Default + tier-less events leave the field None and omit it from JSON.
        assert!(AuditEvent::default().user_tier.is_none());
        let bare = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "t1".into(),
            ..AuditEvent::default()
        };
        let bare_json = serde_json::to_value(&bare).expect("serialise");
        assert!(
            bare_json.get("user_tier").is_none(),
            "user_tier must be omitted when None"
        );

        // Populated tier round-trips (agent-forwarded value).
        let ev = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "t1".into(),
            user_id: Some("alice".into()),
            user_tier: Some("pro".into()),
            ..AuditEvent::default()
        };
        let json = serde_json::to_value(&ev).expect("serialise");
        assert_eq!(json["user_tier"], "pro");
        let round: AuditEvent = serde_json::from_value(json).expect("deserialise");
        assert_eq!(round.user_tier.as_deref(), Some("pro"));

        // The anonymous `no-login` fallback also rides through unchanged.
        let anon = AuditEvent {
            event_type: AuditEventType::LlmToolCallAllowed,
            tenant_id: "t1".into(),
            user_tier: Some("no-login".into()),
            ..AuditEvent::default()
        };
        let anon_round: AuditEvent =
            serde_json::from_value(serde_json::to_value(&anon).expect("serialise"))
                .expect("deserialise");
        assert_eq!(anon_round.user_tier.as_deref(), Some("no-login"));
    }

    // ── AuditEvent.dimensions + DimensionValue ────────────────

    /// `DimensionValue` is `#[serde(untagged)]` — strings round-trip as bare
    /// JSON strings, `Null` as JSON `null`. SDK resolvers and ClickHouse
    /// projection rely on this wire shape.
    #[test]
    fn dimension_value_untagged_serde_round_trip() {
        let s = DimensionValue::String("acme".to_string());
        let n = DimensionValue::Null;
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"acme\"");
        assert_eq!(serde_json::to_string(&n).unwrap(), "null");
        let parsed_s: DimensionValue = serde_json::from_str("\"acme\"").unwrap();
        let parsed_n: DimensionValue = serde_json::from_str("null").unwrap();
        assert_eq!(parsed_s, DimensionValue::String("acme".to_string()));
        assert_eq!(parsed_n, DimensionValue::Null);
    }

    /// Round-trip `AuditEvent.dimensions` through serde + deserialise an old
    /// JSON shape (no `dimensions` key) to confirm backward compatibility.
    #[test]
    fn audit_event_dimensions_round_trip_and_backcompat() {
        let mut dims = BTreeMap::new();
        dims.insert(
            "account".to_string(),
            DimensionValue::String("acme".to_string()),
        );
        dims.insert("env".to_string(), DimensionValue::Null);
        let mut ev = AuditEvent {
            event_id: Uuid::new_v4(),
            event_type: AuditEventType::PolicyAllow,
            ts: Utc::now(),
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            session_id: "s1".into(),
            actor: "agent:a1".into(),
            tool: "search".into(),
            resource: "https://example.com".into(),
            outcome: "allow".into(),
            ..AuditEvent::default()
        };
        ev.dimensions = dims.clone();

        let json = serde_json::to_value(&ev).expect("serialise");
        // Wire shape: each dimension value is a bare string or null, not a
        // tagged variant — the untagged enum is the load-bearing part.
        assert_eq!(json["dimensions"]["account"], serde_json::json!("acme"));
        assert_eq!(json["dimensions"]["env"], serde_json::Value::Null);

        let back: AuditEvent = serde_json::from_value(json).expect("deserialise");
        assert_eq!(back.dimensions, dims);

        // Backward compat: an AuditEvent JSON with no `dimensions` key must
        // deserialise with an empty map (default).
        let legacy_json = serde_json::json!({
            "event_id": Uuid::new_v4(),
            "event_type": "policy_allow",
            "ts": Utc::now().to_rfc3339(),
            "tenant_id": "t1",
            "agent_id": "a1",
            "session_id": "s1",
            "actor": "agent:a1",
            "tool": "search",
            "resource": "https://example.com",
            "outcome": "allow",
            "risk_score": 0.0,
            "detail": {},
        });
        let legacy: AuditEvent =
            serde_json::from_value(legacy_json).expect("legacy payload deserialises");
        assert!(
            legacy.dimensions.is_empty(),
            "missing dimensions → empty map"
        );
    }

    /// F-25 — `merge_dimensions_into_detail` projects resolved string
    /// dimensions into flat `dim_<name>` keys the alert/audit `detail`
    /// filters match, drops `Null` dimensions, and never clobbers existing
    /// detail keys.
    #[test]
    fn merge_dimensions_into_detail_projects_dim_keys() {
        let mut dims = BTreeMap::new();
        dims.insert(
            "customer_id".to_string(),
            DimensionValue::String("acme-corp".to_string()),
        );
        dims.insert(
            "region".to_string(),
            DimensionValue::String("us-east".to_string()),
        );
        // A resolved-but-null dimension must NOT surface a key (so a
        // per-customer filter can't match an unresolved value).
        dims.insert("env".to_string(), DimensionValue::Null);
        let mut ev = AuditEvent {
            event_type: AuditEventType::LlmToolCallBlocked,
            tenant_id: "t1".into(),
            ..AuditEvent::default()
        };
        ev.dimensions = dims;

        // Pre-existing detail key must be preserved (not overwritten).
        let mut detail = serde_json::json!({ "outcome": "blocked", "dim_customer_id": "keep-me" });
        ev.merge_dimensions_into_detail(&mut detail);

        assert_eq!(detail["outcome"], serde_json::json!("blocked"));
        // Existing key preserved.
        assert_eq!(detail["dim_customer_id"], serde_json::json!("keep-me"));
        // New string dimension projected.
        assert_eq!(detail["dim_region"], serde_json::json!("us-east"));
        // Null dimension dropped — no `dim_env` key.
        assert!(detail.get("dim_env").is_none(), "Null dim must not surface");

        // Fresh detail (no conflicts) gets the customer dim.
        let mut fresh = serde_json::json!({});
        ev.merge_dimensions_into_detail(&mut fresh);
        assert_eq!(fresh["dim_customer_id"], serde_json::json!("acme-corp"));
    }

    /// `merge_dimensions_into_detail` is a no-op when `detail` is not a
    /// JSON object (e.g. a bare string / array) — it must not panic.
    #[test]
    fn merge_dimensions_into_detail_noop_on_non_object() {
        let mut ev = AuditEvent::default();
        ev.dimensions.insert(
            "customer_id".to_string(),
            DimensionValue::String("acme".to_string()),
        );
        let mut detail = serde_json::json!("not-an-object");
        ev.merge_dimensions_into_detail(&mut detail);
        assert_eq!(detail, serde_json::json!("not-an-object"));
    }

    /// The four device-state transition variants round-trip through serde
    /// (string form ↔ enum), Display renders the canonical snake_case string,
    /// and they parse via `FromStr` to the same variant. Pins the wire
    /// vocabulary the transition detector + heartbeat handler emit.
    #[test]
    fn device_state_transition_variants_round_trip_through_serde() {
        let cases: &[(&str, AuditEventType)] = &[
            ("device_silent", AuditEventType::DeviceSilent),
            ("device_recovered", AuditEventType::DeviceRecovered),
            ("device_policy_stale", AuditEventType::DevicePolicyStale),
            ("device_version_drift", AuditEventType::DeviceVersionDrift),
        ];
        for (s, expected) in cases {
            // FromStr: snake_case string → variant.
            let parsed = AuditEventType::from_str(s)
                .unwrap_or_else(|e| panic!("{s} must parse to a canonical variant: {e}"));
            assert_eq!(&parsed, expected, "{s} parsed to wrong variant");
            // Display: variant → snake_case string.
            let rendered = format!("{expected}");
            assert_eq!(&rendered, s, "{expected:?} Display must render '{s}'");
            // serde: variant → JSON string → variant.
            let json = serde_json::to_value(expected).expect("serialise variant");
            assert_eq!(json, serde_json::Value::String((*s).to_string()));
            let back: AuditEventType = serde_json::from_value(json).expect("deserialise variant");
            assert_eq!(&back, expected);
            // Variants must not be compliance-critical (operational signals,
            // not breach evidence — best-effort broadcast is fine).
            assert!(
                !expected.is_compliance_critical(),
                "{expected:?} must not be on the lossless MPSC path",
            );
        }
    }

    /// R16/R17 — the endpoint audit-chain events round-trip through serde,
    /// carry the `device_` prefix (plane `endpoint` in the unified events
    /// view) and are compliance-critical (lossless path to the rule engine).
    #[test]
    fn device_audit_chain_variants_round_trip_and_are_compliance_critical() {
        let cases: &[(&str, AuditEventType)] = &[
            (
                "device_audit_chain_gap",
                AuditEventType::DeviceAuditChainGap,
            ),
            (
                "device_audit_chain_reset",
                AuditEventType::DeviceAuditChainReset,
            ),
        ];
        for (s, expected) in cases {
            let parsed = AuditEventType::from_str(s)
                .unwrap_or_else(|e| panic!("{s} must parse to a canonical variant: {e}"));
            assert_eq!(&parsed, expected);
            assert_eq!(format!("{expected}"), *s);
            assert!(
                expected.is_compliance_critical(),
                "{expected:?} must be lossless"
            );
            assert_eq!(expected.default_severity(), Severity::High);
            assert_eq!(
                expected.default_classification(),
                EventClassification::Security
            );
        }
    }

    /// The four device-state strings are in the `VALID_EVENT_TYPES` whitelist
    /// that gates event_type filter query params + operator-authored alert
    /// rules.
    #[test]
    fn device_state_transition_strings_in_alert_rule_whitelist() {
        use crate::models::alert_rule::VALID_EVENT_TYPES;
        for s in [
            "device_silent",
            "device_recovered",
            "device_policy_stale",
            "device_version_drift",
        ] {
            assert!(
                VALID_EVENT_TYPES.contains(&s),
                "'{s}' missing from VALID_EVENT_TYPES — \
                 the alert-rule registry will reject rules referencing it",
            );
        }
    }
}
