import type { Action } from "./actions"

export type AgentStatus = "provisioning" | "active" | "inactive" | "suspended" | "quarantined" | "decommissioned"
export type TrustLevel = "low" | "medium" | "high"

/**
 * Higher-level agent powers that are NOT named LLM tools but ARE
 * policy-relevant. All eight named fields are optional; absent + `false`
 * both mean "the agent has not asserted this capability." Arbitrary string
 * keys round-trip through the index signature so SDKs can prototype new
 * capabilities without a dashboard release.
 */
export interface AgentCapabilities {
  web_search?: boolean
  file_search?: boolean
  execute_code?: boolean
  image_generation?: boolean
  ocr?: boolean
  artifacts?: boolean
  chain?: boolean
  memory?: boolean
  // Forward-compat: SDK-supplied capabilities Agentum doesn't know about
  // yet. Renderers should ignore unknown keys gracefully.
  [extraKey: string]: boolean | undefined
}

/** One row of `agent_mcp_servers`. */
export interface AgentMcpServer {
  server_name: string
  /** `'stdio'`, `'streamable-http'`, `'sse'`, or `'unknown'`. */
  transport: string
  /** Upstream host (best-effort — empty string when unknown). */
  upstream: string
  /** Fully-qualified LLM wire-format tool names. */
  tools: string[]
}

export interface Agent {
  agent_id: string
  name: string
  owner_email: string
  status: AgentStatus
  trust_level: TrustLevel
  framework: string
  purpose: string
  declared_tools: string[]
  data_classes: string[]
  public_key_pem?: string
  version: number
  created_at: string
  updated_at: string
  last_active?: string
  // Additive. Older API responses don't include these; treat both as
  // optional and default to empty in renderers.
  capabilities?: AgentCapabilities
  mcp_servers?: AgentMcpServer[]
  // Owning tenant — emitted by the list endpoint so SuperAdmin's
  // cross-tenant view can label rows. Optional because tenant-scoped
  // responses still carry it but historical clients won't crash if it's
  // absent.
  tenant_id?: string
  tenant_name?: string | null
  // Auth mode gate. "authenticated" (default) requires every session to
  // identify (user / user_token / service); "public" allows anonymous
  // sessions and they surface in analytics under the synthetic `anon:*`
  // canonical id. Older responses omit it; treat as optional and default
  // to "authenticated" in renderers.
  auth_mode?: AuthMode
  // Per-agent governance posture override. "observe" = record would-block
  // but never blocks; "enforce" = hard-block undeclared tools/MCP; `null`
  // (or absent) = inherit the project/global gateway mode. Additive — older
  // responses omit it; treat `null`/absent as "Inherit" in renderers.
  governance_posture?: "observe" | "enforce" | null
  /**
   * Task H2 — the open revision (if any) that would change this agent's
   * governance posture. `null` when none; absent on older servers.
   */
  pending_posture_change?: { revision_id: string; to: string; state: string } | null
}

export interface AgentsResponse {
  agents: Agent[]
  total: number
  offset: number
  limit: number
}

/**
 * Per-agent interception health.
 *
 * Distinct from `Agent.last_active`: this surface is updated EXCLUSIVELY
 * by the gateway hot path, so it is the authoritative answer to the
 * question "is HTTPS_PROXY actually wired up for this agent?".
 */
export type InterceptionStatus = "healthy" | "warning" | "stale" | "never_seen"
export type TrafficMode = "https-proxy" | "mcp-jsonrpc" | "sdk-direct" | "unknown"
export interface InterceptionDiagnostic {
  level: "info" | "warn" | "error"
  message: string
}
export interface InterceptionHealth {
  agent_id: string
  status: InterceptionStatus
  /** RFC3339 — null when the gateway has never recorded an Allow. */
  last_seen_at: string | null
  /** Seconds since `last_seen_at`; null mirrors `last_seen_at`. */
  last_seen_ago_seconds: number | null
  traffic_mode: TrafficMode
  /** Source IP of the most recent successful interception. Empty before first hit. */
  last_seen_ip: string
  request_count_24h: number
  request_count_total: number
  diagnostics: InterceptionDiagnostic[]
}

export type AuditEventType =
  // Auth & session lifecycle
  | "session_started" | "session_ended"
  | "session_start"   | "session_end"        // legacy aliases — normalized to past-tense on read
  | "auth_failed" | "auth_succeeded"
  | "session_invalidated" | "session_hijack_detected"
  // Identity & account management (SOC2 CC6.2/6.3)
  | "password_reset" | "password_changed"
  | "mfa_disabled"
  | "account_lockout"
  | "user_provisioned" | "user_deprovisioned"
  // Agent lifecycle
  | "agent_registered" | "agent_updated" | "state_transition" | "emergency_revocation"
  // Policy
  | "policy_allow" | "policy_deny" | "policy_check" | "policy_updated"
  // U2 / AUD-1 — operator "Test a command" dry run (read-only, never a verdict).
  | "policy_simulated"
  | "policy_deleted" | "policy_inline_loaded" | "policies_reloaded"
  | "policy_proposed" | "policy_proposal_approved" | "policy_proposal_rejected"
  | "capability_exceeded"
  // Credentials & vault
  | "credential_rotated" | "credential_issued" | "credential_revoked"
  | "api_key_minted" | "api_key_revoked" | "api_key_rotated"
  // Data & PII
  | "data_redacted" | "data_subject_erased"
  | "data_subject_export" | "data_subject_erasure_requested"
  | "data_exported" | "sensitive_data_accessed"
  // Retention & lifecycle
  | "retention_tier_applied" | "retention_tier_transition"
  // Shadow & security
  | "shadow_detected"
  // Human-in-the-loop approvals
  | "approval_requested" | "approval_granted" | "approval_denied"
  // R22 LLM reverse proxy emits this while it holds a request on a
  // `require_hitl` advice and waits for the approval decision (proxy.rs:809).
  | "llm_hitl_hold"
  // Legacy/aggregate filter key — no plane actually emits the string
  // `hitl_required` (gateway emits policy_deny, endpoint emits decision_emitted).
  // Kept only so bookmarked operator filters still resolve a label.
  | "hitl_required"
  // MCP & tool calls
  | "mcp_tool_call" | "mcp_tool_deny" | "tool_call"
  | "tool_start" | "tool_end" | "tool_error"
  | "tool_schema_filtered" | "tool_call_blocked"
  | "mcp_server_registered" | "mcp_server_updated" | "mcp_server_deleted"
  | "mcp_access_granted" | "mcp_access_revoked"
  | "mcp_token_refresh_failed" | "mcp_credential_fetch_failed"
  // LLM calls & policy enforcement
  | "llm_call" | "llm_end" | "llm_error"
  | "llm_tool_call"  // schema v1
  | "llm_tool_call_allowed" | "llm_tool_call_blocked" | "llm_request_scanned"
  // Governed-turn telemetry (ep1.v1 envelope; LOG-R1)
  | "llm_turn_observed" | "llm_prompt_observed"
  // Chain events
  | "chain_start" | "chain_end" | "chain_error"
  // Framework-specific
  | "groupchat_message" | "assistant_run_poll" | "assistant_run_end"
  // HTTP middleware lifecycle
  | "request_start" | "request_end" | "request_denied"
  | "webhook_receive" | "webhook_delivered" | "webhook_delivery_failed"
  // Prompt observability
  | "prompt_near_duplicate"
  | "prompt_injection_detected"
  // Compliance & legal
  | "legal_hold_opened" | "legal_hold_released"
  | "legal_hold_blocked_retention" | "legal_hold_blocked_erasure"
  | "compliance_profile_activated"
  | "classification_rule_created" | "classification_rule_updated" | "classification_rule_deleted"
  | "breach_investigation_opened"
  | "data_subject_erased"
  // Audit meta-logging
  | "audit_accessed" | "audit_ingest_throttled" | "audit_raw_bypass"
  | "audit_sequence_gap_detected"
  // R16/R17: a gap recorded in, or an operator reset of, a device's signed audit chain.
  | "device_audit_chain_gap" | "device_audit_chain_reset"
  | "replay_attempt"
  // Audit keys & integrity
  | "tenant_audit_keys_rotated"
  | "evidence_pack_exported"
  | "audit_logging_config_changed"
  // Infrastructure & service lifecycle
  | "service_started" | "service_stopped"
  | "configuration_drift"
  | "tenant_configuration_changed"
  | "tenant_signup" | "bootstrap_completed"
  | "jwks_refreshed"
  | "bundle_applied_from_commit"
  // Anomaly detection
  | "anomaly_auth_spike" | "anomaly_new_geo" | "anomaly_off_hours"
  | "anomaly_bulk_access" | "anomaly_privilege_escalation"
  | "anomaly_audit_dump" | "anomaly_policy_change_storm" | "anomaly_config_tamper"
  | "anomaly_rapid_credential_rotation" | "anomaly_account_enumeration"
  // FinOps
  | "finops_reviewed"
  // Chain-of-thought capture
  | "agent_reasoning_step" | "agent_plan_step" | "agent_observation"
  | "reasoning_capture_recorded"
  // Device
  | "device_enrolled"

/** Categorical severity — distinct from numeric risk_score. */
export type AuditSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"

/** Broad classification bucket for routing and report grouping. */
export type EventClassification = "security" | "compliance" | "operational" | "informational"

/** Structured HTTP context from the ingest boundary. */
export interface HttpContext {
  source_ip: string
  http_method: string
  http_path: string
  http_status_code: number
  user_agent?: string | null
  x_forwarded_for?: string | null
  request_size_bytes?: number | null
  response_size_bytes?: number | null
  latency_ms: number
  geo_country?: string | null
}

// Risk decomposition types
export type RiskSource = "anomaly" | "classifier" | "policy" | "user_trust" | "geo" | "time" | "other"

export interface RiskComponent {
  source: RiskSource
  name: string
  score: number
  weight: number
  note?: string
}

export interface RiskDecomposition {
  total: number
  components: RiskComponent[]
}

export interface AuditEvent {
  event_id: string
  event_type: AuditEventType
  /** Server-assigned ingest timestamp (gateway wall-clock). PCI-DSS 10.3.1. */
  log_timestamp?: string | null
  /** Client-reported event timestamp (SDK emission time). */
  ts: string
  tenant_id?: string
  agent_id: string
  session_id: string
  actor: string
  tool: string
  resource: string
  outcome: string
  /**
   * F-14: the original emitted outcome string, preserved before
   * canonicalization (e.g. `would_block` before it became `observed`).
   * Present on rows written after the F-14 backend rollout; absent on older
   * rows. Used for the amber observe sub-signal and for keeping `data-outcome`
   * e2e selectors stable across the rename.
   */
  outcome_raw?: string | null
  rule_id?: string
  risk_score: number
  /** Categorical severity derived at ingest time from event_type + risk_score. */
  severity?: AuditSeverity | null
  /** Broad classification bucket for routing/filtering. */
  classification?: EventClassification | null
  /** X-Request-ID / X-Correlation-ID from the ingest request. */
  request_id?: string | null
  /** Direct caller IP at the ingest boundary (denormalized from HttpContext). */
  source_ip?: string | null
  /** Full HTTP context from the ingest request; absent for background events. */
  http_context?: HttpContext | null
  /** Resource state snapshot before this mutation event. */
  before_value?: Record<string, unknown> | null
  /** Resource state snapshot after this mutation event. */
  after_value?: Record<string, unknown> | null
  /** Top-level keys that changed in this mutation event. */
  changed_fields?: string[] | null
  /** Admin-plane operator UUID (distinct from `actor` which can be a system/agent). */
  operator_id?: string | null
  /** Admin-plane operator email (PII). */
  operator_email?: string | null
  /** Admin-plane operator role at event time. */
  operator_role?: string | null
  /** Tenant-defined key-value tags (not PII-scanned — emitter responsible). */
  tags?: Record<string, string> | null
  // Risk decomposition (sub-scores showing why flagged)
  risk_decomposition?: RiskDecomposition | null
  detail: Record<string, unknown>
  user_id?: string | null
  user_email?: string | null
  user_trust?: string | null
  /** Canonical (deduplicated) end-user id joined at ingest. Distinct from `user_email`. */
  agent_user_id?: string | null
  /** MCP server id when the governed decision touched an MCP tool. */
  mcp_server_id?: string | null
  /** Resolved user tier at event time (top-level column, not only `detail.dim_user_tier`). */
  user_tier?: string | null
  resource_id?: string | null
  // Per-tenant monotonic sequence number
  sequence_no?: number | null
  // W3C Trace Context fields
  trace_id?: string | null
  span_id?: string | null
  parent_span_id?: string | null
  // ── Rich governed-turn telemetry (LOG-R1) ──────────────────────────────────
  // Which enforcement plane rendered the decision (`proxy` = R22 PDP,
  // `inproc` = SDK inline, `mcp_gateway` = MCP gateway, …).
  decision_source?: string | null
  /** Governed-turn correlation id joining prompt/turn/decision rows. */
  turn_id?: string | null
  /** The policy revision that governed this decision. */
  governing_revision_id?: string | null
  /** Tamper-evident fingerprint of the governing revision (hex). */
  governing_revision_hash?: string | null
  /** End-to-end turn latency in milliseconds. */
  latency_ms?: number | null
  /** Canonical cost carriers (top-level, not nested in `detail`). */
  prompt_tokens?: number | null
  completion_tokens?: number | null
  cost_usd?: number | null
  /** HITL grant id when the decision consumed / produced a grant. */
  hitl_grant_id?: string | null
  /** True when the decision was served from a PDP cache. */
  cache_hit?: boolean | null
  /** PII masking key id used to mask this event's content. */
  pii_key_id?: string | null
  // The backend emits both fields via `render_audit_event`, re-exported
  // via tenant_audit.rs. Optional + nullable because legacy events
  // ingested before the retrofit have them blank.
  workspace_id?: string | null
  project_id?: string | null
}

/**
 * Cross-workspace audit response (GET /tenant/audit/events).
 * Same shape as the project-scoped response but reuses the (now-extended)
 * AuditEvent type which includes workspace_id / project_id.
 */
export interface TenantAuditEventsResponse {
  events: AuditEvent[]
  total: number
  page_count: number
  limit: number
  offset: number
}

/**
 * Workspace-rollup audit response
 * (`GET /workspaces/:workspace_id/audit/events`). Superset of
 * `TenantAuditEventsResponse` with the workspace_id echoed back from the
 * path capture. Cedar-gated by `WorkspaceAuditRead` (not the tenant-wide
 * `TenantAuditReadCrossWorkspace`), so WorkspaceViewers can read their
 * own workspace's audit without holding the cross-workspace grant.
 */
export interface WorkspaceAuditEventsResponse {
  workspace_id: string
  events: AuditEvent[]
  total: number
  page_count: number
  limit: number
  offset: number
}

/** GET /tenant/audit/timeline bucket. */
export interface TenantAuditTimelineBucket {
  /** ISO 8601, truncated to the bucket boundary. */
  ts: string
  events: number
  avg_risk: number
  denies: number
  data_redacted: number
}

/** GET /tenant/audit/timeline response. */
export interface TenantAuditTimelineResponse {
  buckets: TenantAuditTimelineBucket[]
  bucket: "hour" | "day" | "week"
  total_events: number
}

/** GET /tenant/audit/event-volume bucket. */
export interface TenantAuditEventVolumeBucket {
  /** ISO 8601. */
  ts: string
  /** event_type → count. */
  counts: Record<string, number>
}

/** GET /tenant/audit/event-volume response. */
export interface TenantAuditEventVolumeResponse {
  buckets: TenantAuditEventVolumeBucket[]
  from: string
  to: string
  bucket: "hour" | "day"
}

// ── Effective-access resolution (workspace / project) ─────────────────────────
// How an operator's role on a scope was acquired: a `direct` member grant, a
// `group` grant resolved through group membership, or a `cascade` inherited from
// the parent workspace down to a project.
export type AccessSource = "direct" | "group" | "cascade"

/** One resolved access row returned by the access endpoints. */
export interface AccessRow {
  email: string
  role: string
  source: AccessSource
  group_id?: string | null
  group_name?: string | null
  granted_at: string
}

/** GET /workspaces/{wsId}/access */
export interface WorkspaceAccessResponse {
  rows: AccessRow[]
}

/** GET /workspaces/{wsId}/projects/{pId}/access */
export interface ProjectAccessResponse {
  workspace_id: string
  rows: AccessRow[]
}

export interface AuditResponse {
  events: AuditEvent[]
  total: number
  offset: number
}

export type AlertSeverity = "critical" | "warning" | "info"

/**
 * Alert lifecycle state. Replaces the legacy binary `acked` flag —
 * the dashboard renders this as a coloured pill in each row. Order
 * matches the backend's `AlertStatus` enum (`agentum-core`):
 *   open / investigating  → row is in the dedup slot, fresh occurrences
 *                           merge into it.
 *   resolved              → operator marked the incident closed.
 *   false_positive        → acked AND flagged for triage analytics.
 *   suppressed            → operator muted; future occurrences also fold
 *                           into this row instead of paging.
 */
export type AlertStatus =
  | "open"
  | "investigating"
  | "resolved"
  | "false_positive"
  | "suppressed"

export interface Alert {
  alert_id: string
  ts: string
  agent_id?: string
  alert_type: string
  severity: AlertSeverity
  title: string
  detail: Record<string, unknown>
  acked: boolean
  acked_by?: string
  acked_at?: string
  /** See {@link AlertStatus}. Defaults to "open". */
  status?: AlertStatus
  /** Roll-up identifier for related alerts. */
  incident_id?: string | null
  /** Operator working on this alert (email). */
  assigned_to?: string | null
  /** Wall-clock of the very first matching occurrence. */
  first_seen_at?: string | null
  /** Wall-clock of the most-recent matching occurrence. */
  last_seen_at?: string | null
  /** Number of occurrences merged via `dedup_key`. ≥1. */
  occurrence_count?: number
  /** Stable hash key used for the partial-unique dedup index. */
  dedup_key?: string | null
  /**
   * C1 read-time incident root. Computed by the API via a `FIRST_VALUE`
   * window function on `(workspace_id, project_id, device_id)` partitions
   * over a 5-minute trailing window. Every row carries one — rows that
   * are their own root self-reference (`alert_id === incident_root_alert_id`).
   *
   * Distinct from {@link Alert.incident_id} (slice-2 lifecycle column,
   * mig 087): `incident_id` is an operator-assignable rollup; this field
   * is a read-time grouping the API computes per request. The two may
   * eventually merge but for now they remain independent.
   */
  incident_root_alert_id: string
}

export interface AlertsResponse {
  alerts: Alert[]
  total: number
  unacked_count: number
}

/**
 * Observability page (Task 2.1) — cross-firing incident cluster shape
 * returned by `GET /alerts?group_by=incident&...`. Backend route
 * extension is tracked under R41; the frontend ships against the
 * documented shape ahead of the wire-up.
 */
export interface Incident {
  id: string
  ts: string
  endpoint: string
  agent: string
  severity: string
  event_count: number
  sequence: string
}

export interface IncidentsResponse {
  incidents: Incident[]
  count: number
}

/**
 * Observability page (Task 2.2) — one row in the SignalTab list.
 *
 * Derived client-side from `WorkspaceAuditEventsResponse.events[]` (or
 * the project-scoped equivalent) by the `signalEvents` API helper. The
 * Rust handler ships the full `AuditEvent` JSON envelope (via
 * `render_audit_event`); the helper narrows + renames into this shape
 * so SignalTab can render rows without knowing the audit wire format.
 *
 * `kind` mapping (computed in `lib/api.ts::deriveSignalKind`):
 *   - `outcome === "deny"`                                     → "deny"
 *   - `event_type` starts with `"anomaly_"`                    → "anom"
 *   - `event_type` in approval_requested|granted|denied        → "hitl"
 *   - `event_type === "state_transition"`                      → "state"
 *   - otherwise (caller passed signal=true so these are rare)  → "other"
 */
export interface SignalEvent {
  id: string
  ts: string
  kind: "deny" | "anom" | "hitl" | "state" | "other"
  endpoint: string
  summary: string
  /**
   * If the event was emitted as part of an alert firing, the firing id
   * (so click can deep-link into the firing detail). `null` for
   * standalone audit rows. The backend `audit_events` envelope does
   * not yet carry this field — reserved for the future
   * audit→firing join. Today this is always `null`.
   */
  firing_id: string | null
}

/**
 * Observability page (Task 2.2) — SignalTab wire envelope. Distinct
 * from `WorkspaceAuditEventsResponse` so the component does not depend
 * on the raw audit shape; the API client owns the projection.
 */
export interface SignalEventsResponse {
  items: SignalEvent[]
}

/**
 * Observability page (Task 2.3) — one row in the AllEventsTab list.
 *
 * Derived client-side from `WorkspaceAuditEventsResponse.events[]` (or
 * the project-scoped equivalent) by the `allEvents` API helper. Unlike
 * `SignalEvent` (which carries a derived `kind` + `firing_id`), this is
 * a thin projection over the raw audit envelope — kind here is the raw
 * `event_type` string from the wire so the AllEventsTab can render
 * every audit row, not just the actionable subset.
 */
export interface AllEventsRow {
  id: string
  ts: string
  kind: string
  endpoint: string
  summary: string
  /** Event severity (`info`/`low`/`medium`/`high`/`critical`/…) for the row badge. */
  severity: string
  /** PII categories detected on this event (`email`, `ssn_us`, `credit_card`, …). */
  pii: string[]
  /** Raw agent UUID (untruncated) — surfaced in the drill-down detail sheet. */
  agentId: string
  /** Raw device id — surfaced in the drill-down detail sheet. */
  deviceId: string
  /**
   * Raw `payload` object straight off the wire, kept intact so the detail
   * sheet can pretty-print it without a refetch. `unknown` because the
   * shape varies per `kind`; narrow via {@link AllEventsRow.detail}.
   */
  payload: unknown
  /**
   * Parsed, type-specific detail for the drill-down sheet. The discriminant
   * mirrors `payload.kind.type`; `other` carries no extra structured fields
   * (the sheet falls back to the raw `payload` JSON).
   */
  detail: AllEventsDetail
}

/** One message in a `prompt_captured` payload (role + redacted content). */
export interface PromptMessageDetail {
  role: string
  content: string
}

/**
 * Discriminated detail union for {@link AllEventsRow.detail}. Parsed from the
 * raw `payload.kind` body by `projectEventToAllEventsRow` so the drill-down
 * sheet renders without re-reading the wire shape.
 */
export type AllEventsDetail =
  | { type: "prompt_captured"; messages: PromptMessageDetail[] }
  | {
      type: "decision_emitted"
      decision: string
      matchedPolicyIds: string[]
      gate1Ok: boolean | null
      gate2Ok: boolean | null
      gate3Ok: boolean | null
    }
  | { type: "tool_call_observed"; toolName: string; argumentsHash: string }
  | { type: "other" }

/**
 * Observability page (Task 2.3) — AllEventsTab wire envelope.
 *
 * `next_cursor` is an opaque string the client passes back to fetch
 * the next page; today it encodes a numeric offset because the backend
 * (`crates/agentum-api/src/routes/workspace_audit.rs` and
 * `routes/projects_audit.rs`) paginates via `?limit=&offset=`. When the
 * backend grows true keyset cursors the encoding can change without
 * touching consumers — they only treat it as opaque.
 *
 * `null` (or absent) means there are no more pages.
 */
export interface AllEventsResponse {
  items: AllEventsRow[]
  next_cursor: string | null
  /** Real dataset total for the current window+filters (R57). */
  total: number
  /** Zero-based offset of the page that produced `items`. */
  offset: number
  /** Page size used for this request. */
  limit: number
}

/**
 * R58 — server-side filter set for the AllEventsTab audit feed. Maps 1:1 to
 * the R57 `ProjectAuditQuery` wire params (`kind`/`severity`/`search`/`decision`).
 * `decision` implies `kind = decision_emitted` on the backend.
 */
export interface AuditServerFilters {
  /** Single event kind (`decision_emitted`, `prompt_captured`, …); `null` = all. */
  kind: string | null
  /** Severity narrowing (`critical`/`high`/`medium`/`low`/`info`); `null` = all. */
  severity: string | null
  /** Substring search over the redacted body; empty = disabled. */
  search: string
  /** Decision verdict filter; `null` = all. */
  decision: "allow" | "deny" | null
}

/**
 * R58 — `GET /workspaces/:ws/projects/:p/audit/counts` envelope.
 *
 * The "gradual control" overview: counts grouped by `kind` and by
 * `severity` over the current window, plus the grand `total`. The backend
 * computes these scope-only (ignoring kind/severity/search) so the strip
 * always shows the full distribution to drill from.
 */
export interface AuditCountsResponse {
  /** Map of event kind → count over the window. */
  by_kind: Record<string, number>
  /** Map of severity → count over the window. */
  by_severity: Record<string, number>
  /** Grand total event count over the window. */
  total: number
  /** The resolved window the counts cover (ISO timestamps). */
  window: { from: string; to: string }
}

/**
 * Per-firing detail + notes response.
 *
 * Backend shape: `FiringDetail` in
 * `crates/agentum-api/src/routes/projects_alerts.rs`. The Rust
 * `severity` enum is serialized lowercase via serde (`alert.rs::AlertSeverity`)
 * — `"critical" | "warning" | "info"` — matching `AlertSeverity` above.
 * `status` is the lifecycle string (`"open"`, `"acknowledged"`, ...) the
 * Rust `AlertStatus::to_string()` writes; mirrors `AlertStatus`.
 */
export interface ProjectFiringDetail {
  alert_id: string
  rule_id: string
  rule_name: string
  severity: AlertSeverity
  status: AlertStatus
  first_seen_at: string
  last_seen_at: string
  occurrence_count: number
  dedup_key: string
  device_id: string | null
  incident_id: string | null
  contributing_event_ids: string[]
  /** Postmortem notes, markdown. */
  notes_md: string | null
  /** Email of the operator who last edited notes. */
  notes_updated_by?: string | null
  /** ISO timestamp of the last notes update. */
  notes_updated_at?: string | null
  /** Email of the operator the firing is currently assigned to, if any. */
  assigned_to?: string | null
}

/**
 * `GET/PUT /workspaces/:ws/projects/:p/alerts/:alert_id/notes`.
 * `notes_md === null` when the row's notes column is NULL (i.e. cleared
 * or never set). PUTting an empty string clears server-side.
 */
export interface FiringNotes {
  notes_md: string | null
  notes_updated_at: string | null
  notes_updated_by: string | null
}

export interface Session {
  session_id: string
  agent_id: string
  jwt_jti: string
  source_ip?: string
  started_at: string
  ended_at?: string
  // DB CHECK on sessions.status allows all three values (see
  // migrations/002_sessions.sql). Frontend must handle all three.
  status: "active" | "pending" | "ended"
  heartbeat_at?: string
  active_request_host?: string
  request_count?: number
  gateway_latency_ms?: number
  launcher_pid?: number
  /** End-user id stamped at session start (null for service/agent flows). */
  user_id?: string | null
  /** End-user email stamped at session start. */
  user_email?: string | null
  /** Trust mode of the user assertion: trusted | verified | service. */
  user_trust?: "trusted" | "verified" | "service" | null
  /**
   * LOG-R3 — governed end-user customer resolved from the audit plane
   * (e.g. `"lupid.ai"`). Null when no governed proxy turns exist for the
   * session. Additive; older API builds omit it.
   */
  customer?: string | null
  /**
   * LOG-R3 — governed end-user tier resolved from the audit plane
   * (`enterprise` / `pro` / `free` / …). Null when unresolved.
   */
  tier?: string | null
  /**
   * SUC-UI-5 — the session's launch directive (e.g. `"sdk-direct"` for
   * conversation-keyed SDK sessions). Null / empty for ordinary session-keyed
   * flows. Additive; older API builds omit it.
   */
  directive?: string | null
}

export interface SessionsResponse {
  sessions: Session[]
  total: number
  offset?: number
  limit?: number
}

export interface ReplayEvent {
  event_id: string
  event_type: string
  ts: string
  actor?: string
  tool?: string
  resource?: string
  outcome?: string
  rule_id?: string
  risk_score?: number
}

/** One approver's entry in a multi-approver HITL request. */
export interface ApprovalDecision {
  approved: boolean
  decided_by: string
  reason?: string | null
}

export interface HitlRequest {
  request_id: string
  agent_id: string
  /** Tenant the request belongs to (populated server-side). */
  tenant_id: string
  /**
   * Workspace the request was emitted in (resolved from the agent at
   * request-creation time via the AgentResolver). `null` for legacy
   * requests rehydrated from Postgres, which were never tagged with a
   * workspace.
   */
  workspace_id?: string | null
  /**
   * Project the request belongs to (resolved from the agent at
   * request-creation time). `null` for legacy / tenant-wide requests;
   * the list handler treats `project_id === null` rows as tenant-wide
   * and shows them to any TenantRead-holding operator.
   */
  project_id?: string | null
  action: string
  resource: string
  context: Record<string, unknown>
  created_at: string
  status: "pending" | "approved" | "denied" | "timeout"
  /**
   * Final decider — populated once the request terminates. For the full list
   * of approvers who weighed in on a multi-approver request see
   * `approvals_received`.
   */
  decided_by?: string
  decided_at?: string
  reason?: string
  /**
   * Number of distinct approvers required before the request can finalise as
   * approved. Defaults to `1` (single-approver). When `> 1`, the dashboard
   * shows `N / required` progress until every approver has signed off — or
   * until any one of them denies (deny short-circuits).
   */
  required_approvals?: number
  /** Per-approver decisions accumulated so far. Empty until someone weighs in. */
  approvals_received?: ApprovalDecision[]
}

export interface ShadowAgent {
  shadow_id: string
  source_ip?: string
  detected_framework?: string
  endpoint?: string
  first_seen: string
  last_seen: string
  request_count: number
  promoted: boolean
}

export interface PostureStats {
  active: number
  suspended: number
  quarantined: number
  shadow: number
}

export interface PolicySimResult {
  outcome: "Allow" | "Deny"
  rule_id?: string
  reason?: string
  /** Values of every contributing `@advice("…")` annotation (e.g.
   * `require_hitl:approvals=2`). Empty/absent when no contributing policy
   * carries advice. */
  advice?: string[]
  /** sha256 hex of the tenant policy bundle at decision time. Absent on
   * pre-Cedar-eval (structural) denies. */
  policy_hash?: string
  /** `true` when the decision was produced from an inline `policy_source`. */
  compiled?: boolean
}

// Aliases for backward compatibility
export interface HitlResponse {
  requests: HitlRequest[]
}

export interface ShadowResponse {
  shadow_agents: ShadowAgent[]
  /** Present on the backend response (`agentum-api/src/routes/shadow.rs`);
   * optional here because older callers only read `shadow_agents`. */
  total?: number
}

/** Response shape of `POST /shadow/{id}/promote`
 * (`agentum-api/src/routes/shadow.rs::promote_shadow`). */
export interface ShadowPromoteResponse {
  shadow_id: string
  promoted: boolean
}

export interface PolicySimulateRequest {
  agent_id: string
  action: string
  resource: string
  /** Arbitrary evaluation context threaded into `AuthzRequest.context`.
   * Principal dimensions (e.g. `customer_id`, `user_tier`, `capabilities`)
   * are placed here so `principal.customer_id` / `principal.capabilities`
   * resolve during the dry-run the same way the PDP bundle path resolves
   * them at runtime. */
  context?: Record<string, unknown>
  /** Optional "test as end-user" binding — mirrors the shape the gateway
   * produces at runtime. */
  user?: { id: string; email: string; trust?: string; attributes?: Record<string, string> }
  /** Optional inline Cedar source (Admin-only) — evaluate against proposed
   * policy text instead of the deployed one. */
  policy_source?: string
}

export type PolicySimulateResponse = PolicySimResult

export interface RegisterAgentResponse {
  agent_id: string
  name: string
  status: string
  public_key_pem: string
  session_jwt: string
}

export interface LeaseRecord {
  lease_id: string
  agent_id: string
  service_name: string
  cred_type: string
  backend: string
  issued_at: string
  expires_at: string
  // Union type gives compile-time safety if backend adds/renames a status
  status: "active" | "revoked" | "expired" | (string & {})
}

export interface CredentialRecord {
  cred_id: string
  agent_id: string
  service_name: string
  cred_type: string
  last_rotated: string
  status: "active" | "revoked" | (string & {})
}

export interface OrphanAgent {
  agent_id: string
  name: string
  owner_email: string
  last_active?: string
  created_at: string
  days_inactive: number
}

/** Response shape of `GET /workspaces/{ws}/orphans`
 * (`agentum-api/src/routes/orphans.rs::list_orphans`). */
export interface OrphansResponse {
  orphans: OrphanAgent[]
  total: number
  /** `true` when the backend truncated the result at `MAX_ORPHAN_RESULTS`. */
  truncated?: boolean
}

export interface McpSession {
  session_id: string
  agent_id: string
  transport: string
  mcp_server_url: string
  connected_at: string
  tools_called: number
  status: "active" | "terminated"
}

export interface McpToolCall {
  event_id: string
  ts: string
  agent_id: string
  session_id: string
  tool: string
  resource: string
  outcome: string
  detail: Record<string, unknown>
}

/**
 * MCP credential resolution strategy. Mirrors the validation gate in
 * `crates/agentum-api/src/routes/mcp_servers.rs` — must be one of:
 *   - "static"     → use the static `api_key` (default)
 *   - "aws_sm"     → AWS Secrets Manager (resolves at gateway request time)
 *   - "hashicorp"  → HashiCorp Vault
 *   - "azure_kv"   → Azure Key Vault
 * External sources require `credential_ref` and forbid `api_key`.
 */
export type McpCredentialSource = "static" | "aws_sm" | "hashicorp" | "azure_kv"

export interface McpServer {
  server_id: string
  name: string
  description: string
  url: string
  /** "none" | "bearer" | "header" | "oauth2_cc" */
  auth_type: string
  /** Only returned by GET /mcp/servers/:id (not by list). */
  auth_header_name?: string
  status: "active" | "disabled"
  has_api_key: boolean
  created_at: string
  updated_at: string

  // ── OAuth 2.0 client-credentials ──
  // Set when auth_type === "oauth2_cc". Returned in list and detail.
  has_oauth_config?: boolean
  oauth_token_url?: string | null
  oauth_scopes?: string | null
  /** Only returned by GET /:id, not by list. */
  oauth_client_id?: string | null
  /** RFC3339; only returned by GET /:id. Used to drive the OAuth-expiry badge. */
  oauth_expires_at?: string | null

  // ── External secrets manager ──
  // Returned in list and detail. Mutually exclusive with OAuth.
  credential_source?: McpCredentialSource | null
  credential_ref?: string | null
  credential_cache_ttl_seconds?: number | null
  has_external_credential?: boolean
}

export interface McpServerAccess {
  server_id: string
  agent_id: string
  allowed_tools: string[]
  created_at: string
}

// ─── R5 / US-8 — per-scope MCP allowlist + custom-MCP proposal review ─────────
//
// The operator-console surface for R5 MCP control, consuming the US-7c routes
// (`06423358`). These shapes are Zod-guarded at the `api.mcp.*` boundary in
// `lib/api.ts` — the interfaces below are the inferred TS view. The scope
// dimension is one of `customer | tier | user` (the identity dimensions an
// operator can slice an agent's MCP reach by).
export type McpScopeDimension = "customer" | "tier" | "user"

/**
 * One row of the per-scope MCP catalog (`GET .../agents/:id/mcp-catalog`).
 * The catalog is SUBSET-constrained by the agent grant: a server only appears
 * here if it is granted to the agent, and `tools` is the full set of tools the
 * agent grant permits. `selected_for_scope` / `scope_allowed_tools` reflect the
 * CURRENT per-scope selection (empty / false when the scope has no MCP config).
 */
export interface McpCatalogServer {
  server_id: string
  name: string
  /** Full tool set the agent grant permits — the checkbox universe for this server. */
  tools: string[]
  /** True when this server is currently allow-listed for the selected scope. */
  selected_for_scope: boolean
  /** The tools currently allow-listed for the selected scope (⊆ `tools`). */
  scope_allowed_tools: string[]
  /** Optional presentation fields the backend may include. */
  url?: string | null
  status?: string | null
}

export interface McpCatalogResponse {
  servers: McpCatalogServer[]
}

/** `off` = no fence; `strict` = deny any non-allow-listed MCP server/tool. */
export type McpFenceMode = "off" | "strict"

export interface McpAccessEntry {
  server_id: string
  allowed_tools: string[]
}

/** Body for `PUT .../agents/:id/mcp-access`. */
export interface SetMcpAccessRequest {
  scope_dimension: McpScopeDimension
  scope_value: string
  entries: McpAccessEntry[]
  fence_mode?: McpFenceMode
}

export interface SetMcpAccessResponse {
  scope_dimension: string
  scope_value: string
  entries: McpAccessEntry[]
  fence_mode?: McpFenceMode
}

/**
 * One pending custom-MCP proposal — a server a user configured INSIDE the agent
 * that the engine OBSERVED (not operator-added). `GET .../agents/:id/mcp-proposals`.
 */
export interface McpProposal {
  proposal_id: string
  server_name: string
  server_url: string
  scope_dimension: string
  scope_value: string
  created_at: string
}

export interface McpProposalsResponse {
  proposals: McpProposal[]
}

/** Body for `POST .../mcp-proposals/:id/approve`. */
export interface ApproveMcpProposalRequest {
  allowed_tools?: string[]
  scope_dimension?: string
  scope_value?: string
}

/** Body for `POST .../mcp-proposals/:id/deny`. */
export interface DenyMcpProposalRequest {
  reason?: string
}

export interface McpProposalDecisionResponse {
  proposal_id: string
  status: string
}

export type DashboardRole =
  | "superadmin"
  | "owner"
  | "admin"
  | "operator"
  | "viewer"
  // Read-only cross-workspace audit role (Zitadel "TenantAuditor"
  // PascalCase → lower-cased by extractHighestRole in `auth.ts`).
  | "tenantauditor"
  // RBAC-03c — orthogonal platform-plane roles (read-only). Map to a
  // PlatformRole on the backend; `support`/`auditor` ride the existing `role`
  // field in the HMAC. NOT super-admins — isSuperAdmin() stays false for these.
  | "support"
  | "auditor"
/** @deprecated Use DashboardRole */
export type OperatorRole = DashboardRole

export interface DashboardUser {
  user_id: string
  email: string
  full_name: string
  role: DashboardRole
  /** Tenant this operator belongs to. Defaults to the system tenant UUID. */
  tenant_id: string
}

export interface DashboardSession {
  user: DashboardUser
  /** JWT issued-at (Unix seconds) */
  iat: number
  /** JWT expiry (Unix seconds) */
  exp: number
}

/** System tenant UUID — matches SYSTEM_TENANT_ID_STR in the Rust core. */
export const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

/** Returns true when the role has super-admin privileges. */
export const isSuperAdmin = (role: DashboardRole): boolean => role === "superadmin"

/** Returns true when the role is the tenant-level Owner. */
export const isOwner = (role: DashboardRole): boolean => role === "owner"

export interface Operator {
  operator_id: string
  tenant_id: string
  email: string
  full_name: string
  role: DashboardRole
  is_active: boolean
  created_by?: string
  created_at: string
  updated_at: string
  /**
   * LOG-R3 — the operator's real RBAC authority from `role_grants`
   * (e.g. TenantOwner @ tenant + ProjectAdmin @ project). Optional array;
   * older API builds omit it, defaulting to `[]`.
   */
  grants?: OperatorGrant[]
}

/** One `role_grants` row surfaced by `GET /api/v1/tenant/operators` (LOG-R3). */
export interface OperatorGrant {
  role: string
  scope_kind: string
  scope_id: string | null
}

export interface OperatorsResponse {
  operators: Operator[]
  total: number
}

export interface CreateOperatorRequest {
  email: string
  full_name: string
  password: string
  role: DashboardRole
  tenant_id?: string
}

export interface UpdateOperatorRequest {
  full_name?: string
  role?: DashboardRole
  is_active?: boolean
}

// ─── Devices ─────────────────────────────────────────────────────────────────

export interface Device {
  device_id: string
  machine_hostname: string
  platform: string
  launcher_version?: string
  installed_agents: string[]
  status: string
  enrolled_at: string
  last_heartbeat_at: string | null
  policy_version: string
  /**
   * N20: when the device last reported the current policy as applied.
   * Serialised by `GET /devices/:id` (`device.rs:633`), omitted by the list
   * endpoint; `null` until the device reports back (`device.rs:1024` TODO).
   */
  policy_applied_at?: string | null
  /**
   * Phase 3 (Task 3.1) `fleets` FK. Serialised by `GET /devices` +
   * `GET /devices/:id` as of VG-16 (backend commit `1100966d`,
   * `crates/agentum-api/src/routes/device.rs:277`). `null` ⇒ explicitly
   * unfleeted (renders under the "Individual" section of
   * `<DevicesGroupedList>`); `undefined` ⇒ an older client / endpoint
   * omitted the field.
   */
  fleet_id?: string | null
  /**
   * Human-readable fleet name joined onto the device row (VG-16). Backend
   * `LEFT JOIN fleets f ON f.id = d.fleet_id` in
   * `crates/agentum-api/src/routes/device.rs:283`. `null` when the device
   * is unfleeted; `undefined` when the field is absent. Used as a group
   * header fallback when the fleet isn't in the separately-fetched
   * `api.fleets.list` payload.
   */
  fleet_name?: string | null
  /**
   * R09 (issue #9) — what the device's engine reports in every heartbeat
   * (`devices.engine_*`, migration 234) plus its effective fleet→project
   * version policy and the server-computed flags. All optional: older
   * centrals and devices that have not heartbeated since omit them.
   */
  engine_version?: string | null
  engine_build_id?: string | null
  engine_platform?: string | null
  engine_reported_at?: string | null
  engine_target_version?: string | null
  engine_min_version?: string | null
  engine_update_available?: boolean
  engine_below_minimum?: boolean
  /**
   * Task A4 — composite Shield health inlined onto `GET /devices/:device_id`
   * so the device-detail page can render `<DeviceHealthBanner>` without a
   * second round-trip. Optional on the wire: list endpoints
   * (`GET /devices`) and older clients omit it. See
   * `crates/agentum-api/src/routes/device.rs:540` for the server side.
   */
  health?: ShieldHealth
  /**
   * D-1 / R-3 — what this device enforces, read from its device agent
   * (`GET /devices/:id` only; `crates/agentum-api/src/routes/device.rs`
   * `device_enforcement`). `null` when the device has no device agent or the
   * lookup failed; absent on list rows and older servers.
   */
  enforcement?: DeviceEnforcement | null
}

/** The live policy of a device's device agent and whether it was fetched. */
export interface DeviceEnforcement {
  agent_id: string
  agent_name: string
  /** `observe` | `enforce`; `null` = no per-agent override (enforce). */
  governance_posture: string | null
  has_policy: boolean
  /** SHA-256 of the live Cedar policy; `null` when there is none. */
  policy_hash: string | null
  /** When central last served this device its policy bundle. */
  bundle_fetched_at: string | null
  /** Policy hash of that bundle. */
  bundle_policy_hash: string | null
  /** The last served bundle carried the live policy AND posture. */
  fetched_current: boolean
  live_revision: {
    revision_id: string
    seq: number
    state_changed_at: string
  } | null
}

// ─── Fleets (Phase 3 Task 3.2) ───────────────────────────────────────────────

/**
 * Lightweight fleet row from `GET /workspaces/:ws/projects/:p/fleets`.
 * Mirrors the backend `Fleet` wire struct in
 * `crates/agentum-api/src/routes/fleets.rs:67`. The detail variant
 * (`device_count` / `degraded_count` / `devices[]`) is fetched
 * separately via `api.fleets.get` when needed; it isn't part of the
 * list-shape because large fleets would bloat the list payload.
 */
export interface Fleet {
  id: string
  project_id: string
  name: string
  created_at: string
}

/**
 * Lightweight per-device row embedded in `FleetDetail.devices`. Mirrors the
 * backend `FleetDevice` wire struct at
 * `crates/agentum-api/src/routes/fleets.rs:97`. The list is capped at the
 * backend's `FLEET_DEVICE_LIST_LIMIT` (200) — operators who need a longer
 * list browse the project's device tab.
 */
export interface FleetDeviceListItem {
  device_id: string
  last_heartbeat_at: string | null
}

/**
 * Full fleet detail payload. Mirrors the backend `FleetDetail` wire struct
 * at `crates/agentum-api/src/routes/fleets.rs:84`. Flattens the `Fleet`
 * fields (`id`, `project_id`, `name`, `created_at`) and adds the rollup
 * counts + capped in-fleet device list.
 */
export interface FleetDetail {
  id: string
  project_id: string
  name: string
  created_at: string
  device_count: number
  degraded_count: number
  devices: FleetDeviceListItem[]
}

export interface DevicesResponse {
  devices: Device[]
  total: number
}

// ─── Discovered agents (R56) ─────────────────────────────────────────────────

/**
 * `source` discriminator from `GET /workspaces/:ws/projects/:p/discovered-agents`.
 * `"primary"` is the project's 1:1 primary agent (the one with
 * `agents.project_id = :p`); `"endpoint_discovered"` is a per-binary agent R52
 * auto-created on one of the project's devices (`project_id IS NULL` in the DB)
 * — previously invisible on the project surface.
 */
export type DiscoveredAgentSource = "primary" | "endpoint_discovered"

/**
 * One row from the project discovered-agents endpoint. Mirrors the backend
 * `DiscoveredAgentItem` wire struct at
 * `crates/agentum-api/src/routes/projects.rs:2392`. `exec_path` / `exec_hash`
 * are `Option<String>` server-side (the primary agent may have neither), so
 * they are nullable here.
 */
export interface DiscoveredAgent {
  agent_id: string
  name: string
  device_id: string
  exec_path: string | null
  exec_hash: string | null
  status: string
  source: DiscoveredAgentSource
}

/**
 * Response shape for `GET /workspaces/:ws/projects/:p/discovered-agents`.
 * Mirrors the backend `DiscoveredAgentsResponse` at
 * `crates/agentum-api/src/routes/projects.rs:2404`.
 */
export interface DiscoveredAgentsResponse {
  agents: DiscoveredAgent[]
}

// ─── Shield health (A5 — device health endpoint) ─────────────────────────────

/**
 * Mirrors the Rust `ShieldState` enum at
 * `crates/agentum-core/src/models/shield_health.rs`. The four states the
 * computed device health can resolve to: `healthy`, `host_offline`,
 * `shield_broken`, `shield_quiet`.
 */
export type ShieldState = "healthy" | "host_offline" | "shield_broken" | "shield_quiet"

/**
 * Mirrors the Rust `ShieldHealth` struct at
 * `crates/agentum-core/src/models/shield_health.rs`. Served by
 * `GET /devices/:device_id/health`.
 */
export interface ShieldHealth {
  state: ShieldState
  computed_at: string
  last_heartbeat_at: string | null
  last_segment_at: string | null
  programs_attached: boolean | null
  heartbeat_interval_seconds: number
}

export interface DeviceToolPolicy {
  policy_version?: string
  allowed_tools: string[]
  blocked_tools: string[]
  allowed_providers: string[]
  allowed_mcp_servers?: string[]
  argument_blocklist?: string[]
  force_non_streaming: boolean
}

export interface UpdateDevicePolicyRequest {
  allowed_tools: string[]
  blocked_tools: string[]
  allowed_providers: string[]
  allowed_mcp_servers?: string[]
  argument_blocklist?: string[]
  force_non_streaming: boolean
}

export interface McpAccessRequest {
  request_id: string
  device_id: string
  requested_by: string
  mcp_server_name: string
  tool_name: string | null
  reason: string
  status: "pending" | "approved" | "denied"
  decided_by: string | null
  decided_at: string | null
  created_at: string
}

// ─── Device timeline ─────────────────────────────────────────────────────────

/**
 * Mirrors `MergedEventItem` (`merged-event-timeline.tsx`) — the backend
 * serves the same shape so the FE mapping is a 1:1 cast. Added here as a
 * wire-typed counterpart so consumers of `api.devices.timeline` don't
 * depend on the presentational primitive's import path.
 *
 * `href` is server-constructed; do NOT rebuild it client-side. When
 * `href` is `null` the row renders non-interactive.
 */
export type DeviceTimelineKind =
  | "audit"
  | "firing"
  | "heartbeat"
  | "policy_apply"

export interface DeviceTimelineItem {
  id: string
  ts: string
  kind: DeviceTimelineKind
  title: string
  subtitle: string | null
  href: string | null
}

/**
 * Header summary surfaced on the first page of the device timeline (no
 * `?cursor=`). All fields nullable; the header is omitted entirely when
 * every field is `None` on the backend. Mirrors `DeviceTimelineHeader` at
 * `crates/agentum-api/src/routes/projects_devices_timeline.rs`.
 */
export interface DeviceTimelineHeader {
  enrol_token_id?: string | null
  enrol_token_scope?: string | null
  policy_applied_at?: string | null
}

export interface DeviceTimelineResponse {
  items: DeviceTimelineItem[]
  next_cursor: string | null
  /** Emitted only on the first page (no `?cursor=`). */
  header?: DeviceTimelineHeader | null
}

// ─── Launcher ─────────────────────────────────────────────────────────────────

/**
 * Response shape for POST /launcher/enrol-token.
 * Mirrors the backend response (`EnrolTokenResponse` in
 * `crates/agentum-api/src/routes/launcher.rs`). The `plaintext_key` is
 * shown to the operator EXACTLY ONCE — there is no recovery path.
 */
export interface LauncherEnrolTokenResponse {
  id: string
  plaintext_key: string
  expires_at: string
  /**
   * R06 — the self-describing `lpe1.<b64(gateway)>.<key>` token. Absent
   * when central has no `AGENTUM_PUBLIC_API_URL`; the console then builds
   * it from its own public API URL (`lib/engine-install.ts`).
   */
  token?: string | null
  gateway_url?: string | null
}

/**
 * R06 — the fleet-scope enrolment token minted when an ENDPOINT project is
 * created (`ProjectCreatedResponse.enrol_token`). Shown once.
 */
export interface ProjectEnrolToken {
  id: string
  plaintext_key: string
  token?: string | null
  gateway_url?: string | null
  scope: "fleet" | "single"
  expires_at: string
}

/**
 * R09 — `GET/PUT /workspaces/:ws/projects/:p/engine-policy` and the fleet
 * variant. A fleet's non-null fields override the project's.
 */
export interface EnginePolicy {
  target_version: string | null
  min_version: string | null
  auto_upgrade: boolean
  /** GET only: newest published bundle per platform (`linux-x86_64`, …). */
  latest_available?: Record<string, string>
}

export interface EnginePolicyUpdate {
  target_version?: string | null
  min_version?: string | null
  /** On a fleet, `null`/absent = inherit the project's setting. */
  auto_upgrade?: boolean | null
}

// ─── Timeline ─────────────────────────────────────────────────────────────────

export interface TimelineBucket {
  ts: string
  events: number
  avg_risk: number
  denies: number
  data_redacted: number
}

export interface TimelineResponse {
  buckets: TimelineBucket[]
  bucket: "hour" | "day" | "week"
  total_events: number
}

/**
 * R99 — `GET /workspaces/:ws/projects/:p/audit/timeline`. Same filters as
 * the project audit list, aggregated in ClickHouse. `flagged` = canonical
 * `outcome = "filtered"` (the console's `isFilteredOutcome`). Bucket `ts`
 * is a UTC `YYYY-MM-DD HH:MM:SS` string.
 */
export interface ProjectAuditTimelineBucket extends TimelineBucket {
  flagged: number
}

export interface ProjectAuditTimelineResponse {
  project_id: string
  bucket: "hour" | "day" | "week"
  buckets: ProjectAuditTimelineBucket[]
  total_events: number
  total_denies: number
  total_flagged: number
  peak: { ts: string; events: number } | null
  window: { from: string; to: string }
}

// ─── Analytics ────────────────────────────────────────────────────────────────

export interface EventVolumeBucket {
  ts: string
  counts: Record<string, number>
}

export interface EventVolumeResponse {
  buckets: EventVolumeBucket[]
  from: string
  to: string
  bucket: string
}

export interface TopAgent {
  agent_id: string
  name?: string
  events: number
  denies: number
  avg_risk: number
  last_seen: string
}

export interface TopAgentsResponse {
  agents: TopAgent[]
}

export interface RiskHistogramBucket {
  range: string
  count: number
}

export interface RiskDistributionResponse {
  histogram: RiskHistogramBucket[]
}

// ── Runtime API keys (admin-only) ───────────────────────────────────────────
export interface ApiKeyRecord {
  id: string
  tenant_id: string
  email: string
  role: "viewer" | "operator" | "admin" | "owner" | "superadmin"
  created_by: string | null
  created_at: string
  revoked_at: string | null
  last_used_at: string | null
  agent_scope?: string | null
  expires_at?: string | null
  ip_allow_cidrs?: string | null
  scope_features?: string | null
  rotated_to_id?: string | null
  grace_until?: string | null
  label?: string | null
}

// ── Tenant IdP configuration (SuperAdmin-only) ──────────────────────────────
// Backs SDK "verified" session-user mode.
export type TenantIdpAlgorithm =
  | "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"

export interface TenantIdpRecord {
  tenant_id: string
  issuer: string
  jwks_uri: string
  audience: string
  algorithm: TenantIdpAlgorithm
  created_at: string
  updated_at: string
}

export interface UpsertTenantIdpRequest {
  tenant_id: string
  issuer: string
  jwks_uri: string
  audience: string
  algorithm?: TenantIdpAlgorithm
}

export interface UpdateTenantIdpRequest {
  issuer: string
  jwks_uri: string
  audience: string
  algorithm?: TenantIdpAlgorithm
}

// ── admin.bootstrap() ─────────────────────────────────────────────────────────
// Wire format mirrors the Rust BootstrapRequest/BootstrapResponse in
// crates/agentum-api/src/routes/admin_bootstrap.rs. Snake_case on the wire;
// the import-page UIs translate camelCase UX → snake_case wire.

export interface BootstrapAgent {
  name: string
  owner_email: string
  purpose: string
  framework: string
  declared_tools?: string[]
  data_classes?: string[]
  policy_profile?: string
}

export interface BootstrapMcpAuth {
  type: string
  token?: string
  header_name?: string
}

export interface BootstrapMcpServer {
  name: string
  url: string
  description?: string
  auth?: BootstrapMcpAuth
  status?: string
}

export interface BootstrapGrant {
  mcp_server_name: string
  allowed_tools?: string[]
}

export interface BootstrapApiKey {
  role: "viewer" | "operator" | "admin" | "owner" | "superadmin"
  label?: string
  agent_scope?: string
  expires_at?: string
  ip_allow_cidrs?: string[]
  scope_features?: string[]
  email?: string
}

export interface BootstrapRequest {
  agent: BootstrapAgent
  mcp_servers?: BootstrapMcpServer[]
  grants?: BootstrapGrant[]
  policies?: Record<string, unknown>
  api_keys?: BootstrapApiKey[]
}

export interface BootstrapResponse {
  agent: {
    agent_id: string
    name: string
    created: boolean
  }
  mcp_servers: Array<{
    server_id: string
    name: string
    created: boolean
  }>
  grants: Array<{
    mcp_server_name: string
    server_id: string
    allowed_tools: string[]
    created: boolean
  }>
  policy?: {
    policy_id: string
    applied: boolean
    rule_count: number
  }
  api_keys: Array<{
    id: string
    label?: string | null
    role: string
    agent_scope?: string | null
    created: boolean
    plaintext_key?: string | null
  }>
}

// ── Declarative policy DSL ────────────────────────────────────────────────────
// Wire format mirrors the Rust `DeclarativePolicySpec` in
// `crates/agentum-policy-dsl/src/compiler.rs`. The server compiles this to
// Cedar via `POST /policies/declarative/:agent_id` — the builder UI edits
// these values directly.

export type DeclarativeHttpMethod = "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "*"
export type DeclarativeUserTrust = "trusted" | "verified" | "service"

export type DeclarativeUserCondition =
  | { kind: "email_like"; pattern: string }
  | { kind: "attribute_equals"; key: string; value: string }
  | { kind: "trust_equals"; trust: DeclarativeUserTrust }

// HITL + capability gate fields shared by every DeclarativeRule variant.
//   - `require_approval` / `approval_config` map to the Rust DSL fields on
//     `crates/agentum-policy-dsl/src/compiler.rs:146,173,190`, emitted as the
//     `@advice("require_hitl[:approvals=N,timeout=S]")` annotation.
//   - `capability_required` is a frontend-only convenience: the client
//     compiler appends a `when { principal.capabilities.contains("...") }`
//     clause (per ADR-0015 + S3-15). There is no Rust DSL field for it; the
//     server passes the assembled `when {}` Cedar text through to Cedar parse.
export interface DeclarativeApprovalConfig {
  required_approvals?: number
  timeout_seconds?: number
}

export type DeclarativeRule =
  | {
      kind: "http"
      permit: boolean
      method: DeclarativeHttpMethod
      host: string
      path_like?: string | null
      when_user?: DeclarativeUserCondition | null
      require_approval?: boolean
      approval_config?: DeclarativeApprovalConfig
      capability_required?: string | null
    }
  | {
      kind: "mcp_tool"
      permit: boolean
      server?: string | null
      tool: string
      when_user?: DeclarativeUserCondition | null
      require_approval?: boolean
      approval_config?: DeclarativeApprovalConfig
      capability_required?: string | null
    }
  | {
      kind: "all_actions"
      permit: boolean
      when_user?: DeclarativeUserCondition | null
      require_approval?: boolean
      approval_config?: DeclarativeApprovalConfig
      capability_required?: string | null
    }

export interface DeclarativePolicySpec {
  agent_id: string
  rules: DeclarativeRule[]
}

export interface ApplyDeclarativePolicyResponse {
  compiled_cedar: string
  applied_at: string
  policy_id: string
}

// OpenAPI / Swagger import. Exactly one of `spec` / `spec_url` must be set.
// `dry_run` defaults to true server-side; the UI sets it explicitly for
// both preview and apply paths to make the intent obvious.
export interface OpenApiImportOverride {
  path_pattern: string
  effect: "permit" | "forbid"
  method?: string
}

export interface OpenApiImportRequest {
  agent_id: string
  spec?: string
  spec_url?: string
  default_effect?: "permit" | "forbid"
  host_override?: string
  overrides?: OpenApiImportOverride[]
  dry_run: boolean
}

export interface OpenApiImportResponse {
  rules: DeclarativeRule[]
  compiled_cedar: string
  endpoint_count: number
  applied_at?: string
  policy_id?: string
  dry_run: boolean
}

// Policy proposal workflow. The server enforces the XOR invariant between
// `cedar_source` and `declarative_spec`; consumers must treat the one-of as
// authoritative (never expect both populated).
export type ProposalStatus = "pending" | "approved" | "rejected" | "withdrawn"

export interface PolicyProposal {
  proposal_id: string
  tenant_id: string
  agent_id: string
  proposed_by: string
  proposed_at: string
  cedar_source?: string | null
  declarative_spec?: DeclarativePolicySpec | null
  status: ProposalStatus
  reviewed_by?: string | null
  reviewed_at?: string | null
  reviewer_note?: string | null
}

export interface ProposalListResponse {
  proposals: PolicyProposal[]
  total: number
}

export interface CreateProposalRequest {
  agent_id: string
  cedar_source?: string | null
  declarative_spec?: DeclarativePolicySpec | null
  note?: string | null
}

export interface CreateProposalResponse {
  proposal_id: string
  tenant_id: string
  agent_id: string
  proposed_by: string
  proposed_at: string
  status: ProposalStatus
  author_mode: "manual" | "declarative"
  reviewer_note?: string | null
}

export interface ReviewProposalRequest {
  reviewer_note?: string | null
}

export interface ApproveProposalResponse {
  proposal_id: string
  status: "approved"
  reviewed_by: string
  reviewed_at: string
  applied_path: string
}

export interface RejectProposalResponse {
  proposal_id: string
  status: "rejected"
  reviewed_by: string
  reviewed_at: string
}

export interface WithdrawProposalResponse {
  proposal_id: string
  status: "withdrawn"
}

// ─── Tenant settings + proposal webhooks ───────────────────────────────────

/**
 * Structured compliance warning surfaced in the activation/read response.
 *
 * Stable wire codes (machine-parseable; suitable for dashboard filtering):
 *   - `mode_degraded_to_redact` — profile declares Encrypt/Tokenize but
 *     runtime currently delivers Redact (pending crypto-shred sprint).
 *   - `minimal_profile_in_use` — Minimal profile is dev/test only.
 *   - `required_field_under_dropping_mask` — required field is configured
 *     with Drop masking; the requirement cannot be honored.
 *   - `required_field_unmasked_pii` — required PII-named field is
 *     configured at Plaintext under a regulated profile.
 */
export interface ComplianceWarning {
  code: string
  message: string
  /** `info` | `warning` | `error` — render at increasing prominence. */
  severity: string
}

export interface TenantSettingsRecord {
  tenant_id: string
  /** Persisted override; null ⇒ inherit deployment default. */
  allow_scoped_admin: boolean | null
  effective_allow_scoped_admin: boolean
  require_policy_proposal: boolean | null
  effective_require_policy_proposal: boolean
  /** Outbound proposal-webhook URL; absent when none is configured. */
  proposal_webhook_url?: string
  /** Whether a signing secret is configured — the actual value is never returned. */
  has_webhook_secret: boolean
  /** MCP observe-mode behavior override; null ⇒ inherit. */
  mcp_observe_unauth_behavior?: string
  effective_mcp_observe_unauth_behavior?: string

  // ─── Governance switches (GOV-2) ─────────────────────────────────────────
  /** Two-person approval (SoD) master switch; null ⇒ inherit default. */
  require_two_person?: boolean | null
  /** MCP tool-fence override; null ⇒ inherit default. */
  mcp_fence_enabled?: boolean | null
  /**
   * Task D — single-operator low-risk shell self-approval switch (effective;
   * `false` when unset). Enforcement-critical: changing it queues for a second
   * approver. Seeded at install by deployment config on some tenants.
   */
  allow_self_approve_low_risk_shell?: boolean
  /** Task H2 — provenance of the switch's value. */
  allow_self_approve_low_risk_shell_source?: "default" | "deployment_seed" | "operator"
  /** Task H2 — changing it here goes through two-person approval. */
  allow_self_approve_low_risk_shell_change_requires_approval?: boolean
  /** Effective MCP fence after fallback — always set when returned. */
  effective_mcp_fence_enabled?: boolean

  // ─── Compliance fields ───────────────────────────────────────────────────
  /** Persisted compliance profile name (`standard`, `hipaa`, `pci_dss`, `gdpr`, `fedramp`, `minimal`). */
  compliance_profile?: string | null
  /** Effective profile after fallback — always set. */
  effective_compliance_profile?: string
  /** Human-readable framework label (e.g. "HIPAA Security Rule"). */
  effective_compliance_framework?: string
  /** One-line description of the active profile. */
  effective_compliance_description?: string
  /** Tightening overrides applied on top of the profile floor. */
  compliance_overrides?: unknown
  effective_retention_hot_days?: number
  effective_retention_cold_days?: number
  effective_required_audit_fields?: string[]
  effective_required_alerts?: string[]
  /** Canonical control IDs satisfied by this profile (`SOC2-CC6.1` etc.). */
  effective_control_ids?: string[]
  /**
   * True when the effective masking policy declares Encrypt/Tokenize but
   * the runtime currently delivers Redact (pending crypto-shred). Render
   * a visible warning when true so tenants know the profile is partially
   * enforced.
   */
  masking_mode_degraded?: boolean
  /** Structured warnings — see ComplianceWarning. */
  effective_compliance_warnings?: ComplianceWarning[]

  // ─── GitOps / bundle fields ──────────────────────────────────────────────
  policy_source?: string | null
  effective_policy_source?: string
  policy_bundle_url?: string
  policy_bundle_ref?: string
  has_policy_bundle_auth_token?: boolean
  policy_bundle_last_commit?: string
  policy_bundle_last_applied_at?: string
  policy_bundle_last_error?: string

  created_at?: string | null
  updated_at?: string | null
}

/** Partial-update request. `null` clears, omitted keeps current, value sets. */
export interface UpsertTenantSettingsRequest {
  allow_scoped_admin?: boolean | null
  require_policy_proposal?: boolean | null
  proposal_webhook_url?: string | null
  proposal_webhook_secret?: string | null
  // GOV-2 governance switches (double-option semantics: absent=keep, null=clear,
  // value=set). All three are enforcement-critical → route through the SoD queue.
  require_two_person?: boolean | null
  mcp_fence_enabled?: boolean | null
  /** Task D — critical; always routes through the two-person revision. */
  allow_self_approve_low_risk_shell?: boolean
  compliance_profile?: string | null
}

/** SURF-4: authoritative Cedar preview (printer-v1) for an agent's live schema. */
export interface CedarPreviewResponse {
  /** Byte-deterministic printer-v1 output incl. the `# printer_version: N` prefix. */
  cedar: string
  /** printer_version from agent_revisions (FE can branch on a future rev). */
  version: number
}

/** SURF-4: one schema-install history entry. */
export interface SchemaHistoryEntry {
  version: number
  scoping_dimension?: string | null
  manifest_revision_id?: string | null
  created_at: string
  applied_at?: string | null
  retired_at?: string | null
}
export interface SchemaHistoryResponse {
  entries: SchemaHistoryEntry[]
}

/** SURF-4: audit-store column reconciliation result. */
export interface SchemaRepairResponse {
  version: number
  added_columns: string[]
  reconciled_columns: string[]
}

/** ENG-5: engine sync-state health for an agent (from GET /agents/:id/engine-health). */
export type EngineSyncState = "in_sync" | "pending" | "stale" | "drifted"
export interface EngineHealth {
  agent_id: string
  sync_state: EngineSyncState
  /** Bundle hash the engine last reported applying; null if never heartbeated. */
  applied_bundle_hash?: string | null
  /** Bundle hash central currently wants applied; null if none computed. */
  desired_bundle_hash?: string | null
  /** RFC3339 of the last heartbeat; null if never seen. */
  heartbeat_at?: string | null
  /** Engine protocol version from the last heartbeat; null if never seen. */
  protocol_version?: number | null
}

/**
 * SEC-9 — one Ed25519 *integrity-signing* key row for a tenant, from
 * `GET /api/v1/audit/integrity/public-key/:tenant_id`. These are the keys the
 * flight recorder signs audit segments with (`audit_integrity_keys` table) —
 * NOT the HMAC/DEK *masking* keys (`tenant_audit_keys`), a distinct surface.
 * A key is ACTIVE when `rotated_at` is null; rotated keys are retained forever
 * so past audit segments stay verifiable under their original public key.
 */
export interface AuditIntegrityKey {
  key_id: string
  public_key_pem: string
  /** RFC3339 of when the key was minted. */
  created_at: string
  /** RFC3339 of rotation; null ⇒ this is the active signing key. */
  rotated_at?: string | null
}

/**
 * N26 — tenant APPROVAL (revision-signing) keys. Mirrors `ApprovalKeyWire`
 * (`crates/agentum-api/src/routes/admin_approval_keys.rs`). Distinct from
 * the audit-integrity keys above: this Ed25519 key signs revision
 * approvals; without an active one `POST /revisions/:id/approve` 422s with
 * `no_active_approval_key` / `approval_key_missing`.
 */
export interface ApprovalKey {
  key_id: string
  tenant_id: string
  public_key_hex: string
  kms_key_id: string
  status: "active" | "rotated" | "revoked" | string
  created_at: string
  rotated_at: string | null
  revoked_at: string | null
}

export interface ApprovalKeysListResponse {
  keys: ApprovalKey[]
  total: number
}

/** `GET /tenants/:id/approval-keys/current` — `CurrentApprovalKeyWire`. */
export interface CurrentApprovalKey {
  key_id: string
  public_key_hex: string
  fingerprint_hex: string
  created_at: string
  attestation_class: string
}

/** SEC-9 — POST rotate outcome from `/api/v1/audit/integrity/rotate-key/:tenant_id`. */
export interface AuditIntegrityRotateResponse {
  rotated_count: number
  rotated_at: string
  new_key_id: string
  note: string
}

/**
 * MISSING-8 — self-serve tenant quota/usage snapshot from
 * `GET /api/v1/tenant/quota` (caller's own tenant only; NOT the SuperAdmin
 * `/superadmin/.../limits` path). Numeric Postgres-side quotas only — cost /
 * token aggregation is a later slice. `effective_limits` mirrors the Rust
 * `TierLimits` struct (`agentum-core/src/tier_limits.rs`); null on a numeric
 * cap means "unlimited".
 */
export interface TenantQuotaLimits {
  max_agents: number | null
  max_operators: number | null
  max_api_keys: number | null
  max_mcp_servers: number | null
  max_workspaces?: number | null
  max_projects_per_workspace?: number | null
  audit_retention_days?: number
}

export interface TenantQuotaUsage {
  agents: number
  operators: number
  api_keys: number
  mcp_servers: number
}

export interface TenantQuota {
  tenant_id: string
  tier: string
  effective_limits: TenantQuotaLimits
  usage: TenantQuotaUsage
}

/**
 * MISSING-3 — tenant-wide engine-fleet sync roll-up from
 * `GET /api/v1/agents/engine-fleet-health`. `never_heartbeated` is its OWN
 * bucket (not folded into `pending`); the four SyncState buckets only cover
 * agents that HAVE heartbeated.
 */
export interface EngineFleetHealth {
  total: number
  in_sync: number
  pending: number
  stale: number
  drifted: number
  never_heartbeated: number
  /** O-1: enrolled endpoint devices that are disconnected / silent > 24 h.
   *  Absent on older servers. */
  offline?: number
}

/** One prompt-injection blocklist entry (GOV-2). `hash` is a SHA-256 hex fingerprint. */
export interface PromptBlocklistEntry {
  hash: string
  reason: string
  added_by: string
  added_at: string
}

/** One failed webhook delivery as surfaced by the DLQ listing endpoint. */
export interface WebhookDlqEntry {
  dlq_id: string
  failed_at: string
  url: string
  attempts: number
  last_error: string
  payload: {
    event_type: string
    tenant_id: string
    proposal_id: string
    agent_id: string
    proposed_by: string
    status: string
    reviewed_by?: string
    author_mode: string
    note?: string
    ts: string
  }
}

export interface WebhookDlqResponse {
  tenant_id: string
  count: number
  entries: WebhookDlqEntry[]
}

// ─── Generic per-tenant event webhooks ──────────────────────────────────────

/** One webhook rule as returned by `/admin/webhooks`. */
export interface TenantWebhook {
  webhook_id: string
  tenant_id: string
  url: string
  event_types: string[]
  active: boolean
  /** True when a signing secret is configured. The value itself is never returned. */
  has_secret: boolean
  created_by: string
  created_at: string
  updated_at: string
}

export interface CreateTenantWebhookRequest {
  url: string
  /** Optional shared HMAC-SHA256 secret. */
  secret?: string
  /** snake_case AuditEventType names (e.g. `["policy_updated","emergency_revocation"]`). */
  event_types: string[]
  /** Defaults to `true` when omitted. */
  active?: boolean
}

/** Partial-update request. `secret: null` clears, omitted keeps, string rotates. */
export interface UpdateTenantWebhookRequest {
  url?: string
  secret?: string | null
  event_types?: string[]
  active?: boolean
}

/** One failed generic-webhook delivery surfaced by `/admin/webhooks/dlq`. */
export interface TenantWebhookDlqEntry {
  dlq_id: string
  webhook_id: string
  failed_at: string
  url: string
  attempts: number
  last_error: string
  payload: {
    event_type: string
    tenant_id: string
    agent_id: string
    actor: string
    resource: string
    outcome: string
    user_email?: string
    resource_id?: string
    detail: Record<string, unknown>
    ts: string
  }
}

export interface TenantWebhookDlqResponse {
  tenant_id: string
  count: number
  entries: TenantWebhookDlqEntry[]
}

// ─── Tenant custom classifications ──────────────────────────────────────────

/** Sensitivity tier — wire-compatible with the server's `FieldSensitivity`. */
export type ClassificationSensitivity =
  | "public"
  | "internal"
  | "pii"
  | "phi"
  | "pci"
  | "secret"

export interface ClassificationRecord {
  id: string
  tenant_id: string
  label: string
  /** Regex string; null means "path-only rule". */
  pattern: string | null
  field_paths: string[]
  sensitivity: ClassificationSensitivity
  created_at: string
  updated_at: string
}

export interface ClassificationListResponse {
  tenant_id: string
  count: number
  classifications: ClassificationRecord[]
}

export interface CreateClassificationRequest {
  label: string
  pattern?: string | null
  field_paths?: string[]
  sensitivity?: ClassificationSensitivity
}

export interface UpdateClassificationRequest {
  label?: string
  /** `null` → clear regex; omitted → keep current. */
  pattern?: string | null
  field_paths?: string[]
  sensitivity?: ClassificationSensitivity
}

export interface ClassificationMatch {
  field_path: string
  labels: string[]
  sensitivity: ClassificationSensitivity
}

export interface TestClassificationResponse {
  tenant_id: string
  matches: ClassificationMatch[]
}

// ─── Retention engine ───────────────────────────────────────────────────────

export interface RetentionStatus {
  tenant_id: string
  effective_hot_days: number
  effective_cold_days: number
  hot_event_count: number
  cold_file_count: number
  cold_bytes_on_disk: number
  cold_dir: string
  next_run_at: string
}

export interface RetentionOutcome {
  tenant_id: string
  hot_to_cold_events: number
  hot_to_cold_bytes: number
  hot_to_cold_files: number
  cold_deleted_files: number
  cold_deleted_bytes: number
}

// ─── SuperAdmin flight recorder (audit pipeline observability) ─────────────

export interface FlightRecorderStateSizes {
  dedup: number
  auth_failed: number
  bulk: number
  audit_queries: number
  policy_changes: number
  recent_role_grants: number
  geo_seen: number
  cred_rotations: number
  enum_accesses: number
  last_auth_location: number
}

export type FlightRecorderSubscriberKind = "critical" | "broadcast"

export interface FlightRecorderSubscriber {
  name: string
  kind: FlightRecorderSubscriberKind
  registered_at: string
}

export interface FlightRecorderRecorder {
  queue_depth: number
  queue_capacity: number
  queue_fill_ratio: number
  dlq_depth: number
  dlq_capacity: number
  dlq_fill_ratio: number
  critical_subscribers: number
  broadcast_capacity: number
  broadcast_receivers: number
  pending_drop_alerts: number
  dropped_alerts_capacity: number
  /// Cumulative DLQ batches permanently dropped — non-zero is real
  /// audit data loss; the UI surfaces a hard banner.
  dlq_batches_lost: number
  /// Cumulative events permanently dropped (event-granularity).
  dlq_events_lost: number
  /// Cumulative integrity-row write failures — gaps in the per-tenant
  /// hash chain. Compliance impact.
  integrity_write_failures: number
  /// Cumulative drop-alert queue overflows — when non-zero the
  /// OperationalAlerts list is incomplete.
  critical_drop_alerts_overflow: number
  subscribers: FlightRecorderSubscriber[]
  expected_subscribers: string[]
}

export interface FlightRecorderAnomaly {
  persistence_enabled: boolean
  geo_enabled: boolean
  state_sizes: FlightRecorderStateSizes
  /// Cumulative count of failed incident-snapshot auto-captures.
  /// Non-zero means a critical anomaly fired but no forensic snapshot
  /// was created — gap during incident response.
  auto_capture_failures: number
}

export interface FlightRecorderSnapshot {
  recorder: FlightRecorderRecorder
  anomaly: FlightRecorderAnomaly
}

export interface FlightRecorderFlushReport {
  drained: number
  dlq_depth_after: number
}

export interface FlightRecorderRetryDlqReport {
  attempted: number
  succeeded: number
  failed: number
  dlq_depth_after: number
}

// ─── Incident snapshots ──────────────────────────────────────────────────────

export interface IncidentSnapshotSummary {
  snapshot_id: string
  tenant_id: string
  anchor_event_id: string
  anchor_event_ts: string
  window_start: string
  window_end: string
  trigger_reason: string
  triggered_by: string
  event_count: number
  created_at: string
}

export interface IncidentSnapshotDetail extends IncidentSnapshotSummary {
  anchor_event: Record<string, unknown> | null
  events: Array<Record<string, unknown>>
  /// True when the window contains more events than `max_events_per_snapshot`.
  /// In that case, `events` is the NEWEST slice — the OLDEST events
  /// (precursors) are not returned. UI must surface this clearly so
  /// operators don't think they have the full timeline.
  truncated_oldest: boolean
  max_events_per_snapshot: number
}

export interface ListIncidentSnapshotsResponse {
  snapshots: IncidentSnapshotSummary[]
  total: number
  limit: number
  has_more: boolean
}

export interface CreateIncidentSnapshotRequest {
  anchor_event_id: string
  window_before_seconds?: number
  window_after_seconds?: number
}

export interface ColdScanResponse {
  tenant_id: string
  from: string
  to: string
  limit: number
  count: number
  events: Array<Record<string, unknown>>
}

/** Breach investigation report types. */
export interface BreachInvestigationRequest {
  compromised_principals: string[]
  time_window?: { from?: string; to?: string }
  affected_resource_patterns?: string[]
  tenant_id?: string
}

export interface BreachTimelineEntry {
  ts: string
  event_type: string
  agent_id: string
  actor: string
  action: string
  resource: string
  resource_id: string | null
  outcome: string
  source_ip: string | null
}

export interface BreachRegulatoryDeadline {
  framework: "hipaa" | "gdpr" | "pci_dss" | "fedramp"
  citation: string
  notification_target: string
  deadline?: string
  hours_remaining?: number
  days_remaining?: number
  notes?: string
}

export interface BreachReport {
  tenant_id: string
  investigation_created_at: string
  time_window: { from: string; to: string }
  compromised_principals: string[]
  affected_data_subjects: number
  affected_resources: string[]
  actions_during_window: number
  policy_denials_during_window: number
  unique_ip_sources: string[]
  timeline: BreachTimelineEntry[]
  regulatory_deadlines: BreachRegulatoryDeadline[]
  effective_compliance_profile: string
}

// Admin-managed Teams catalog.
export interface Team {
  id: string
  tenant_id: string
  name: string
  slug: string
  created_at: string
  created_by_email: string
}

export interface TeamListResponse {
  tenant_id: string
  count: number
  teams: Team[]
}

export interface CreateTeamRequest {
  name: string
  /** Optional — server derives from `name` when omitted. */
  slug?: string
}

// ─── User analytics ──────────────────────────────────────────────────────────
//
// `auth_mode` gates how `POST /sessions` resolves identity. Default is
// "authenticated" — every session must carry a user / user_token / service
// binding. "public" allows anonymous sessions, which the backend canonicalises
// under `anon:<sdk-id>` (or `anon:ip:<uuidv5(ip)>` when the SDK doesn't supply
// an id). Anonymous rows appear in analytics but never escalate to trusted.
export type AuthMode = "public" | "authenticated"

// Trust mode of a canonicalised user, sourced from `agent_users.user_trust`.
// Backend stores the empty string when unset; the JSON serialiser emits
// `null` in that case, so consumers must treat this as nullable.
export type UserTrust = "trusted" | "verified" | "service" | "anonymous"

/**
 * A canonicalised end-user observed against one agent. Per-agent by design —
 * the same human against two agents produces two `agent_users` rows. Rows are
 * upserted on every `POST /sessions`, with rolling counters (sessions, requests,
 * tool calls) materialised by a background job.
 */
export interface AgentUser {
  agent_user_id: string
  // Owning tenant — present on the single-user GET (`/users/:id`) but omitted
  // from the per-agent list endpoint to keep the wire payload small.
  tenant_id?: string
  agent_id: string
  canonical_user_id: string
  display_name: string | null
  user_trust: UserTrust | null
  is_anonymous: boolean
  first_seen_at: string
  last_seen_at: string
  total_sessions: number
  total_requests: number
  total_tool_calls: number
  current_ip: string | null
  // Only emitted by `GET /users/:agent_user_id` (the single-user endpoint).
  // The list endpoint omits it to keep the wire payload tight.
  previous_ip?: string | null
  ip_change_count: number
  // Tenant-defined end-user tier (e.g. no-login / free / individual / pro).
  // Surfaced on BOTH the per-agent list and the single-user GET. Backend
  // stores the empty string when unset and the JSON serialiser emits `null`,
  // so consumers must treat these as nullable. Maps to
  // `crates/agentum-api/src/routes/users.rs` `tier` / `tier_source`.
  tier?: string | null
  // Provenance of the tier assertion (e.g. session / audit-ingest path). Null
  // when no tier is set.
  tier_source?: string | null
  // SUC-UI-3 — canonicalization provenance. Present only on the single-user
  // GET (`/users/:agent_user_id`). `merged_from` is the raw JSONB the backend
  // captured during a canonicalize backfill/merge (e.g.
  // `{ reason: "canonicalize_backfill", subsumed: [...] }`); `null` when the
  // user was never subsumed. `aliases` lists the wire-ids that collapsed into
  // this canonical user (empty when none), ordered by `first_seen_at` ASC.
  merged_from?: Record<string, unknown> | null
  aliases?: UserAlias[]
}

/**
 * SUC-UI-3 — one alias edge from `agent_user_aliases`: a raw wire-id that
 * resolved into this canonical user. `source` records which resolution path
 * captured it (e.g. `identity_key`). Mirrors the `aliases[]` element on the
 * single-user GET response (`crates/agentum-api/src/routes/users.rs`).
 */
export interface UserAlias {
  alias_user_id: string
  source: string
  first_seen_at: string
}

/**
 * B5 — one per-customer governance-posture override, as returned by
 * `GET /agents/:agent_id/customer-posture`. Mirrors
 * `crates/agentum-api/src/routes/customer_posture.rs::PostureRow`. A customer
 * with no row here inherits the agent-global `governance_posture`.
 */
export interface CustomerPostureRow {
  scope_value: string
  posture: string
  updated_by_email: string
  updated_at: string
}

/**
 * B5 — the effective per-scope posture echoed by
 * `PUT /agents/:agent_id/customer-posture/:scope_value`. `posture` is `null`
 * after a delete (the customer fell back to the agent-global posture). Mirrors
 * `routes/customer_posture.rs::PostureView`.
 */
export interface CustomerPostureView {
  scope_value: string
  posture: string | null
}

/** GOV-3 — the canonical per-customer tier row (`customer_tier_map`) the
 * enforcement bundle reads. Mirrors Rust `TierRow`. */
export interface CustomerTierRow {
  scope_value: string
  tier: string
  updated_by_email: string
  updated_at: string
}

/** GOV-3 — effective per-scope tier after a `PUT /agents/:id/customer-tier/:v`
 * (`tier: null` after a delete). Mirrors Rust `TierView`. */
export interface CustomerTierView {
  scope_value: string
  tier: string | null
}

/**
 * VG-09b-P2-S5 — one operator-authored custom PII regex row on a DLP config.
 * `kind` is the redact-tag the match is classified as (used for masking +
 * per-kind action lookup). Mirrors the `custom_regex[]` element of the shipped
 * DLP config contract (`GET/PUT /agents/:id/dlp[/scope/:scope_value]`).
 */
export interface DlpCustomRegex {
  name: string
  pattern: string
  kind: string
}

/**
 * VG-09b-P2-S5 — a per-agent (scope `*`) or per-customer (scope_value) DLP
 * config, as authored by an operator from the console. Matches the shipped
 * backend contract exactly:
 *   - `per_kind`: redact-tag → action (`block` | `warn` | `observe`). A KIND
 *     absent from the map inherits the agent default (per-customer) / the
 *     server floor (agent-level). Credential kinds are NOT authorable here —
 *     the server always floor-blocks them.
 *   - `min_severity`: `low` | `medium` | `high` | `critical`, or `null` (no
 *     floor).
 *   - `custom_regex`: operator-authored PII matchers.
 */
export interface DlpConfig {
  per_kind: Record<string, "block" | "warn" | "observe">
  min_severity: string | null
  custom_regex: DlpCustomRegex[]
}

/**
 * VG-09b-P2-S5 — the DLP read/write envelope. `config` is `null` when no row
 * exists for the requested scope (the scope inherits: per-customer → agent
 * default, agent → server floor). `GET` returns it; `PUT` echoes it.
 */
export interface DlpConfigView {
  config: DlpConfig | null
}

/**
 * One bucket of the daily analytics aggregate (`bucket_size: "day"`). Mirrors
 * the SELECT at `crates/agentum-api/src/routes/users.rs` exactly — `new_users`
 * / `returning_users` are not computed by the backend today and are NOT in
 * this type. Add them via a follow-up spec if the KPI breakdown is needed.
 */
export interface UserAnalyticsBucket {
  date: string
  total_users: number
  anonymous_users: number
  service_users: number
  human_users: number
  total_sessions: number
  total_requests: number
  total_tool_calls: number
}

export interface UserAnalyticsResponse {
  agent_id: string
  from: string
  to: string
  /** Backend only supports `day` today; `bucket_size` query param is ignored. */
  bucket_size: "day"
  buckets: UserAnalyticsBucket[]
  /** Recent-users panel companion — last-seen-descending snapshot. */
  users?: AgentUser[]
}

/**
 * One cell of the cohort heatmap — `(user, day) → activity counts`. The
 * frontend transposes the flat list of cells into a 2D matrix indexed by
 * `${agent_user_id}:${date}` for O(1) lookup during render.
 */
export interface UserActivityCell {
  agent_user_id: string
  date: string
  session_count: number
  request_count: number
  tool_call_count: number
  /** SUC-UI-5 — distinct source IPs seen for this user on this day. */
  unique_ips?: number
  /** SUC-UI-5 — peak gateway latency (ms) for this user on this day. */
  peak_latency_ms?: number
}

/**
 * Payload for `GET /agents/:id/users/activity-matrix`. Users are listed in
 * display order (default: `last_seen_at DESC` with `agent_user_id DESC`
 * tie-breaker); cells reference `agent_user_id` and may be sparse. Offset
 * pagination — `limit` / `offset` echo back so the caller can page without
 * tracking client-side state.
 */
export interface UserActivityMatrix {
  agent_id: string
  from: string
  to: string
  limit: number
  offset: number
  users: Array<{
    agent_user_id: string
    canonical_user_id: string
    display_name: string | null
    user_trust: UserTrust | null
    last_seen_at: string
  }>
  cells: UserActivityCell[]
}

// ─── AI Agent Governance Compliance Scoring ───────────────────────────────────

export interface GovernanceCategoryDetails {
  agents_covered?: number
  total_relevant?: number
  events_count?: number
  deny_events?: number
  hitl_requests?: number
  extra?: Record<string, unknown>
}

export interface GovernanceCategoryScore {
  id: string
  label: string
  score: number
  max_score: number
  status: "pass" | "warning" | "fail"
  coverage_pct: number
  details: GovernanceCategoryDetails
  recommendations: string[]
  /** Canonical control IDs (e.g. "SOC2-CC6.1") this category satisfies under the active profile. */
  satisfied_control_ids?: string[]
}

export interface GovernanceScore {
  score: number
  grade: string
  categories: GovernanceCategoryScore[]
  frameworks_mapped: string[]
  computed_at: string
  window_days: number
  total_active_agents: number
}

export interface FrameworkControlMapping {
  control_id: string
  control_name: string
  status: "pass" | "partial" | "fail" | "not_assessable"
  mapped_categories: string[]
  evidence: string[]
  /** How directly the platform validates this control. */
  validation_level: "direct" | "indirect" | "not_assessable"
  /** What the platform actually measures for this control. */
  platform_evidence: string
}

export interface FrameworkMapping {
  framework_id: string
  framework_name: string
  controls: FrameworkControlMapping[]
  compliance_pct: number
}

export interface FrameworkMappingResponse {
  frameworks: FrameworkMapping[]
  governance_score: number
  computed_at: string
}

/** Bucketed audit evidence over the window. */
export interface EvidenceRiverBucket {
  ts: string
  audit_allow: number
  audit_deny: number
  hitl: number
  lifecycle: number
  dlp: number
  revocation: number
}
export interface EvidenceRiverDrift {
  ts: string
  category: string
  direction: "up" | "down"
}
export interface EvidenceRiverResponse {
  window_days: number
  bucket_seconds: number
  buckets: EvidenceRiverBucket[]
  drift_events: EvidenceRiverDrift[]
}

export interface AgentGap {
  agent_id: string
  agent_name: string
  status: string
  audit_trail: boolean
  policy_enforced: boolean
  revocation_ready: boolean
  hitl_configured: boolean
  data_classified: boolean
  tools_declared: boolean
  overall_score: number
  recommendations: string[]
}

export interface AgentGapsResponse {
  agents: AgentGap[]
  total: number
  window_days: number
}

export interface ComplianceReportSummary {
  total_agents: number
  agents_compliant: number
  agents_at_risk: number
  top_gaps: string[]
  frameworks_passing: number
  frameworks_total: number
}

export interface ComplianceReport {
  report_id: string
  generated_at: string
  scope: string
  scope_detail: string
  window_days: number
  governance_score: GovernanceScore
  framework_mappings: FrameworkMapping[]
  agent_gaps: AgentGap[]
  summary: ComplianceReportSummary
}

// ── Endpoint audit (Shield-signed segments + durable ClickHouse rows) ────────
// Mirrors the Rust types in crates/agentum-api/src/routes/endpoint_logs.rs.
// `EndpointRecentResponse` is a serde-untagged enum: the wire shape is either
// an array of segments (Ring path, no `from` filter or window <1h) or an
// array of decoded row events (Durable path, window >1h). Callers
// discriminate on whether the first element has a `seq` field.

export interface EndpointAcceptedSegment {
  device_id: string
  seq: number
  merkle_root_hex: string
  record_count: number
  first_ts_ns: number
  last_ts_ns: number
}

export interface EndpointDurableEvent {
  tenant_id: string
  device_id: string
  agent_id: string
  event_id: string
  occurred_at: string
  kind: string
  severity: string
  pii_kinds: string[]
  segment_id: string
  // Decoded `agentum_audit::endpoint::AuditEvent` JSON. Carries the typed
  // body of the event (`PromptCaptured.messages[]`, `Decision.action`,
  // etc.). May be `null` only when the central row had a malformed payload
  // string; treat that case as "no body to render", not "drop the row".
  payload: EndpointEventPayload | null
}

// Typed view of the JSON in `EndpointDurableEvent.payload`. Mirrors the
// `EventKind` enum in crates/agentum-audit/src/endpoint/event.rs with
// `#[serde(tag = "type", rename_all = "snake_case")]`, so the discriminator
// is the literal `type` field. Only `prompt_captured` is enumerated in
// detail today — every other variant falls into the catch-all.
export type EndpointEventPayload =
  | EndpointPromptCapturedPayload
  | { type: string; [k: string]: unknown }

export interface EndpointPromptCapturedPayload {
  type: "prompt_captured"
  messages: EndpointRedactedMessage[]
  model: string | null
  retention: "none" | "redacted" | "raw"
}

export interface EndpointRedactedMessage {
  role: string
  message_index: number
  // DLP-redacted text with `[REDACTED:<kind>]` tokens inline. Capped at
  // 8 KB per message; a trailing `…(truncated N KB)` marker fires when
  // the cap hit.
  content: string
  original_size_bytes: number
  truncated: boolean
  pii_kinds: string[]
}

export type EndpointRecentResponse =
  | EndpointAcceptedSegment[]
  | EndpointDurableEvent[]

// `/logs/events` always sources from ClickHouse durable and returns an
// envelope, never a bare array. Distinct shape from `EndpointRecentResponse`
// so callers don't need to discriminate on element fields.
export interface EndpointEventsResponse {
  events: EndpointDurableEvent[]
}

// Project-scoped audit envelope returned by
// `GET /workspaces/{ws}/projects/{p}/audit/events`. The Rust handler
// (`crates/agentum-api/src/routes/projects_audit.rs::project_audit_events`)
// dispatches on the resolved `project.kind`:
//
//   * `kind = "agent"`    → SDK-plane rows (rendered via `render_audit_event`)
//   * `kind = "endpoint"` → endpoint-plane rows (raw envelope around
//                            `EndpointDurableEvent`-shaped fields)
//
// The frontend only ever consumes this for endpoint-mode projects (see
// `useProjectEndpointEvents` in `lib/hooks/use-project-endpoint-events.ts`,
// which throws on `kind !== "endpoint"`). For `kind = "agent"` the wire
// shape is structurally compatible — `device_id` / `agent_id` may be
// empty strings — but rendering SDK-plane rows through endpoint-shaped
// components is undefined behaviour. Direct callers MUST narrow on
// `kind` before reading `events`.
//
// Wire shape mirrors the Rust `serde_json::json!` literal in
// `routes/projects_audit.rs` (Rust handler also emits `page_count`,
// `limit`, `offset` for pagination; the frontend reads only the four
// typed fields here).
export interface ProjectAuditEventsResponse {
  project_id: string
  kind: ProjectKind
  events: EndpointDurableEvent[]
  total: number
}

export interface EndpointEventsQuery {
  limit?: number
  from?: string
  to?: string
  tenant_id?: string
  device_id?: string
  agent_id?: string
  kind?: string
}

export interface EndpointDeviceSummary {
  tenant_id: string
  device_id: string
  pubkey_fingerprint: string
  last_seq: number
  last_merkle_root_hex: string
}

export interface EndpointRecentQuery {
  limit?: number
  from?: string
  to?: string
  tenant_id?: string
  device_id?: string
  agent_id?: string
  kind?: string
}

// ── Custom alert-rule engine ──────────────────────────────────────────────
// Mirrors the Rust DSL in crates/agentum-core/src/models/alert_rule.rs.
// The match predicate is a recursive tree: a leaf is one
// {field, op, value}; composition nodes are all_of / any_of / not. The
// raw JSON sent to the backend is the same shape `validate()` accepts.

export type AlertRuleLeafOp =
  | "eq"
  | "neq"
  | "in"
  | "not_in"
  | "contains"
  | "regex"
  // Numeric comparison ops (backend `MatchOp`). The value must parse as a
  // finite f64; scalar only (not a list).
  | "gt"
  | "gte"
  | "lt"
  | "lte"

/** Whitelisted predicate fields — identical set to the Rust validator. */
export const ALERT_RULE_FIELDS = [
  "event_type",
  "severity",
  "agent_id",
  "tenant_id",
  "outcome",
  "tool",
  "resource",
  "user_id",
  "risk_score",
] as const
/** `detail.*` is also valid but free-form, so it is matched by prefix. */
export type AlertRuleField = (typeof ALERT_RULE_FIELDS)[number] | `detail.${string}`

export type AlertRuleMetric =
  | "count"
  | "distinct_count"
  | "avg_risk"
  | "deny_rate"
  | "p_risk"

export type AlertRulePlane = "auto" | "streaming" | "scheduled"

/**
 * `GET /api/v1/alert-rules/schema` payload
 * (`crates/agentum-api/src/routes/alert_rules.rs` `AlertRuleSchema`). The
 * authoritative DSL catalog: the FE renders every field/op/metric/plane
 * picker from THIS, never a hard-coded list, so the builder can't drift
 * from what the upsert validator accepts. `event_types` is the same
 * `VALID_EVENT_TYPES` const the backend validates against (~84 entries).
 */
export interface AlertRuleSchemaField {
  name: string
  /** "enum" | "number" | "id" | "string" — drives the value widget. */
  type: "enum" | "number" | "id" | "string"
  label: string
  description: string
  /** Present only for `type: "enum"`; the closed value set. */
  enum_values?: string[]
}

export interface AlertRuleSchemaOption {
  value: string
  label: string
}

export interface AlertRuleSchemaMetric {
  value: string
  label: string
  needs_arg: boolean
  arg_label?: string
}

/**
 * One verified `detail.<path>` predicate field for a specific event type
 * (`crates/agentum-api/src/routes/alert_rules.rs` `DetailKey`, serde
 * `#[serde(rename = "type")]`): `path` is the dotted `detail.` selector
 * the validator accepts, `type` drives the value widget (`text` /
 * `string` / `number`), `desc` is shown inline in the catalog.
 */
export interface AlertRuleSchemaDetailKey {
  path: string
  label: string
  type: string
  desc: string
}

export interface AlertRuleSchema {
  event_types: string[]
  fields: AlertRuleSchemaField[]
  /** Free-form JSON-path prefix accepted by the validator ("detail."). */
  detail_prefix: string
  ops: AlertRuleSchemaOption[]
  metrics: AlertRuleSchemaMetric[]
  planes: AlertRuleSchemaOption[]
  /**
   * Additive event-aware `detail.<path>` catalog: `event_type` → the
   * verified detail keys emitted for that event. Optional so an older
   * backend (or a thin test mock) still type-checks; the builder treats a
   * missing/empty map as "no curated keys, free entry only".
   */
  detail_keys?: Record<string, AlertRuleSchemaDetailKey[]>
}

/**
 * The inner shape of a leaf predicate. `in`/`not_in` carry a string list;
 * everything else a scalar. NOTE: the backend `MatchPredicate` is an
 * externally-tagged enum (`#[serde(rename_all="snake_case")]`), so a leaf
 * is wrapped: `{ "leaf": { field, op, value } }` — see
 * `AlertRuleLeafPredicate` below.
 */
export interface AlertRuleLeaf {
  field: AlertRuleField
  op: AlertRuleLeafOp
  // `in`/`not_in` → string[]; eq/neq/contains/regex → string.
  value: string | string[]
}

/**
 * A leaf predicate as serialized by the backend: the externally-tagged
 * `{"leaf": {...}}` variant of `MatchPredicate`. The frontend previously
 * used a bare `{field,op,value}` which the backend rejected with
 * `match_predicate: Invalid input` on round-trip.
 */
export interface AlertRuleLeafPredicate {
  leaf: AlertRuleLeaf
}

export interface AlertRuleAllOf {
  all_of: AlertRulePredicate[]
}
export interface AlertRuleAnyOf {
  any_of: AlertRulePredicate[]
}
export interface AlertRuleNot {
  not: AlertRulePredicate
}

export type AlertRulePredicate =
  | AlertRuleLeafPredicate
  | AlertRuleAllOf
  | AlertRuleAnyOf
  | AlertRuleNot

export interface AlertRuleAction {
  alert_type: string
  severity: AlertSeverity
  title_template: string
  dedup_key_template: string
  suppress_system: boolean
}

/**
 * Per-rule firing observability. Returned by GET /alert-rules and
 * GET /alert-rules/:id. `count` is the number of distinct alerts this
 * rule has produced; `total_occurrences` rolls up dedup-merged
 * occurrences; `open_count` is alerts still in an open/investigating
 * state. `last_fired_at` is null when the rule has never fired.
 */
export interface AlertRuleFirings {
  count: number
  total_occurrences: number
  last_fired_at: string | null
  open_count: number
}

/** The full rule as stored and round-tripped through GET/PUT. */
export interface AlertRule {
  rule_id: string
  tenant_id?: string
  name: string
  enabled: boolean
  /**
   * True when this rule is one of the Lupid-managed system rules seeded
   * at tenant-create time. Optional on the type because the backend
   * `is_system` projection is not yet shipped; until then this is
   * `undefined` everywhere and every UI conditional guards via
   * `rule.is_system === true`, so the dashboard no-ops cleanly. The moment
   * the backend ships the field the badge + locked-action affordances
   * light up automatically.
   */
  is_system?: boolean
  match_predicate: AlertRulePredicate
  metric: AlertRuleMetric
  metric_arg?: string | null
  group_by?: string | null
  window_secs: number
  threshold: number
  plane: AlertRulePlane
  schedule_secs?: number | null
  action: AlertRuleAction
  created_at?: string
  updated_at?: string
  created_by?: string
  /** Firing rollup. Always present on GET responses. */
  firings?: AlertRuleFirings
  /**
   * The plane the engine ACTUALLY runs this rule on (`plane: auto`
   * silently demotes to scheduled for window > 1h / group_by / exact).
   * `effective_interval_secs` is the scheduled poll cadence (null when
   * streaming). Server-computed on list/get.
   */
  resolved_plane?: "streaming" | "scheduled"
  effective_interval_secs?: number | null
}

/** Global, unfiltered tenant rollup the server returns alongside a page
 *  so the dashboard stat band stays correct when only one page is shown. */
export interface AlertRulesSummary {
  total: number
  enabled: number
  disabled: number
  critical: number
  fired: number
  open: number
}

export interface AlertRulesListResponse {
  rules: AlertRule[]
  total: number
  /** Echoed page size / offset (server-clamped). Absent on legacy mocks. */
  limit?: number
  offset?: number
  summary?: AlertRulesSummary
}

/** Query params for the paginated/searchable/filterable rules list. */
export interface AlertRulesListParams {
  search?: string
  enabled?: boolean
  severity?: string
  plane?: string
  fired?: boolean
  sort_by?: "name" | "updated" | "created" | "threshold" | "severity"
  sort_dir?: "asc" | "desc"
  limit?: number
  offset?: number
}

/** Body of PUT /alert-rules/:id (server assigns rule_id from the path). */
export interface UpsertAlertRuleRequest {
  name: string
  enabled: boolean
  match_predicate: AlertRulePredicate
  metric: AlertRuleMetric
  metric_arg?: string | null
  group_by?: string | null
  window_secs: number
  threshold: number
  plane: AlertRulePlane
  schedule_secs?: number | null
  action: AlertRuleAction
  /**
   * Optimistic-concurrency token — the `updated_at` the editor loaded.
   * Sent only on edit; the server 409s if the stored row moved since
   * (someone else edited it). Omitted for new rules.
   */
  expected_updated_at?: string | null
}

// ─── Suppression rules (R42 / R37) ────────────────────────────────────────
// CRUD surface over `routes/suppression_rules.rs`. Tenant-scoped — the BFF
// derives `tenant_id` from the operator session, never from a body field.

/**
 * Alert-envelope predicate the backend evaluator runs at fire time. Every
 * declared key must match; an empty criteria matches everything (refused
 * at create unless `allow_unrestricted`). Mirrors
 * `agentum_lifecycle::SuppressionCriteria`.
 */
export interface SuppressionCriteria {
  alert_type?: string | null
  severity?: string | null
  agent_id?: string | null
  tool?: string | null
  rule_id?: string | null
}

export type SuppressionScopeKind = "tenant" | "workspace" | "project"

/** Wire shape returned by GET list / single / create. */
export interface SuppressionRule {
  id: string
  tenant_id: string
  scope_kind: SuppressionScopeKind
  scope_id?: string | null
  criteria: SuppressionCriteria
  created_by: string
  created_at: string
  expires_at?: string | null
  is_active: boolean
}

/** POST /suppression-rules body. */
export interface CreateSuppressionRuleBody {
  scope_kind?: SuppressionScopeKind
  scope_id?: string | null
  criteria: SuppressionCriteria
  expires_at?: string | null
  /** Operator opt-in for a "matches everything" rule (empty criteria). */
  allow_unrestricted?: boolean
}

/**
 * POST /alert-rules/test — single-event dry-run of the predicate.
 *
 * Backend contract (integration-tested): the body is the full upsert
 * request plus exactly one synthetic `event`; the response only reports
 * whether that one event would fire the predicate. There is no
 * `matched_count`/`matches` aggregate — the caller fans out client-side.
 */
export interface AlertRuleTestRequest {
  rule: UpsertAlertRuleRequest
  event: Record<string, unknown>
}

export interface AlertRuleTestResponse {
  would_fire: boolean
}

/**
 * POST /alert-rules/preview — server-authoritative live log-match.
 *
 * The backend evaluates the draft predicate against the most recent
 * `limit` audit events in ONE call and returns the authoritative
 * `matched`/`total` plus a sample list. This replaces the old
 * client-side `audit.list` + per-event `/test` fan-out (which
 * silently swallowed per-call errors and produced wrong counts under
 * rate-limiting). Invalid draft → 4xx; store error → 5xx; zero
 * events → `matched:0`, `total:0`, `window:null`, `samples:[]`.
 */
export interface AlertRulePreviewRequest {
  rule: UpsertAlertRuleRequest
  limit?: number
}

/** One sampled audit event behind a live-preview match. */
export interface AlertRulePreviewSample {
  event_id: string
  ts: string
  event_type: string
  agent_id: string | null
  tool: string | null
  outcome: string | null
  resource: string | null
}

export interface AlertRulePreviewResponse {
  matched: number
  total: number
  /** Inclusive [from, to] of the scanned window, or null when total===0. */
  window: { from: string; to: string } | null
  samples: AlertRulePreviewSample[]
}

export interface AlertRuleBacktestRequest {
  from: string
  to: string
}

/**
 * One hourly bucket from the backtest. The backend (`audit_hourly_mv`)
 * emits `{hour, events}` — NOT `{hour, value}`. The old type was wrong
 * vs the wire, which silently fed `undefined` to consumers reading a
 * `.sparkline`/`.value` accessor. This type now matches the real
 * response; `lib/alert-rules-insights.ts::parseBacktest` stays tolerant
 * of either shape for defence in depth.
 */
export interface AlertRuleBacktestBucket {
  hour: string
  events: number
}

export interface AlertRuleBacktestResponse {
  rule_id?: string
  from?: string
  to?: string
  would_fire: boolean
  would_fire_count: number
  observed?: number
  threshold?: number
  /** Hourly buckets crossing the threshold ("hot windows"), ≤20. */
  sample_windows?: AlertRuleBacktestBucket[]
  /** All hourly buckets from `audit_hourly_mv` over [from,to]. */
  hourly_sparkline?: AlertRuleBacktestBucket[]
}

/**
 * One contributing audit event behind a rule-sourced alert. Returned by
 * GET /alert-rules/:rule_id/evidence. The set is an approximate
 * reconstruction of what the rule engine counted (the engine's
 * `occurrence_count` is authoritative — see `note`).
 */
export interface AlertEvidenceEvent {
  event_id: string
  ts: string
  event_type: string
  agent_id: string | null
  tool: string | null
  outcome: string | null
  resource: string | null
  detail: Record<string, unknown> | null
}

/**
 * GET /api/v1/alert-rules/:rule_id/evidence response. `approximate` is
 * always true; `note` is a human caption the UI must render verbatim (do
 * NOT claim this is the exact engine set). `count_returned` is the number
 * of `events` actually returned (≤ requested `limit`).
 */
export interface AlertEvidence {
  approximate: boolean
  note: string
  window: { from: string; to: string }
  rule_id: string
  count_returned: number
  events: AlertEvidenceEvent[]
}

/** Query params for GET /alert-rules/:rule_id/evidence. */
export interface AlertEvidenceQuery {
  from: string
  to: string
  limit?: number
}

// The backend added `q=` (token) and `qsub=` (substring) body search to
// GET /logs/events. Extend the existing endpoint query shape.
export interface EndpointEventsBodySearchQuery extends EndpointEventsQuery {
  /** Token body search → ClickHouse hasTokenCaseInsensitive. */
  q?: string
  /** Substring body search → ClickHouse positionCaseInsensitive. */
  qsub?: string
}

// ─── Workspaces / Projects / Groups ───────────────────────────────────────────
// Mirrors the `GET /api/v1/workspaces`, project routes, and
// `GET /api/v1/addons/effective/{project_id}` response contracts.
// `can_create` is intentionally optional — the workspaces endpoint does not
// yet expose role-conditional CTAs. Until then, callers fall back to "always
// show" semantics, which matches the stub branch.

export interface Workspace {
  workspace_id: string
  name: string
  slug: string
  description?: string
  cascade_tenant_admins: boolean
  project_count: number
  member_count: number
  /**
   * Caller's effective role on this workspace. One of
   * `WorkspaceOwner|WorkspaceAdmin|WorkspaceEditor|WorkspaceViewer`, or a
   * Tenant-plane role string when resolved via cascade. UI must render this
   * string verbatim and NOT assume a workspace-plane enum.
   *
   * **Optional** because `WorkspaceAdminWire` (returned by
   * `GET /workspaces?include=all`) deliberately omits `my_role` — only the
   * `?include=member` path (`WorkspaceMemberWirePerRow`) includes it. Callers
   * MUST handle `undefined` or scope their list calls to `include: "member"`.
   */
  my_role?: string
  /**
   * Backend-precomputed "operator may create a workspace" flag. Optional
   * because the workspaces contract does NOT currently expose it. Treat
   * `undefined` as permissive — show the create CTA.
   */
  can_create?: boolean
  /**
   * Workspace health state (`WorkspaceStatus` enum,
   * `serde(rename_all = "snake_case")`). Emitted on both `WorkspaceMemberWirePerRow`
   * and `WorkspaceAdminWire`. Optional in the type for backward compatibility
   * with older response shapes.
   */
  status?: "healthy" | "orphaned" | "soft_deleted"
  /** Workspace owner's email (the operator who created it). Member path only. */
  created_by_email?: string
  /** Tenant FK. Member path emits it via flatten; admin path omits. */
  tenant_id?: string
  /** Optional template applied at creation time. Member path only. */
  template_id?: string | null
  created_at: string
  /** Last update timestamp. Optional because admin list path omits it. */
  updated_at?: string
  /** Soft-delete timestamp. Null until soft-deleted; omitted on admin list. */
  deleted_at?: string | null
  /** Hard-purge deadline (now + 30d at soft-delete time). Member path only. */
  delete_purge_after?: string | null
}

export interface WorkspacesListResponse {
  workspaces: Workspace[]
  /**
   * Total rows visible to the operator after the `q` + RBAC filter, before
   * pagination. Present on all responses; used for page math when `limit` is
   * passed. Optional for backward-compatibility with callers that fetch all.
   */
  total?: number
  /** Effective page size applied (equals `total` when unpaginated). */
  limit?: number
  /** Rows skipped before this page. */
  offset?: number
}

// Break-glass request/response shapes (frontend mirror of the backend).
// Ground truth:
//   - `BreakGlassRequest` / `BreakGlassResponse` in
//     `crates/agentum-api/src/routes/workspaces.rs`.
//   - `ActiveBreakGlassGrant` (nullable `workspace_name`, nullable `expires_at`,
//     no `reason` by design) in
//     `crates/agentum-api/src/routes/tenant_break_glass.rs`.
export interface BreakGlassRequest {
  reason: string
  duration_hours: number
}

export interface BreakGlassResponse {
  grant_id: string
  workspace_id: string
  expires_at: string
  reason: string
  extended: boolean
  affected_operators: string[]
  effective_within_seconds: number
}

export interface BreakGlassActiveGrant {
  grant_id: string
  operator_email: string
  workspace_id: string
  /** Null when workspace hard-deleted but grant not yet swept. */
  workspace_name: string | null
  granted_at: string
  /** Null in edge cases per backend; UI renders "—". */
  expires_at: string | null
}

export interface BreakGlassActiveResponse {
  active_grants: BreakGlassActiveGrant[]
}

// SEC-7 — tenant-freeze kill-switch (frontend mirror of the backend).
// Ground truth: `FreezeResponse` / `UnfreezeResponse` / `ActiveFreeze` in
// `crates/agentum-api/src/routes/tenant_freeze.rs`. All three routes gate on
// `Action::TenantWorkspaceBreakGlass`. `reason` must be ≥10 trimmed chars
// (backend 400s otherwise — mirror client-side).
export interface TenantFreezeResult {
  freeze_id: string
  /** Count of agents this freeze transitioned active→suspended. */
  frozen: number
  /** Count of agents whose suspend fan-out had at least one failure. */
  failed: number
}

export interface TenantUnfreezeResult {
  freeze_id: string
  /** Count of agents reactivated from the recorded `frozen_agent_ids`. */
  reactivated: number
  failed: number
}

/**
 * `GET /api/v1/tenant/freeze/active` — the active freeze row, or `null` when
 * the tenant is not frozen. Backend serializes `null` (not `{}`) on no active
 * freeze.
 */
export interface TenantFreezeActive {
  freeze_id: string
  frozen_by_email: string
  reason: string
  /** ISO-ish timestamp string (`frozen_at::text` from Postgres). */
  frozen_at: string
  /** Agent IDs this freeze suspended (exactly what unfreeze reverses). */
  frozen_agent_ids: string[]
}

export interface CreateWorkspaceRequest {
  name: string
  slug?: string
  description?: string
  template_id?: string
  cascade_tenant_admins?: boolean
}

// ─── Workspace template catalog ───────────────────────────────────────────────
// Backend ground truth: `crates/agentum-core/src/templates.rs` —
// `WorkspaceTemplate` and `DefaultAddOn` are both Rust `#[derive(Serialize)]`
// structs serialized verbatim by `crates/agentum-api/src/routes/templates.rs`
// via `serde_json::json!({ "templates": WORKSPACE_TEMPLATES })`. Note the
// `config_json: &'static str` shape (NOT a parsed object): the backend ships a
// JSON-encoded string; consumers that need the object must `JSON.parse`.

export interface WorkspaceTemplateDefaultAddOn {
  addon_id: string
  enabled: boolean
  /**
   * Serialized JSON string from the backend (Rust serializes
   * `config_json: &'static str`, not a parsed object — see
   * `crates/agentum-core/src/templates.rs`). Parse with
   * `JSON.parse(d.config_json)` at the use site if you need the object.
   */
  config_json: string
}

export interface WorkspaceTemplate {
  id: string
  name: string
  description: string
  /** e.g. "{Tenant} — Customer Support" — substitute `{Tenant}` with the tenant name at the use site. */
  suggested_name_pattern: string
  /** Hint for the first-project wizard (currently unused by the workspace-create flow). */
  suggested_archetype: string
  default_addons: WorkspaceTemplateDefaultAddOn[]
}

export interface WorkspaceTemplatesResponse {
  templates: WorkspaceTemplate[]
}

export interface UpdateWorkspaceRequest {
  name?: string
  description?: string
  cascade_tenant_admins?: boolean
}

export interface WorkspaceMember {
  /** Present on invite (201) response; absent on list and patch. */
  grant_id?: string
  operator_email: string
  role: string
  granted_at: string
  /**
   * Provenance of this grant. The `list_members` endpoint emits a UNION ALL
   * of direct-operator grants and group-mediated grants, tagging each row.
   * `"direct"` = grant on the operator; `"group"` = inherited via a group
   * the operator belongs to. (The `/access` endpoint additionally surfaces
   * `"cascade"`; the members endpoint never emits it.) Optional because the
   * invite (201) and patch responses do not carry it.
   */
  source?: "direct" | "group"
  /** Present iff `source === "group"`. The group whose grant cascades here. */
  group_id?: string | null
  /** Present iff `source === "group"`. Human-readable group name. */
  group_name?: string | null
  /**
   * Optional because the `list_members` and `patch_member` handlers do not
   * currently emit this field. Only future routes (e.g., time-bound grants)
   * will populate it.
   */
  expires_at?: string | null
}

export interface WorkspaceMembersResponse {
  members: WorkspaceMember[]
  /**
   * Group-mediated grants on this workspace. **Optional** because the
   * current `list_members` handler emits only the `members` key — `groups`
   * is reserved for the future group-grants surface. Consumers MUST guard
   * with `?? []` before mapping.
   */
  groups?: Array<{ group_id: string; role: string }>
}

// ── Groups ───────────────────────────────────────────────────────────────
// All shapes mirror the groups contract. The backend is NOT yet shipped;
// pages ship behind `USE_STUBS` until then. Once it lands the stub branch
// in `lib/api.ts` is removed and these types are the only remaining surface.

export interface Group {
  group_id: string
  tenant_id: string
  name: string
  slug: string
  description?: string
  created_by_email: string
  created_at: string
  updated_at: string
}

export interface GroupsListResponse {
  groups: Group[]
}

export interface GroupGrant {
  grant_id: string
  role: string
  scope_kind: "workspace" | "project"
  scope_id: string
  /** Resolved server-side via JOIN; ONLY present on GET list. */
  scope_name: string
  granted_by_email: string
  granted_at: string
}

export interface GroupMember {
  operator_email: string
  added_at: string
}

export interface GroupMembersResponse {
  members: GroupMember[]
}

export interface GroupGrantsResponse {
  grants: GroupGrant[]
}

/**
 * Three project types. Only `web-based` is active at MVP-1; `endpoint` and
 * `cluster` are reserved and the backend rejects them with HTTP 501 until
 * those planes are wired up.
 *
 * Backend uses `#[serde(rename_all = "kebab-case")]` on `ProjectType`, so the
 * wire format matches the literal union below.
 */
export type ProjectType = "web-based" | "endpoint" | "cluster"

/**
 * Five-valued archetype taxonomy. MVP-1 active set is `internal_copilot` +
 * `framework_first`; the other three are reserved for MVP-3 and the backend
 * rejects them with HTTP 501. Wire format is snake_case
 * (`#[serde(rename_all = "snake_case")]`).
 *
 * `custom` is a frontend-only escape hatch retained for backwards-compat
 * with the older wizard — it is not a backend `Archetype` variant.
 */
export type Archetype =
  | "internal_copilot"
  | "proprietary_orchestrator"
  | "permission_aware_graph"
  // Backend Archetype variant (crates/agentum-core/src/models/project.rs)
  // surfaced in the project wizard so an operator can onboard an OSS
  // multi-user chat agent (LobeChat-style) — the archetype the demo tenants
  // use. (The remaining backend "reserved v1.5+" variants + the legacy
  // framework_first/edge_actor below are frontend/backend drift to reconcile.)
  | "oss_multi_user_chat"
  | "framework_first"
  | "edge_actor"
  | "custom"

/**
 * Operator-chosen governance mode for a project.
 *
 * Mirrors the Rust `ProjectKind` enum (`#[serde(rename_all = "snake_case")]`).
 * Once the first principal enrols (SDK agent or device), the backend stamps
 * `kind_locked_at` and rejects any cross-mode operation with the typed
 * sentinel `project_kind_mismatch`.
 *
 * Cross-spec contract: this is the name imported by the sidebar, enrol flow,
 * and catalog recommender. Do NOT rename without coordinating those callers.
 */
export type ProjectKind = "agent" | "endpoint" | "infra"

/**
 * Target operating systems for an Endpoint-kind project. Mirrors the Rust
 * `TargetPlatform` enum
 * (`crates/agentum-core/src/models/project.rs::TargetPlatform`) which uses
 * `#[serde(rename_all = "lowercase")]`, so the wire format is the literal
 * union below.
 *
 * v1 ships `linux` only — the backend handler returns
 * `endpoint_platform_unsupported` (422) for `macos` / `windows` selections.
 * The wizard renders `macos` / `windows` as disabled "Coming soon" tiles so
 * they cannot be submitted.
 */
export type TargetPlatform = "linux" | "macos" | "windows"

/**
 * Operator hint for the Linux endpoint deployment tier. Mirrors the Rust
 * `LinuxTierPreference` enum
 * (`crates/agentum-core/src/models/project.rs::LinuxTierPreference`) which
 * uses `#[serde(rename_all = "lowercase")]`.
 *
 * Semantics (per the Rust doc-comment):
 *   - `auto`     → daemon auto-detects eBPF viability per device (default)
 *   - `ebpf`     → install eBPF where viable, fall back to audit-trail
 *                  on incompatible hosts
 *   - `iptables` → force the classic iptables tier even where eBPF works
 *
 * Required by the backend whenever `linux ∈ target_platforms` (validated
 * in `crates/agentum-api/src/routes/projects.rs::validate_create_project_invariants`).
 */
export type LinuxTierPreference = "auto" | "ebpf" | "iptables"

export interface Project {
  project_id: string
  workspace_id: string
  tenant_id: string
  name: string
  slug: string
  archetype: Archetype
  /**
   * Project-type taxonomy. Backend emits `#[serde(rename = "type")]` on the
   * Rust field, so the JSON key is `type`. Optional in the type because
   * older fixtures (and the few legacy mocks) may omit it; the backend
   * always sets it (default `'web-based'`).
   */
  type?: ProjectType
  agent_id: string | null
  created_at: string
  updated_at: string
  /**
   * Governance mode. Optional on the TS side for backward compatibility
   * with older test fixtures (every backend row stamps this NOT NULL with
   * default `'agent'`, so in practice it is always present at runtime).
   * Consumers narrowing on this field should default to `"agent"` when
   * undefined.
   */
  kind?: ProjectKind
  /**
   * Timestamp of the first enrol that locked the mode. Null until first
   * enrol; after that point any cross-mode mutation 422s.
   */
  kind_locked_at?: string | null
  /**
   * N25: minimum role an approver must hold on this project (wire emits
   * e.g. `"Admin"`). Used only for the "who can approve" hint shown to a
   * proposer; the backend enforces it.
   */
  approval_threshold_role?: string | null
  /** Soft-delete timestamp (cascaded from workspace soft-delete). */
  deleted_at?: string | null
  /** Hard-purge deadline (now + 30d at soft-delete time). */
  delete_purge_after?: string | null
  /**
   * True when the project has no live `agent_revisions` row for its
   * attached agent (no policy applied yet, or agent not yet onboarded).
   * Surfaced only by the project-detail endpoint
   * (`GET /workspaces/{ws}/projects/{p}`); list endpoints + create/patch
   * responses ship the `false` default. Drives the observe-mode banner in
   * the project layout. Optional in the type because older fixtures may
   * omit it; treat absent as `false`.
   */
  policy_not_yet_declared?: boolean
}

export interface ProjectsListResponse {
  projects: Project[]
  /** Total projects visible after the `q` + RBAC filter, before pagination. */
  total?: number
  /** Effective page size applied (equals `total` when unpaginated). */
  limit?: number
  /** Rows skipped before this page. */
  offset?: number
}

/**
 * The agent half of an atomic create-project request.
 *
 * Mirrors `agentum_core::models::project::CreateProjectAgentPayload`. Every
 * project is born with an agent in the same transaction, so this payload is
 * REQUIRED on `CreateProjectRequest`. `owner_email` is backfilled
 * server-side from the authenticated operator when blank, so the wizard
 * omits it.
 */
export interface CreateProjectAgentPayload {
  name: string
  owner_email?: string
  purpose: string
  framework: string
  declared_tools: string[]
  data_classes: string[]
}

/**
 * Shared base for both `CreateProjectRequest` branches. The wire-shape
 * fields that are common to both modes (name, slug, agent payload, addon
 * picks, the no-op template_id) live here; the discriminated union below
 * adds the kind-specific fields.
 */
interface CreateProjectRequestBase {
  name: string
  slug?: string
  /**
   * Template ID to apply. **Currently not read by the backend** — the
   * `CreateProjectBody` deserializer ignores unknown fields (serde
   * default). Reserved for the future template plumbing. Sending the field
   * today is a no-op; it does not error. Kept on BOTH union branches
   * (recorded-but-not-applied).
   */
  template_id?: string
  /**
   * Explicit set of add-on IDs the operator toggled ON in the
   * project-creation wizard. The backend resolves this against the
   * catalog (mandatory ⇒ always enabled; default_off ⇒ off unless
   * listed). Empty/absent means "use catalog defaults".
   */
  initial_addons?: string[]
  /**
   * Required agent payload. Orphan projects (no agent) are no longer
   * representable: the create endpoint mints this agent in the same
   * transaction that inserts the project row.
   *
   * For endpoint-kind projects this payload is a stub: the endpoint default
   * Cedar template ignores every field except `agent_id`, so the wizard
   * sends sentinel values (`framework: "endpoint"`, empty `declared_tools`,
   * etc.) to satisfy the wire contract.
   */
  agent: CreateProjectAgentPayload
}

/**
 * Agent-mode body. `archetype` is REQUIRED; `target_platforms` and
 * `linux_tier_preference` are FORBIDDEN
 * (`endpoint_fields_not_allowed_for_agent_kind` from the backend
 * validator).
 */
export interface CreateProjectAgentRequest extends CreateProjectRequestBase {
  kind: "agent"
  archetype: Archetype
}

/**
 * Endpoint-mode body. `archetype` is FORBIDDEN
 * (`archetype_not_allowed_for_endpoint_kind`); `target_platforms` is
 * REQUIRED and non-empty; `linux_tier_preference` is REQUIRED whenever
 * `linux ∈ target_platforms` (which at v1 is always — `macos` and
 * `windows` are unsupported and return 422
 * `endpoint_platform_unsupported`).
 */
export interface CreateProjectEndpointRequest extends CreateProjectRequestBase {
  kind: "endpoint"
  target_platforms: TargetPlatform[]
  linux_tier_preference?: LinuxTierPreference
}

/**
 * Infra-mode body. Behaves like Agent for this slice (W3-S1 landed
 * `ProjectKind::Infra` with the same create validator as Agent: `archetype`
 * REQUIRED, endpoint fields FORBIDDEN). Every infra project owns exactly one
 * agent principal (1 project = 1 agent contract), so the wizard sends the
 * same stub `agent` payload it sends for agent/endpoint kinds. Kept as its
 * own branch so future infra-only fields (cluster identity, enrol tokens)
 * can attach without widening the Agent branch.
 */
export interface CreateProjectInfraRequest extends CreateProjectRequestBase {
  kind: "infra"
  archetype: Archetype
}

/**
 * Wire body for `POST /workspaces/{ws}/projects`. Discriminated by `kind`:
 * the agent + infra branches require `archetype`; the endpoint branch
 * requires `target_platforms` (+ `linux_tier_preference` when Linux is
 * selected) and forbids `archetype`. Mirrors the kind-conditional invariants
 * in
 * `crates/agentum-api/src/routes/projects.rs::validate_create_project_invariants`.
 */
export type CreateProjectRequest =
  | CreateProjectAgentRequest
  | CreateProjectEndpointRequest
  | CreateProjectInfraRequest

/**
 * `POST /workspaces/{ws}/projects` response shape.
 *
 * Mirrors the backend `ProjectCreatedResponse`
 * (`crates/agentum-api/src/routes/projects.rs`): the `Project` is
 * `#[serde(flatten)]`-ed, so its fields are top-level — hence `extends
 * Project`. The `agent` minted alongside the project and a one-time
 * bootstrap `credential` ride along.
 */
export interface CreateProjectResponse extends Project {
  addons: AddonStateWire[]
  agent: Agent
  /**
   * Bootstrap credential for the new agent. Surfaced ONCE — the plaintext
   * `session_jwt` is not retrievable later; the wizard shows it immediately
   * after create.
   *
   * `api_key` (R30) is the agent-scoped `ak_…` key the SDK uses as its
   * primary `AGENTUM_API_KEY`. It is the credential the onboarding snippet
   * wires in; `session_jwt` is the one-time bootstrap token. `api_key` may
   * be `null`/absent when the backend (pre-R30) did not mint one — the
   * wizard then points the operator at the Keys tab.
   */
  credential: {
    session_jwt: string
    public_key_pem: string
    api_key?: string | null
  }
  /**
   * R06 — Endpoint projects only: a fleet-scope device enrolment token, so
   * the wizard can show the ONE install command immediately. Absent for
   * other kinds or when the creator lacks enrol rights.
   */
  enrol_token?: ProjectEnrolToken | null
}

/**
 * One add-on's persisted state in `CreateProjectResponse.addons`.
 * Mirrors the backend `AddonStateWire`
 * (`crates/agentum-api/src/routes/projects.rs`).
 */
export interface AddonStateWire {
  addon_id: string
  enabled: boolean
  config: unknown
}

// ─── Add-on catalog (read-only slice used by the project wizard) ───────────
// Enum values mirror the Rust side (uses `serde(rename_all = "snake_case")`
// so the wire format is lowercase snake_case — PascalCase would fail JSON
// parsing).
export type AddOnKind =
  | "sink"
  | "detector"
  | "policy_augmentation"
  | "identity_source"
  | "observability"
  | "compliance"
  | "enforcement"
  | "capability"

export type DefaultState =
  | "mandatory"
  | "default_on"
  | "default_off"
  | "recommended_by_archetype"

/**
 * Catalog presentation category for the Integration Marketplace UI. Rust
 * enum at `crates/agentum-core/src/addons/mod.rs::AddOnCategory` serialized
 * via `serde(rename_all = "snake_case")`.
 */
export type AddOnCategory =
  | "observability"
  | "enforcement"
  | "identity"
  | "compliance"
  | "sinks"
  | "detection"
  | "policy"

export interface AddonCatalogEntry {
  id: string
  name: string
  description: string
  kind: AddOnKind
  allowed_scopes: Array<"tenant" | "workspace" | "project">
  default_state: DefaultState
  requires: string[]
  recommended_for_archetypes: Archetype[]
  /**
   * JSON-encoded JSON Schema describing this add-on's configurable surface.
   * Optional because not every catalog entry has a configurable surface.
   * The backend ships this as `config_schema: &'static str` (a JSON string)
   * on the Rust `AddOn` struct. The `AddonConfigSheet` parses it via
   * `JSON.parse` inside a try/catch and degrades to an empty form on
   * failure.
   */
  config_schema?: string

  // ───────────────────────────────────────────────────────────────────
  // Integration Marketplace presentation metadata. All entries populate
  // these 6 fields; the marketplace cards consume them.
  // ───────────────────────────────────────────────────────────────────

  /** Grouping for the marketplace card grid. */
  category: AddOnCategory
  /** One-liner shown on the card body (≤ 60 chars by convention). */
  tagline: string
  /** Lucide-react icon name (whitelisted on the Rust side). */
  icon_name: string
  /**
   * Tier key required to enable this add-on. `null` for free/included.
   * Tier strings match `tenants.tier` ("free" | "starter" | "pro" |
   * "enterprise"); advisory in v1, enforcement is a v1.5 follow-up.
   */
  tier_required: string | null
  /**
   * Documentation URL. `null` when no public docs exist for this add-on
   * yet — frontend hides the "Documentation" link cleanly when null.
   */
  documentation_url: string | null
  /**
   * Add-on author. Defaults to `"Lupid"` for all v1 entries; forward-compat
   * for the (b) DB-backed marketplace catalog in v1.5+.
   */
  vendor: string
  /**
   * List of project kinds this add-on is compatible with. When omitted or
   * empty, the add-on is mode-agnostic and renders for every kind. The
   * backend `?kind=` filter already narrows the catalog server-side; this
   * field is a defensive client-side guard so a stale cached entry from the
   * bare key (no `kind`) never surfaces an illegal toggle.
   */
  allowed_kinds?: ProjectKind[]
  /**
   * INTEG-C1: honest enforcement posture for this add-on. Mirrors the Rust
   * `EnforcementStatus` enum (serialized snake_case) on the catalog
   * response. The marketplace card renders its enforcement badge from this
   * value — it is the single source of truth that replaced the old
   * hardcoded "Preview" allowlist in `addon-plane-meta.ts`.
   *
   *   - `"enforced"`    — toggling the per-project flag changes runtime
   *     behavior (policy/sink/audit/detection/identity add-ons).
   *   - `"plane_level"` — built infrastructure configured at the
   *     deployment/tenant plane; the per-project flag does NOT flip the
   *     plane (forward-proxy, mcp-gateway, endpoint-*, byok, …). The toggle
   *     is read-only/explained, not a fake on/off.
   *   - `"planned"`     — honestly not yet wired (framework-hooks,
   *     provider-webhooks, behavioral observability).
   *
   * `undefined` for legacy / pre-INTEG-C1 catalog payloads — the card falls
   * back to rendering no enforcement badge.
   */
  enforcement_status?: "enforced" | "plane_level" | "planned"
}

export interface AddonCatalogResponse {
  addons: AddonCatalogEntry[]
}

/**
 * Per the `POST /workspaces/{ws}/projects/{p}/onboard-agent` contract,
 * the response is the existing `RegisterAgentResponse` shape (same as
 * `POST /sdk/register`), with the project's `agent_id` set as a side
 * effect on the project row.
 */
/**
 * Wire shape for `POST /api/v1/workspaces/<ws>/projects/<p>/onboard-agent`.
 *
 * Mirrors the 6 REQUIRED fields of the backend's `RegisterAgentRequest`
 * at `crates/agentum-core/src/models/agent.rs`. All six are
 * `String` / `Vec<String>` with no `#[serde(default)]` — sending fewer
 * fields results in serde "missing field" 422 errors.
 *
 * Field defaults the wizard supplies transparently:
 *   - owner_email   ← session.user.email (the operator onboarding)
 *   - declared_tools ← [] (configurable post-create via policies UI)
 *   - data_classes   ← [] (configurable via PII pipeline)
 */
export interface OnboardAgentRequest {
  name: string
  owner_email: string
  purpose: string
  framework: string
  declared_tools: string[]
  data_classes: string[]
}

/**
 * Effective add-on state for a project, with provenance per add-on.
 * `source` indicates the layer that won the lookup:
 *   - `project`  — project-scoped override
 *   - `workspace`— inherited from the parent workspace
 *   - `tenant`   — inherited from the tenant default
 *   - `catalog`  — global default from the add-on catalog
 *
 * Mirrors `GET /api/v1/addons/effective/{project_id}` exactly. Do NOT
 * collapse to a `string[]` of enabled add-on ids — the catalog UI consumes
 * the full `enabled | source | config` triple per add-on.
 */
export interface EffectiveAddonsResponse {
  /**
   * These scope-ID fields are OPTIONAL because the same response envelope
   * is used by workspace-scope (`GET /workspaces/{ws}/addons`) and
   * tenant-scope (`GET /tenant/addons`) endpoints, which do not carry a
   * `project_id`. Hooks only read `data?.addons`, so making the scope IDs
   * optional is backward-compatible with the project-scope consumer.
   */
  project_id?: string
  workspace_id?: string
  tenant_id?: string
  addons: Record<
    string,
    {
      enabled: boolean
      source: "project" | "workspace" | "tenant" | "catalog"
      config: Record<string, unknown>
      /**
       * The "Override at project" UX needs both the merged inherited config
       * (sans project layer) and the project-scope override delta
       * separately. Backend `EffectiveAddOnStateBody` (`routes/addons.rs`)
       * serializes these with `#[serde(skip_serializing_if = "Option::is_none")]`,
       * so `null` and `undefined` are both possible at the wire — model
       * as `?: ... | null` to handle both.
       */
      inherited_config?: Record<string, unknown> | null
      override_config?: Record<string, unknown> | null
      /**
       * Recommendation dismissals. Backend always emits this for
       * project-scope responses; for workspace/tenant-effective endpoints
       * it's `false`.
       */
      dismissed_recommendation?: boolean
      /**
       * INTEG-A1/A2: shape-driven applicability for this `(addon, project)`.
       * Computed centrally from the project's `AgentShape`. Mirrors the Rust
       * `EffectiveAddOnStateBody` wire (`routes/addons.rs`), which serializes
       * `ApplicabilityState` as snake_case and skips both fields when `None`.
       *
       *   - `"applicable"`     — the feature applies to this agent's shape.
       *   - `"not_applicable"` — declared-absent / wrong plane; non-toggleable.
       *   - `"unknown"`        — not yet observed (manifest-less / proxy-only
       *     agent). Declared intent still counts, so the toggle stays
       *     available; the card signals the feature is dormant until the
       *     shape materializes. NOT a "fix your manifest" CTA.
       *
       * `undefined` means applicability was not computed (e.g. legacy /
       * pre-INTEG-A1 central, or workspace/tenant-scope reads) — callers fall
       * back to the existing enabled/source/config state machine.
       */
      applicability?: "applicable" | "not_applicable" | "unknown"
      /** Human-readable reason for the applicability state (INTEG-A1). */
      applicability_reason?: string
      /**
       * INTEG-C1: honest enforcement posture, mirrored onto the
       * `EffectiveAddOnStateBody` wire (`routes/addons.rs`) so per-scope
       * effective reads carry the same posture as the catalog. Serialized
       * snake_case; `undefined` when not computed. See `AddonCatalogEntry.
       * enforcement_status` for the value semantics.
       */
      enforcement_status?: "enforced" | "plane_level" | "planned"
    }
  >
}

/**
 * Cross-scope addon-enablement rollup returned by
 * `GET /api/v1/tenant/addon-rollup`. Powers the Marketplace card's
 * "Enabled in N projects / M workspaces" badge when the user views a
 * tenant- or workspace-scoped marketplace.
 *
 * Backend defn in `crates/agentum-api/src/routes/tenant_usage.rs::AddonRollupResponse`.
 *
 * `workspaces_with_enable` is capped at 10 workspace IDs (oldest-first by
 * `updated_at`) — powers the popover preview ("Used by A, B, and 5 others").
 */
export interface AddonRollupEntry {
  addon_id: string
  enabled_at_tenant: boolean
  enabled_workspace_count: number
  enabled_project_count: number
  workspaces_with_enable: string[]
}

export interface AddonRollupResponse {
  rollup: AddonRollupEntry[]
}

/**
 * Wire shape returned by the addon PATCH routes (project / workspace /
 * tenant). Since R38 these route through the Revisions orchestrator, so
 * the body is the `ProposalOutcome` envelope (`{ outcome, revision_id }`,
 * see `outcome_response` in `routes/addons.rs`) MERGED with the addon
 * detail (`addon_id`, `enabled`, `config`, `source`, `previous_state`).
 *
 * The previous `{ ok: true }` provisional type was a lie — the response
 * never had an `ok` field. Callers pass the raw value to
 * `handleProposalOutcome`, which discriminates on `outcome`/`revision_id`;
 * everything else is optional detail surfaced after the change applies.
 */
export interface AddonPatchResponse {
  /** Present on the Revisions path; absent on the rare legacy fast path. */
  outcome?: "applied_live" | "queued_awaiting_approval"
  revision_id?: string
  addon_id?: string
  scope?: string
  /** Effective enabled state after the write (when applied live). */
  enabled?: boolean
  config?: Record<string, unknown>
  source?: "project" | "workspace" | "tenant" | "catalog"
  previous_state?: {
    enabled?: boolean | null
    config?: Record<string, unknown> | null
  }
}

// ─── Global search (cross-workspace command palette) ──────────────────────
// Mirrors the `GET /api/v1/search` response shape verbatim. Five result
// kinds; each row carries enough context to deep-link from the palette.
// `agent_users` and `audit_ids` rows may not carry `workspace_id`; the
// palette disables click for rows missing it.
export interface SearchResultWorkspace {
  workspace_id: string
  name: string
  slug: string
  tenant_id: string
  my_role?: string
}

export interface SearchResultProject {
  project_id: string
  name: string
  workspace_id: string
  archetype: Archetype
  agent_id: string | null
  my_role?: string
}

export interface SearchResultAgent {
  agent_id: string
  name: string
  project_id: string
  workspace_id: string
}

export interface SearchResultAgentUser {
  agent_user_id: string
  canonical_user_id: string
  agent_id: string
  project_id: string
  /** Optional — contract gap. Without it, the palette cannot deep-link to
   *  the user-detail route and degrades to a disabled row. Re-enable once
   *  the contract exposes it. */
  workspace_id?: string
}

export interface SearchResultAuditId {
  event_id: string
  ts: string
  agent_id: string
  project_id: string
  /** Optional — contract gap; see SearchResultAgentUser. */
  workspace_id?: string
}

/**
 * D4 — `device` search slice. Devices have no direct workspace_id column;
 * the backend derives `workspace_id` + `project_id` by joining
 * `agents.device_id → projects` and picking the MIN-by-uuid-text project
 * the device hosts. Both fields are nullable when a device exists with
 * no `agents` rows (pre-enrol / post-cleanup) — the row still surfaces
 * but the palette disables click. `machine_hostname` may be empty in
 * the same edge case; the palette falls back to the device_id then.
 */
export interface SearchResultDevice {
  device_id: string
  machine_hostname: string
  workspace_id: string | null
  project_id: string | null
}

/**
 * D4 — `alert_rule` search slice. `rule_id` is TEXT (per migration
 * `120_alert_rules.sql`), not UUID. `workspace_id` and `project_id` are
 * nullable because tenant-wide rules carry NULL per migration
 * `133_alerts_workspace_project.sql`. Rows missing scope IDs render as
 * disabled (no deep-link target).
 */
export interface SearchResultAlertRule {
  rule_id: string
  name: string
  workspace_id: string | null
  project_id: string | null
}

export interface SearchResponse {
  query: string
  results: {
    workspaces?: SearchResultWorkspace[]
    projects?: SearchResultProject[]
    agents?: SearchResultAgent[]
    agent_users?: SearchResultAgentUser[]
    audit_ids?: SearchResultAuditId[]
    /** D4 — pg_trgm device-search slice. */
    devices?: SearchResultDevice[]
    /** D4 — pg_trgm alert-rule-search slice. */
    alert_rules?: SearchResultAlertRule[]
  }
  total: number
}

// ─── Tenant section (forward-compat) ──────────────────────────────────────────
// Backend endpoints are not yet shipped; the methods on `api.tenant.operators.me()`
// and `api.tenant.usage()` will 404 until they land. The shapes below are
// declared so the wire response can be consumed without a follow-up types
// commit once the backend ships them.

export interface OperatorSelfResponse {
  email: string
  /** Legacy single-role string; same value semantics as `DashboardRole`. */
  role: string
  tenant_id: string
  /**
   * Optional — backend coordination pending. When present, the tenant
   * sidebar can swap from role-based gating to a fine-grained action-based
   * gate.
   */
  effective_actions?: string[]
}

/**
 * `GET /api/v1/me/effective-actions?scope_kind=&scope_id=` — unified-ACL
 * endpoint. `actions` is the full PascalCase action set resolved through
 * the Cedar grant ladder (direct + group + cascade + break-glass +
 * tenant-wildcard). `role` is the highest-precedence role serialized via
 * Rust's `format!("{role:?}")` (same PascalCase convention as actions; may
 * be null when the resolver finds no role at the scope). `expires_at` is
 * the earliest active-grant expiry (MIN), null when no grant expires.
 * Backend cache TTL: 30s (matches FE TanStack Query `staleTime`); a
 * `Cache-Control: private, max-age=30` response header is set server-side.
 * On unknown/foreign scope the backend returns an empty `actions` array
 * (NOT 404/403 — no resource-existence leak).
 */
export interface MeEffectiveActionsResponse {
  tenant_id: string
  actions: Action[]
  role: string | null
  expires_at: string | null
  computed_at: string
}

/**
 * `GET /api/v1/tenant/usage?from&to&group_by` — time-series rollup over
 * `usage_events`. Mirrors the Rust `UsageResponse`
 * (`crates/agentum-api/src/routes/tenant_usage.rs:58-64`), which is
 * `{ from, to, group_by, rollup[] }` — NOT a flat count summary. The earlier
 * `{ workspace_count, project_count, agent_count }` shape was type drift
 * (PASS2-FE-02 Item 3); those fields never existed on the wire.
 */
export interface TenantUsageRollupEntry {
  key: string
  events: number
  first_seen: string | null
  last_seen: string | null
}

export interface TenantUsageResponse {
  from: string
  to: string
  group_by: string
  rollup: TenantUsageRollupEntry[]
}

/**
 * `GET /api/v1/tenants/:id` response. Matches the backend JSON in
 * `crates/agentum-api/src/routes/tenants.rs`. `tier` is one of the
 * `tenants.tier` vocabulary ("free" | "starter" | "pro" | "enterprise")
 * but typed as `string` — the integration-card's `tierAtLeast()`
 * fail-opens on any value outside that set (advisory UI), so we don't
 * constrain it to a union and risk a wire/UI drift lock-out.
 */
export interface TenantDetail {
  tenant_id: string
  name: string
  tier: string
  created_at: string
  updated_at: string
}

// ─── Stateful landing ─────────────────────────────────────────────────────────
// Backend route at `crates/agentum-api/src/routes/meta.rs::me_home`.

/**
 * `GET /api/v1/me/home` — role-aware landing scope, used on first login
 * before the `lupid_last_path` cookie has been set.
 *
 * Resolution table (backend, meta.rs):
 *   - superadmin / owner               → `{ kind: "tenant", path: "/" }`
 *   - workspace-plane role on 1 ws      → that workspace
 *   - workspace-plane role on N ws      → `/workspaces` selector
 *   - project-plane role only           → first accessible project
 *   - tenant_auditor                    → `/tenant/audit`
 *   - fallback                          → `/workspaces`
 */
export interface MeHomeResponse {
  landing: {
    kind: "tenant" | "workspace" | "project"
    id: string
    path: string
    /** Present when `kind === "project"` — convenience for breadcrumb URLs. */
    workspace_id?: string
  }
  fallback_path: string
}

// ─── Revision push principals ──────────────────────────────────────────────
/**
 * One row in `agent_revisions_push_principals`. Identifies an OIDC
 * subject (issuer + sub pattern) authorised to push manifest revisions
 * for `agent_id`. Composite key = (tenant_id, agent_id, oidc_iss,
 * oidc_sub_pattern). `revoked_at` is null while the row is active; the
 * backend never hard-deletes — `revoke_handler` sets
 * `revoked_at = now()` and the row stays for audit.
 *
 * Mirrors `PushPrincipalView` at
 * `crates/agentum-api/src/routes/push_principals.rs`.
 */
export interface PushPrincipal {
  tenant_id: string
  agent_id: string
  oidc_iss: string
  oidc_sub_pattern: string
  description: string | null
  created_by: string
  created_at: string
  revoked_at: string | null
}

/** GET /api/v1/agents/:agent_id/push-principals */
export interface PushPrincipalsListResponse {
  principals: PushPrincipal[]
}

// ─── Revision wire shapes ───────────────────────────────────────────────────
//
// Mirrors `crates/agentum-api/src/routes/revisions.rs`:
//   - `RevisionWire`             (single revision read)
//   - `QuorumWire`
//   - `ChangesSummary`
//   - `DiffResponse`             (revision-level only today)
//   - `CanonicalBytesResponse`
//   - `ApproveRevisionBody`
//   - `ApprovalDecisionWire`
// And `crates/agentum-revisions/src/approval.rs` for `AttestationClass`.

/**
 * Revision lifecycle state — exhaustive enumeration mirroring
 * `agentum_revisions::RevisionState::as_db_str()`. The approval page only
 * needs to gate the `Sign & approve` CTA on `awaiting_approval`, but
 * the union is kept exhaustive so a stale row doesn't widen to `string`.
 */
export type RevisionStateWire =
  | "draft"
  | "validating"
  | "simulating"
  | "awaiting_approval"
  | "approved"
  | "applied"
  | "live"
  | "superseded"
  | "rejected"
  | "rolled_back"
  | "expired"
  | "cancelled"
  | "rolling_out"
  | "invalid"
  | "emergency_rolled_back"

/**
 * U3 (R-1) — the approval flow that actually governs a revision
 * (`ApprovalPath` in `routes/revisions.rs`).
 */
export type RevisionApprovalPath =
  | "pending"
  | "rejected"
  | "not_applied"
  | "two_person"
  | "self_approved"
  | "fast_path"
  | "rollback"
  | "no_approval_required"
  | "approval_rules"
  | "unrecorded"

/** Approval-quorum snapshot (`QuorumWire`). */
export interface RevisionQuorum {
  have: number
  need: number
  met: boolean
  /** U3 (R-1): which approval flow ran. Absent on older wires. */
  approval_path?: RevisionApprovalPath
}

/**
 * One distinct, SOD-valid approver recorded against a revision
 * (`ApproverWire`, `crates/agentum-api/src/routes/revisions.rs`).
 *
 * Each row is a distinct `approver_pseudonym_id` (the submitter and
 * self-approvals are excluded server-side), so rendering this list shows
 * *who* signed off on a two-person change. `attestation_class` is the
 * `&'static str` discriminant (`server_attested` / `client_attested` /
 * `break_glass`); typed as `string` for forward-compat. `signed_at` is an
 * ISO-8601 timestamp.
 */
export interface RevisionApprover {
  approver_pseudonym_id: string
  attestation_class: string
  signed_at: string
  /**
   * Task D — `true` when this is the SUBMITTER's own decision recorded through
   * the gated low-risk shell self-approval (single-operator mode). Absent on
   * older wires.
   */
  self_approved?: boolean
  /** U3 (R-6): approver's email (same-tenant resolution); absent → pseudonym. */
  approver_display?: string
}

/** Per-revision diff bucket counts (`ChangesSummary`). */
export interface RevisionChangesSummary {
  widened: number
  narrowed: number
  neutral: number
}

/** Single revision row from `GET /api/v1/revisions/:id`. */
export interface Revision {
  revision_id: string
  parent_revision_id: string | null
  tenant_id: string
  agent_id: string
  /** GOV-1: workspace/project the revision's agent belongs to (populated by the
   *  list endpoint via agent→project→workspace). Absent on legacy/back-compat. */
  workspace_id?: string | null
  project_id?: string | null
  state: RevisionStateWire
  manifest_hash_hex: string
  printer_version: number
  binding_mode: string
  submitted_by: string
  /** U3 (R-6): submitter's email (same-tenant resolution); absent → pseudonym. */
  submitted_by_display?: string
  submitted_at: string
  state_changed_at: string
  is_live: boolean
  governing_revision_id: string | null
  source_system: string | null
  source_commit_sha: string | null
  proposed_via: string
  seq: number
  title: string
  quorum: RevisionQuorum
  /**
   * Distinct, SOD-valid approvers who signed this revision (excludes the
   * submitter + self-approvals). Optional for forward/back compat with
   * wires that predate REVISIONS-QUORUM-TRUTH fix 2.
   */
  approvers?: RevisionApprover[]
  changes: RevisionChangesSummary
  /**
   * Task I — semantic access direction of a CedarPolicy revision
   * (`widens` / `narrows` / `mixed` / `no_effect` / `unknown`); `null` for
   * other revision kinds. Absent on older wires.
   */
  access_change?: RevisionAccessChange | null
  /**
   * U3 (R-5) — server-computed semantic diff of a CedarPolicy revision (also
   * on the list), so rows can say what the change does. Absent otherwise.
   */
  semantic?: CedarSemanticDiff | null
  /**
   * Task J (J-3) — set when the revision switches the agent's governance
   * posture (Observe / Enforce / cleared override). Absent otherwise.
   */
  posture_change?: RevisionPostureChange | null
  /** Task I (detail only) — can the caller approve & apply in one step? */
  approve_and_apply?: ApproveAndApplyHint
  /** Task I (detail only, applied CedarPolicy revisions). */
  live_on_devices?: DeviceLive[]
  /** Task I — what `live_on_devices[].fetched` means (served, not an apply ack). */
  live_on_devices_note?: string
  /** Task I — SHA-256 of the policy text this revision installs. */
  expected_policy_hash?: string
}

/** Task I — semantic access direction of a Cedar change. */
export type RevisionAccessChange =
  | "widens"
  | "narrows"
  | "mixed"
  | "no_effect"
  | "unknown"

/** Task J (J-3) — mirror of `PostureChangeWire` (`revisions.rs`). */
export interface RevisionPostureChange {
  /** Target posture; `inherit` = the override is cleared. */
  to: "observe" | "enforce" | "inherit"
  classification: "widens" | "narrows" | "no_effect"
  /** One plain sentence for the reviewer. */
  summary: string
}

/** Task I — `ApproveAndApplyHint`. */
export interface ApproveAndApplyHint {
  available: boolean
  reason: string | null
}

/** Task I — `DeviceLiveWire`: one endpoint device bound to the agent. */
export interface DeviceLive {
  device_id: string
  hostname: string | null
  agent_id: string
  /**
   * The last bundle central served for this agent carried exactly this
   * revision's policy — the device FETCHED it (not an apply acknowledgement;
   * a policy-decision sidecar pulling the same agent's bundle also counts).
   */
  fetched: boolean
  last_seen: string | null
  bundle_fetched_at: string | null
  reported_bundle_hash: string | null
  signal: string
}

/** Task I — one action of a permit/forbid entry (`ActionSummary`). */
export interface CedarActionSummary {
  /** `tool:bash:journalctl`; `"*"` = any action. */
  action: string
  tier: "low" | "medium" | "high" | "unknown" | null
  tier_source: "catalog" | "override" | "umbrella" | null
  hard_floor: boolean
  /** Umbrella / wildcard grant (`tool:bash`, `tool:bash:*`, any action) — always High. */
  all_commands: boolean
}

/** Task I — one added/removed permit or forbid (`PolicyChange`). */
export interface CedarPolicyChange {
  principal: string
  principal_agent_id: string | null
  actions: CedarActionSummary[]
  conditional: boolean
  resource_constrained: boolean
  modifies_existing: boolean
}

/** Task I — `CedarSemanticDiff`. */
export interface CedarSemanticDiff {
  added_permits: CedarPolicyChange[]
  removed_permits: CedarPolicyChange[]
  added_forbids: CedarPolicyChange[]
  removed_forbids: CedarPolicyChange[]
  changed_other: number
  widens: boolean
  narrows: boolean
  classification: RevisionAccessChange
  label: string
  parse_error: string | null
}

/** Task I — `POST /revisions/:id/approve-and-apply` 200 body. */
export interface ApproveAndApplyResponse {
  revision_id: string
  state: string
  self_approved: boolean
  approval: ApprovalDecisionResponse
  /** Absent on the 202 `quorum_not_met_after_approval` response. */
  applied?: AppliedRevisionResponse
  /** `quorum_not_met_after_approval` on the 202 response. */
  error?: string
}

/**
 * POLR-1 — response shape for the revert-as-forward rollback endpoints
 * (`POST /api/v1/revisions/:id/rollback` and
 * `POST /api/v1/revisions/emergency-rollback`). Both handlers run the same
 * `perform_rollback` pipeline (`crates/agentum-api/src/routes/revisions.rs`):
 * history is never mutated; a NEW revert-revision is created and goes live.
 *
 * `new_revision_id` is the freshly-created revert row the UI navigates to.
 * `rolled_back_from_revision_id` is the revision being reverted; it is
 * demoted (e.g. `superseded`). `reverted_to_revision_id` is the parent the
 * manifest content was reverted to. `status` is the new revert revision's
 * state (always `live` on success).
 */
export interface RollbackResponse {
  new_revision_id: string
  status: string
  rolled_back_from_revision_id: string
  reverted_to_revision_id: string
}

/**
 * Approval attestation class. Wire vocabulary pinned by migration
 * `migrations/141_revision_approval_decisions.sql` CHECK constraint
 * and by `AttestationClass::as_db_str()`.
 */
export type AttestationClass =
  | "server_attested"
  | "client_attested"
  | "break_glass"

/**
 * `GET /api/v1/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes`
 * response (`CanonicalBytesResponse`). The page displays
 * `canonical_bytes_sha256_hex`; the approve mutation echoes
 * `canonical_bytes_hex` verbatim so the server can re-validate byte
 * equality (422 on mismatch).
 */
export interface RevisionCanonicalBytes {
  revision_id: string
  canonical_bytes_hex: string
  canonical_bytes_sha256_hex: string
}

/**
 * Body for `POST /api/v1/revisions/:id/approve` (`ApproveRevisionBody`).
 * `claimed_roles` is intentionally omitted from the request the FE
 * sends — the backend defaults to the operator's session-derived role
 * (`revisions.rs`).
 *
 * CAPSTONE-WEBAUTHN: when `attestation_class === "client_attested"` the FE
 * runs the assertion ceremony and attaches the serialized
 * `navigator.credentials.get()` result + the ceremony handle.
 *
 * The assertion field name is centralized in `lib/api.ts`
 * (`WEBAUTHN_ASSERTION_FIELD`) so a backend rename is a one-line change; the
 * shape is left as `unknown` here (the backend deserialize is the source of
 * truth) and serialized via the `lib/webauthn.ts` helpers.
 */
export interface ApproveRevisionRequest {
  attestation_class: AttestationClass
  canonical_bytes_hex: string
  claimed_roles?: string[]
  /** Serialized assertion — present only for `client_attested`. */
  webauthn_assertion?: unknown
  /** Ceremony handle returned by `/approve/webauthn/begin`. */
  webauthn_ceremony_id?: string
}

/**
 * CAPSTONE-WEBAUTHN — response of the assertion-begin endpoint
 * (`POST /api/v1/revisions/:id/approve/webauthn/begin`). The server mints the
 * challenge as `SHA-256(canonical_bytes)` so the authenticator signature
 * attests *this exact* revision. `publicKey` is the base64url-encoded
 * `PublicKeyCredentialRequestOptionsJSON` (rehydrated by `lib/webauthn.ts`).
 */
export interface WebauthnAssertBeginResponse {
  ceremony_id: string
  // Untyped at the type layer; `lib/webauthn.ts` owns the concrete JSON shape.
  publicKey: unknown
}

/**
 * CAPSTONE-WEBAUTHN — response of the registration-begin endpoint
 * (`POST /api/v1/webauthn/credentials/register/begin`). `publicKey` is the
 * base64url-encoded `PublicKeyCredentialCreationOptionsJSON`.
 */
export interface WebauthnRegisterBeginResponse {
  ceremony_id: string
  publicKey: unknown
}

/**
 * CAPSTONE-WEBAUTHN — one enrolled authenticator row from
 * `GET /api/v1/webauthn/credentials`. Field names mirror the
 * `webauthn_credentials` table; `last_used_at`/`label` may be null.
 */
export interface WebauthnCredential {
  credential_pk: string
  label: string | null
  aaguid: string | null
  transports: string[] | null
  sign_count: number
  created_at: string
  last_used_at: string | null
}

/** Envelope for the credential list endpoint. */
export interface WebauthnCredentialsResponse {
  credentials: WebauthnCredential[]
}

/**
 * Mirror of `ApprovalDecisionWire`. `state_advance_warning` is reserved
 * for a forward-compatible extension (the handler today returns the
 * five canonical fields; a future revision may surface a warning when
 * the decision row was recorded but quorum re-evaluation failed —
 * `revisions.rs`).
 */
export interface ApprovalDecisionResponse {
  decision_id: string
  revision_id: string
  attestation_class: AttestationClass
  key_id: string
  signed_at: string
  state_advance_warning?: string
}

/**
 * Mirror of `AppliedRevisionWire` (`revisions.rs`). Returned by
 * `POST /api/v1/revisions/:id/apply` — the page treats success as
 * authoritative and re-fetches the detail row via `invalidateQueries`.
 */
export interface AppliedRevisionResponse {
  revision_id: string
  /** Hex-encoded SHA-256 of the compiled Cedar text. */
  cedar_hash: string
  applied_at: string
  /** One of `"acked_within_timeout"` / `"timeout_partial"`. */
  quorum_status: "acked_within_timeout" | "timeout_partial"
  /**
   * Distinct, SOD-valid approvers who signed this revision (excludes the
   * submitter + self-approvals). Optional for forward/back compat with
   * wires that predate REVISIONS-QUORUM-TRUTH fix 2.
   */
  approvers?: RevisionApprover[]
}

/**
 * Tenant's active approval-signing key. Until the read endpoint ships
 * the FE call resolves to a 404 and the page renders "—" in the
 * fingerprint slot — the backend still resolves the active key
 * server-side inside `record_approval_decision`.
 */
export interface RevisionSigningKey {
  key_id: string
  fingerprint_hex: string
  algorithm: "Ed25519"
}

// ─── Diff page types (per-block extension) ──────────────────────────────────
//
// `GET /api/v1/revisions/:id/diff` returns the revision-level
// `diff_class` plus a flattened per-surface `blocks[]` and a three-way
// `summary` tally. Backend handler at `crates/agentum-api/src/routes/revisions.rs`
// `build_diff_response`.

/**
 * Per-block classification badge.
 *
 * Narrowed to three legible classes — the backend's revision-level
 * `inconclusive` is promoted to `widened` by the pessimistic-treatment
 * rule in `.claude/rules/manifest.md`, so the FE never receives
 * `"inconclusive"` in a block-level field. Mirrors the
 * `DiffBlock.classification` Rust field.
 */
export type RevisionDiffClass = "widened" | "narrowed" | "neutral"

/**
 * One block in a revision diff. Mirrors the Rust `DiffBlock` at
 * `crates/agentum-api/src/routes/revisions.rs`.
 */
export interface RevisionDiffBlock {
  /** Stable server-assigned id (`surface:action[:name]`); the React key. */
  id: string
  /** Logical surface name: `capabilities` / `tools` / `dimensions` / `manifest`. */
  file: string
  /** Column-header label. `"YAML"` at MVP; `"CEDAR"` reserved for v1.5. */
  kind: string
  /** Human-readable block title, e.g. `"capabilities/web_search"`. */
  title: string
  /**
   * Optional JSON Pointer into the manifest. `None` for collapsed
   * "changed" blocks and the no-op fallback (MVP limitation).
   */
  path?: string | null
  /** Canonical YAML stanza on the `from` side. Absent for adds. */
  before?: string | null
  /** Canonical YAML stanza on the `to` side. Absent for removes. */
  after?: string | null
  /** Per-block classification badge — one of `widened` / `narrowed` / `neutral`. */
  classification: RevisionDiffClass | string
  /** Task I — unified Cedar text diff (`CEDAR` blocks only). */
  unified?: string | null
}

export interface RevisionDiffSummary {
  widened: number
  narrowed: number
  neutral: number
}

/**
 * `GET /api/v1/revisions/:id/diff` response. The backend guarantees a
 * non-empty `blocks[]` (the no-op short-circuit emits a single
 * `"manifest:noop"` neutral block) plus a matching `summary` tally.
 */
export interface RevisionDiffResponse {
  from_revision_id: string
  to_revision_id: string
  /** Overall classification — always present. */
  diff_class: "widened" | "narrowed" | "inconclusive" | "noop"
  blocks: RevisionDiffBlock[]
  summary: RevisionDiffSummary
  /** Task I — CedarPolicy revisions only. */
  semantic?: CedarSemanticDiff
  /** Task I — `live_policy` | `previous_revision` | `empty` | `unavailable`. */
  baseline?: string
  /** Task I — pending revision whose live policy changed since submit. */
  live_changed_since_submit?: boolean
  /** Task I — the agent whose Cedar row the revision writes. */
  target_agent_id?: string
}

// ─── Revisions list + push-token wire shapes ────────────────────────────────
//
// `GET /api/v1/revisions?agent_id=...&state=...` returns a bare
// `Vec<RevisionWire>` (`revisions.rs`). No envelope; the pagination clamp
// lives server-side at limit ≤ 200.
//
// `POST /api/v1/auth/revision-push-token` returns `PushTokenResponse`
// (`push_token.rs`). The token is shown once on screen.

/**
 * Lifecycle state of a revision row. Same 12-state vocabulary the list
 * page legend renders. Distinct from `RevisionStateWire` (above) which
 * uses `draft` for the very first row; the list treats `draft` as
 * `proposed` for display purposes, so this alias keeps the FE union
 * aligned with the state legend.
 */
export type RevisionListState =
  | "proposed"
  | "validating"
  | "simulating"
  | "awaiting_approval"
  | "approved"
  | "applied"
  | "live"
  | "superseded"
  | "rejected"
  | "rolled_back"
  | "expired"
  | "cancelled"

/**
 * Response body for
 * `POST /api/v1/auth/revision-push-token`. Mirrors `PushTokenResponse`
 * at `crates/agentum-api/src/routes/push_token.rs`.
 */
export interface PushTokenResponse {
  token: string
  expires_at: string
  agent_id: string
  jti: string
}

// ─── Manifest read + revision-push wire shapes (R41) ────────────────────────
//
// Mirror the Rust DTOs used by the console capability-definition editor:
//   - `ProjectManifestResponse` (`crates/agentum-api/src/routes/revisions.rs`
//     `get_project_manifest`) — the live (or newest) manifest as YAML + JSON
//     plus the `revision_id` to forward as `parent_revision_id` for the
//     mid-air-collision guard.
//   - `CreateRevisionBody` / `CreateRevisionResponse` (`revisions.rs:170` /
//     `:204`) — the push contract. The push route is mounted OUTSIDE the
//     operator-API-key middleware and only accepts the short-lived push JWT
//     as a `Authorization: Bearer` header.

/** `manifest_json` shape — the serialized `agentum_manifest::AgentManifest`. */
export interface ManifestCapabilityDecl {
  /** Capability id, e.g. `web_search` (lowercase snake; `^[a-z][a-z0-9_]*$`). */
  id: string
  /** Optional parent capability id (hierarchy edge). */
  parent_id?: string | null
  /** Other capability ids this one depends on. */
  requires?: string[]
  /** Tool names this capability implements. */
  tools?: string[]
  /** Whether the capability requires HITL approval. */
  require_hitl?: boolean
  /** Whether the same tool name may appear under multiple capabilities. */
  shared?: boolean
  /** Whether the capability is exposed via the customer-facing toggle UI. */
  customer_visible?: boolean
  /** Human-readable label (REQUIRED by rule 30 when `customer_visible`). */
  display?: string | null
  /** Manifest-required: default-enabled for un-toggled scopes. */
  default_enabled: boolean
  /** Manifest-required: risk classification (3 values, NOT critical). */
  risk: ManifestRisk
  /** Optional human-readable blurb. */
  description?: string | null
  /** Optional safety flag — disabling can't be undone in-flight. */
  irreversible_when_disabled?: boolean
  /** Optional UI ordering hint (default 0). */
  display_order?: number
}

/** `risk IN ('low','medium','high')` — the manifest enum + SQL CHECK. */
export type ManifestRisk = "low" | "medium" | "high"

/**
 * The serialized `AgentManifest`. Only the fields the editor reads/merges
 * are typed; the rest are preserved verbatim via the index signature so a
 * round-trip never drops manifest data it doesn't understand.
 */
export interface ManifestJson {
  apiVersion: string
  kind: string
  metadata: {
    name: string
    agent_id?: string | null
    tenant_id?: string | null
    labels?: Record<string, string>
    [k: string]: unknown
  }
  spec: {
    runtime: {
      /** REQUIRED on the envelope — must survive the merge. */
      binding_mode: string
      [k: string]: unknown
    }
    capabilities?: ManifestCapabilityDecl[]
    [k: string]: unknown
  }
  [k: string]: unknown
}

/** Response of `GET /workspaces/:ws/projects/:p/manifest` (R43). */
export interface ProjectManifestResponse {
  manifest_yaml: string
  manifest_json: ManifestJson
  /** Forwarded as `parent_revision_id` on the next push. */
  revision_id: string
  /** State of the seed revision (`live`, `applied`, `awaiting_approval`, …). */
  revision_status: string
}

/** Body for `POST /api/v1/revisions` (push-token-authed). */
export interface CreateRevisionBody {
  manifest_yaml: string
  parent_revision_id?: string | null
  source_system?: string
  source_commit_sha?: string
  /** `"console"` for the dashboard wizard. */
  proposed_via?: string
}

/** Response of `POST /api/v1/revisions`. */
export interface CreateRevisionResponse {
  revision_id: string
  state: string
  manifest_hash_hex: string
  validation_issues: ManifestValidationIssue[]
}

/**
 * Response of `POST /api/v1/revisions/:id/simulate` — mirror of
 * `SimulationReportWire` (`crates/agentum-api/src/routes/revisions.rs:810`).
 * The simulate step advances a `validating` revision to `awaiting_approval`
 * server-side when validation passes (F-21).
 */
export interface RevisionSimulationReport {
  revision_id: string
  validation_issues: RevisionValidationIssue[]
  diff_class: string
  cedar_bytes_len: number
  manifest_hash_hex: string
}

/** Wire mirror of `ValidationIssueWire` (`revisions.rs:224`). */
export interface RevisionValidationIssue {
  code: string
  severity: string
  message: string
  path: string
}

/** Wire mirror of `agentum_manifest::ValidationIssue`. */
export interface ManifestValidationIssue {
  rule?: string | number
  severity?: string
  message: string
  path?: string | null
  [k: string]: unknown
}

// ─── Identity schema viewer ─────────────────────────────────────────────────
//
// Mirrors `crates/agentum-identity-schema/src/schema.rs` + `source.rs`. Field
// names match Rust serde derives byte-for-byte. Discriminated union on
// `SchemaSource.kind` matches `#[serde(tag = "kind", rename_all = "snake_case")]`.

export type SchemaPiiMode = "none" | "hash" | "tokenize" | "drop"
export type SchemaWhenMissing = "reject" | "null" | "default"
export type SchemaFailureMode = "fail_open" | "fail_closed"
export type SchemaCedarType = "String" | "Long" | "Boolean"

/** Tagged union — see `agentum-identity-schema/src/source.rs`. */
export type SchemaSource =
  | { kind: "request_header"; header: string; when_missing: SchemaWhenMissing }
  | { kind: "context";        path: string }
  | { kind: "derived";        template: string; enum_values?: string[] }
  | { kind: "enrichment";     enrichment_ref: string }

export interface SchemaCedarBinding {
  attribute: string
  cedar_type: SchemaCedarType
  enum_values?: string[]
}

export interface SchemaClickhouseHint {
  column: string
  codec: string
  materialized: boolean
}

export interface SchemaDimension {
  name: string
  source: SchemaSource
  scoping?: boolean
  required?: boolean
  cedar?: SchemaCedarBinding
  clickhouse?: SchemaClickhouseHint
  pii: SchemaPiiMode
  when_missing: SchemaWhenMissing
}

export interface SchemaEnrichmentDef {
  kind: string
  url: string
  timeout_ms: number
  on_failure: SchemaFailureMode
  include_dimensions?: string[]
}

export interface AgentSchemaDefinition {
  version: number
  scoping_dimension?: string | null
  dimensions: SchemaDimension[]
  enrichments: Record<string, SchemaEnrichmentDef>
  // Round-trip preservation (opaque on the FE).
  entity_types?: unknown[]
  acl_sources?: unknown[]
}

/** `GET /api/v1/agents/:agent_id/schema?live=true` response envelope. */
export interface SchemaResponse {
  tenant_id: string
  agent_id: string
  version: number
  definition: AgentSchemaDefinition
  scoping_dimension?: string | null
  manifest_revision_id?: string | null
  created_at: string
  applied_at?: string | null
  retired_at?: string | null
}

/**
 * `POST /api/v1/agents/:agent_id/schema/validate` response. Always HTTP 200;
 * inspect `valid`. `schema_errors` carries parse/rule failures;
 * `policy_diagnostics` carries Cedar-compatibility findings.
 */
export interface SchemaValidateResponse {
  valid: boolean
  schema_errors: string[]
  policy_diagnostics: Array<{ message?: string; severity?: string }>
}

/**
 * `POST /api/v1/agents/:agent_id/schema` response — the Revisions
 * `ProposalOutcome` envelope (`outcome` + `revision_id`) merged with the
 * install detail. On the applied-live path the `InstallResponse` fields
 * (version, applied_at, added_columns, …) are present; on the queued path
 * only `queued`/`agent_id` are. `outcome`/`revision_id` are optional so a
 * legacy raw response still type-checks (see `handleProposalOutcome`).
 */
export interface SchemaInstallResponse {
  outcome?: "applied_live" | "queued_awaiting_approval"
  revision_id?: string
  version?: number
  applied_at?: string
  added_columns?: string[]
  previous_version?: number | null
  dropped_columns?: string[]
  queued?: boolean
  agent_id?: string
}

// ─── Per-agent scope-index entries ──────────────────────────────────────────
//
// `GET /api/v1/agents/:agent_id/scopes?dimension=<dim>&limit=<n>&search=<q>`
// returns one row per distinct `(scope_dimension, scope_value)` observed for
// the agent. Backed by `crates/agentum-api/src/routes/scopes.rs`
// (`list_scopes_for_agent`). Gated by Cedar `Action::ProjectScopesRead`
// (mirrors `ProjectAuditRead`).
//
// `metadata` is a free-form JSONB blob; operator-curated keys today are
// `display_name` and `owner_email` (see the `set_metadata_handler` write
// path in `scopes.rs`). Both are optional and may be absent on rows
// the populator wrote without a subsequent PATCH.
export interface ScopeEntry {
  /** Raw scope value (e.g. `"acme_corp"`). URL-encode when embedding in a path. */
  value: string
  /** ISO-8601 UTC of the first event tagged with this scope value. */
  first_seen_at: string
  /** ISO-8601 UTC of the most recent event. */
  last_seen_at: string
  /** Cumulative event count across all agents touching this scope value. */
  event_count: number
  /**
   * Operator-curated JSONB. Known optional keys: `display_name`, `owner_email`.
   * Treat any other key as opaque — render only the two known ones.
   */
  metadata: Record<string, unknown>
  /** Soft-archive timestamp; `null`/absent means visible. */
  archived_at?: string | null
  /**
   * Server-computed customer class — the single source of truth for the
   * per-row badge, the class-filter dropdown labels, and its counts (they
   * MUST all read this one field so they never diverge; B2B2B-TIER-FIRSTCLASS
   * P3). The backend derives it from the operator-declared `customer_tier_map`
   * (migration 206), NOT from ClickHouse or the wire `user_tier`:
   *   - `customer`     — declared, tier != free (paying)
   *   - `free`         — declared free tier
   *   - `unclassified` — has traffic but the operator hasn't assigned a tier
   *   - `unattributed` — resolvable customer id, but no tier + no class signal
   *   - `anonymous`    — no customer id at all (non-identified end user)
   * The `?` is a defensive guard for older agentum-api builds that pre-date
   * the field (Δ3, 2026-06-09).
   */
  class?: "customer" | "free" | "unclassified" | "unattributed" | "anonymous"
  /**
   * Server-computed volume-based abuse flag. `true` iff `class !=
   * "customer"` AND `event_count >= 3800`. The full design rule also
   * ORs in `denyRate >= 0.34`; the FE may layer that arm in once it
   * has decision stats. Always `false` for the customer class.
   */
  abuse_by_volume?: boolean
  /**
   * SUC-UI-4 — per-customer footprint roll-ups. Computed by the backend only
   * for the customer/scoping dimension (absent on non-customer dims to avoid
   * cost). `user_count` / `session_count` default to `0` when the customer has
   * no attributed users/sessions. `deny_rate` is a fraction (0.0–1.0) over a
   * recent window; ABSENT means "no data" (ClickHouse unavailable or no
   * decisions) and MUST render as "—", NOT `0%`.
   */
  user_count?: number
  session_count?: number
  deny_rate?: number
}

export interface AgentScopesResponse {
  entries: ScopeEntry[]
}

/**
 * Δ-SESSIONS — per-session aggregation derived from `audit_events`
 * (no Scylla round-trip). Mirrors `agentum_audit::CustomerSessionRow`.
 * Used by the customer-detail Sessions sub-tab.
 */
export interface CustomerSession {
  session_id: string
  first_seen_at: string
  last_seen_at: string
  event_count: number
  denied_count: number
  /** Distinct tool names touched by this session (server-capped at 16). */
  tools: string[]
}

export interface CustomerSessionsResponse {
  project_id: string
  sessions: CustomerSession[]
  page_count: number
  limit: number
}

/**
 * Δ-TOOLS — per-tool aggregation for the customer-detail Tool Usage
 * sub-tab. Mirrors `agentum_audit::CustomerToolUsageRow`.
 */
export interface CustomerToolUsage {
  tool: string
  event_count: number
  denied_count: number
  distinct_sessions: number
  last_seen_at: string
}

export interface CustomerToolUsageResponse {
  project_id: string
  tools: CustomerToolUsage[]
  page_count: number
  limit: number
}

/**
 * US-6 — per-user tool-usage aggregation for the user-drawer Activity
 * section. Mirrors `CustomerToolUsage` above but keyed on the resolved
 * `agent_user_id` rather than a customer dim. Source of truth is the US-5
 * endpoint (`7e87c9a9`): `GET /workspaces/:ws/projects/:p/users/:user_id/tool-usage`
 * → `{ tools, hourly[24], behavior_analytics }`.
 *
 * Zod-validated at the api boundary (DATA-1) like the sibling customer types
 * — the Activity histogram + allow/deny counts are operator trust decisions,
 * so a drifted payload must surface as an explicit error, not a blank panel.
 */
export interface UserToolUsage {
  tool: string
  event_count: number
  denied_count: number
  distinct_sessions: number
  last_seen_at: string
}

export interface UserToolUsageResponse {
  /** Per-tool aggregation, sorted event_count desc by the server. */
  tools: UserToolUsage[]
  /** 24-element peak-usage histogram indexed by hour-of-day (UTC). */
  hourly: number[]
  /**
   * When false, prompt/response bodies were not captured for this agent —
   * the drawer shows a "prompts/responses hidden" hint instead of the
   * (absent) prompt rows.
   */
  behavior_analytics: boolean
}

/**
 * Per-agent identity model — labelling/resolution/threading config on
 * top of the raw `agent_schemas` dimensions. Source of truth is
 * `crates/agentum-api/src/routes/identity_models.rs::IdentityModel` and
 * the migration at `migrations/166_identity_models.sql`. Shape mirrors
 * the design fixture at `design/lib/data-customers.jsx::identityModel`.
 *
 * GET returns this shape; on a "never configured" agent the server
 * returns a default-empty row with `primary_key === null` rather than
 * 404 — the FE form binds against that without an extra branch.
 */
export interface IdentityModel {
  /** Dimension name from the agent's live schema. `null` = unset. */
  primary_key: string | null
  /** Singular display label (e.g. "Merchant"). */
  label: string
  /** Plural display label (e.g. "Merchants"). */
  label_plural: string
  /**
   * Resolution config — free-shaped object on the wire; known keys per
   * design: `source`, `on`, `display`, `cache_ttl_seconds`, `fallback`.
   */
  resolution: Record<string, unknown>
  /** Slicing dimensions in operator-meaningful order. Server caps at 8. */
  slice_dims: string[]
  /**
   * Classification predicates. Known buckets: `free`, `unattributed`.
   * Free-text predicate strings the FE evaluates client-side. The
   * design uses pseudo-code (`customer_tier == "free"`) — v1 leaves
   * evaluation up to the consumer (FE filter / SIEM rule template).
   */
  rules: Record<string, unknown>
  /**
   * Per-destination threading toggles. Each is `{ on: bool, desc?: string }`.
   * Required keys: `audit`, `cedar`, `alerts`, `dashboards`.
   */
  threads: Record<string, { on: boolean; desc?: string }>
  /** Server-set: email of the last operator to write the row. */
  updated_by_email: string
  /** Server-set: ISO timestamp of the last write. `null` on the default-empty row. */
  updated_at: string | null
}

/** PUT body shape — the server ignores `updated_by_email` + `updated_at`. */
export type IdentityModelInput = Omit<
  IdentityModel,
  "updated_by_email" | "updated_at"
>

// ─── Tenant-wide chip vocabulary ────────────────────────────────────────────
//
// `GET /api/v1/tenants/:tenant_id/schema/dimensions` returns the
// deduplicated union of every live per-agent schema's `dimensions[]` for
// the tenant. Feeds the audit-filter chip vocabulary on `/tenant/audit`
// and `/workspaces/[ws]/audit`, where no `agent_id` is in scope.
//
// Aggregation precedence (server-side):
//   - `pii_mode` → tightest wins (`drop > tokenize > hash > none`).
//   - `cardinality_hint` → max wins (`high > medium > low`).
//   - `type` mismatch surfaces in `warnings[]` (first-seen kind kept).

export type TenantDimensionPiiMode = "none" | "hash" | "tokenize" | "drop"
export type TenantDimensionCardinality = "low" | "medium" | "high"
export type TenantDimensionType = "string" | "integer" | "boolean"

export interface TenantDimensionEntry {
  name: string
  /** Wire type — backend stringifies CedarType to `"string" | "integer" | "boolean"`. */
  type: TenantDimensionType | string
  /** Tightest PII mode across all agents declaring this name. */
  pii_mode: TenantDimensionPiiMode
  /** Max cardinality hint across declarations. */
  cardinality_hint: TenantDimensionCardinality
  /** How many distinct agents declared this dimension. */
  source_agent_count: number
  /** Reserved for v1.1 ClickHouse-distinct populate. Always absent today. */
  values_observed?: string[] | null
}

export interface TenantDimensionWarning {
  name: string
  kinds_observed: string[]
}

export interface TenantDimensionsResponse {
  tenant_id: string
  dimensions: TenantDimensionEntry[]
  total: number
  computed_at: string
  /** Per-name `type` conflicts. Omitted when empty. */
  warnings?: TenantDimensionWarning[]
}

// ─── Workspace posture wire shape ───────────────────────────────────────────
// Mirrors `crates/agentum-api/src/routes/workspace_posture.rs`. All field
// casing is snake_case; severity / status string enums are lowercase (serde
// `rename_all = "snake_case"` on the Rust enums). Empty workspace serialises
// as zeros + empty arrays — never null for collections — see the backend test
// `empty_workspace_serializes_zeros_not_nulls`.

/**
 * Stat-band scalars for the workspace posture dashboard. `open_alerts_by_severity`
 * is a snake_case-keyed map (`"critical"` / `"warning"` / `"info"`); the
 * map may be empty for a workspace with no open alerts. Keys not present
 * in the map are treated as zero by the dashboard.
 */
export interface PostureStatBand {
  open_alerts_by_severity: Partial<Record<AlertSeverity, number>>
  silent_devices: number
  stale_policy_devices: number
  /** Audit chain-break count in the last 24h (v1 — behavioural anomaly counts later). */
  audit_anomalies_24h: number
}

/**
 * One row in the cross-project "hot firings" rail. `project_name` is
 * resolved server-side so the rail can render the project context next
 * to each firing without a follow-up lookup. Backend caps the list at 5.
 */
export interface FiringSummary {
  alert_id: string
  rule_name: string
  project_id: string
  project_name: string
  severity: AlertSeverity
  status: AlertStatus
  /** ISO-8601 UTC. */
  first_seen_at: string
  /** ISO-8601 UTC. */
  last_seen_at: string
  occurrence_count: number
  device_id: string | null
}

/**
 * Per-project health row in the posture dashboard.
 *
 * `latest_version` is the lexicographic max of `devices.launcher_version`
 * for the project; `null` for projects with no enrolled devices. The
 * `has_audit_anomaly` boolean reflects the same 24h chain-break window
 * as `PostureStatBand.audit_anomalies_24h`, scoped to the project.
 */
export interface ProjectHealthSummary {
  project_id: string
  name: string
  open_critical: number
  open_warning: number
  silent_devices: number
  latest_version: string | null
  has_audit_anomaly: boolean
  /**
   * Task 0.4 (commit `8850dad7`) — MAX open severity across non-snoozed
   * firings for the project. Drives the dot colour on the observability
   * `ProjectsRail`. Optional because pre-0.4 servers don't ship it; the
   * rail falls back to `ok` when absent.
   */
  severity_band?: "ok" | "anom" | "low" | "medium" | "high" | "critical"
  /**
   * Total enrolled devices in the project. Used by the observability
   * `ProjectsRail` to render the `<device_count> · <…>` metadata line.
   * Optional because pre-Task-0.4 servers don't ship it; the rail falls
   * back to 0 when absent.
   */
  device_count?: number
}

/**
 * `GET /api/v1/workspaces/:workspace_id/posture` response. Cedar-gated on
 * `WorkspaceAuditRead`; the BFF surfaces 403 via `AccessDeniedError`.
 * Empty workspace: `hot_firings = []`, `projects = []`, all scalars 0,
 * `stat_band.open_alerts_by_severity = {}`.
 */
export interface WorkspacePosture {
  stat_band: PostureStatBand
  hot_firings: FiringSummary[]
  projects: ProjectHealthSummary[]
  /**
   * Optional Phase 2 (D7) extension — per-device leading-indicator inputs
   * (deny rate, heartbeat lag, posture state, recent firing count) that
   * the workspace overview's "trending suspicious" widget scores. Old
   * clients ignore this; the leading variant renders its empty state
   * when the field is absent or empty.
   */
  devices_health?: DeviceHealthRow[]
  /**
   * Optional Phase 3 extension — per-fleet rollup rows populated by
   * Task 2.3 once the `fleets` Postgres table lands. Pre-Task-2.3
   * servers do not emit this field; old clients ignore it.
   */
  fleets?: FleetRollup[]
}

/**
 * Per-fleet rollup row surfaced by `GET /workspaces/:ws/posture`.
 * Populated in Task 2.3 (Phase 3 fleets table). Until that lands the
 * field is absent on the wire and the fleet section renders its empty
 * state.
 */
export interface FleetRollup {
  fleet_id: string
  project_id: string
  name: string
  device_count: number
  degraded_count: number
}

/**
 * Per-device leading-indicator row driving the workspace overview's
 * "trending suspicious" leaderboard. Populated by `GET /workspaces/:ws/posture`
 * in Phase 2 — until that lands the field is absent and the leading
 * variant of `WorstDevicesList` shows its empty state.
 *
 * Fields:
 *  - `deny_rate_24h`: ratio in [0,1] of denied tool calls in the last 24h.
 *  - `heartbeat_lag_minutes`: minutes since the most recent endpoint
 *    heartbeat. Scored against a 60-minute cap.
 *  - `posture_state`: traffic-light posture (`healthy` < `degraded` < `quiet`).
 *  - `firing_count_24h`: rolling 24h firing count for the device. Scored
 *    against a 10-firing cap.
 */
export interface DeviceHealthRow {
  device_id: string
  project_id: string
  fleet_id: string | null
  deny_rate_24h: number
  heartbeat_lag_minutes: number
  posture_state: "healthy" | "degraded" | "quiet"
  firing_count_24h: number
}

export interface RecentFiring {
  alert_id: string
  rule_id: string
  rule_name: string
  severity: "critical" | "warning" | "info"
  project_id: string
  project_name: string
  device_id: string | null
  first_seen_at: string
  last_seen_at: string
  contributing_event_ids: string[]
}

export interface RecentFiringsResponse {
  firings: RecentFiring[]
  truncated: boolean
}

/**
 * Query params accepted by the workspace + project audit-event routes.
 * Mirrors `WorkspaceAuditQuery`
 * (`crates/agentum-api/src/routes/workspace_audit.rs`) and
 * `ProjectAuditQuery`
 * (`crates/agentum-api/src/routes/projects_audit.rs`). All facets
 * are optional; the backend default `limit` is 100, capped at 500.
 */
export interface AuditQuery {
  agent_id?: string
  event_type?: string
  event_types?: string
  from?: string
  to?: string
  user_email?: string
  user_trust?: string
  resource_id?: string
  project_id?: string
  device_id?: string
  tool?: string
  /**
   * SUC-UI-1 — audit↔identity join filters. Each is a single server-side
   * predicate (`AND col = ?`) on the ClickHouse `audit_events` columns
   * populated at ingest. All optional + additive; absent → no predicate.
   *  - `agent_user_id` narrows to one canonical (deduplicated) end user.
   *  - `session_id` narrows to one session's events.
   *  - `mcp_server_id` narrows to one MCP server.
   *  - `user_tier` narrows to one resolved user tier.
   */
  agent_user_id?: string
  session_id?: string
  mcp_server_id?: string
  user_tier?: string
  /**
   * LOG-R1c — enforcement plane filter. Single value parsed by the backend
   * audit-query handlers as `?decision_source=` (values like `proxy`,
   * `inproc`, `mcp_gateway`). The FacetRail's Plane group threads this only
   * when exactly one plane is selected; multi-select stays client-side.
   */
  decision_source?: string
  /** U2 / AUD-2 — server-side free-text search (`?q=`, ≤128 chars). */
  q?: string
  /** U2 / AUD-1 — include "Test a command" dry runs (hidden by default). */
  include_simulated?: boolean
  limit?: number
  offset?: number
  /**
   * V01b — server-side dimension-filter pushdown. Keys are bare dim names
   * (e.g. `account_id`, NOT `dim_account_id`); the backend `parse_dim_filters`
   * helper (`crates/agentum-api/src/routes/audit.rs::parse_dim_filters`)
   * matches `^[a-z][a-z0-9_]{0,31}$` and builds the `dim_<key>` ClickHouse
   * column internally. Encoded on the wire as `?dim[<key>]=<value>` —
   * `axum`'s default `serde_urlencoded` does not handle bracket maps, so the
   * builders in `lib/api.ts` append each pair manually. Backend caps the map
   * at 10 entries and returns 400 with one of three `code`s if the request
   * is rejected (`unknown_dimension`, `dimension_not_materialized`,
   * `too_many_dimension_filters`).
   */
  dim?: Record<string, string>
}

/**
 * `POST /workspaces/:ws/audit/recent-firings` request body. Mirrors
 * `RecentFiringsBody` at
 * `crates/agentum-api/src/routes/firing_correlations.rs`. All
 * fields optional; defaults are `to = now`, `from = to - 24h`, no project
 * narrowing.
 */
export interface RecentFiringsBody {
  from?: string
  to?: string
  project_id?: string
}

// ─────────────────────────────────────────────────────────────────────────────
// R34 — Spec-3 capability registry + per-scope toggles (operator console).
//
// Wire shapes mirror `crates/agentum-api/src/routes/capabilities.rs`:
//   - `CapabilityNode` is a FLAT node carrying `parent_id`; the frontend
//     assembles the tree (Z1 contract — backend never nests).
//   - `CapabilityListResponse` is returned by both the per-scope list and
//     the no-scope `/capabilities/defaults` endpoint (which omits `scope`).
//   - `CapabilityToggleResponse` is returned by PUT / DELETE / bulk POST.
// ─────────────────────────────────────────────────────────────────────────────

/** A single capability in the live-revision catalog, flat (Z1 contract). */
export interface CapabilityNode {
  id: string
  parent_id: string | null
  display: string | null
  description: string | null
  /** `"low" | "medium" | "high"` — CHECK-enforced in the DB. */
  risk: string
  customer_visible: boolean
  /** `"enabled" | "disabled"` — the catalog default for this cap. */
  default: string
  /** Resolver output: ON for this cap in the requested scope. */
  effective: boolean
  /**
   * The explicit operator override, when one exists. `null` means no
   * override in this scope (the catalog default holds).
   */
  override_value: boolean | null
}

/** Identity of the scope a list/get response is anchored to. */
export interface CapabilityScopeIdentity {
  dimension: string
  value: string
}

export interface CapabilityListResponse {
  tenant_id: string
  agent_name: string
  /** Omitted by the `/capabilities/defaults` endpoint (no scope context). */
  scope?: CapabilityScopeIdentity
  capabilities: CapabilityNode[]
}

/**
 * Cascade preview returned on every toggle. The UI renders a confirmation
 * dialog from these lists when a toggle would cascade other caps OFF.
 */
export interface CapabilitySideEffects {
  descendants_now_effective_off: string[]
  dependents_now_effective_off: string[]
}

/** Response shape for PUT / DELETE / bulk POST toggle calls. */
export interface CapabilityToggleResponse {
  new_effective_set: string[]
  side_effects: CapabilitySideEffects
  from_state: string
  to_state: string
}

/**
 * POLR-2 — the PUT capability-toggle endpoint now routes through the
 * Revisions orchestrator (`crates/agentum-api/src/routes/capabilities.rs`
 * `put_toggle`) and returns one of two outcomes carried in the
 * `ProposalOutcome` envelope:
 *
 *   - `applied_live` (HTTP 200): Owner+ fast-path. The toggle was applied
 *     immediately; the body merges the full `CapabilityToggleResponse`
 *     (`new_effective_set` + `side_effects` cascade preview).
 *   - `queued_awaiting_approval` (HTTP 202): Operator. The toggle is NOT
 *     applied yet — a revision is awaiting approval. The body carries only
 *     the envelope (`outcome` + `revision_id`) plus the queued echo fields;
 *     there is NO `side_effects` / `new_effective_set`, so the UI must NOT
 *     render the cascade preview or flip the toggle to the new value.
 *
 * `req()` returns the parsed body for both 2xx statuses; callers
 * discriminate on `outcome`.
 */
export interface CapabilityToggleApplied extends CapabilityToggleResponse {
  outcome?: "applied_live"
  revision_id?: string
}

export interface CapabilityToggleQueued {
  outcome: "queued_awaiting_approval"
  revision_id: string
  /** Echo fields from the queued branch of `put_toggle`. */
  scope_dimension?: string
  scope_value?: string
  capability_id?: string
  enabled?: boolean
  queued?: boolean
}

export type CapabilityToggleOutcome =
  | CapabilityToggleApplied
  | CapabilityToggleQueued

/**
 * Type guard: a `queued_awaiting_approval` (202) toggle outcome. When this
 * is true the toggle was NOT applied — surface a "pending approval" state
 * instead of treating it as a live change.
 */
export function isCapabilityToggleQueued(
  v: CapabilityToggleOutcome,
): v is CapabilityToggleQueued {
  return (v as CapabilityToggleQueued).outcome === "queued_awaiting_approval"
}

/** One row of toggle history (`capability_toggle_history`). */
export interface CapabilityHistoryEntry {
  id: string
  from_state: string
  to_state: string
  actor_id: string
  actor_role: string
  via: string
  reason: string | null
  occurred_at: string
}

/** One entry in a bulk toggle POST body. */
export interface CapabilityBulkToggleEntry {
  capability_id: string
  enabled: boolean
  reason?: string
}

/**
 * Endpoint-activity row chip — minimal firing surfaced by the
 * `/activity` routes (Phase 4 Task 4.1 + 4.2). Distinct from the
 * `RecentFiring` above (which is the alerts page shape); the activity
 * drawer renders these as compact chips that deep-link to the firing
 * detail page.
 *
 * Backend struct: `RecentFiringChip` at
 * `crates/agentum-api/src/routes/endpoint_activity.rs:135`.
 */
export interface ActivityFiringChip {
  firing_id: string
  rule_id: string
  severity: string
  started_at: string
}

/**
 * Single Activity-drawer row — the flattened `EndpointActivityRow`
 * payload appended with the firings whose `contributing_event_ids`
 * include this row's `event_id`. Both project-scope and device-scope
 * routes return the same shape. Backend struct: `ActivityRowOut` at
 * `crates/agentum-api/src/routes/endpoint_activity.rs:118` (`row` is
 * flattened via `#[serde(flatten)]`).
 */
export interface ActivityRow {
  event_id: string
  ts: string
  device_id: string | null
  kind: string
  sni: string | null
  prompt_preview: string | null
  verdict: string | null
  process_path: string | null
  process_pid: number | null
  process_uid: number | null
  tier: string | null
  policy_hash: string | null
  decision_source: string | null
  advice: unknown | null
  firings: ActivityFiringChip[]
}

export interface ActivityResponse {
  events: ActivityRow[]
}

/**
 * Scope discriminator for the `<EndpointActivity>` component and the
 * `api.activity.list` helper. The component mounts on both the Project
 * Activity tab and the Device Activity tab; the only difference is
 * which URL the data is fetched from.
 */
export type EndpointActivityScope =
  | { kind: "project"; workspaceId: string; projectId: string }
  | { kind: "device"; workspaceId: string; projectId: string; deviceId: string }

/**
 * Task 1.3 — posture time-series types.
 *
 * Backend route: `GET /workspaces/:ws/posture/series` (workspace-wide)
 *                `GET /workspaces/:ws/projects/:p/posture/series` (project-scoped)
 * Shipped in Task 0.3 (commit `39a7f669`).
 */
export interface PostureSeriesBucket {
  /** RFC3339 bucket timestamp (start of the bucket interval). */
  ts: string
  deny: number
  /**
   * PII/DLP masked turns (`outcome = 'filtered'`). A DISTINCT lane — masking
   * is enforcement, NOT a clean allow. Maps to `PostureSeriesBucket.masked`
   * in `crates/agentum-audit/src/store.rs`. Older API builds that predate the
   * field omit it; consumers default it to 0.
   */
  masked: number
  anom: number
  hitl: number
  ok: number
}

export interface PostureSeries {
  /** Width of each bucket in seconds. */
  bucket_seconds: number
  buckets: PostureSeriesBucket[]
}

/**
 * Task 1.3 — snooze response from `POST /firings/:id/snooze`.
 * Shipped in Task 0.2 (commit `fab447dc`).
 */
export interface FiringSnoozeResponse {
  firing_id: string
  snoozed_until: string
}

/**
 * Task 2.1 — risk-driven observability types.
 *
 * Backend routes (Phase 1, shipped as tasks 1.1–1.5):
 *   - `GET /api/v1/tenant/risk`
 *   - `GET /api/v1/workspaces/:ws/risk`
 *   - `GET /api/v1/workspaces/:ws/projects/:p/risk`
 *   - `GET /api/v1/workspaces/:ws/projects/:p/fleets/:f/risk`
 *
 * The four endpoints share the same `RiskResponse` envelope: a `self`
 * block for the entity itself plus a `children` list for the next level
 * down (workspaces → projects → fleets → devices).
 */
export type RiskBand = "critical" | "high" | "medium" | "ok"

export interface RiskBreakdownEntry {
  band: RiskBand
  counts: Record<string, number>
}

export interface RiskBreakdown {
  shield: RiskBreakdownEntry
  alerts: RiskBreakdownEntry
  anomaly: RiskBreakdownEntry
  hitl: RiskBreakdownEntry
}

export interface SparklinePoint {
  /** ISO8601 timestamp. */
  ts: string
  band: RiskBand
}

export interface RiskSelf {
  band: RiskBand
  breakdown: RiskBreakdown
  band_changed_at: string | null
  sparkline_24h: SparklinePoint[]
}

export interface RiskChildRow {
  id: string
  name: string
  kind: "workspace" | "project" | "fleet" | "device"
  band: RiskBand
  breakdown: RiskBreakdown
  band_changed_at: string | null
}

export interface RiskResponse {
  self: RiskSelf
  children: RiskChildRow[]
}

// ─── GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — declared-tools promote ──────────
//
// The observe→declare promote loop. Observed tool-CALLS are surfaced as
// promote *candidates*, each tagged `already_declared` (in the allowlist) or
// `drift` (observed but NOT declared). Backend handler
// `list_declared_tool_candidates_scoped` / `promote_declared_tools_scoped`
// (`crates/agentum-api/src/routes/agents.rs`).

/**
 * One promote-candidate: an observed tool-CALL for the agent. `drift` is the
 * complement of `already_declared` (the backend ships both so the console
 * never recomputes).
 */
export interface DeclaredToolCandidate {
  tool: string
  event_count: number
  denied_count: number
  distinct_sessions: number
  last_seen_at: string
  /** `true` when `tool` is already in the agent's `declared_tools`. */
  already_declared: boolean
  /** `true` when observed but NOT declared (the highlightable drift set). */
  drift: boolean
}

/** `GET .../declared-tools/candidates` envelope. */
export interface DeclaredToolCandidatesResponse {
  agent_id: string
  declared_tools: string[]
  candidates: DeclaredToolCandidate[]
  /** Count of candidates where `drift` is true. */
  drift_count: number
}

/**
 * `POST .../declared-tools/promote` response. The write routes through the
 * Revisions orchestrator, so `revision` is the `ProposalOutcome` envelope
 * (`{ outcome, revision_id }`) — applied-live OR queued-awaiting-approval.
 * Pass it to `handleProposalOutcome`. `outcome`/`revision_id` are optional so
 * a legacy raw shape still type-checks.
 */
export interface PromoteDeclaredToolsResponse {
  agent_id: string
  /** The agent's full declared set AFTER the union. */
  declared_tools: string[]
  /** The operator-selected tools that were promoted (the request echo). */
  promoted: string[]
  revision?: {
    outcome?: "applied_live" | "queued_awaiting_approval"
    revision_id?: string
  }
}

/**
 * GOVERNED-CAPABILITY-LIFECYCLE Phase 4 — MCP drift/promote (the MCP twin of
 * the Phase 1 declared-tools candidates).
 *
 * One MCP-server promote candidate: an observed MCP server/tool for the agent,
 * tagged `granted` (the agent already holds an `mcp_server_access` grant for
 * `server_id`) vs `drift` (observed-but-ungranted — the highlightable set).
 * Backend `McpServerCandidate` (`crates/agentum-api/src/routes/agents.rs`).
 */
export interface McpServerCandidate {
  /** Canonical MCP server id (the W14 `mcp_server_id` audit column). */
  server_id: string
  /** Wire-form tool name observed on this server. */
  tool: string
  call_count: number
  denied_count: number
  last_seen_at: string
  /** `true` when the agent already holds an active grant for `server_id`. */
  granted: boolean
  /** `true` when observed but NOT granted (the drift set). Complement of `granted`. */
  drift: boolean
}

/** `GET .../mcp-servers/candidates` envelope. */
export interface McpServerCandidatesResponse {
  agent_id: string
  candidates: McpServerCandidate[]
  /** Count of candidates where `drift` is true. */
  drift_count: number
}

/**
 * One per-server grant outcome from `POST .../mcp-servers/promote`. Each
 * requested server is granted as its own revision proposal, so `revision`
 * is the `ProposalOutcome` envelope (`{ outcome, revision_id }`) —
 * applied-live OR queued-awaiting-approval. `queued` mirrors the envelope so
 * the console never recomputes. `outcome`/`revision_id` are optional so a
 * legacy raw shape still type-checks.
 */
export interface PromoteMcpServerGrant {
  server_id: string
  allowed_tools: string[]
  queued: boolean
  revision?: {
    outcome?: "applied_live" | "queued_awaiting_approval"
    revision_id?: string
  }
}

/**
 * `POST .../mcp-servers/promote` response. Unlike the declared-tools promote
 * (single union write → one `revision`), each MCP server is granted as its own
 * revision proposal, so the envelope is the per-server `grants` array. Pull the
 * representative `revision` from the grants to drive `handleProposalOutcome`.
 */
export interface PromoteMcpServersResponse {
  agent_id: string
  /** The operator-selected server ids that were promoted (the request echo). */
  promoted: string[]
  /** Per-server grant outcomes (one revision proposal each). */
  grants: PromoteMcpServerGrant[]
}

/**
 * GOV-4 — the workspace drift-summary aggregate (server-side roll-up).
 *
 * `GET /workspaces/:ws/declared-tools/drift-summary` replaces the old
 * client-side N+1 fan-out (one `declaredToolsCandidates` + `mcpServerCandidates`
 * pair PER agent) with ONE call: the backend joins the workspace's agents to
 * their observed tool-calls and returns each agent's DRIFT candidates
 * (observed-but-undeclared — already-declared tools are excluded). Gated by
 * `WorkspaceAuditRead`. Backend `workspace_declared_tools_drift_summary`
 * (`crates/agentum-api/src/routes/agents.rs`).
 */
export interface WorkspaceDriftSummaryAgent {
  /** The agent under review (`Project.agent_id`). */
  agent_id: string
  /** The project the agent is attached to (drill-in target). */
  project_id: string
  /** Human label for the row header. */
  agent_name: string
  /** Number of DRIFT candidates (= `candidates.length`). */
  candidate_count: number
  /**
   * The DRIFT candidates (observed-but-undeclared tool-calls). Reuses the same
   * per-agent `DeclaredToolCandidate` shape; every entry here has `drift: true`.
   */
  candidates: DeclaredToolCandidate[]
}

/** `GET .../declared-tools/drift-summary` envelope. */
export interface WorkspaceDriftSummary {
  workspace_id: string
  agents: WorkspaceDriftSummaryAgent[]
  /** Sum of every agent's `candidate_count`. */
  total_candidates: number
  /** Count of agents with ≥1 drift candidate. */
  total_agents_with_drift: number
}

/** One `{agent_id, tools[]}` item in a bulk-promote request. */
export interface BulkPromoteItem {
  agent_id: string
  tools: string[]
}

/** Body for `POST .../declared-tools/bulk-promote`. */
export interface BulkPromoteBody {
  items: BulkPromoteItem[]
}

/**
 * One per-agent outcome of a bulk-promote. `outcome` mirrors the per-agent
 * promote vocabulary. The wire values come from the backend
 * `BulkPromoteOutcome` enum (`serde(tag = "outcome", rename_all = "snake_case")`),
 * so `Promoted` → `"promoted"` (the applied-live case), NOT `"applied"`.
 *
 * CRITICAL: `queued_awaiting_approval` is NOT applied — the promotion sits
 * behind a two-person approval gate and nothing is enforced yet. The UI must
 * render it as "awaiting approval", never as done.
 */
export type BulkPromoteOutcome =
  | "promoted"
  | "queued_awaiting_approval"
  | "forbidden"
  | "rejected"
  | "error"

/** One per-agent result row from `POST .../declared-tools/bulk-promote`. */
export interface BulkPromoteResult {
  agent_id: string
  outcome: BulkPromoteOutcome
  /** Present on `forbidden` / `rejected` / `error` (a human message). */
  error?: string
}

/** `POST .../declared-tools/bulk-promote` response envelope. */
export interface BulkPromoteResponse {
  results: BulkPromoteResult[]
  /** Count of `applied` results. */
  promoted: number
  /** Count of `queued_awaiting_approval` results (NOT applied). */
  queued: number
  /** Count of `forbidden` / `rejected` / `error` results. */
  failed: number
}

/**
 * Snapshot of the currently-active tenant-wide Cedar PolicySet, returned by
 * `GET /tenant/policies/active/:tenant_id`. Mirrors the backend `PolicyInfo`
 * struct (`crates/agentum-authz/src/policy.rs:190`).
 */
export interface TenantPolicyInfo {
  /** SHA-256 hex of the active PolicySet for this tenant. */
  policy_hash: string
  /** Engine-wide reload generation counter at read time. */
  generation: number
  /** Number of policies currently installed for this tenant. */
  policy_count: number
  /**
   * `true` when the tenant has its own PolicySet installed; `false` when the
   * response represents the system-tenant fallback (running the default
   * ruleset).
   */
  is_tenant_specific: boolean
}

/**
 * Request body for `POST /tenant/policies/load` — installs a tenant-wide
 * inline Cedar policy. Mirrors the backend `LoadPolicyBody`
 * (`crates/agentum-api/src/routes/policies.rs:672`).
 */
export interface LoadTenantPolicyRequest {
  /** Raw Cedar policy source to install tenant-wide. */
  policy: string
}

/**
 * Response envelope for `POST /tenant/policies/load`. The write goes through
 * the revision-approval flow, so the shape varies: an owner fast-path applies
 * live (`loaded: true`), otherwise it's queued for approval
 * (`queued: true`). Additional `outcome_response` fields are merged in by the
 * backend, so the record is left open.
 */
export interface LoadTenantPolicyResponse {
  loaded?: boolean
  queued?: boolean
  persisted_to?: string
  [key: string]: unknown
}
