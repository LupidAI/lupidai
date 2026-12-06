import { eventsPath, unifiedPageSchema, type EventsScope } from "@/lib/events"
import type {
  Workspace, WorkspacesListResponse, CreateWorkspaceRequest, UpdateWorkspaceRequest,
  WorkspaceTemplatesResponse,
  WorkspaceMember, WorkspaceMembersResponse,
  Project, ProjectsListResponse, CreateProjectRequest, CreateProjectResponse,
  DiscoveredAgentsResponse,
  OnboardAgentRequest, EffectiveAddonsResponse, AddonCatalogResponse,
  AddonRollupResponse, AddonPatchResponse,
  Agent, AgentsResponse, AuditResponse, AuditEvent, AlertsResponse,
  HitlResponse, ShadowResponse, ShadowPromoteResponse, PolicySimulateRequest, PolicySimulateResponse,
  PostureStats, RegisterAgentResponse,
  SessionsResponse, LeaseRecord, OrphanAgent, OrphansResponse, McpSession, McpToolCall, McpServer, ReplayEvent,
  Operator, OperatorsResponse, CreateOperatorRequest, UpdateOperatorRequest, ApiKeyRecord,
  TenantIdpRecord, UpsertTenantIdpRequest, UpdateTenantIdpRequest,
  TimelineResponse, ProjectAuditTimelineResponse, EventVolumeResponse, TopAgentsResponse, RiskDistributionResponse,
  Device, DevicesResponse, DeviceToolPolicy, UpdateDevicePolicyRequest, McpAccessRequest,
  ShieldHealth,
  Fleet, FleetDetail,
  EndpointRecentResponse, EndpointDeviceSummary, EndpointRecentQuery,
  EndpointEventsResponse, EndpointEventsBodySearchQuery,
  AlertRule, AlertRulesListResponse, AlertRulesListParams, UpsertAlertRuleRequest,
  AlertRuleTestRequest, AlertRuleTestResponse,
  AlertRulePreviewRequest, AlertRulePreviewResponse,
  AlertRuleBacktestRequest, AlertRuleBacktestResponse,
  AlertRuleSchema,
  AlertEvidence, AlertEvidenceQuery,
  SuppressionRule, CreateSuppressionRuleBody,
  BootstrapRequest, BootstrapResponse,
  DeclarativePolicySpec, ApplyDeclarativePolicyResponse,
  OpenApiImportRequest, OpenApiImportResponse,
  // PolicyProposal / Proposal* types are intentionally not imported here.
  // The proposals namespace was removed (superseded by Revisions; the
  // backend returns 410 Gone and the deprecated UI page is deleted).
  TenantSettingsRecord, UpsertTenantSettingsRequest, PromptBlocklistEntry,
  WebhookDlqResponse, WebhookDlqEntry,
  TenantWebhook, CreateTenantWebhookRequest, UpdateTenantWebhookRequest,
  TenantWebhookDlqResponse, TenantWebhookDlqEntry,
  ClassificationRecord, ClassificationListResponse,
  CreateClassificationRequest, UpdateClassificationRequest,
  TestClassificationResponse,
  RetentionStatus, RetentionOutcome, ColdScanResponse,
  BreachInvestigationRequest, BreachReport,
  CredentialRecord,
  FlightRecorderSnapshot,
  FlightRecorderFlushReport,
  FlightRecorderRetryDlqReport,
  IncidentSnapshotSummary,
  IncidentSnapshotDetail,
  ListIncidentSnapshotsResponse,
  CreateIncidentSnapshotRequest,
  InterceptionHealth,
  Team, TeamListResponse, CreateTeamRequest,
  AgentUser, UserAnalyticsResponse, UserActivityMatrix, Session,
  SearchResponse,
  OperatorSelfResponse,
  TenantUsageResponse,
  TenantDetail,
  MeHomeResponse,
  MeEffectiveActionsResponse,
  Group, GroupsListResponse, GroupGrant,
  GroupGrantsResponse, GroupMembersResponse,
  BreakGlassRequest, BreakGlassResponse, BreakGlassActiveResponse,
  TenantFreezeResult, TenantUnfreezeResult, TenantFreezeActive,
  TenantAuditEventsResponse, TenantAuditTimelineResponse,
  TenantAuditEventVolumeResponse,
  WorkspaceAccessResponse, ProjectAccessResponse,
  // Additive methods: workspace posture, firing correlations,
  // project-scoped firing detail/notes, device timeline, launcher
  // enrol-token mint/revoke.
  WorkspacePosture, RecentFiringsResponse, RecentFiringsBody,
  ProjectFiringDetail, FiringNotes as FiringNotesShape,
  DeviceTimelineResponse, LauncherEnrolTokenResponse, EnginePolicy, EnginePolicyUpdate,
  ProjectAuditEventsResponse,
  AuditQuery,
  ProjectKind,
  // Net-new observability types (incidents, signal/all events,
  // audit-server filters/counts, activity, firing snooze).
  ActivityResponse, EndpointActivityScope,
  PostureSeries, FiringSnoozeResponse,
  RiskResponse,
  IncidentsResponse,
  SignalEvent, SignalEventsResponse,
  AllEventsRow, AllEventsResponse, AllEventsDetail, PromptMessageDetail,
  AuditServerFilters, AuditCountsResponse,
  TenantPolicyInfo, LoadTenantPolicyRequest, LoadTenantPolicyResponse,
  AuditIntegrityKey, AuditIntegrityRotateResponse,
  TenantQuota, EngineFleetHealth,
} from "./types";

import type { ActionScope } from "./actions";
import { AccessDeniedError, ApiStatusError, ResponseShapeError } from "./errors";
import {
  backendUnauthorizedMessage,
  isSessionLossResponse,
  loginRedirectUrl,
  sessionLossReason,
} from "./session-expiry";
import { isDenyOutcome } from "./audit-outcome";
import { z } from "zod";
import * as shellSchemas from "./shell-commands";
import type {
  AllowCommandsRequest as ShellAllowCommandsRequest,
  AllowCommandsResponse as ShellAllowCommandsResponse,
  AllowDryRun as ShellAllowDryRun,
  ShellCatalog as ShellCatalogResponse,
  ObservedCommandsResponse as ShellObservedCommandsResponse,
  OverrideRow as ShellOverrideRow,
  SimulateShellRequest as ShellSimulateRequest,
  SimulateShellResponse as ShellSimulateResponse,
} from "./shell-commands";

// ── MCP declared-reach view (MCP-SEE-2) ──────────────────────────────────────
//
// Zod schema for `GET /mcp/agents/:id/declared`. The backend `DeclaredMcpServer`
// struct (`crates/agentum-mcp/src/server_store.rs`) + the `list_declared_servers`
// handler (`crates/agentum-api/src/routes/mcp_servers.rs`) emit the snake_case
// shape below; the handler wraps the rows as `{ declared, total }`.
//
// We Zod-parse the payload at this boundary (the OPEN-47 lesson — never an
// unchecked cast): a malformed row/envelope throws here instead of leaking a
// half-typed object into the reach-view renderer. `enforcement_state` is the
// reconciliation verdict the operator reads — `observed-ungoverned` is the drift
// headline; an unknown future value degrades to `unknown` rather than failing
// the whole parse.
export const ENFORCEMENT_STATES = ["granted", "observed-ungoverned", "revoked"] as const;
export type EnforcementState = (typeof ENFORCEMENT_STATES)[number] | "unknown";

// DATA-2 — shared zod schema for the Edit Agent form (RHF resolver).
//
// INTENTIONALLY PERMISSIVE: the pre-RHF drawer had NO client-side validation
// — every visible field was posted verbatim. To keep the migration a pure
// refactor (identical PUT payload, no newly-rejected submits) this schema
// validates SHAPE only. Do not tighten (`.email()`, `.min()`, …) here without
// a deliberate behavior-change ticket — that would start blocking submits the
// old form allowed. The `capabilities` index-signature mirrors
// `AgentCapabilities` (named booleans + forward-compat extra keys).
const agentCapabilitiesSchema = z.record(z.string(), z.boolean().optional());

const agentMcpServerFormSchema = z.object({
  server_name: z.string(),
  transport: z.string(),
  upstream: z.string(),
  tools: z.array(z.string()),
});

export const agentUpdateSchema = z.object({
  owner_email: z.string(),
  purpose: z.string(),
  framework: z.string(),
  trust_level: z.enum(["low", "medium", "high"]),
  declared_tools: z.array(z.string()),
  data_classes: z.array(z.string()),
  capabilities: agentCapabilitiesSchema,
  mcp_servers: z.array(agentMcpServerFormSchema),
});

export type AgentUpdateForm = z.infer<typeof agentUpdateSchema>;

const declaredMcpServerSchema = z.object({
  server_name: z.string(),
  transport: z.string(),
  upstream: z.string(),
  tools: z.array(z.string()),
  discovered_at: z.string(),
  // Canonical registered server_id the declared server reconciles to (the
  // Reach view shows it for governed rows). Absent/null for ungoverned drift
  // and for rows that predate the canonical-identity migration.
  mcp_server_id: z.string().nullable().optional(),
  // Accept the three canonical verdicts; anything else (a forward-compat
  // backend value) collapses to `unknown` so the row still renders.
  enforcement_state: z
    .string()
    .transform((s): EnforcementState =>
      (ENFORCEMENT_STATES as readonly string[]).includes(s)
        ? (s as EnforcementState)
        : "unknown",
    ),
});

export type DeclaredMcpServer = z.infer<typeof declaredMcpServerSchema>;

const declaredMcpServersResponseSchema = z.object({
  declared: z.array(declaredMcpServerSchema),
  total: z.number(),
});

export type DeclaredMcpServersResponse = z.infer<typeof declaredMcpServersResponseSchema>;

// ── R5 / US-8 — per-scope MCP allowlist + custom-MCP proposals ───────────────
//
// Zod-guarded at the boundary (OPEN-47 lesson — never an unchecked cast) so a
// malformed catalog / proposal envelope throws a typed ResponseShapeError here
// instead of leaking a half-typed object into the operator panel. The `scope`
// dimension is kept permissive on the wire (a forward-compat backend value
// still renders); the UI narrows the selector to customer|tier|user itself.
const mcpFenceModeSchema = z.enum(["off", "strict"]);

const mcpCatalogServerSchema = z.object({
  server_id: z.string(),
  name: z.string(),
  tools: z.array(z.string()).default([]),
  selected_for_scope: z.boolean().default(false),
  scope_allowed_tools: z.array(z.string()).default([]),
  url: z.string().nullable().optional(),
  status: z.string().nullable().optional(),
});

// R95-4 — the API (`routes/mcp_access.rs::mcp_catalog`) returns a bare
// `Vec<CatalogEntry>`; accept that and the `{ servers }` envelope.
const mcpCatalogResponseSchema = z.preprocess(
  (raw) => (Array.isArray(raw) ? { servers: raw } : raw),
  z.object({
    servers: z.array(mcpCatalogServerSchema).default([]),
  }),
);

const mcpAccessEntrySchema = z.object({
  server_id: z.string(),
  allowed_tools: z.array(z.string()).default([]),
});

const setMcpAccessResponseSchema = z.object({
  scope_dimension: z.string(),
  scope_value: z.string(),
  entries: z.array(mcpAccessEntrySchema).default([]),
  // The API echoes `fence_mode: null` when the PUT body omitted it.
  fence_mode: mcpFenceModeSchema.nullish().transform((v) => v ?? undefined),
});

// R95-4 — `ProposalRow` (`routes/mcp_access.rs`) carries the name / url /
// scope columns as `Option<String>`; null → "" so one unscoped observed
// server can't fail the whole list.
const nullableText = z.string().nullish().transform((v) => v ?? "");
const mcpProposalSchema = z.object({
  proposal_id: z.string(),
  server_name: nullableText,
  server_url: nullableText,
  scope_dimension: nullableText,
  scope_value: nullableText,
  created_at: z.string(),
});

// The list route returns a bare `Vec<ProposalRow>`; accept that and the
// `{ proposals }` envelope.
const mcpProposalsResponseSchema = z.preprocess(
  (raw) => (Array.isArray(raw) ? { proposals: raw } : raw),
  z.object({
    proposals: z.array(mcpProposalSchema).default([]),
  }),
);

const mcpProposalDecisionResponseSchema = z.object({
  proposal_id: z.string(),
  status: z.string(),
});

const BASE = "/api/v1";
const REQUEST_TIMEOUT_MS = 30_000;

// NEXT_PUBLIC_USE_STUBS is baked into the client bundle at `next build`.
// The legacy `workspace-stubs` fixtures (and the `USE_STUBS` branches that
// consumed them) have been removed now that every backend route has shipped.
// We keep this production guard as a real safety check: if a misconfigured
// build still sets the flag in production we fail fast at module-evaluation
// time rather than silently shipping a half-stubbed client to real users.
if (
  process.env.NEXT_PUBLIC_USE_STUBS === "true" &&
  process.env.NODE_ENV === "production"
) {
  throw new Error(
    "[Lupid] NEXT_PUBLIC_USE_STUBS=true must not be set in production builds. " +
      "Remove it from your production .env before running `next build`.",
  );
}

/**
 * Core fetch with timeout, 401-redirect, and user-friendly error extraction.
 *
 * Exported for focused unit coverage (DATA-6-A) — this is the single egress
 * choke point for every API call, so its timeout / 401-redirect / typed-error
 * extraction is worth direct testing. Callers should still route through
 * `req()` / `reqAuth()` / the `api.*` methods rather than calling it directly.
 */
export async function fetchWithTimeout<T>(url: string, options?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  // Honour a caller-supplied AbortSignal (e.g. React Query's queryFn
  // signal) IN ADDITION to the request timeout — whichever fires first
  // aborts the fetch. Without this, a caller signal passed via
  // RequestInit was silently overwritten by the timeout controller.
  const callerSignal = options?.signal ?? undefined;
  const signal = callerSignal
    ? AbortSignal.any([controller.signal, callerSignal])
    : controller.signal;
  try {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
      signal,
    });
    if (!res.ok) {
      // N18: a 401 is a session loss (→ /login, carrying the `reason` so the
      // login page can say "signed out after 30 minutes of inactivity")
      // UNLESS it is the Rust API rejecting the dashboard's operator
      // credential (`{"error":"Unauthorized","hint":…}`) — re-authenticating
      // cannot fix that, so it is surfaced as an error instead of a silent
      // bounce. See `lib/session-expiry.ts::isSessionLossResponse`.
      if (res.status === 401) {
        let body401: unknown = undefined;
        try {
          body401 = await res.clone().json();
        } catch { /* non-JSON — treated as session loss below */ }
        if (isSessionLossResponse(401, body401)) {
          if (typeof window !== "undefined") {
            window.location.href = loginRedirectUrl(
              window.location.pathname,
              sessionLossReason(body401),
            );
            // Return a pending promise so callers don't receive a stale error
            // after the redirect has been triggered.
            return new Promise(() => {}) as Promise<T>;
          }
        } else {
          throw new Error(backendUnauthorizedMessage(body401));
        }
      }
      // Mid-session 403 throws a typed `AccessDeniedError` so the global
      // `<AccessDeniedBoundary>` can `instanceof`-discriminate and render
      // the in-place panel without a URL change. All four backend body
      // shapes are surfaced (the `reason` and `scope` fields are part of
      // the boundary contract; the `error`/`message` fallbacks match the
      // parse below for call sites that still inspect `error.message`).
      if (res.status === 403) {
        let body:
          | {
              error?: string;
              message?: string;
              reason?: string;
              scope?: { kind: string; id: string };
            }
          | undefined;
        try {
          body = await res.json();
        } catch { /* non-JSON body — fall through with no reason */ }
        throw new AccessDeniedError(
          body?.reason ?? body?.error ?? body?.message,
          body?.scope,
        );
      }
      // Extract a user-friendly message from the response body.
      // Avoid leaking internal stack traces or database details: cap at 200 chars.
      let detail = `Request failed (${res.status})`;
      let errBody: unknown = undefined;
      try {
        const body = await res.json();
        errBody = body;
        const msg: unknown = body?.message;
        const err: unknown = body?.error;
        const raw: string =
          typeof err === "string" && err ? err : typeof msg === "string" ? msg : "";
        if (raw) {
          // Keep to first sentence/line only and cap length.
          const firstLine = raw.split(/[\n\r]/)[0].slice(0, 200);
          detail = firstLine || detail;
        }
      } catch { /* non-JSON body — use generic status message */ }
      // ApiStatusError extends Error with the same message, so existing
      // `error.message` consumers are unchanged; structured callers read
      // `.status` / `.body` (422 per-item refusals, 409 stale revisions).
      throw new ApiStatusError(detail, res.status, errBody);
    }
    // 204 No Content (and any other empty-body 2xx) — return undefined
    // cast to T.  Routes that return Result<StatusCode, ApiError> with
    // NO_CONTENT (e.g. DELETE handlers) emit no body, so calling
    // res.json() throws "Unexpected end of JSON input" and crashes
    // useMutation's onSuccess path even though the request succeeded.
    if (res.status === 204) {
      return undefined as T;
    }
    return res.json();
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      // A caller-driven abort (e.g. React Query cancelling a stale
      // query) is not a timeout — propagate the AbortError so the
      // query layer treats it as a cancellation, not a hard failure.
      if (callerSignal?.aborted && !controller.signal.aborted) {
        throw err;
      }
      throw new Error(`Request to ${url} timed out after ${REQUEST_TIMEOUT_MS}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// ── Shell catalog ETag cache (Task H2) ──────────────────────────────────────
const shellCatalogCache = new Map<string, { etag: string; data: ShellCatalogResponse }>();

async function fetchShellCatalog(tool?: string): Promise<ShellCatalogResponse> {
  const url = `${BASE}/shell-catalog${tool ? `?tool=${encodeURIComponent(tool)}` : ""}`;
  const cached = shellCatalogCache.get(url);
  let res: Response;
  try {
    res = await fetch(url, {
      headers: cached ? { "If-None-Match": cached.etag } : {},
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    // Network/timeout: fall through to the standard path for its error shape.
    return parsed(shellSchemas.shellCatalogSchema, fetchWithTimeout<unknown>(url), "shell-catalog");
  }
  if (res.status === 304 && cached) return cached.data;
  if (!res.ok) {
    // Re-issue through the shared choke point so 401/403/4xx surface exactly
    // like every other call (session redirect, AccessDeniedError, ApiStatusError).
    return parsed(shellSchemas.shellCatalogSchema, fetchWithTimeout<unknown>(url), "shell-catalog");
  }
  const data = await parsed(shellSchemas.shellCatalogSchema, res.json(), "shell-catalog");
  const etag = res.headers.get("ETag");
  if (etag) shellCatalogCache.set(url, { etag, data });
  return data;
}

/** Fetch a /api/v1/* backend route. */
function req<T>(path: string, options?: RequestInit): Promise<T> {
  return fetchWithTimeout<T>(`${BASE}${path}`, options);
}

/**
 * DATA-1 — runtime shape-validation for enforcement-critical responses.
 *
 * Awaits `p`, validates against `schema`, and on a MISMATCH throws a typed
 * `ResponseShapeError` (the DATA-4 sink) carrying `path` — so a contract drift
 * surfaces as the scope boundary's explicit "data format changed" state, NOT a
 * confidently-wrong success (a blank/partial enforcement payload silently read
 * as "all good" is the exact failure this guards). On success returns the
 * parsed, typed value. Use ONLY for the drift-prone, trust-bearing shapes
 * (capability-toggle outcome, engine health, bundle/tenant-policy, tier map,
 * audit row, tenant settings) — not every response.
 */
async function parsed<T>(schema: z.ZodType<T>, p: Promise<unknown>, path: string): Promise<T> {
  const raw = await p;
  const r = schema.safeParse(raw);
  if (!r.success) {
    const first = r.error.issues[0];
    const where = first ? `${first.path.join(".") || "(root)"}: ${first.message}` : "unknown field";
    throw new ResponseShapeError(`${path} response failed validation — ${where}`, path);
  }
  return r.data;
}

// ── DATA-1 enforcement-critical response schemas ────────────────────────────
// Kept permissive on non-load-bearing fields (passthrough) but strict on the
// fields the UI makes trust decisions from.
const capabilityToggleOutcomeSchema = z.union([
  // Queued (202) — the more specific arm; try first.
  z.object({
    outcome: z.literal("queued_awaiting_approval"),
    revision_id: z.string(),
    scope_dimension: z.string().optional(),
    scope_value: z.string().optional(),
    capability_id: z.string().optional(),
    enabled: z.boolean().optional(),
    queued: z.boolean().optional(),
  }),
  // Applied-live (200) — carries the effective set + cascade preview.
  z.object({
    outcome: z.literal("applied_live").optional(),
    revision_id: z.string().optional(),
    new_effective_set: z.array(z.string()),
    from_state: z.string(),
    to_state: z.string(),
  }).loose(),
]);

const engineHealthSchema = z.object({
  agent_id: z.string(),
  sync_state: z.enum(["in_sync", "pending", "stale", "drifted"]),
  applied_bundle_hash: z.string().nullable().optional(),
  desired_bundle_hash: z.string().nullable().optional(),
  heartbeat_at: z.string().nullable().optional(),
  protocol_version: z.number().nullable().optional(),
});

// MISSING-3 — tenant-wide engine-fleet roll-up. Trust-bearing (drives the
// stale/drifted danger chips), so shape-validate: a malformed payload must not
// paint a false "all in sync". `never_heartbeated` is its own bucket.
const engineFleetHealthSchema = z.object({
  total: z.number(),
  in_sync: z.number(),
  pending: z.number(),
  stale: z.number(),
  drifted: z.number(),
  never_heartbeated: z.number(),
  offline: z.number().optional(),
});

// U1 (D-1 / R-3) — `Device.enforcement` drives the "device fetched the live
// policy" line. A malformed block must never read as "current": it degrades to
// null (the card says "unavailable") without failing the whole device page.
const deviceEnforcementSchema = z.object({
  agent_id: z.string(),
  agent_name: z.string(),
  governance_posture: z.string().nullable(),
  has_policy: z.boolean(),
  policy_hash: z.string().nullable(),
  bundle_fetched_at: z.string().nullable(),
  bundle_policy_hash: z.string().nullable(),
  fetched_current: z.boolean(),
  live_revision: z
    .object({
      revision_id: z.string(),
      seq: z.number(),
      state_changed_at: z.string(),
    })
    .nullable(),
});

async function withValidatedEnforcement(p: Promise<Device>): Promise<Device> {
  const d = await p;
  if (d.enforcement === undefined || d.enforcement === null) return d;
  const r = deviceEnforcementSchema.safeParse(d.enforcement);
  return { ...d, enforcement: r.success ? r.data : null };
}

// SEC-9 — one Ed25519 integrity-SIGNING key row (audit_integrity_keys). The
// handler returns either a single-key object (one active, un-rotated key) or a
// `{ keys: [...] }` envelope (rotation occurred / empty), so we normalize both
// shapes into an array at the api boundary. NOT the HMAC/DEK masking keys.
const auditIntegrityKeySchema = z.object({
  key_id: z.string(),
  public_key_pem: z.string(),
  created_at: z.string(),
  rotated_at: z.string().nullable().optional(),
});
const auditIntegrityKeysEnvelopeSchema = z.union([
  z.object({ keys: z.array(auditIntegrityKeySchema) }),
  auditIntegrityKeySchema,
  // Empty-tenant sentinel: `{ keys: [], note }`.
  z.object({ keys: z.array(auditIntegrityKeySchema), note: z.string().optional() }),
]);

// US-6 — per-user tool-usage response. Trust-bearing (drives the Activity
// allow/deny counts + peak-time histogram + the behavior-analytics-off hint),
// so shape-validate at the boundary like the sibling customer types: a drifted
// payload must surface as an explicit error state, not a silently-blank panel.
const userToolUsageSchema = z.object({
  tools: z.array(
    z.object({
      tool: z.string(),
      event_count: z.number(),
      denied_count: z.number(),
      distinct_sessions: z.number(),
      last_seen_at: z.string(),
    }),
  ),
  hourly: z.array(z.number()),
  behavior_analytics: z.boolean(),
});

/**
 * CAPSTONE-WEBAUTHN — JSON field names for the WebAuthn ceremony payloads.
 *
 * The exact wire field the backend uses for the serialized
 * `navigator.credentials.{get,create}()` result is owned by the Rust
 * deserialize (`ApproveRevisionBody::webauthn_assertion` and the
 * register-finish body). Centralizing the field name here means a backend
 * rename is a single-line change rather than a hunt across components.
 *
 * Defaults match the spec's assumed contract; override per environment via the
 * `NEXT_PUBLIC_WEBAUTHN_*_FIELD` vars only if the backend diverges.
 */
export const WEBAUTHN_ASSERTION_FIELD: string =
  process.env.NEXT_PUBLIC_WEBAUTHN_ASSERTION_FIELD ?? "webauthn_assertion";
export const WEBAUTHN_ATTESTATION_FIELD: string =
  process.env.NEXT_PUBLIC_WEBAUTHN_ATTESTATION_FIELD ?? "credential";

/**
 * R99 — query params of `api.audit.timeline`. Comma-joined multi-value
 * facets (`event_types`, `agent_ids`, `outcomes`, `risk_bands`) match the
 * backend's `ProjectTimelineQuery` / `AuditQuery` wire contract.
 */
export interface ProjectAuditTimelineParams {
  bucket?: "hour" | "day" | "week"
  from?: string
  to?: string
  agent_id?: string
  event_type?: string
  event_types?: string
  user_email?: string
  user_trust?: string
  resource_id?: string
  decision_source?: string
  agent_user_id?: string
  session_id?: string
  mcp_server_id?: string
  user_tier?: string
  q?: string
  include_simulated?: boolean
  agent_ids?: string
  outcomes?: string
  outcome?: string
  risk_min?: number
  risk_max?: number
  risk_bands?: string
  dim?: Record<string, string>
}

/**
 * V01b — append `?dim[<key>]=<value>` pairs onto an existing `URLSearchParams`.
 * Mirrors the wire shape parsed by `parse_dim_filters` in
 * `crates/agentum-api/src/routes/audit.rs` (axum's default
 * `serde_urlencoded` extractor cannot decode bracket maps, so the backend
 * walks the raw query manually and the frontend has to spell each pair out).
 *
 * Empty / nullish values are skipped so an unset chip never lands on the
 * wire as `dim[k]=` (which the backend would treat as a literal empty
 * value and either match nothing or 400 on a malformed dim key).
 */
function appendDimParams(
  params: URLSearchParams,
  dim?: Record<string, string> | undefined,
): void {
  if (!dim) return;
  for (const [k, v] of Object.entries(dim)) {
    if (k === "" || v == null || v === "") continue;
    params.append(`dim[${k}]`, v);
  }
}

/** Fetch an absolute URL path (no /api/v1 prefix) — used for /api/auth/* routes. */
function reqAuth<T>(path: string, options?: RequestInit): Promise<T> {
  return fetchWithTimeout<T>(path, options);
}

/**
 * Task 2.2 — derive a SignalTab `kind` discriminator from a raw
 * `AuditEvent`. Mirrors the backend signal-category predicate in
 * `crates/agentum-api/src/routes/workspace_audit.rs` so client-side
 * fallback filtering (used by the project route until it grows a
 * server-side `?signal=true`) stays consistent with the workspace
 * route's server-side filter.
 *
 *   - `outcome === "deny"`                                   → "deny"
 *   - `event_type` starts with `"anomaly_"`                  → "anom"
 *   - `event_type` in approval_(requested|granted|denied)    → "hitl"
 *   - `event_type === "state_transition"`                    → "state"
 *   - else                                                   → "other"
 *
 * The "other" bucket lets the helper drop non-signal rows when post-
 * filtering on the project path. Exported for unit tests; not used
 * directly by components.
 */
export function deriveSignalKind(
  outcome: string,
  eventType: string,
): SignalEvent["kind"] {
  // F-14: route through the canonical classifier so the SignalTab keeps
  // matching enforced denies across BOTH the old vocabulary (`deny`/`denied`)
  // AND the canonical `blocked`. Matching the bare `"deny"` literal silently
  // emptied the Signal tab post-canonicalization (no error, no type failure).
  if (isDenyOutcome(outcome)) return "deny";
  if (eventType.startsWith("anomaly_")) return "anom";
  if (
    eventType === "approval_requested" ||
    eventType === "approval_granted" ||
    eventType === "approval_denied"
  ) {
    return "hitl";
  }
  if (eventType === "state_transition") return "state";
  return "other";
}

/**
 * Task 2.2 — project a raw `AuditEvent` JSON row into the compact
 * `SignalEvent` shape SignalTab consumes. Uses `agent_id` as the
 * `endpoint` label (SDK-plane rows don't have a device identifier;
 * the agent UUID is the closest fit) and composes a short summary
 * from `event_type` + `tool`.
 *
 * Accepts `Record<string, unknown>` so the function works against the
 * raw JSON returned by `req<{ events: AuditEvent[] }>` without forcing
 * callers to cast every row.
 */
/**
 * Task 2.3 — project a raw `AuditEvent` JSON row into the compact
 * `AllEventsRow` shape AllEventsTab consumes. Unlike
 * {@link projectEventToSignal}, this does NOT compute a normalised
 * `kind` discriminator — the raw `event_type` string is rendered
 * verbatim because AllEventsTab is the "show me everything" view.
 *
 * Accepts `Record<string, unknown>` so the function works against the
 * raw JSON envelope returned by `req<{ events: AuditEvent[] }>` without
 * forcing callers to cast every row.
 */
const NIL_UUID = "00000000-0000-0000-0000-000000000000";

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" ? (v as Record<string, unknown>) : null;
}
function asStr(v: unknown): string {
  return typeof v === "string" ? v : "";
}
/** Read a `boolean` gate flag, returning `null` when absent / non-boolean. */
function asBoolOrNull(v: unknown): boolean | null {
  return typeof v === "boolean" ? v : null;
}

/**
 * Human-readable one-line summary for an audit event row. Handles the
 * ENDPOINT event shape (typed `payload.kind.type` discriminator with the
 * redacted prompt / decision / tool inline) and falls back to the CLOUD
 * shape (`tool` / `outcome`).
 */
function summarizeAuditEvent(raw: Record<string, unknown>, kind: string): string {
  const inner = asRecord(asRecord(raw.payload)?.kind);
  const ptype = asStr(inner?.type) || kind;

  if (ptype === "prompt_captured") {
    const messages = Array.isArray(inner?.messages) ? inner.messages : [];
    let text = "";
    for (const m of messages) {
      const c = asStr(asRecord(m)?.content);
      if (c) {
        text = c;
        break;
      }
    }
    text = text.replace(/\s+/g, " ").trim();
    return text
      ? `“${text.slice(0, 160)}${text.length > 160 ? "…" : ""}”`
      : "prompt captured";
  }
  if (ptype === "decision_emitted") {
    const decision = asStr(inner?.decision).toUpperCase();
    const matched = Array.isArray(inner?.matched_policy_ids)
      ? inner.matched_policy_ids
      : [];
    const policy = matched.length ? asStr(matched[0]) : "";
    return policy ? `${decision} — ${policy}` : decision || "decision";
  }
  if (ptype === "tool_call_observed" || ptype === "arg_redaction") {
    const tool = asStr(inner?.tool_name);
    return tool ? `tool: ${tool}` : "tool call";
  }
  // Cloud-plane fallback.
  const tool = asStr(raw.tool);
  const outcome = asStr(raw.outcome);
  if (tool) return outcome ? `${tool} · ${outcome}` : tool;
  if (outcome) return outcome;
  return ptype.replace(/_/g, " ");
}

/**
 * Parse the typed `payload.kind` body into the discriminated
 * {@link AllEventsDetail} the drill-down sheet renders. Mirrors the
 * discriminants `summarizeAuditEvent` keys off, but keeps the full
 * structured fields (messages / matched policies / gates / tool hash)
 * instead of collapsing to a one-liner. Falls back to `{ type: "other" }`
 * for shapes the sheet doesn't special-case (it shows raw JSON instead).
 */
function parseAllEventsDetail(raw: Record<string, unknown>): AllEventsDetail {
  const inner = asRecord(asRecord(raw.payload)?.kind);
  const ptype = asStr(inner?.type);

  if (ptype === "prompt_captured") {
    const rawMsgs = Array.isArray(inner?.messages) ? inner.messages : [];
    const messages: PromptMessageDetail[] = rawMsgs.map((m) => {
      const rec = asRecord(m);
      return { role: asStr(rec?.role), content: asStr(rec?.content) };
    });
    return { type: "prompt_captured", messages };
  }
  if (ptype === "decision_emitted") {
    const matchedPolicyIds = Array.isArray(inner?.matched_policy_ids)
      ? inner.matched_policy_ids.filter((p): p is string => typeof p === "string")
      : [];
    return {
      type: "decision_emitted",
      decision: asStr(inner?.decision),
      matchedPolicyIds,
      gate1Ok: asBoolOrNull(inner?.gate1_ok),
      gate2Ok: asBoolOrNull(inner?.gate2_ok),
      gate3Ok: asBoolOrNull(inner?.gate3_ok),
    };
  }
  if (ptype === "tool_call_observed") {
    return {
      type: "tool_call_observed",
      toolName: asStr(inner?.tool_name),
      argumentsHash: asStr(inner?.arguments_hash),
    };
  }
  return { type: "other" };
}

function projectEventToAllEventsRow(
  raw: Record<string, unknown>,
): AllEventsRow {
  // Endpoint events use `kind` / `occurred_at`; cloud events use
  // `event_type` / `ts`. Read both so one mapper serves both routes.
  const kind = asStr(raw.kind) || asStr(raw.event_type);
  const id = asStr(raw.event_id) || String(raw.event_id ?? "");
  const ts = asStr(raw.occurred_at) || asStr(raw.ts);
  const agentId = asStr(raw.agent_id);
  const deviceId = asStr(raw.device_id);
  const endpoint =
    agentId && agentId !== NIL_UUID
      ? agentId.slice(0, 8)
      : asStr(raw.actor) || "—";
  const severity = asStr(raw.severity);
  const pii = Array.isArray(raw.pii_kinds)
    ? raw.pii_kinds.filter((p): p is string => typeof p === "string")
    : [];
  return {
    id,
    ts,
    kind,
    endpoint,
    summary: summarizeAuditEvent(raw, kind),
    severity,
    pii,
    agentId,
    deviceId,
    payload: raw.payload ?? null,
    detail: parseAllEventsDetail(raw),
  };
}

function projectEventToSignal(raw: Record<string, unknown>): SignalEvent {
  const outcome = typeof raw.outcome === "string" ? raw.outcome : "";
  const eventType = typeof raw.event_type === "string" ? raw.event_type : "";
  const id =
    typeof raw.event_id === "string"
      ? raw.event_id
      : String(raw.event_id ?? "");
  const ts = typeof raw.ts === "string" ? raw.ts : String(raw.ts ?? "");
  const endpoint =
    typeof raw.agent_id === "string" && raw.agent_id.length > 0
      ? raw.agent_id
      : typeof raw.actor === "string"
        ? raw.actor
        : "unknown";
  const tool = typeof raw.tool === "string" ? raw.tool : "";
  const summary = tool ? `${eventType} · ${tool}` : eventType;
  return {
    id,
    ts,
    kind: deriveSignalKind(outcome, eventType),
    endpoint,
    summary,
    firing_id: null,
  };
}

export const api = {
  /**
   * R12c (issue #4) — the unified events API: every plane (SDK, LLM proxy,
   * endpoint) in one newest-first list, server-side filters, keyset cursor
   * (`before`) + live polling (`after`), facet counts, resolved names.
   * Zod-validated (`lib/events.ts`).
   */
  events: {
    list: (scope: EventsScope, params: URLSearchParams) => {
      const path = `${eventsPath(scope)}?${params.toString()}`
      return parsed(unifiedPageSchema, req<unknown>(path), eventsPath(scope))
    },
  },
  agents: {
    // Project-scoped agent list. The 1:1 project↔agent invariant means a
    // project's agent list is at most one row; the workspace-aggregate
    // grid lives under `api.workspaces.agents.list`.
    list: (
      wsId: string,
      pId: string,
      params?: { status?: string; team?: string; search?: string; limit?: number; offset?: number },
    ) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<AgentsResponse>(`/workspaces/${wsId}/projects/${pId}/agents${q ? `?${q}` : ""}`);
    },
    // Workspace-aggregate counts.
    stats: (wsId: string) =>
      req<{ active: number; suspended: number; quarantined: number; decommissioned: number; total: number }>(`/workspaces/${wsId}/agents/stats`),
    get:        (wsId: string, pId: string, id: string) =>
      req<Agent>(`/workspaces/${wsId}/projects/${pId}/agents/${id}`),
    // NAV-5: flat lookup by id (tenant-scoped, no ws/project in the path) for
    // the /agents/:id deep-link resolver. The response carries the agent's
    // owning workspace_id + project_id so the resolver can redirect to the real
    // project agent tab.
    getById: (id: string) =>
      req<Agent & { workspace_id?: string | null; project_id?: string | null }>(
        `/agents/${encodeURIComponent(id)}`,
      ),
    // ENG-5: engine sync-state health (applied vs desired bundle hash +
    // heartbeat recency). Backed by ENG-4's GET /agents/:id/engine-health.
    engineHealth: (id: string) =>
      // DATA-1: the sync-state chip + fail-closed banner are trust decisions;
      // validate the shape so a malformed health payload can't render a false
      // "in_sync".
      parsed(
        engineHealthSchema,
        req<unknown>(`/agents/${encodeURIComponent(id)}/engine-health`),
        "engine-health",
      ) as Promise<import("./types").EngineHealth>,
    /**
     * MISSING-3 — tenant-wide engine-fleet roll-up. Backed by
     * `GET /api/v1/agents/engine-fleet-health`
     * (`crates/agentum-api/src/routes/agents.rs::get_engine_fleet_health`).
     * Counts every non-deleted agent in the CALLER's tenant by derived
     * SyncState, plus a dedicated `never_heartbeated` bucket. Shape-validated
     * because the roll-up drives the stale/drifted danger chips.
     */
    engineFleetHealth: (): Promise<EngineFleetHealth> =>
      parsed(
        engineFleetHealthSchema,
        req<unknown>(`/agents/engine-fleet-health`),
        "engine-fleet-health",
      ),
    /**
     * `PUT /workspaces/:ws/projects/:p/agents/:id` — the canonical
     * dashboard-edit endpoint. Maps to `update_agent_scoped` →
     * `update_agent` → `registry.update_metadata`, which writes every
     * supplied field atomically in a single dynamic UPDATE and emits one
     * `AgentUpdated` audit row with the `changed` set populated. Also
     * flushes `policy_cache` so Cedar sees new capabilities on the next
     * tool-call (`agents.rs:1818`). Cross-tenant IDOR is guarded in the
     * handler (`agents.rs:1808-1812`).
     *
     * NOTE: this endpoint does NOT accept `mcp_servers` —
     * `UpdateAgentRequest` (`agentum-core/src/models/agent.rs:302`) has
     * no field for it. MCP inventory still syncs through `sdkRegister`
     * below. The Edit Agent drawer calls both when MCP changes.
     */
    update: (
      wsId: string,
      pId: string,
      id: string,
      body: {
        owner_email?: string
        purpose?: string
        framework?: string
        declared_tools?: string[]
        data_classes?: string[]
        trust_level?: "low" | "medium" | "high"
        capabilities?: import("./types").AgentCapabilities
        auth_mode?: "public" | "authenticated"
        // Per-agent governance posture override. "inherit" clears the
        // override so the agent follows the global gateway mode. A posture
        // flip is an enforcement-surface change, so the PUT queues for
        // two-person approval and returns a ProposalOutcome.
        governance_posture?: "observe" | "enforce" | "inherit"
      },
    ) =>
      req<Agent>(`/workspaces/${wsId}/projects/${pId}/agents/${id}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    /**
     * Idempotent register-or-merge via `POST /sdk/register`. Used by the
     * Edit Agent sheet ONLY for the `mcp_servers` inventory (which the
     * plain PUT endpoint can't accept — see `update` above). For every
     * other editable field the dashboard uses `update`.
     * `name` is required; the server resolves it within the caller's
     * tenant and patches in place.
     */
    sdkRegister: (body: {
      name: string
      framework?: string
      purpose?: string
      declared_tools?: string[]
      data_classes?: string[]
      capabilities?: import("./types").AgentCapabilities
      mcp_servers?: import("./types").AgentMcpServer[]
    }) => req<{
      agent_id: string
      tenant_id: string
      created: boolean
      default_policy_applied: boolean
      declared_tools_synced: boolean
      capabilities_synced: boolean
      mcp_servers_synced: boolean
    }>(`/sdk/register`, { method: "POST", body: JSON.stringify(body) }),
    kill:       (wsId: string, pId: string, id: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/kill`, { method: "POST" }),
    rotate:     (wsId: string, pId: string, id: string) =>
      req<{ public_key_pem?: string; rotated?: boolean }>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/rotate`, { method: "POST" }),
    suspend:    (wsId: string, pId: string, id: string) =>
      req<Agent>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/suspend`, { method: "POST" }),
    activate:   (wsId: string, pId: string, id: string) =>
      req<Agent>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/activate`, { method: "POST" }),
    quarantine: (wsId: string, pId: string, id: string) =>
      req<Agent>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/quarantine`, { method: "POST" }),
    /** Phase 5 — per-agent interception health surface. */
    interceptionHealth: (wsId: string, pId: string, id: string) =>
      req<InterceptionHealth>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/interception-health`),
    /**
     * Read the live identity schema for an agent.
     * Returns the canonical JSON definition + lifecycle metadata. Calls
     * `GET /api/v1/agents/${id}/schema?live=true`; backend handler at
     * `crates/agentum-api/src/routes/schema.rs:462`. The route remains
     * mounted at the flat `/agents/:agent_id/schema` path: the workspaces
     * rework left this endpoint un-rebased and the agent page already
     * resolves scope via the project context.
     * 404 when the agent has no installed schema yet.
     */
    schema: (id: string) =>
      req<import("./types").SchemaResponse>(`/agents/${id}/schema?live=true`),
    /**
     * SURF-4 — authoritative Cedar preview for the agent's CURRENT live
     * revision (byte-deterministic printer-v1 output, incl. the
     * `# printer_version: N` prefix). Replaces the lossy client-side
     * stringifier so the console preview matches what the engine enforces
     * (PE-2 preview-before-enforce). `GET /agents/:id/schema/cedar-preview`.
     */
    cedarPreview: (id: string) =>
      req<import("./types").CedarPreviewResponse>(
        `/agents/${id}/schema/cedar-preview`,
      ),
    /**
     * SURF-4 — schema install history (versions, applied/retired timestamps).
     * `GET /agents/:id/schema/history`. Admin/Viewer read.
     */
    schemaHistory: (id: string) =>
      req<import("./types").SchemaHistoryResponse>(
        `/agents/${id}/schema/history`,
      ),
    /**
     * SURF-4 — reconcile the audit-store columns with the live schema
     * (adds missing dim columns, re-derives). Admin + ProjectAgentConfigure.
     * `POST /agents/:id/schema/repair`.
     */
    repairSchema: (id: string) =>
      req<import("./types").SchemaRepairResponse>(
        `/agents/${id}/schema/repair`,
        { method: "POST" },
      ),
    /**
     * B5 — list every per-customer governance-posture override for an agent.
     * `GET /agents/:agent_id/customer-posture`; backend handler at
     * `crates/agentum-api/src/routes/customer_posture.rs::list_customer_posture`,
     * gated on `ProjectAgentRead`. The route is mounted on the flat
     * `/agents/:agent_id/...` path (same shape as `schema` above). Each row is
     * one `scope_value` with an explicit posture; a customer with no row
     * inherits the agent-global `governance_posture`.
     */
    customerPosture: (id: string) =>
      req<import("./types").CustomerPostureRow[]>(
        `/agents/${id}/customer-posture`,
      ),
    /**
     * B5 — upsert or clear ONE customer's posture override.
     * `PUT /agents/:agent_id/customer-posture/:scope_value` with
     * `{ posture: "observe" | "enforce" | null }`. `null` (inherit) makes the
     * backend DELETE the row so the customer falls back to the agent-global
     * posture. Returns the effective per-scope view (`posture: null` after a
     * delete). Mirrors the `governance_posture` write on `update` above —
     * caller invalidates the posture query on success. Backend requires Admin.
     */
    setCustomerPosture: (
      id: string,
      scopeValue: string,
      posture: "observe" | "enforce" | null,
    ) =>
      req<import("./types").CustomerPostureView>(
        `/agents/${id}/customer-posture/${encodeURIComponent(scopeValue)}`,
        { method: "PUT", body: JSON.stringify({ posture }) },
      ),
    /**
     * GOV-3 — upsert or clear ONE customer's operator-declared TIER on the
     * CANONICAL endpoint the bundle assembly reads (`customer_tier_map` →
     * `tier_by_scope`). `PUT /agents/:agent_id/customer-tier/:scope_value` with
     * `{ tier: string | null }`; `null` DELETEs the row (falls back to the
     * wire/derived tier). The Customers-tab classify control ALSO writes the
     * scope-index side-channel (display/resolved), but that path does NOT feed
     * enforcement — only THIS endpoint does. Backend requires Admin +
     * ProjectAgentConfigure.
     */
    setCustomerTier: (id: string, scopeValue: string, tier: string | null) =>
      req<import("./types").CustomerTierView>(
        `/agents/${id}/customer-tier/${encodeURIComponent(scopeValue)}`,
        { method: "PUT", body: JSON.stringify({ tier }) },
      ),
    /**
     * VG-09b-P2-S5 — read the AGENT-LEVEL DLP config (`scope '*'`, the default
     * that applies to all customers). `GET /agents/:agent_id/dlp`. Mounted on
     * the flat `/agents/:agent_id/...` path (same shape as `customerPosture`).
     * `config` is `null` when no agent-level row exists (falls back to the
     * server floor). Read requires ProjectAgentRead (admins have it).
     */
    dlp: (id: string) =>
      req<import("./types").DlpConfigView>(`/agents/${id}/dlp`),
    /**
     * VG-09b-P2-S5 — read the PER-CUSTOMER DLP config for one scope value.
     * `GET /agents/:agent_id/dlp/scope/:scope_value`. Hits the scoped route
     * directly (do NOT flat-list-filter). `config` is `null` when the customer
     * has no override (inherits the agent-level default).
     */
    dlpScope: (id: string, scopeValue: string) =>
      req<import("./types").DlpConfigView>(
        `/agents/${id}/dlp/scope/${encodeURIComponent(scopeValue)}`,
      ),
    /**
     * VG-09b-P2-S5 — upsert or clear the AGENT-LEVEL DLP config.
     * `PUT /agents/:agent_id/dlp`. Body is the config, or `null` to DELETE the
     * row (`JSON.stringify(null)` + `content-type: application/json`). Auth
     * (`X-Agentum-Operator` HMAC) is injected by `proxy.ts` — never set headers
     * for it here. Backend requires Admin + ProjectAgentConfigure.
     */
    setDlp: (id: string, body: import("./types").DlpConfig | null) =>
      req<import("./types").DlpConfigView>(`/agents/${id}/dlp`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
    /**
     * VG-09b-P2-S5 — upsert or clear the PER-CUSTOMER DLP config for one scope
     * value. `PUT /agents/:agent_id/dlp/scope/:scope_value`. Body is the config
     * or `null` (DELETE the override → inherit the agent default). Per-customer
     * DLP can only TIGHTEN the agent default server-side. Backend requires
     * Admin + ProjectAgentConfigure.
     */
    setDlpScope: (
      id: string,
      scopeValue: string,
      body: import("./types").DlpConfig | null,
    ) =>
      req<import("./types").DlpConfigView>(
        `/agents/${id}/dlp/scope/${encodeURIComponent(scopeValue)}`,
        {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        },
      ),
    /**
     * Validate a candidate identity-schema definition WITHOUT installing it.
     * `POST /agents/:id/schema/validate`. Always returns HTTP 200 — inspect
     * `valid` + `schema_errors` / `policy_diagnostics`. Used for pre-flight
     * checks in the console "Add schema" dialog (SCHEMA-CONSOLE-AUTHORING).
     */
    validateSchema: (id: string, definition: unknown) =>
      req<import("./types").SchemaValidateResponse>(
        `/agents/${id}/schema/validate`,
        { method: "POST", body: JSON.stringify({ definition, policy_text: null }) },
      ),
    /**
     * Install (or idempotently re-install) an agent identity schema.
     * `POST /agents/:id/schema`. Routes through the Revisions orchestrator:
     * an Admin+ console install applies live (SCHEMA-CONSOLE-AUTHORING),
     * otherwise it queues for approval. The response is the `ProposalOutcome`
     * envelope merged with the install detail — pass it to
     * `handleProposalOutcome`. Backend requires the Admin role.
     */
    installSchema: (
      id: string,
      definition: unknown,
      opts?: { allow_data_loss?: boolean; manifest_revision_id?: string | null },
    ) =>
      req<import("./types").SchemaInstallResponse>(`/agents/${id}/schema`, {
        method: "POST",
        body: JSON.stringify({
          definition,
          manifest_revision_id: opts?.manifest_revision_id ?? null,
          allow_data_loss: opts?.allow_data_loss ?? false,
        }),
      }),
    /**
     * Read the per-agent identity model — labelling, resolution, slicing,
     * threading config that sits ON TOP of the raw schema dimensions.
     * Backend handler at `crates/agentum-api/src/routes/identity_models.rs`;
     * shape mirrors design's `data-customers.jsx::identityModel`.
     *
     * Returns a default-empty shape when no row exists yet —
     * `primary_key === null` is the operator-facing signal that nothing
     * has been configured. Caller does NOT need to 404-handle.
     */
    identityModel: (id: string) =>
      req<import("./types").IdentityModel>(`/agents/${id}/identity-model`),
    /**
     * Upsert the identity model. PATCH-equivalent — the server upserts
     * the full row, so callers MUST send every field they want
     * preserved. `updated_by_email` + `updated_at` are server-set and
     * ignored on input.
     */
    setIdentityModel: (id: string, body: import("./types").IdentityModelInput) =>
      req<import("./types").IdentityModel>(`/agents/${id}/identity-model`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
    /**
     * List distinct scope values observed for one agent on the given
     * dimension.
     *
     * `GET /api/v1/agents/${id}/scopes?dimension=<dim>&limit=<n>&search=<q>`.
     * Backend handler at `crates/agentum-api/src/routes/scopes.rs:429`,
     * Cedar-gated via `Action::ProjectScopesRead`. `dimension` MUST match a
     * dimension declared on the agent's live schema (live-schema gate);
     * undeclared names 404. `search` is a case-insensitive prefix match on
     * scope_value. `limit` is clamped server-side to [1, 500] (default 50).
     * Sort order is `last_seen_at DESC, scope_value ASC` from the DAO.
     */
    scopes: (
      id: string,
      dimension: string,
      params?: { limit?: number; search?: string },
    ) => {
      const q = new URLSearchParams({
        dimension,
        ...Object.fromEntries(
          Object.entries(params ?? {})
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)]),
        ),
      }).toString()
      return req<import("./types").AgentScopesResponse>(
        `/agents/${id}/scopes?${q}`,
      )
    },
    // Daily user-analytics aggregate. `bucket_size` is "day" only
    // (backend doesn't yet accept the param). Buckets reflect the SELECT
    // shape at users.rs:213-225 — `new_users` / `returning_users` are NOT
    // included.
    analytics: (wsId: string, pId: string, id: string, params?: { from?: string; to?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<UserAnalyticsResponse>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/analytics${q ? `?${q}` : ""}`);
    },
    // Per-agent canonical-user list (registry rows). Sorted
    // `last_seen_at DESC`. Trust filter is client-side today.
    //
    // B5: `customer_id` narrows the list to one customer's slice (the
    // `?customer_id=` filter from B2 — matched against `scope_value` on the
    // backend). Used by the customer-drilldown Users sub-tab.
    users: (wsId: string, pId: string, id: string, params?: { identified_only?: boolean; customer_id?: string; limit?: number; offset?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ agent_id: string; users: AgentUser[]; limit: number; offset: number }>(
        `/workspaces/${wsId}/projects/${pId}/agents/${id}/users${q ? `?${q}` : ""}`,
      );
    },
    // Cohort-heatmap payload: list of users in display order + flat list
    // of `(user, day) -> counts` cells. Offset/limit pagination mirrors
    // the rest of the crate.
    activityMatrix: (wsId: string, pId: string, id: string, params?: { from?: string; to?: string; limit?: number; offset?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<UserActivityMatrix>(`/workspaces/${wsId}/projects/${pId}/agents/${id}/users/activity-matrix${q ? `?${q}` : ""}`);
    },
    /**
     * GOVERNED-CAPABILITY-LIFECYCLE Phase 1 — observe→declare promote loop.
     *
     * `GET /workspaces/:ws/projects/:p/agents/:id/declared-tools/candidates`
     * — the agent's observed tool-CALLS as promote candidates, each tagged
     * `already_declared` / `drift` (observed-but-not-declared). Cedar-gated on
     * `ProjectAuditRead` (reading observed tools is an audit read). Backend
     * `list_declared_tool_candidates_scoped` (`routes/agents.rs`).
     */
    declaredToolsCandidates: (wsId: string, pId: string, id: string) =>
      req<import("./types").DeclaredToolCandidatesResponse>(
        `/workspaces/${wsId}/projects/${pId}/agents/${id}/declared-tools/candidates`,
      ),
    /**
     * `POST /workspaces/:ws/projects/:p/agents/:id/declared-tools/promote` —
     * promote operator-selected observed tool-calls into `declared_tools`.
     * Cedar-gated on `ProjectAgentConfigure` (ProjectAdmin). Each tool MUST be
     * a real observed tool-call (the backend rejects governance verbs /
     * never-seen names with 400, writing nothing). The validated set is
     * UNIONed with the existing declared set and written through the Revisions
     * orchestrator, so `revision` is a `ProposalOutcome` envelope
     * (applied-live OR queued-awaiting-approval) — pass it to
     * `handleProposalOutcome`. Backend `promote_declared_tools_scoped`.
     */
    promoteDeclaredTools: (wsId: string, pId: string, id: string, tools: string[]) =>
      req<import("./types").PromoteDeclaredToolsResponse>(
        `/workspaces/${wsId}/projects/${pId}/agents/${id}/declared-tools/promote`,
        { method: "POST", body: JSON.stringify({ tools }) },
      ),
    /**
     * GOVERNED-CAPABILITY-LIFECYCLE Phase 4 — observed→granted MCP promote loop
     * (the MCP twin of `declaredToolsCandidates`).
     *
     * `GET /workspaces/:ws/projects/:p/agents/:id/mcp-servers/candidates`
     * — the agent's observed MCP servers/tools as promote candidates, each
     * tagged `granted` (already in `mcp_server_access`) / `drift`
     * (observed-but-ungranted), plus a `drift_count`. Cedar-gated on
     * `ProjectAuditRead`. Backend `list_mcp_server_candidates_scoped`
     * (`routes/agents.rs`).
     */
    mcpServerCandidates: (wsId: string, pId: string, id: string) =>
      req<import("./types").McpServerCandidatesResponse>(
        `/workspaces/${wsId}/projects/${pId}/agents/${id}/mcp-servers/candidates`,
      ),
    /**
     * `POST /workspaces/:ws/projects/:p/agents/:id/mcp-servers/promote` —
     * grant the agent access to operator-selected observed-but-ungranted MCP
     * servers. Cedar-gated on `ProjectAgentConfigure` (ProjectAdmin). Each
     * server id MUST be a real observed MCP server (the backend rejects
     * never-observed / spoofed ids with 400, granting nothing). Each validated
     * server is granted via the Revisions orchestrator as its own proposal, so
     * each entry of `grants` carries a `ProposalOutcome` `revision`
     * (applied-live OR queued-awaiting-approval). Backend
     * `promote_mcp_servers_scoped`.
     */
    promoteMcpServers: (wsId: string, pId: string, id: string, serverIds: string[]) =>
      req<import("./types").PromoteMcpServersResponse>(
        `/workspaces/${wsId}/projects/${pId}/agents/${id}/mcp-servers/promote`,
        { method: "POST", body: JSON.stringify({ server_ids: serverIds }) },
      ),
  },

  /**
   * R34 — Spec-3 capability registry + per-scope toggles.
   *
   * Routes the operator console at the tenant/agent-scoped surface defined in
   * `crates/agentum-api/src/routes/capabilities.rs` (mounted under
   * `/api/v1/tenants/:tenant_id/agents/:agent_name/...`). These are the ONLY
   * capability routes the backend exposes today — there is no project-scoped
   * variant, so callers pass `tenantId` (from `project.tenant_id`) and the
   * agent's `name` (NOT its UUID; the route binds `:agent_name`).
   *
   * Read gate: `require_role(Viewer)`. Write gate (PUT/DELETE/bulk):
   * `require_role(Operator)`.
   */
  capabilities: {
    /**
     * No-scope catalog view (`GET .../capabilities/defaults`). `effective`
     * equals each cap's catalog default; `scope` is omitted from the
     * response. Use this to render the tree before a scope is picked.
     */
    listDefaults: (tenantId: string, agentName: string) =>
      req<import("./types").CapabilityListResponse>(
        `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/capabilities/defaults`,
      ),
    /**
     * Per-scope catalog view with resolver `effective` + explicit
     * `override_value` per node (`GET .../scopes/:dim/:value/capabilities`).
     * NO trailing slash: the Next BFF (trailingSlash:false) 308-strips one
     * before proxying, so the backend route is registered without it. A
     * trailing slash here would force a needless 308 round-trip.
     */
    listForScope: (tenantId: string, agentName: string, dim: string, value: string) =>
      req<import("./types").CapabilityListResponse>(
        `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/scopes/${encodeURIComponent(dim)}/${encodeURIComponent(value)}/capabilities`,
      ),
    /**
     * Set an explicit per-scope override
     * (`PUT .../capabilities/:capability_id`).
     *
     * POLR-2: this route now goes through the Revisions orchestrator
     * (`put_toggle`, `crates/agentum-api/src/routes/capabilities.rs`) and
     * returns a `ProposalOutcome` envelope discriminated by `outcome`:
     *   - `applied_live` (200): Owner+ fast-path — applied immediately; the
     *     body merges the full `CapabilityToggleResponse` (new effective set
     *     + `side_effects` cascade preview).
     *   - `queued_awaiting_approval` (202): Operator — NOT applied yet; a
     *     revision is awaiting approval. The body carries only the envelope,
     *     so callers MUST narrow with `isCapabilityToggleQueued` before
     *     reading `side_effects` / `new_effective_set`.
     */
    toggle: (
      tenantId: string,
      agentName: string,
      dim: string,
      value: string,
      capId: string,
      enabled: boolean,
      reason?: string,
    ) =>
      // DATA-1: validate the toggle outcome — flipping the toggle on a
      // malformed/partial payload would mis-render the cascade or the applied
      // state on an enforcement-critical control.
      parsed(
        capabilityToggleOutcomeSchema,
        req<unknown>(
          `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/scopes/${encodeURIComponent(dim)}/${encodeURIComponent(value)}/capabilities/${encodeURIComponent(capId)}`,
          { method: "PUT", body: JSON.stringify({ enabled, reason }) },
        ),
        "capability-toggle",
      ) as Promise<import("./types").CapabilityToggleOutcome>,
    /**
     * Reset an explicit override back to the catalog default
     * (`DELETE .../capabilities/:capability_id/override`).
     */
    resetOverride: (tenantId: string, agentName: string, dim: string, value: string, capId: string) =>
      req<import("./types").CapabilityToggleResponse>(
        `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/scopes/${encodeURIComponent(dim)}/${encodeURIComponent(value)}/capabilities/${encodeURIComponent(capId)}/override`,
        { method: "DELETE" },
      ),
    /**
     * Multi-toggle (`POST .../capabilities/bulk`). Per-entry transactions,
     * 100-entry cap. Returns one `CapabilityToggleResponse` per entry.
     */
    bulk: (
      tenantId: string,
      agentName: string,
      dim: string,
      value: string,
      entries: import("./types").CapabilityBulkToggleEntry[],
    ) =>
      req<import("./types").CapabilityToggleResponse[]>(
        `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/scopes/${encodeURIComponent(dim)}/${encodeURIComponent(value)}/capabilities/bulk`,
        { method: "POST", body: JSON.stringify(entries) },
      ),
    /**
     * Toggle history for a `(scope, capability)`
     * (`GET .../capabilities/:capability_id/history`). Ordered
     * `occurred_at DESC`; `limit` clamped to 200 server-side.
     */
    history: (
      tenantId: string,
      agentName: string,
      dim: string,
      value: string,
      capId: string,
      params?: { limit?: number; before?: string },
    ) => {
      const q = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params ?? {})
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)]),
        ),
      ).toString()
      return req<import("./types").CapabilityHistoryEntry[]>(
        `/tenants/${encodeURIComponent(tenantId)}/agents/${encodeURIComponent(agentName)}/scopes/${encodeURIComponent(dim)}/${encodeURIComponent(value)}/capabilities/${encodeURIComponent(capId)}/history${q ? `?${q}` : ""}`,
      )
    },
  },

  /**
   * R36 — Customer (scope-entry) curation write path.
   *
   * The class chip ("Customer"/"Free"/"Unattributed") is derived
   * server-side from `scope_index.metadata.resolved` + `metadata.customer_tier`
   * (see the pure classifier at `crates/agentum-api/src/routes/scopes.rs:144`).
   * Until R36 there was no console write path, so every scope showed
   * "Unattributed" permanently. These two methods are that write path.
   *
   * Both routes live under the tenant-aggregate `scopes::router()`
   * (`crates/agentum-api/src/lib.rs:1655`) and are gated INLINE via
   * `require_role(OperatorRole::Operator)` — NOT the Cedar
   * `ProjectScopesRead` action layer the per-agent GET carries. The
   * read path (`api.agents.scopes`) and the per-customer Tool Usage
   * feed (`api.audit.customerTools`) already exist; this namespace only
   * adds the writes. Callers pass `tenantId` (from `project.tenant_id`),
   * the live-schema scoping `dimension`, and the raw scope `value`.
   *
   * The `dim`/`val` path segments are URL-encoded — scope values are
   * operator-curated and may contain `/`, spaces, or unicode.
   */
  customers: {
    /**
     * Set the customer classification on a scope entry
     * (`PATCH /tenants/:tid/scopes/:dim/:value`). JSONB shallow-merge —
     * only the keys sent are overwritten; omitted keys are preserved.
     * The server re-derives `class` from the merged `resolved` +
     * `customer_tier`, so the next `scopes` read reflects the new chip.
     *
     * `customer_tier` is free-form on the wire but the classifier only
     * branches on the literal `"free"`; any other resolved tier
     * collapses to the `customer` class. Returns `204 No Content`.
     */
    classify: (
      tenantId: string,
      dimension: string,
      value: string,
      input: { resolved: boolean; customer_tier: string; display_name?: string },
    ) => {
      const metadata: Record<string, unknown> = {
        resolved: input.resolved,
        customer_tier: input.customer_tier,
      }
      // Only merge `display_name` when the operator supplied a non-empty
      // value — sending `""` would clobber an existing curated name.
      if (input.display_name && input.display_name.trim() !== "") {
        metadata.display_name = input.display_name.trim()
      }
      return req<void>(
        `/tenants/${encodeURIComponent(tenantId)}/scopes/${encodeURIComponent(dimension)}/${encodeURIComponent(value)}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ metadata }),
        },
      )
    },
    /**
     * Soft-archive a scope entry
     * (`POST /tenants/:tid/scopes/:dim/:value/archive`). Sets
     * `archived_at = NOW()`; the row drops out of the default `scopes`
     * list on the next fetch. Returns `204 No Content`.
     */
    archive: (tenantId: string, dimension: string, value: string) =>
      req<void>(
        `/tenants/${encodeURIComponent(tenantId)}/scopes/${encodeURIComponent(dimension)}/${encodeURIComponent(value)}/archive`,
        { method: "POST" },
      ),
  },

  // Global user namespace. Single-user GET (includes `previous_ip`,
  // omitted from the list endpoint) + the user's recent sessions for the
  // drawer timeline. There is intentionally NO `list` here — the backend has
  // no tenant-wide `/users` route; users are always scoped to one agent via
  // `api.agents.users(id, …)`.
  users: {
    get: (wsId: string, pId: string, agent_user_id: string) =>
      req<AgentUser>(`/workspaces/${wsId}/projects/${pId}/users/${agent_user_id}`),
    sessions: (wsId: string, pId: string, agent_user_id: string, params?: { limit?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ agent_user_id: string; sessions: Session[]; limit: number }>(
        `/workspaces/${wsId}/projects/${pId}/users/${agent_user_id}/sessions${q ? `?${q}` : ""}`,
      );
    },
    /**
     * US-6 — per-user tool-usage feed for the user-drawer Activity section.
     * Per-tool aggregation + a 24h peak-usage histogram + the
     * behavior-analytics flag, over `audit_events` for the resolved
     * `agent_user_id`. Parsed through the DATA-1 Zod schema so a contract
     * drift surfaces as an explicit error rather than a blank panel.
     */
    toolUsage: (
      wsId: string,
      pId: string,
      agent_user_id: string,
      params?: { from?: string; to?: string; limit?: number },
    ) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      const path = `/workspaces/${wsId}/projects/${pId}/users/${agent_user_id}/tool-usage${q ? `?${q}` : ""}`;
      return parsed<import("./types").UserToolUsageResponse>(
        userToolUsageSchema,
        req<unknown>(path),
        path,
      );
    },
  },

  audit: {
    // Project-scoped audit list. `workspace_id` and `project_id` are part
    // of the URL, not query params (the server-side enforcement happens
    // via the route prefix). `agent_id` stays as a query param (the 1:1
    // project↔agent invariant means it's redundant today but we preserve
    // the explicit filter for forward-compat with the
    // multi-agent-per-project plan).
    list: (
      wsId: string,
      pId: string,
      // `device_id` narrows endpoint-plane reads to a single enrolled
      // device (silently ignored on the agent plane; the FE reuses one
      // query-builder across both planes — see
      // `routes/projects_audit.rs:98-102`).
      //
      // V01b: `dim` is bracket-encoded onto the URL (`?dim[<k>]=<v>`) — the
      // axum extractor cannot read it via `serde_urlencoded`, so the
      // bracket pairs are appended manually after the flat scalars.
      // U2: `q` = server-side free-text search; `include_simulated` shows
      // "Test a command" dry runs (hidden by default).
      params?: { agent_id?: string; event_type?: string; event_types?: string; from?: string; to?: string; user_email?: string; user_trust?: string; resource_id?: string; decision_source?: string; device_id?: string; agent_user_id?: string; session_id?: string; mcp_server_id?: string; user_tier?: string; limit?: number; offset?: number; tool?: string; q?: string; include_simulated?: boolean; dim?: Record<string, string> },
    ) => {
      const { dim, ...rest } = params ?? {};
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      );
      appendDimParams(search, dim);
      const q = search.toString();
      return req<AuditResponse>(`/workspaces/${wsId}/projects/${pId}/audit${q ? `?${q}` : ""}`);
    },
    /**
     * R99 — project-scoped pressure-map timeline
     * (`GET /workspaces/:ws/projects/:p/audit/timeline`). Accepts the SAME
     * filters as `list` (agent, type(s), window, user/trust/resource,
     * decision_source, identity pivots, `q`, `include_simulated`, `dim`)
     * plus the console facets the list applies to its page client-side
     * (`agent_ids`, `outcomes`, `outcome`, `risk_min`/`risk_max`,
     * `risk_bands`), aggregated server-side in ClickHouse. Scope = every
     * agent of the project, including endpoint device agents.
     */
    timeline: (
      wsId: string,
      pId: string,
      params?: ProjectAuditTimelineParams,
    ) => {
      const { dim, ...rest } = params ?? {};
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      );
      appendDimParams(search, dim);
      const q = search.toString();
      return req<ProjectAuditTimelineResponse>(`/workspaces/${wsId}/projects/${pId}/audit/timeline${q ? `?${q}` : ""}`);
    },
    // Current value of the dropped compliance-critical audit counter
    // (PolicyDeny / ApprovalGranted dropped on the lossless path by slow
    // subscribers). A non-zero total means the audit trail may be incomplete —
    // polled by the CriticalDropBanner. Viewer-gated, tenant-wide.
    criticalDropped: () =>
      req<{ total_dropped: number; timestamp: string }>(`/metrics/audit-critical-dropped`),
    // `listForAgent` removed — the `/audit/:agent_id` path conflict is
    // resolved. Callers use `list(wsId, pId, { agent_id })`.
    prune: (wsId: string, pId: string, days = 90) =>
      req<{ pruned: number; older_than_days: number }>(`/workspaces/${wsId}/projects/${pId}/audit/prune?days=${days}`, { method: "POST" }),
    /**
     * Δ-SESSIONS — customer-detail Sessions sub-tab feed. Returns an
     * aggregation per `session_id` derived from `audit_events`
     * filtered by the dim chips. Single round-trip, no client-side
     * post-filter.
     *
     * Backend: `crates/agentum-api/src/routes/projects_audit.rs::customer_sessions`,
     * Cedar-gated on `ProjectAuditRead`.
     */
    customerSessions: (
      wsId: string,
      pId: string,
      params: { agent_id?: string; from?: string; to?: string; limit?: number; dim?: Record<string, string> } = {},
    ) => {
      const { dim, ...rest } = params
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      )
      appendDimParams(search, dim)
      const q = search.toString()
      return req<import("./types").CustomerSessionsResponse>(
        `/workspaces/${wsId}/projects/${pId}/customer-sessions${q ? `?${q}` : ""}`,
      )
    },
    /**
     * Δ-TOOLS — customer-detail Tool Usage sub-tab feed. Per-tool
     * aggregation over `audit_events` filtered by the dim chips.
     * Single round-trip, sorted by event_count desc.
     */
    customerTools: (
      wsId: string,
      pId: string,
      params: { agent_id?: string; from?: string; to?: string; limit?: number; dim?: Record<string, string> } = {},
    ) => {
      const { dim, ...rest } = params
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      )
      appendDimParams(search, dim)
      const q = search.toString()
      return req<import("./types").CustomerToolUsageResponse>(
        `/workspaces/${wsId}/projects/${pId}/customer-tools${q ? `?${q}` : ""}`,
      )
    },
    // Hash-chain integrity verification.
    // Response is { valid: true, batches_checked: N } OR
    // { valid: false, break_at: <batch_id>, detail: "..." }.
    verify: (wsId: string, pId: string, params?: { from?: string; to?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ valid: boolean; batches_checked?: number; break_at?: number; detail?: string }>(
        `/workspaces/${wsId}/projects/${pId}/audit/verify${q ? `?${q}` : ""}`,
      );
    },
    // Per-event merkle inclusion proof for detail-panel Integrity tab.
    verifyEvent: (wsId: string, pId: string, eventId: string) =>
      req<{
        event_id: string;
        batch_id: number;
        merkle_root: string;
        sibling_hashes: string[];
        previous_root: string | null;
        signature: string | null;
        signing_key_id: string | null;
        signed_at: string | null;
        sequence_no: number | null;
        anchor_receipts: Array<{
          backend: "rekor" | "s3";
          log_index?: number;
          uuid?: string;
          entry_url?: string;
          bucket?: string;
          key?: string;
          version_id?: string;
        }>;
      }>(`/workspaces/${wsId}/projects/${pId}/audit/verify/${eventId}`),
    // `byTrace`, `captureStatus`, `heldSubjects` moved under
    // `api.tenant.audit.*` (cross-workspace surfaces).
    // `timeline` and `costRollup` moved under `api.workspaces.audit.*`
    // (workspace-aggregate surfaces).
  },

  analytics: {
    eventVolume: (params?: { from?: string; to?: string; bucket?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<EventVolumeResponse>(`/analytics/event-volume${q ? `?${q}` : ""}`);
    },
    topAgents: (params?: { days?: number; limit?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<TopAgentsResponse>(`/analytics/top-agents${q ? `?${q}` : ""}`);
    },
    riskDistribution: (params?: { from?: string; to?: string; agent_id?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<RiskDistributionResponse>(`/analytics/risk-distribution${q ? `?${q}` : ""}`);
    },
  },

  alerts: {
    // `rule_id` scopes the list to alerts produced by one custom alert
    // rule. `source` filters by origin: "tenant_rule" (custom rules) |
    // "system" (built-in).
    // Project-scoped. Workspace-aggregate accessor lives at
    // `api.workspaces.alerts.list(wsId, …)`; the tenant DLQ lives at
    // `api.tenant.alerts.dlq()`.
    list: (
      wsId: string,
      pId: string,
      params?: { severity?: string; from?: string; to?: string; limit?: number; acked?: boolean; rule_id?: string; source?: "tenant_rule" | "system"; dim?: Record<string, string> },
    ) => {
      const { dim, ...rest } = params ?? {}
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      );
      appendDimParams(search, dim)
      const q = search.toString()
      return req<AlertsResponse>(`/workspaces/${wsId}/projects/${pId}/alerts${q ? `?${q}` : ""}`);
    },
    ack: (wsId: string, pId: string, id: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/alerts/${id}/ack`, { method: "POST" }),
    // Task 2.1 — observability-page incident clusters. Hits the same
    // `/alerts` route with `group_by=incident`, which the backend
    // returns as `{ incidents, count }` instead of the standard
    // `AlertsResponse` shape — hence the separate method (the return
    // type fundamentally differs from `list`). Multi-value filters
    // (`fleet`, `endpoint`, `kind`) are encoded as repeatable query
    // params via `URLSearchParams.append`.
    // TODO(R41): backend route does not yet accept `group_by=incident`;
    // this client predates the wire-up. See R41-group-by-single-string.md.
    listIncidents: (params: {
      workspace_id: string;
      project_id?: string | null;
      since: string;
      until?: string | null;
      fleet?: string[];
      endpoint?: string[];
      kind?: string[];
    }) => {
      const q = new URLSearchParams();
      q.set("group_by", "incident");
      q.set("workspace_id", params.workspace_id);
      if (params.project_id) q.set("project_id", params.project_id);
      q.set("since", params.since);
      if (params.until) q.set("until", params.until);
      for (const v of params.fleet ?? []) q.append("fleet", v);
      for (const v of params.endpoint ?? []) q.append("endpoint", v);
      for (const v of params.kind ?? []) q.append("kind", v);
      return req<IncidentsResponse>(`/alerts?${q.toString()}`);
    },
    // Task 1.3 — snooze a firing for N minutes. Backend: `POST /firings/:id/snooze`
    // (shipped in Task 0.2, commit `fab447dc`). Returns `{firing_id, snoozed_until}`.
    snooze: (id: string, duration_minutes: number) =>
      req<FiringSnoozeResponse>(`/firings/${encodeURIComponent(id)}/snooze`, {
        method: "POST",
        body: JSON.stringify({ duration_minutes }),
      }),
    /**
     * `GET /workspaces/:ws/projects/:p/alerts/:alert_id`.
     * Backend handler at
     * `crates/agentum-api/src/routes/projects_alerts.rs::get_firing_detail`.
     * Gated server-side on `ProjectAlertsView`.
     */
    getProjectFiring: (wsId: string, pId: string, firingId: string) =>
      req<ProjectFiringDetail>(
        `/workspaces/${wsId}/projects/${pId}/alerts/${firingId}`,
      ),
    /**
     * Read notes —
     * `GET /workspaces/:ws/projects/:p/alerts/:alert_id/notes`.
     * `notes_md === null` when the row's notes column is NULL.
     */
    getProjectFiringNotes: (wsId: string, pId: string, firingId: string) =>
      req<FiringNotesShape>(
        `/workspaces/${wsId}/projects/${pId}/alerts/${firingId}/notes`,
      ),
    /**
     * Write notes —
     * `PUT /workspaces/:ws/projects/:p/alerts/:alert_id/notes`. Gated
     * server-side on `ProjectAlertsNotes` (split from
     * `ProjectAlertsAcknowledge`). Empty `notes_md` clears the
     * server-side row (stored as NULL).
     */
    putProjectFiringNotes: (
      wsId: string,
      pId: string,
      firingId: string,
      body: { notes_md: string },
    ) =>
      req<FiringNotesShape>(
        `/workspaces/${wsId}/projects/${pId}/alerts/${firingId}/notes`,
        { method: "PUT", body: JSON.stringify(body) },
      ),
    /**
     * Lifecycle transition + assignment —
     * `PATCH /workspaces/:ws/projects/:p/alerts/:id`.
     * Backend handler `routes/alerts.rs::patch_alert` (body
     * `PatchAlertBody { status?, assigned_to? }`). `status` moves the
     * alert through its state machine
     * (`open|investigating|resolved|false_positive|suppressed`);
     * `assigned_to` claims it for an operator (empty string clears the
     * assignment). Either field may be omitted ("leave alone").
     */
    transition: (
      wsId: string,
      pId: string,
      id: string,
      body: { status?: import("./types").AlertStatus; assigned_to?: string },
    ) =>
      req<{ alert_id: string; updated: boolean }>(
        `/workspaces/${wsId}/projects/${pId}/alerts/${encodeURIComponent(id)}`,
        { method: "PATCH", body: JSON.stringify(body) },
      ),
    /**
     * Bulk lifecycle transition —
     * `POST /workspaces/:ws/alerts/bulk-transition`.
     * Backend handler `routes/alerts.rs::bulk_transition` (body
     * `BulkTransitionBody { alert_ids, status }`, max 500). Workspace-
     * scoped: alerts outside the workspace are silently filtered, so
     * `updated` may be < `requested`.
     */
    bulkTransition: (
      wsId: string,
      body: { alert_ids: string[]; status: import("./types").AlertStatus },
    ) =>
      req<{ updated: number; requested: number }>(
        `/workspaces/${wsId}/alerts/bulk-transition`,
        { method: "POST", body: JSON.stringify(body) },
      ),
    /**
     * Suppress an alert. There is no dedicated `/alerts/:id/suppress`
     * route any more (the flat path was deleted in the scoped-route
     * migration); suppression is a lifecycle transition to the
     * `"suppressed"` status via the scoped PATCH above. This wrapper
     * keeps the call-site ergonomics for the single-alert suppress
     * action on the alerts list / firing detail.
     */
    suppress: (wsId: string, pId: string, id: string) =>
      req<{ alert_id: string; updated: boolean }>(
        `/workspaces/${wsId}/projects/${pId}/alerts/${encodeURIComponent(id)}`,
        { method: "PATCH", body: JSON.stringify({ status: "suppressed" }) },
      ),
  },

  // Custom alert-rule engine CRUD + simulator + backtest.
  // Routes are nested under /api/v1/alert-rules and reach the Rust
  // backend through the same BFF/proxy.ts HMAC path as every other
  // /api/v1/* call (no per-route allowlist exists — proxy.ts injects the
  // operator header for any /api/v1/ prefix).
  alertRules: {
    /**
     * The authoritative DSL catalog (event_types, fields w/
     * enum_values, ops, metrics, planes). Process-static on the
     * backend, so the builder fetches it once with a long staleTime
     * and renders every picker from it (never a hard-coded FE list).
     */
    schema: () => req<AlertRuleSchema>(`/alert-rules/schema`),
    list: (params?: AlertRulesListParams) => {
      const q = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params ?? {})
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)]),
        ),
      ).toString();
      return req<AlertRulesListResponse>(`/alert-rules${q ? `?${q}` : ""}`);
    },
    get: (id: string) => req<AlertRule>(`/alert-rules/${encodeURIComponent(id)}`),
    upsert: (id: string, body: UpsertAlertRuleRequest) =>
      req<AlertRule>(`/alert-rules/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    remove: (id: string) =>
      req<void>(`/alert-rules/${encodeURIComponent(id)}`, { method: "DELETE" }),
    /**
     * Single-event dry-run: `{ rule, event }` → `{ would_fire }`. The
     * backend evaluates the compiled predicate against exactly one
     * synthetic event; callers fan out over a batch client-side.
     */
    test: (body: AlertRuleTestRequest) =>
      req<AlertRuleTestResponse>(`/alert-rules/test`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    /**
     * Server-authoritative live log-match. ONE call: the backend
     * evaluates the draft predicate against the most recent `limit`
     * audit events and returns the authoritative `{matched,total,
     * window,samples}`. Replaces the old client-side `audit.list` +
     * per-event `/test` fan-out (which silently swallowed per-call
     * errors under rate-limiting → wrong counts in a security product).
     */
    preview: (body: AlertRulePreviewRequest, signal?: AbortSignal) =>
      req<AlertRulePreviewResponse>(`/alert-rules/preview`, {
        method: "POST",
        body: JSON.stringify(body),
        signal,
      }),
    /** Historical replay over [from, to] — would_fire_count + sparkline. */
    backtest: (id: string, body: AlertRuleBacktestRequest) =>
      req<AlertRuleBacktestResponse>(
        `/alert-rules/${encodeURIComponent(id)}/backtest`,
        { method: "POST", body: JSON.stringify(body) },
      ),
    /**
     * Approximate set of audit events that contributed to a
     * rule-sourced alert in [from, to]. `approximate:true` always; the
     * engine's occurrence_count is authoritative (response carries a
     * `note` the UI renders verbatim).
     */
    evidence: (ruleId: string, params: AlertEvidenceQuery) => {
      const q = new URLSearchParams(
        Object.fromEntries(
          Object.entries({
            from: params.from,
            to: params.to,
            limit: params.limit,
          })
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)]),
        ),
      ).toString()
      return req<AlertEvidence>(
        `/alert-rules/${encodeURIComponent(ruleId)}/evidence${q ? `?${q}` : ""}`,
      )
    },
  },

  // Alert suppression-rule CRUD (R42 / R37). Routes are mounted flat at
  // `/api/v1/suppression-rules` (tenant-scoped via the operator HMAC —
  // the BFF never sends a tenant body field). All four verbs reach the
  // Rust backend through the same proxy.ts HMAC path as every /api/v1/*
  // call. The list returns ALL rules (incl. inactive/expired) so the
  // dashboard can show the full set.
  suppressionRules: {
    list: () => req<SuppressionRule[]>(`/suppression-rules`),
    get: (id: string) =>
      req<SuppressionRule>(`/suppression-rules/${encodeURIComponent(id)}`),
    create: (body: CreateSuppressionRuleBody) =>
      req<SuppressionRule>(`/suppression-rules`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    /** PATCH toggles `is_active` only (criteria edits are delete+create). */
    update: (id: string, body: { is_active: boolean }) =>
      req<{ updated: string; is_active: boolean }>(
        `/suppression-rules/${encodeURIComponent(id)}`,
        { method: "PATCH", body: JSON.stringify(body) },
      ),
    remove: (id: string) =>
      req<{ deleted: string }>(
        `/suppression-rules/${encodeURIComponent(id)}`,
        { method: "DELETE" },
      ),
  },

  hitl: {
    // Project-scoped operator HITL surface. The SDK-callable
    // `/hitl/agent/*` paths stay flat and are not in this client.
    // Workspace-aggregate variant lives at `api.workspaces.hitl.list`.
    list: (wsId: string, pId: string, params?: { limit?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<HitlResponse>(`/workspaces/${wsId}/projects/${pId}/hitl/requests${q ? `?${q}` : ""}`);
    },
    decide: (wsId: string, pId: string, id: string, approved: boolean, reason?: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/hitl/requests/${id}/decide`, {
        method: "POST",
        // decided_by is extracted server-side from the verified operator identity header
        body: JSON.stringify({ approved, reason }),
      }),
  },

  sessions: {
    // Operator-plane sessions list. SDK-callable
    // `/sessions/:id/heartbeat`, `/sessions/:id/cost`, and the
    // SDK-side `/sessions/:id/end` per the carve-out stay flat (not
    // exposed here).
    list: (
      wsId: string,
      pId: string,
      // DATA-3: `offset` enables server-side paging (backend list_sessions
      // already accepts it + returns `total`), replacing the limit:500
      // client-slice that hid session 501+ in a security console.
      params?: { agent_id?: string; status?: string; limit?: number; offset?: number; user_id?: string; user_email?: string; user_trust?: string },
    ) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<SessionsResponse>(`/workspaces/${wsId}/projects/${pId}/sessions${q ? `?${q}` : ""}`);
    },
    // Force-end (operator-plane). The backend route is
    // `DELETE /workspaces/{ws}/projects/{p}/sessions/{id}`
    // (crates/agentum-api/src/routes/sessions.rs) — there is NO `/end`
    // sub-path, and the SDK-side `POST /sessions/:id/end` carve-out stays
    // flat (not exposed here). Force-end transitions active→ended in PG +
    // Scylla (dual-write) and revokes the session JWT.
    end:    (wsId: string, pId: string, id: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/sessions/${id}`, { method: "DELETE" }),
    replay: (wsId: string, pId: string, id: string) =>
      req<{ session_id: string; events: ReplayEvent[] }>(`/workspaces/${wsId}/projects/${pId}/sessions/${id}/replay`),
  },

  shadow: {
    // Tenant-aggregate shadow-agent detection (`/shadow`). Reads unregistered
    // agents observed at the gateway probe; `promote` marks one as known.
    list:    () => req<ShadowResponse>(`/shadow`),
    promote: (id: string) => req<ShadowPromoteResponse>(`/shadow/${id}/promote`, { method: "POST" }),
  },

  /**
   * Endpoint shell commands (observe → allow). Every response is Zod-parsed
   * (`lib/shell-commands.ts`) — these drive grant decisions. Non-2xx bodies
   * surface as `ApiStatusError` (`.status`, `.body`) so callers can render the
   * 422 per-action refusals and 409 stale-revision conflicts.
   */
  endpointCommands: {
    /** `GET …/endpoint/observed-commands` (Task C). */
    observed: (
      wsId: string,
      pId: string,
      params?: { agent_id?: string; device_id?: string; since?: string; limit?: number },
    ): Promise<ShellObservedCommandsResponse> => {
      const sp = new URLSearchParams()
      if (params?.agent_id) sp.set("agent_id", params.agent_id)
      if (params?.device_id) sp.set("device_id", params.device_id)
      if (params?.since) sp.set("since", params.since)
      if (params?.limit !== undefined) sp.set("limit", String(params.limit))
      const qs = sp.toString()
      const path = `/workspaces/${wsId}/projects/${pId}/endpoint/observed-commands${qs ? `?${qs}` : ""}`
      return parsed(shellSchemas.observedCommandsResponseSchema, req<unknown>(path), "observed-commands")
    },
    /** `POST …/endpoint/allow-commands` (Task E). 200 applied / 202 queued. */
    allow: (wsId: string, pId: string, body: ShellAllowCommandsRequest): Promise<ShellAllowCommandsResponse> =>
      parsed(
        shellSchemas.allowCommandsResponseSchema,
        req<unknown>(`/workspaces/${wsId}/projects/${pId}/endpoint/allow-commands`, {
          method: "POST",
          body: JSON.stringify(body),
        }),
        "allow-commands",
      ),
    /**
     * `POST …/endpoint/allow-commands` with `dry_run: true` (Task H2): the
     * server's exact Cedar diff, full proposed text and `will_self_approve`
     * prediction, with no revision, approval or audit written.
     */
    allowDryRun: (wsId: string, pId: string, body: ShellAllowCommandsRequest): Promise<ShellAllowDryRun> =>
      parsed(
        shellSchemas.allowDryRunSchema,
        req<unknown>(`/workspaces/${wsId}/projects/${pId}/endpoint/allow-commands`, {
          method: "POST",
          body: JSON.stringify({ ...body, dry_run: true }),
        }),
        "allow-commands-dry-run",
      ),
    /** `POST …/policies/simulate-shell` (Task F). */
    simulate: (wsId: string, pId: string, body: ShellSimulateRequest): Promise<ShellSimulateResponse> =>
      parsed(
        shellSchemas.simulateShellResponseSchema,
        req<unknown>(`/workspaces/${wsId}/projects/${pId}/policies/simulate-shell`, {
          method: "POST",
          body: JSON.stringify(body),
        }),
        "simulate-shell",
      ),
  },

  /** Tenant shell-catalog tier overrides (Task D; TenantOwner/SuperAdmin). */
  shellCatalog: {
    /**
     * `GET /shell-catalog?tool=` (Task H2) — the effective command catalog
     * (catalog + tenant overrides). Honours the server ETag: a conditional
     * `If-None-Match` revalidation returns the cached parse on 304.
     */
    list: (tool?: string): Promise<ShellCatalogResponse> => fetchShellCatalog(tool),
    listOverrides: () =>
      parsed(shellSchemas.overridesListSchema, req<unknown>(`/tenant/shell-catalog/overrides`), "shell-catalog-overrides"),
    /**
     * Non-throwing variant of `listOverrides` (G-1). Catalog overrides are
     * Owner/SuperAdmin-only server-side, so a tenant Admin viewing Tenant
     * settings → Governance gets a 403 here. That page renders under the
     * global `<AccessDeniedBoundary>`; letting the thrown `AccessDeniedError`
     * reach the query's error state would take over the WHOLE governance
     * page instead of degrading just this one panel. This swallows ONLY the
     * 403, returning `{ restricted: true }` so the panel can show an
     * "Owner only" note inline while the governance switches above it keep
     * working. Non-403 errors still throw.
     */
    listOverridesSafe: async (): Promise<{
      catalog_version: string;
      overrides: ShellOverrideRow[];
      restricted: boolean;
    }> => {
      try {
        const r = await parsed(
          shellSchemas.overridesListSchema,
          req<unknown>(`/tenant/shell-catalog/overrides`),
          "shell-catalog-overrides",
        );
        return { ...r, restricted: false };
      } catch (err) {
        if (err instanceof AccessDeniedError) {
          return { catalog_version: "", overrides: [], restricted: true };
        }
        throw err;
      }
    },
    getOverride: (action: string) =>
      parsed(
        shellSchemas.overrideViewSchema,
        req<unknown>(`/tenant/shell-catalog/overrides/${encodeURIComponent(action)}`),
        "shell-catalog-override",
      ),
    putOverride: (action: string, body: { tier: "low" | "medium" | "high"; reason?: string }) =>
      parsed(
        shellSchemas.overrideWriteResponseSchema,
        req<unknown>(`/tenant/shell-catalog/overrides/${encodeURIComponent(action)}`, {
          method: "PUT",
          body: JSON.stringify(body),
        }),
        "shell-catalog-override-put",
      ),
    deleteOverride: (action: string, body: { reason?: string }) =>
      parsed(
        shellSchemas.overrideWriteResponseSchema,
        req<unknown>(`/tenant/shell-catalog/overrides/${encodeURIComponent(action)}`, {
          method: "DELETE",
          body: JSON.stringify(body),
        }),
        "shell-catalog-override-delete",
      ),
  },

  policies: {
    // Project-scoped operator surface.
    simulate: (wsId: string, pId: string, body: PolicySimulateRequest) =>
      req<PolicySimulateResponse>(`/workspaces/${wsId}/projects/${pId}/policies/simulate`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    list: (wsId: string, pId: string) =>
      req<{ policies: { name: string; size_bytes: number }[]; total: number }>(`/workspaces/${wsId}/projects/${pId}/policies`),
    /**
     * SDK central-fallback contract — DO NOT migrate to scoped paths.
     * Backend handler remains at `policies.rs:2173-2174`. Renamed from
     * `api.policies.get` to make the SDK-style flat path unmissable
     * (operator UI should use `applyDeclarative` instead).
     */
    getForAgent: (agentId: string) =>
      req<{ agent_id: string; policy: string | null; message?: string }>(`/policies/${agentId}`),
    /** SDK central-fallback partner of `getForAgent`. STAYS FLAT. */
    updateForAgent: (agentId: string, policy: string) =>
      req<unknown>(`/policies/${agentId}`, { method: "PUT", body: JSON.stringify({ policy }) }),
    // Operator raw-Cedar write path. Project-scoped (ProjectPoliciesWrite-gated),
    // routes through the revisions orchestrator. Returns the SAME envelope as
    // `applyDeclarative` — `{ queued: true }` on the approval path or
    // `{ written: true, reloaded: true, policy_warnings? }` on fast-apply,
    // merged with the ProposalOutcome envelope (WD4). The flat `updateForAgent`
    // above stays for SDK central-fallback back-compat.
    // `expectedBase` (Task H2 CAS): fingerprint of the live policy the edit was
    // based on (`policyFingerprint`); a mismatch is a 409 `stale_base` and
    // nothing is proposed.
    updateForProject: (wsId: string, pId: string, agentId: string, policy: string, expectedBase?: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/policies/raw/${agentId}`, {
        method: "PUT",
        body: JSON.stringify(expectedBase ? { policy, expected_base_sha256: expectedBase } : { policy }),
      }),
    // Compile + apply a declarative policy. Server returns the compiled
    // Cedar source so the visual builder can show the authoritative
    // output after Apply.
    applyDeclarative: (wsId: string, pId: string, agentId: string, spec: DeclarativePolicySpec) =>
      req<ApplyDeclarativePolicyResponse>(`/workspaces/${wsId}/projects/${pId}/policies/declarative/${agentId}`, {
        method: "POST",
        body: JSON.stringify(spec),
      }),
    // OpenAPI / Swagger import. Returns a preview (dry_run=true)
    // by default; callers flip `dry_run=false` to persist in the same round-trip.
    importOpenApi: (wsId: string, pId: string, body: OpenApiImportRequest) =>
      req<OpenApiImportResponse>(`/workspaces/${wsId}/projects/${pId}/policies/import-openapi`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    // The `proposals` namespace was removed. The backend handlers now
    // return 410 Gone; Cedar change governance lives in the Revisions API
    // (`api.revisions.*`). Callers that previously created / approved /
    // rejected / withdrew a policy proposal should switch to direct policy
    // edits, which the Revisions stream captures.
  },

  vault: {
    leases: (wsId: string, pId: string, params?: { agent_id?: string; limit?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ leases: LeaseRecord[]; total: number }>(`/workspaces/${wsId}/projects/${pId}/vault/leases${q ? `?${q}` : ""}`);
    },
    issue: (
      wsId: string,
      pId: string,
      agent_id: string,
      service_name: string,
      opts?: { ttlSeconds?: number; nonExpiring?: boolean }
    ) =>
      req<{ lease_id: string; value: string; expires_at: string; credential_type: string; header_name: string; backend: string; non_expiring?: boolean }>(
        `/workspaces/${wsId}/projects/${pId}/vault/issue`,
        {
          method: "POST",
          body: JSON.stringify({
            agent_id,
            service_name,
            ttl_seconds: opts?.ttlSeconds,
            non_expiring: opts?.nonExpiring,
          }),
        }
      ),
    /**
     * Z31 — `POST /vault/credentials` now routes through the Revisions
     * orchestrator. On `applied_live` the body merges the legacy
     * `{ cred_id, stored }` payload with the `{ outcome, revision_id }`
     * envelope; on `queued_awaiting_approval` only the envelope is
     * returned. Typed as `unknown` so callers must narrow via the
     * `ProposalOutcome` discriminator before reading either field.
     */
    store: (wsId: string, pId: string, agent_id: string, service_name: string, secret_value: string, cred_type: string) =>
      req<unknown>(
        `/workspaces/${wsId}/projects/${pId}/vault/credentials`,
        { method: "POST", body: JSON.stringify({ agent_id, service_name, secret_value, cred_type }) }
      ),
    revoke: (wsId: string, pId: string, leaseId: string) =>
      req<unknown>(`/workspaces/${wsId}/projects/${pId}/vault/leases/${leaseId}`, { method: "DELETE" }),
    revokeAgent: (wsId: string, pId: string, agentId: string) =>
      req<{ revoked: number; agent_id: string }>(`/workspaces/${wsId}/projects/${pId}/vault/revoke-agent/${agentId}`, { method: "POST" }),
    credentials: (wsId: string, pId: string, params?: { agent_id?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ credentials: CredentialRecord[]; total: number }>(`/workspaces/${wsId}/projects/${pId}/vault/credentials${q ? `?${q}` : ""}`);
    },
  },

  orphans: {
    // Workspace-aggregate (`/workspaces/{ws}/orphans`).
    list: (wsId: string, thresholdDays?: number) => {
      const q = thresholdDays ? `?threshold_days=${thresholdDays}` : "";
      return req<OrphansResponse>(`/workspaces/${wsId}/orphans${q}`);
    },
    detect: (wsId: string, thresholdDays?: number) => {
      const q = thresholdDays ? `?threshold_days=${thresholdDays}` : "";
      return req<{ orphans: OrphanAgent[]; total: number; alerts_created: number }>(`/workspaces/${wsId}/orphans/detect${q}`, { method: "POST" });
    },
  },

  mcp: {
    sessions: (wsId: string, pId: string, params?: { limit?: number; offset?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ sessions: McpSession[]; total: number; offset: number; limit: number }>(`/workspaces/${wsId}/projects/${pId}/mcp/sessions${q ? `?${q}` : ""}`);
    },
    terminate: (wsId: string, pId: string, id: string) =>
      req<{ session_id: string; terminated: boolean }>(`/workspaces/${wsId}/projects/${pId}/mcp/sessions/${id}/terminate`, { method: "POST" }),
    toolCalls: (wsId: string, pId: string, params?: { limit?: number; offset?: number }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<{ tool_calls: McpToolCall[]; total: number; allow_count: number; deny_count: number; offset: number; limit: number }>(`/workspaces/${wsId}/projects/${pId}/mcp/tool-calls${q ? `?${q}` : ""}`);
    },
    // ── R5 / US-8 — per-scope MCP allowlist + custom-MCP proposal review ──────
    //
    // R95-4 — the API mounts these FLAT (`routes/mcp_access.rs::router`,
    // merged at `/api/v1/agents/:agent_id/...`, Cedar-gated per agent via
    // `require_project_action_for_agent`). The old
    // `/workspaces/:ws/projects/:p/...` paths 404'd. `wsId` / `pId` stay in
    // the signatures for call-site symmetry.
    //
    // Operator-only console surface (the agent's end users never see this).
    // Consumes the US-7c routes (`06423358`). Every response is Zod-parsed at
    // the boundary via `parsed<T>` so a malformed envelope throws the typed
    // ResponseShapeError (→ scope boundary's "data format changed" state)
    // rather than a bare crash.
    //
    // `GET .../agents/:id/mcp-catalog?scope_dimension=&scope_value=` — the
    // per-scope catalog. Every row is a server the AGENT GRANT permits (the
    // SUBSET constraint is enforced server-side: a non-granted server never
    // appears), tagged with the current per-scope selection.
    catalog: (
      wsId: string,
      pId: string,
      agentId: string,
      params: { scope_dimension: import("./types").McpScopeDimension; scope_value: string },
    ): Promise<import("./types").McpCatalogResponse> => {
      const q = new URLSearchParams({
        scope_dimension: params.scope_dimension,
        scope_value: params.scope_value,
      }).toString();
      return parsed(
        mcpCatalogResponseSchema,
        req<unknown>(
          `/agents/${encodeURIComponent(agentId)}/mcp-catalog?${q}`,
        ),
        "mcp-catalog",
      );
    },
    // `PUT .../agents/:id/mcp-access` — replace the per-scope allowlist. The
    // `entries` are the SELECTED servers + their per-server tool slice;
    // `fence_mode` toggles strict fencing (deny anything not allow-listed).
    setAccess: (
      wsId: string,
      pId: string,
      agentId: string,
      body: import("./types").SetMcpAccessRequest,
    ): Promise<import("./types").SetMcpAccessResponse> =>
      parsed(
        setMcpAccessResponseSchema,
        req<unknown>(
          `/agents/${encodeURIComponent(agentId)}/mcp-access`,
          {
            method: "PUT",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          },
        ),
        "mcp-access",
      ),
    // `GET .../agents/:id/mcp-proposals?status=pending` — custom-MCP servers a
    // user configured INSIDE the agent that the engine OBSERVED (the
    // observe→govern loop; NOT operator-added).
    proposals: (
      wsId: string,
      pId: string,
      agentId: string,
      params?: { status?: "pending" | "approved" | "denied" },
    ): Promise<import("./types").McpProposalsResponse> => {
      const status = params?.status ?? "pending";
      return parsed(
        mcpProposalsResponseSchema,
        req<unknown>(
          `/agents/${encodeURIComponent(agentId)}/mcp-proposals?status=${encodeURIComponent(status)}`,
        ),
        "mcp-proposals",
      );
    },
    // `POST .../mcp-proposals/:id/approve` — promote an observed server into the
    // governed allowlist, optionally narrowing tools / re-scoping.
    approveProposal: (
      wsId: string,
      pId: string,
      agentId: string,
      proposalId: string,
      body?: import("./types").ApproveMcpProposalRequest,
    ): Promise<import("./types").McpProposalDecisionResponse> =>
      parsed(
        mcpProposalDecisionResponseSchema,
        req<unknown>(
          `/agents/${encodeURIComponent(agentId)}/mcp-proposals/${encodeURIComponent(proposalId)}/approve`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body ?? {}),
          },
        ),
        "mcp-proposal-approve",
      ),
    // `POST .../mcp-proposals/:id/deny` — reject an observed server (optional
    // operator reason recorded for the audit trail).
    denyProposal: (
      wsId: string,
      pId: string,
      agentId: string,
      proposalId: string,
      body?: import("./types").DenyMcpProposalRequest,
    ): Promise<import("./types").McpProposalDecisionResponse> =>
      parsed(
        mcpProposalDecisionResponseSchema,
        req<unknown>(
          `/agents/${encodeURIComponent(agentId)}/mcp-proposals/${encodeURIComponent(proposalId)}/deny`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body ?? {}),
          },
        ),
        "mcp-proposal-deny",
      ),
    servers: {
      // MCP-REDESIGN Phase 3 — the registry is PROJECT-scoped. Passing
      // `pId` appends `?project_id=<pId>` so the backend
      // (`GET /mcp/servers?project_id=…`, Phase 1) returns only servers
      // registered for this project. `wsId` is accepted for signature
      // symmetry with the other `servers.*` methods; the flat `/mcp/servers`
      // route resolves the workspace from the operator HMAC + project filter.
      list: (wsId?: string, pId?: string) =>
        req<{ servers: McpServer[]; total: number }>(
          `/mcp/servers${pId ? `?project_id=${encodeURIComponent(pId)}` : ""}`
        ),
      get: (wsId: string, pId: string, id: string) =>
        req<McpServer>(`/mcp/servers/${id}`),
      register: (wsId: string, pId: string, body: {
        name: string;
        description?: string;
        url: string;
        auth_type?: string;
        auth_header_name?: string;
        api_key?: string;
        status?: string;
        // OAuth 2.0 client-credentials.
        oauth_client_id?: string;
        oauth_client_secret?: string;
        oauth_token_url?: string;
        oauth_scopes?: string;
        // External secrets manager.
        // Defaults to "static" if omitted. Mutually exclusive with OAuth.
        credential_source?: "static" | "aws_sm" | "hashicorp" | "azure_kv";
        credential_ref?: string;
        credential_cache_ttl_seconds?: number;
      }) =>
        req<{
          server_id: string; name: string; url: string; auth_type: string;
          status: string; has_api_key: boolean; has_oauth_config?: boolean;
          oauth_token_url?: string | null; oauth_scopes?: string | null;
          credential_source?: string | null; credential_ref?: string | null;
          credential_cache_ttl_seconds?: number | null; has_external_credential?: boolean;
          created_at: string;
        }>(
          // MCP-REDESIGN Phase 3 fix — registering from a PROJECT page scopes the
          // server to that project (`project_id`), so it appears in this
          // project-scoped registry. Without this the server lands tenant-wide
          // (project_id NULL) and is invisible here (the "register → still empty"
          // bug). `project_id` is omitted when `pId` is absent (tenant-wide).
          `/mcp/servers`,
          { method: "POST", body: JSON.stringify({ ...body, project_id: pId || undefined }) }
        ),
      update: (wsId: string, pId: string, id: string, body: Partial<{ name: string; description: string; url: string; auth_type: string; auth_header_name: string; api_key: string; status: string }>) =>
        req<McpServer>(`/mcp/servers/${id}`, { method: "PUT", body: JSON.stringify(body) }),
      delete: (wsId: string, pId: string, id: string) =>
        req<{ deleted: boolean }>(`/mcp/servers/${id}`, { method: "DELETE" }),
      grantAccess: (wsId: string, pId: string, serverId: string, body: { agent_id: string; allowed_tools?: string[] }) =>
        req<{ server_id: string; agent_id: string; allowed_tools: string[]; created_at: string }>(
          `/mcp/servers/${serverId}/access`, { method: "POST", body: JSON.stringify(body) }
        ),
      revokeAccess: (wsId: string, pId: string, serverId: string, agentId: string) =>
        req<{ revoked: boolean }>(`/mcp/servers/${serverId}/access/${agentId}`, { method: "DELETE" }),
      listAccess: (wsId: string, pId: string, serverId: string) =>
        req<{ access: { server_id: string; agent_id: string; allowed_tools: string[]; created_at: string }[]; total: number }>(
          `/mcp/servers/${serverId}/access`
        ),
      /**
       * The per-agent endpoint dropped the `/agents/:agent_id` path
       * segment in favor of the project-wide list filtered server-side
       * by `agent_id`. Callers that need to scope to one agent still pass
       * the id; callers that want the project-wide list use
       * `servers.list(wsId, pId)`.
       */
      listAgentServers: (wsId: string, pId: string, agentId: string) =>
        req<{ servers: McpServer[]; total: number }>(`/mcp/agents/${agentId}/servers`),
      /**
       * MCP-SEE-2 — the agent's SELF-DECLARED MCP inventory reconciled against
       * the grant tables. Unlike `listAgentServers` (the granted allowlist),
       * this surfaces EVERY server the agent declared via the SDK, each tagged
       * with an `enforcement_state` so the operator can SEE reach drift
       * (`observed-ungoverned`). Read-only: this never creates a grant.
       *
       * `GET /mcp/agents/:id/declared`; handler `list_declared_servers`
       * (`crates/agentum-api/src/routes/mcp_servers.rs`). The payload is
       * Zod-parsed at this boundary — a malformed envelope throws here rather
       * than leaking into the reach-view renderer.
       */
      listDeclared: (agentId: string): Promise<DeclaredMcpServersResponse> =>
        // DATA-1: route through parsed<T> so a malformed envelope throws the
        // typed ResponseShapeError (→ scope boundary's "data format changed"
        // state), not a bare ZodError that renders as a generic crash.
        parsed(
          declaredMcpServersResponseSchema,
          req<unknown>(`/mcp/agents/${agentId}/declared`),
          "mcp-declared",
        ),
    },
  },

  devices: {
    // `GET /devices` accepts optional `workspace_id` + `project_id` query
    // params. Sending `project_id` without `workspace_id` returns 400
    // `workspace_id_required_with_project_id`; both `None` returns devices
    // the operator can see across the tenant (scoped server-side via
    // `allowed_project_ids_for_devices`). The params object is optional to
    // preserve the zero-arg calling convention for tenant-wide consumers.
    list: (params?: { workspace_id?: string; project_id?: string }) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<DevicesResponse>(`/devices${q ? `?${q}` : ""}`);
    },
    get: (id: string) => withValidatedEnforcement(req<Device>(`/devices/${id}`)),
    /**
     * VG-16 — move a device into a fleet (or clear it back to
     * "Individual"). `PATCH /devices/:device_id` with body
     * `{ fleet_id: "<uuid>" | null }`. Backend handler
     * `set_device_fleet` at `crates/agentum-api/src/routes/device.rs:686`
     * gates inline on `Action::ProjectDevicesWrite` and returns 404 when
     * the target fleet belongs to a project that does not host the device
     * (foreign-project) — surface that as an error to the operator.
     * Response echoes `{ device_id, fleet_id }`.
     */
    setFleet: (deviceId: string, fleetId: string | null) =>
      req<{ device_id: string; fleet_id: string | null }>(`/devices/${deviceId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fleet_id: fleetId }),
      }),
    /**
     * A5 — computed `ShieldHealth` for a single device. Backend:
     * `GET /devices/:device_id/health`. Mirrors the Rust `ShieldHealth`
     * struct in `crates/agentum-core/src/models/shield_health.rs`.
     */
    health: (id: string) => req<ShieldHealth>(`/devices/${id}/health`),
    policy: (id: string) => req<DeviceToolPolicy>(`/devices/${id}/policy`),
    updatePolicy: (id: string, body: UpdateDevicePolicyRequest) =>
      req<{ device_id: string; policy_version: string; updated: boolean }>(`/devices/${id}/policy`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    sendDirective: (id: string, directive: "pause" | "resume" | "terminate") =>
      req<{ device_id: string; directive: string; sessions_affected: number }>(`/devices/${id}/directive`, {
        method: "POST",
        body: JSON.stringify({ directive }),
      }),
    accessRequests: (id: string) => req<McpAccessRequest[]>(`/devices/${id}/access-requests`),
    decideAccess: (deviceId: string, requestId: string, approved: boolean, reason?: string) =>
      req<{ request_id: string; status: string; decided_by: string }>(
        `/devices/${deviceId}/access-requests/${requestId}/decide`,
        { method: "POST", body: JSON.stringify({ approved, reason }) }
      ),
    /**
     * Merged per-device timeline.
     * `GET /workspaces/:ws/projects/:p/devices/:device_id/timeline`.
     * Backend handler at
     * `crates/agentum-api/src/routes/projects_devices_timeline.rs:233`.
     * Cursor-paginated; opaque base64 cursor on `next_cursor`.
     */
    timeline: (
      wsId: string,
      pId: string,
      deviceId: string,
      params?: { cursor?: string; limit?: number; from?: string; to?: string },
    ) => {
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<DeviceTimelineResponse>(
        `/workspaces/${wsId}/projects/${pId}/devices/${deviceId}/timeline${q ? `?${q}` : ""}`,
      );
    },
  },

  /**
   * Phase 3 Task 3.2 — fleet CRUD under a project. Backend lives in
   * `crates/agentum-api/src/routes/fleets.rs`; mounted at
   * `/workspaces/:ws/projects/:p/fleets[/:fleet_id]`. Only `list` is
   * wired today (Task 3.3 surface). `get` / `create` / `rename` follow in
   * subsequent tasks; add them here when those frontend surfaces land so
   * the namespace stays the single source of truth.
   */
  /**
   * R09 (issue #9) — engine version policy. The project policy is the
   * default; a fleet's non-null fields override it. Devices with
   * `auto_upgrade` move themselves to `target_version` (signed by central,
   * verified on the device); `min_version` is the floor the console flags.
   */
  enginePolicy: {
    getProject: (workspaceId: string, projectId: string) =>
      req<EnginePolicy>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/engine-policy`,
      ),
    putProject: (workspaceId: string, projectId: string, body: EnginePolicyUpdate) =>
      req<EnginePolicy>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/engine-policy`,
        { method: "PUT", body: JSON.stringify(body) },
      ),
    putFleet: (
      workspaceId: string,
      projectId: string,
      fleetId: string,
      body: EnginePolicyUpdate,
    ) =>
      req<{ fleet_id: string; effective: EnginePolicy }>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/fleets/${encodeURIComponent(fleetId)}/engine-policy`,
        { method: "PUT", body: JSON.stringify(body) },
      ),
  },
  fleets: {
    /** GET /workspaces/:ws/projects/:p/fleets → lightweight `Fleet[]`. */
    list: (workspaceId: string, projectId: string) =>
      req<Fleet[]>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/fleets`,
      ),
    /**
     * GET /workspaces/:ws/projects/:p/fleets/:fleet_id → `FleetDetail` with
     * rollup counts (`device_count`, `degraded_count`) and a capped device
     * list (≤ `FLEET_DEVICE_LIST_LIMIT` = 200). Phase 3 Task 3.4.
     */
    get: (workspaceId: string, projectId: string, fleetId: string) =>
      req<FleetDetail>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/fleets/${encodeURIComponent(fleetId)}`,
      ),
    /**
     * PATCH /workspaces/:ws/projects/:p/fleets/:fleet_id → renames the fleet.
     * Backend returns the lightweight `Fleet` shape (no rollup), so callers
     * that need refreshed counts must invalidate the detail key as well.
     * Returns 409 if the new name collides with another fleet in the same
     * project; surface the inline error to the operator. Phase 3 Task 3.4.
     */
    rename: (
      workspaceId: string,
      projectId: string,
      fleetId: string,
      name: string,
    ) =>
      req<Fleet>(
        `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(
          projectId,
        )}/fleets/${encodeURIComponent(fleetId)}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name }),
        },
      ),
  },

  // Endpoint-plane audit: signed segments + decoded row events shipped by
  // Shield daemons. Backend lives in
  // crates/agentum-api/src/routes/endpoint_logs.rs and routes are nested
  // under /api/v1 alongside /devices.
  endpointAudit: {
    /** Last N accepted segments (Ring) or durable row events (window >1h). */
    recent: (params?: EndpointRecentQuery) => {
      const q = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params ?? {})
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)])
        )
      ).toString()
      return req<EndpointRecentResponse>(`/logs/recent${q ? `?${q}` : ""}`)
    },
    /**
     * Per-event read from the ClickHouse durable store. Unlike
     * `recent`, which switches between Ring (segments) and Durable
     * (events) by window size, `events` is always Durable and always
     * returns the same envelope shape. Default window is the last 24h.
     */
    events: (params?: EndpointEventsBodySearchQuery) => {
      const q = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params ?? {})
            .filter(([, v]) => v != null && `${v}` !== "")
            .map(([k, v]) => [k, String(v)])
        )
      ).toString()
      return req<EndpointEventsResponse>(`/logs/events${q ? `?${q}` : ""}`)
    },
    /** Per-chain summary (tenant + device + pubkey fingerprint). */
    devices: () => req<EndpointDeviceSummary[]>(`/logs/devices`),
    /** Reset a stuck chain (admin-only). */
    resetChain: (body: { tenant_id: string; device_id: string; pubkey_hex?: string; pubkey_fingerprint?: string }) =>
      req<{ tenant_id: string; device_id: string; pubkey_hex: string; previous_last_seq: number; previous_last_merkle_root_hex: string }>(
        `/logs/chain/reset`,
        { method: "POST", body: JSON.stringify(body) }
      ),
    /** Absolute URL for the SSE live stream (consumed via EventSource). */
    streamUrl: () => `${BASE}/logs/stream`,
  },

  // ── launcher enrol-token mint/revoke ──────────────
  //
  // Mint: `POST /launcher/enrol-token`. Revoke: `DELETE
  // /launcher/enrol-token/:token_id`. Backend at
  // `crates/agentum-api/src/routes/launcher.rs::{mint_enrol_token,
  // revoke_enrol_token}`. Both routes require operator-class authn
  // (admin / operator / owner / superadmin); the launcher itself
  // consumes the minted plaintext via `/device/enroll` and the FE shows
  // it to the operator exactly once.
  //
  // Method names are `enrolToken` / `revokeToken` (NOT `mintEnrolToken`
  // / `revokeEnrolToken`) to match the on-disk consumer call sites in
  // `components/enroll-device-sheet.tsx`. The backend body field is
  // `expires_at` (ISO-8601 string); the operator-facing wrapper passes
  // it through verbatim.
  launcher: {
    enrolToken: (body: {
      workspace_id: string;
      project_id: string;
      scope: "single" | "fleet";
      label: string;
      expires_at: string;
    }) =>
      req<LauncherEnrolTokenResponse>(`/launcher/enrol-token`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    revokeToken: (tokenId: string) =>
      req<void>(`/launcher/enrol-token/${encodeURIComponent(tokenId)}`, {
        method: "DELETE",
      }),
  },

  // ── single project-scoped endpoint audit feed. ────────────
  //
  // Thin top-level alias so `useProjectEndpointEvents` can stay at one
  // call site (`api.projectAuditEvents.list`). Composes the workspace
  // wrapper's signature so the body shape — `{ workspace_id, project_id,
  // from, limit }` — stays back-compat with the pre-reorg consumers.
  // New code SHOULD prefer `api.workspaces.projectAuditEvents(wsId, pId,
  // params)` which routes through the same backend handler with a more
  // explicit scope shape.
  projectAuditEvents: {
    list: (params: {
      workspace_id: string;
      project_id: string;
      from?: string;
      to?: string;
      limit?: number;
      offset?: number;
      agent_id?: string;
      event_type?: string;
      device_id?: string;
      // Task 2.2 — opt-in `?signal=true` filter. The project route does
      // not yet apply the predicate server-side (the workspace_audit
      // route is the only place we extended in Task 2.2); the
      // `signalEvents` helper below post-filters client-side when this
      // path is taken. Carried here so a future server-side extension
      // on `projects_audit.rs` can be turned on without touching the
      // component.
      signal?: boolean;
    }) => {
      const { workspace_id, project_id, ...rest } = params;
      const q = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      ).toString();
      return req<ProjectAuditEventsResponse>(
        `/workspaces/${workspace_id}/projects/${project_id}/audit/events${q ? `?${q}` : ""}`,
      );
    },
  },

  /**
   * Task 2.2 — observability-page signal feed.
   *
   * Calls the workspace-scoped or project-scoped audit-events route
   * with `signal=true` (server-side filter on the workspace path;
   * client-side filter on the project path as a stop-gap) and reshapes
   * the raw `AuditEvent` envelope into a compact `SignalEvent` row the
   * SignalTab can render without knowing the audit wire format.
   *
   * `firing_id` is reserved for a future audit→firing join; today
   * it is always `null`.
   */
  signalEvents: (params: {
    workspace_id: string
    project_id?: string | null
    /**
     * Observability filter set. `since` is a duration string ("24h",
     * "7d"…) — the SignalTab passes it through; the backend audit
     * routes accept it as an alias for the `from`/`to` window via the
     * URLSearchParams pass-through. `endpoint`/`fleet`/`kind` are
     * multi-value facets the audit routes ignore today (planned).
     */
    since: string
    until?: string | null
    fleet?: string[]
    endpoint?: string[]
    kind?: string[]
  }): Promise<SignalEventsResponse> => {
    const { workspace_id, project_id, since, until, fleet, endpoint, kind } =
      params
    // The audit routes do not yet decode `since` / multi-value facets
    // natively; pass them along so a future extension can pick them up
    // without a client change, but keep `signal=true` as the
    // load-bearing predicate. The workspace_audit handler post-filters
    // on signal categories (deny / anomaly_* / approval_* /
    // state_transition); see `crates/agentum-api/src/routes/workspace_audit.rs`.
    const baseParams: Record<string, string> = { signal: "true", since }
    if (until) baseParams.until = until
    // Multi-value facets are sent as comma-separated for now — these are
    // ignored by the backend today; the handler will gain decoders
    // when the SignalTab's filter UI lands.
    if (fleet?.length) baseParams.fleet = fleet.join(",")
    if (endpoint?.length) baseParams.endpoint = endpoint.join(",")
    if (kind?.length) baseParams.kind = kind.join(",")

    const q = new URLSearchParams(baseParams).toString()
    const url = project_id
      ? `/workspaces/${workspace_id}/projects/${project_id}/audit/events?${q}`
      : `/workspaces/${workspace_id}/audit/events?${q}`

    // Both routes return a `{ events: AuditEvent[], … }` envelope (with
    // a `kind` discriminator on the project path). We only need
    // `events`; the rest of the envelope is ignored by SignalTab.
    // Receive as a loose JSON envelope — we narrow each row inside
    // `projectEventToSignal`. Typing `events` as `Record<string,
    // unknown>[]` lets the index-signature pass without forcing the
    // backend wire types to grow one.
    return req<{ events: Record<string, unknown>[] }>(url).then(
      (raw): SignalEventsResponse => {
        const items: SignalEvent[] = (raw.events ?? [])
          .map((e) => projectEventToSignal(e))
          // When the project route is in play (no server-side signal
          // filter yet), drop "other" rows here so the UI is consistent
          // across scopes. The workspace route already filters server-
          // side; for safety we apply the predicate on both paths.
          .filter((s) => s.kind !== "other");
        return { items };
      },
    );
  },

  /**
   * Task 2.3 — observability-page AllEventsTab feed (paginated).
   *
   * Unlike `signalEvents`, this helper does NOT pass `?signal=true` — it
   * returns every audit row in the window. Pagination is offset-based
   * on the wire (the workspace_audit / projects_audit routes accept
   * `?limit=&offset=`); the client encodes that offset as the opaque
   * `next_cursor` string in the response envelope so the component
   * never has to know the encoding.
   *
   * TODO: when the backend grows true keyset cursors, swap the encoder
   * here without touching AllEventsTab.
   */
  allEvents: (params: {
    workspace_id: string
    project_id?: string | null
    /** Window start (ISO 8601) → backend `?from=`. Optional (defaults server-side). */
    from?: string | null
    /** Window end (ISO 8601) → backend `?to=`. Optional (defaults server-side). */
    to?: string | null
    fleet?: string[]
    endpoint?: string[]
    /**
     * R58 — server-side filter set (`kind`/`severity`/`search`/`decision`).
     * Pushed as wire params so filtering applies to the whole dataset, not
     * just the loaded page. `decision` implies `kind = decision_emitted`.
     */
    filters?: AuditServerFilters
    /** Opaque pagination handle returned by the previous page; absent on first page. */
    cursor?: string | null
    /** Page size; defaults to 100 (the backend's default). Max 500. */
    limit?: number
    /** Comma-joined diagnostic kinds to hide (e.g. `endpoint_identity_unresolved`)
     *  when "Show diagnostics" is off. Backend ignores it when an explicit
     *  `kind`/`decision` filter is active. */
    excludeKind?: string
  }): Promise<AllEventsResponse> => {
    const {
      workspace_id,
      project_id,
      from,
      to,
      fleet,
      endpoint,
      filters,
      cursor,
      limit,
      excludeKind,
    } = params;

    const pageLimit = limit ?? 100;
    // `cursor` encodes the next offset as a plain decimal string. Invalid
    // / NaN cursors fall back to 0 so a stale URL does not 500 the call.
    const offset = cursor ? Number.parseInt(cursor, 10) || 0 : 0;

    const baseParams: Record<string, string> = {
      limit: String(pageLimit),
      offset: String(offset),
    };
    // R57/R58 — the events route reads `from`/`to` (ISO datetimes), not the
    // coarse `since` duration string. Only send when present.
    if (from) baseParams.from = from;
    if (to) baseParams.to = to;
    if (fleet?.length) baseParams.fleet = fleet.join(",");
    if (endpoint?.length) baseParams.endpoint = endpoint.join(",");
    // R58 — server-side filters. `decision` forces `kind=decision_emitted`
    // server-side, so we don't co-send `kind` when a decision is selected.
    if (filters?.decision) {
      baseParams.decision = filters.decision;
    } else if (filters?.kind) {
      baseParams.kind = filters.kind;
    }
    if (filters?.severity) baseParams.severity = filters.severity;
    if (filters?.search.trim()) baseParams.search = filters.search.trim();
    // Hide diagnostic kinds by default (server suppresses this when an explicit
    // kind/decision include is active, so drilling into them still works).
    if (excludeKind) baseParams.exclude_kind = excludeKind;

    const q = new URLSearchParams(baseParams).toString();
    const url = project_id
      ? `/workspaces/${workspace_id}/projects/${project_id}/audit/events?${q}`
      : `/workspaces/${workspace_id}/audit/events?${q}`;

    // Both routes return a `{ events: AuditEvent[], total, page_count,
    // limit, offset }` envelope. We project each row through
    // `projectEventToAllEventsRow` and compute `next_cursor` from
    // `offset + events.length < total`.
    return req<{
      events: Record<string, unknown>[];
      total?: number;
    }>(url).then((raw): AllEventsResponse => {
      const rows = raw.events ?? [];
      const items: AllEventsRow[] = rows.map(projectEventToAllEventsRow);
      const total = typeof raw.total === "number" ? raw.total : items.length;
      const nextOffset = offset + items.length;
      const next_cursor = nextOffset < total ? String(nextOffset) : null;
      return { items, next_cursor, total, offset, limit: pageLimit };
    });
  },

  health: {
    check: () => req<{ status: "ok" | "degraded"; service: string; version: string }>(`/health`),
  },

  admin: {
    // Atomic idempotent bulk onboarding. One call provisions an agent plus
    // its MCP servers, grants, declarative policies, and API keys. Used by
    // the MCP/policy bulk-import dashboard pages.
    bootstrap: (body: BootstrapRequest) =>
      req<BootstrapResponse>(`/admin/bootstrap`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  adminKeys: {
    list: () =>
      req<{ keys: ApiKeyRecord[]; total: number }>(`/tenant/api-keys`),
    create: (body: { email: string; role: string; tenant_id?: string; label?: string; agent_scope?: string; expires_at?: string }) =>
      req<ApiKeyRecord & { plaintext_key: string }>(`/tenant/api-keys`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    revoke: (id: string) =>
      req<{ id: string; revoked: boolean; revoked_at: string }>(
        `/tenant/api-keys/${id}`,
        { method: "DELETE" }
      ),
    rotate: (id: string, body?: { grace_seconds?: number }) =>
      req<{ new_key_id: string; new_key_plaintext: string; old_key_id: string; old_key_grace_until: string }>(
        `/tenant/api-keys/${id}/rotate`,
        { method: "POST", body: JSON.stringify(body ?? {}) }
      ),
  },

  // Project-scoped API-key self-service (R55). Mirrors `adminKeys.*` but
  // targets `/workspaces/:ws/projects/:p/api-keys[...]` so a ProjectAdmin
  // manages only their project agent's keys. The server forces `agent_scope`
  // to the project's agent — callers MUST NOT pass it on create. Listing
  // returns only this project agent's keys; revoke/rotate 404 for keys that
  // don't belong to it.
  projectKeys: {
    list: (wsId: string, pId: string) =>
      req<{ keys: ApiKeyRecord[] }>(
        `/workspaces/${wsId}/projects/${pId}/api-keys`,
      ),
    create: (
      wsId: string,
      pId: string,
      body: {
        email: string;
        expires_at?: string;
        ip_allow_cidrs?: string[];
        scope_features?: string[];
        label?: string;
        /** "sdk" (default, scoped to the project agent) | "service" |
         *  "launcher" (unscoped; enrols devices into this project). */
        use_case?: "sdk" | "service" | "launcher";
      },
    ) =>
      req<ApiKeyRecord & { plaintext_key: string }>(
        `/workspaces/${wsId}/projects/${pId}/api-keys`,
        { method: "POST", body: JSON.stringify(body) },
      ),
    revoke: (wsId: string, pId: string, id: string) =>
      req<{ id: string; revoked: boolean; revoked_at: string }>(
        `/workspaces/${wsId}/projects/${pId}/api-keys/${id}`,
        { method: "DELETE" },
      ),
    rotate: (wsId: string, pId: string, id: string, body?: { grace_seconds?: number }) =>
      req<{ new_key_id: string; new_key_plaintext: string; old_key_id: string; old_key_grace_until: string }>(
        `/workspaces/${wsId}/projects/${pId}/api-keys/${id}/rotate`,
        { method: "POST", body: JSON.stringify(body ?? {}) },
      ),
  },

  tenantIdp: {
    list: () =>
      req<{ configs: TenantIdpRecord[]; total: number }>(`/admin/tenant-idp`),
    upsert: (body: UpsertTenantIdpRequest) =>
      req<TenantIdpRecord>(`/admin/tenant-idp`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (tenantId: string, body: UpdateTenantIdpRequest) =>
      req<TenantIdpRecord>(`/admin/tenant-idp/${encodeURIComponent(tenantId)}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    delete: (tenantId: string) =>
      req<{ tenant_id: string; deleted: boolean }>(
        `/admin/tenant-idp/${encodeURIComponent(tenantId)}`,
        { method: "DELETE" }
      ),
  },

  tenantSettings: {
    get: (tenantId: string) =>
      req<TenantSettingsRecord>(`/admin/tenant-settings/${encodeURIComponent(tenantId)}`),
    upsert: (tenantId: string, body: UpsertTenantSettingsRequest) =>
      req<TenantSettingsRecord>(`/admin/tenant-settings/${encodeURIComponent(tenantId)}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    // GOV-2: 202-aware governed upsert. A critical-settings change (SoD /
    // MCP fence) routes through Revisions and returns 202 with the queued
    // revision id in the `X-Agentum-Revision-Id` header; a live apply returns
    // 200. The shared `req<T>` discards status+headers, so this does its own
    // fetch and normalizes the HTTP status into the `{ outcome, revision_id }`
    // envelope that Foundation B's `queuedRevisionId()` detects.
    upsertGoverned: async (
      tenantId: string,
      body: UpsertTenantSettingsRequest,
    ): Promise<
      TenantSettingsRecord & {
        outcome: "queued_awaiting_approval" | "applied_live";
        revision_id?: string;
      }
    > => {
      const res = await fetch(
        `${BASE}/admin/tenant-settings/${encodeURIComponent(tenantId)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
      );
      if (res.status === 401) {
        // N18: same session-loss vs backend-credential split as fetchWithTimeout.
        let body401: unknown = undefined;
        try {
          body401 = await res.clone().json();
        } catch { /* non-JSON — treated as session loss below */ }
        if (isSessionLossResponse(401, body401)) {
          if (typeof window !== "undefined") {
            window.location.href = loginRedirectUrl(
              window.location.pathname,
              sessionLossReason(body401),
            );
            return new Promise(() => {}) as never;
          }
        } else {
          throw new Error(backendUnauthorizedMessage(body401));
        }
      }
      if (!res.ok) {
        let detail = `Request failed (${res.status})`;
        try {
          const b = await res.json();
          const raw: string = b?.error ?? b?.message ?? "";
          if (raw) detail = raw.split(/[\n\r]/)[0].slice(0, 200) || detail;
        } catch { /* non-JSON body — use generic status message */ }
        throw new Error(detail);
      }
      const record = (await res.json()) as TenantSettingsRecord;
      if (res.status === 202) {
        return {
          ...record,
          outcome: "queued_awaiting_approval",
          revision_id: res.headers.get("X-Agentum-Revision-Id") ?? undefined,
        };
      }
      return { ...record, outcome: "applied_live" };
    },
    testWebhook: (tenantId: string) =>
      req<{ dispatched: boolean; url: string; signed: boolean }>(
        `/admin/tenant-settings/${encodeURIComponent(tenantId)}/webhook-test`,
        { method: "POST" },
      ),
    listWebhookDlq: (tenantId: string) =>
      req<WebhookDlqResponse>(
        `/admin/tenant-settings/${encodeURIComponent(tenantId)}/webhook-dlq`,
      ),
    clearWebhookDlq: (tenantId: string) =>
      req<{ tenant_id: string; drained: number; entries: WebhookDlqEntry[] }>(
        `/admin/tenant-settings/${encodeURIComponent(tenantId)}/webhook-dlq`,
        { method: "DELETE" },
      ),
  },

  /**
   * SURF-6: end-user tier vocabulary (B2B2B taxonomy). GET returns the
   * effective set (tenant override or Lupid default); PUT sets the override
   * (Admin + TenantSettingsWrite, applies live — not two-person gated).
   */
  userTiers: {
    get: (tenantId: string) =>
      req<{ user_tier_vocab: string[] }>(
        `/tenants/${encodeURIComponent(tenantId)}/user-tiers`,
      ),
    put: (tenantId: string, userTierVocab: string[]) =>
      req<{ user_tier_vocab: string[] }>(
        `/tenants/${encodeURIComponent(tenantId)}/user-tiers`,
        { method: "PUT", body: JSON.stringify({ user_tier_vocab: userTierVocab }) },
      ),
  },

  /**
   * GOV-2: prompt-injection blocklist. Entries are SHA-256 fingerprints of
   * known-bad prompts (the raw prompt is hashed client-side and never sent).
   * Admin + TenantPolicyManage gated on the backend; NOT two-person queued.
   */
  promptBlocklist: {
    list: (limit?: number, offset?: number) => {
      const qs = new URLSearchParams();
      if (limit != null) qs.set("limit", String(limit));
      if (offset != null) qs.set("offset", String(offset));
      const suffix = qs.toString() ? `?${qs.toString()}` : "";
      return req<{ entries: PromptBlocklistEntry[] }>(
        `/tenant/prompt-blocklist${suffix}`,
      );
    },
    add: (hash: string, reason?: string) =>
      req<{ ok: boolean; hash: string }>(`/tenant/prompt-blocklist`, {
        method: "POST",
        body: JSON.stringify({ hash, reason }),
      }),
    remove: (hash: string) =>
      req<{ ok: boolean }>(
        `/tenant/prompt-blocklist/${encodeURIComponent(hash)}`,
        { method: "DELETE" },
      ),
  },

  /** Generic per-tenant event webhook CRUD. */
  tenantWebhooks: {
    list: () => req<TenantWebhook[]>("/admin/webhooks"),
    create: (body: CreateTenantWebhookRequest) =>
      req<TenantWebhook>("/admin/webhooks", {
        method: "POST",
        body: JSON.stringify(body),
      }),
    update: (id: string, body: UpdateTenantWebhookRequest) =>
      req<TenantWebhook>(`/admin/webhooks/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    delete: (id: string) =>
      req<void>(`/admin/webhooks/${encodeURIComponent(id)}`, { method: "DELETE" }),
    test: (id: string) =>
      req<{ dispatched: boolean; url: string; signed: boolean }>(
        `/admin/webhooks/${encodeURIComponent(id)}/test`,
        { method: "POST" },
      ),
    listDlq: () => req<TenantWebhookDlqResponse>("/admin/webhooks/dlq"),
    clearDlq: () =>
      req<{ tenant_id: string; drained: number; entries: TenantWebhookDlqEntry[] }>(
        "/admin/webhooks/dlq",
        { method: "DELETE" },
      ),
  },

  /** Per-tenant custom field classification rules. */
  tenantClassifications: {
    list: (tenantId: string) =>
      req<ClassificationListResponse>(
        `/admin/tenant-classifications/${encodeURIComponent(tenantId)}`,
      ),
    create: (tenantId: string, body: CreateClassificationRequest) =>
      req<ClassificationRecord>(
        `/admin/tenant-classifications/${encodeURIComponent(tenantId)}`,
        { method: "POST", body: JSON.stringify(body) },
      ),
    update: (tenantId: string, id: string, body: UpdateClassificationRequest) =>
      req<ClassificationRecord>(
        `/admin/tenant-classifications/${encodeURIComponent(tenantId)}/${encodeURIComponent(id)}`,
        { method: "PUT", body: JSON.stringify(body) },
      ),
    delete: (tenantId: string, id: string) =>
      req<void>(
        `/admin/tenant-classifications/${encodeURIComponent(tenantId)}/${encodeURIComponent(id)}`,
        { method: "DELETE" },
      ),
    test: (tenantId: string, detail: unknown) =>
      req<TestClassificationResponse>(
        `/admin/tenant-classifications/${encodeURIComponent(tenantId)}/test`,
        { method: "POST", body: JSON.stringify({ detail }) },
      ),
  },

  /** Breach-investigation blast-radius report. */
  breachInvestigation: {
    run: (body: BreachInvestigationRequest) =>
      req<BreachReport>(`/breach-investigation`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  /** Tiered retention engine. */
  retention: {
    status: (tenantId?: string) => {
      const qs = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
      return req<RetentionStatus>(`/retention/status${qs}`);
    },
    runNow: (tenantId?: string) => {
      const qs = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
      return req<RetentionOutcome>(`/retention/run-now${qs}`, { method: "POST" });
    },
    // `/audit/cold` moved to `/tenant/audit/cold`.
    scanCold: (query: { tenantId?: string; from?: string; to?: string; limit?: number }) => {
      const params: string[] = [];
      if (query.tenantId) params.push(`tenant_id=${encodeURIComponent(query.tenantId)}`);
      if (query.from) params.push(`from=${encodeURIComponent(query.from)}`);
      if (query.to) params.push(`to=${encodeURIComponent(query.to)}`);
      if (query.limit !== undefined) params.push(`limit=${query.limit}`);
      const qs = params.length ? `?${params.join("&")}` : "";
      return req<ColdScanResponse>(`/tenant/audit/cold${qs}`);
    },
  },

  // `/audit/incident-snapshots/*` moved to `/tenant/audit/...`.
  incidentSnapshots: {
    list: (limit?: number) => {
      const qs = limit !== undefined ? `?limit=${limit}` : ""
      return req<ListIncidentSnapshotsResponse>(`/tenant/audit/incident-snapshots${qs}`)
    },
    get: (id: string) =>
      req<IncidentSnapshotDetail>(`/tenant/audit/incident-snapshots/${encodeURIComponent(id)}`),
    create: (body: CreateIncidentSnapshotRequest) =>
      req<IncidentSnapshotSummary>("/tenant/audit/incident-snapshots", {
        method: "POST",
        body: JSON.stringify(body),
      }),
  },

  flightRecorder: {
    snapshot: () => req<FlightRecorderSnapshot>("/superadmin/flight-recorder"),
    flush: () =>
      req<FlightRecorderFlushReport>("/superadmin/flight-recorder/flush", {
        method: "POST",
      }),
    retryDlq: () =>
      req<FlightRecorderRetryDlqReport>(
        "/superadmin/flight-recorder/dlq/retry",
        { method: "POST" },
      ),
  },

  /** Admin-managed Teams catalog. */
  teams: {
    list: () => req<TeamListResponse>("/teams"),
    create: (body: CreateTeamRequest) =>
      req<Team>("/teams", { method: "POST", body: JSON.stringify(body) }),
    delete: (id: string) =>
      req<void>(`/teams/${encodeURIComponent(id)}`, { method: "DELETE" }),
  },

  // ── Workspaces / Projects / Add-ons ─────────────
  // The original shell kept `USE_STUBS` branches behind every method
  // against the (then-unshipped) backend routes. Those backends have all
  // shipped, so both the stub branches and the `USE_STUBS` flag have been
  // removed — every method below round-trips to the live API.
  workspaces: {
    list: (
      params: {
        include?: "member" | "all"
        deleted?: "only" | "false"
        /** Case-insensitive substring filter on name or slug. */
        q?: string
        /** Page size. Omit to fetch all (switcher / pickers rely on this). */
        limit?: number
        offset?: number
      } = {},
    ) => {
      const qs = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]),
        ),
      ).toString()
      return req<WorkspacesListResponse>(`/workspaces${qs ? `?${qs}` : ""}`)
    },
    get: (wsId: string) =>
      req<Workspace>(`/workspaces/${wsId}`),
    /**
     * `GET /api/v1/templates/workspaces`. Returns the static
     * workspace-template catalog. Backend route at
     * `crates/agentum-api/src/routes/templates.rs:20-26`, gated on
     * `Action::TenantRead`. The `req()` helper prefixes `/api/v1`, so the
     * path here is `/templates/workspaces`.
     */
    listTemplates: () =>
      req<WorkspaceTemplatesResponse>(`/templates/workspaces`),
    create: (body: CreateWorkspaceRequest) =>
      req<Workspace>(`/workspaces`, { method: "POST", body: JSON.stringify(body) }),
    update: (wsId: string, body: UpdateWorkspaceRequest) =>
      req<Workspace>(`/workspaces/${wsId}`, { method: "PATCH", body: JSON.stringify(body) }),
    delete: (wsId: string) =>
      req<void>(`/workspaces/${wsId}`, { method: "DELETE" }),
    restore: (wsId: string) =>
      req<Workspace>(`/workspaces/${wsId}/restore`, { method: "POST" }),
    /**
     * `POST /api/v1/workspaces/{id}/break-glass`. Grants the caller a
     * temporary WorkspaceOwner role on the target workspace. Server
     * validates `reason` trimmed ≥ 10 chars and `duration_hours` ∈
     * [1, 168]. Response echoes `affected_operators` (notified) and
     * `effective_within_seconds` (worst-case cache propagation lag).
     */
    breakGlass: (wsId: string, body: BreakGlassRequest) =>
      req<BreakGlassResponse>(`/workspaces/${wsId}/break-glass`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    members: {
      list: (wsId: string) =>
        req<WorkspaceMembersResponse>(`/workspaces/${wsId}/members`),
      invite: (wsId: string, body: { operator_email: string; role: string }) =>
        req<WorkspaceMember>(`/workspaces/${wsId}/members`, { method: "POST", body: JSON.stringify(body) }),
      update: (wsId: string, email: string, body: { role: string }) =>
        req<WorkspaceMember>(
          `/workspaces/${wsId}/members/${encodeURIComponent(email)}`,
          { method: "PATCH", body: JSON.stringify(body) },
        ),
      remove: (wsId: string, email: string) =>
        req<void>(
          `/workspaces/${wsId}/members/${encodeURIComponent(email)}`,
          { method: "DELETE" },
        ),
    },
    // ── effective access (direct + group + cascade) ──────────────
    // `GET /api/v1/workspaces/{wsId}/access`. Returns every operator with an
    // effective role on the workspace, annotated with how it was acquired.
    access: {
      list: (wsId: string) =>
        req<WorkspaceAccessResponse>(`/workspaces/${wsId}/access`),
    },

    // ── workspace-aggregate accessors ─────────────────
    // The workspace-level rollups live at
    // `/workspaces/{ws}/<module>/...`. Used by:
    //  - The cross-workspace command palette + topbar badges
    //    (no project context available).
    //  - The workspace home sparklines hook
    //    (`useWorkspaceSparklinesQuery`).
    agents: {
      list: (wsId: string, params?: { status?: string; team?: string; search?: string; limit?: number; offset?: number }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<AgentsResponse>(`/workspaces/${wsId}/agents${q ? `?${q}` : ""}`);
      },
    },
    alerts: {
      list: (wsId: string, params?: { severity?: string; from?: string; to?: string; limit?: number; acked?: boolean; rule_id?: string; source?: "tenant_rule" | "system" }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<AlertsResponse>(`/workspaces/${wsId}/alerts${q ? `?${q}` : ""}`);
      },
    },
    hitl: {
      list: (wsId: string, params?: { limit?: number }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<HitlResponse>(`/workspaces/${wsId}/hitl/requests${q ? `?${q}` : ""}`);
      },
    },
    audit: {
      timeline: (wsId: string, params?: { agent_id?: string; from?: string; to?: string; bucket?: string }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<TimelineResponse>(`/workspaces/${wsId}/audit/timeline${q ? `?${q}` : ""}`);
      },
      costRollup: (wsId: string, params?: { from?: string; to?: string; group_by?: "agent" | "user" | "tool" | "model" }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<{
          total_usd: number;
          event_count: number;
          group_by: string;
          rows: Array<Record<string, string | number>>;
        }>(`/workspaces/${wsId}/audit/cost-rollup${q ? `?${q}` : ""}`);
      },
    },

    // ── posture dashboard aggregation. ─
    /**
     * `GET /workspaces/:workspace_id/posture` — single-round-trip
     * workspace posture (stat band + cross-project hot firings + per-
     * project health). Backend at
     * `crates/agentum-api/src/routes/workspace_posture.rs`. Cedar-gated
     * on `WorkspaceAuditRead`. Empty workspace returns zeroed scalars +
     * empty arrays — the response never contains `null` for collections.
     */
    getPosture: (wsId: string) =>
      req<WorkspacePosture>(`/workspaces/${wsId}/posture`),

    // ── workspace-rollup firings + contributing event ids. POST (body
    // carries `from`/`to`/`project_id`) so the window + facets ride
    // structured rather than crammed into a URL.
    /**
     * `POST /workspaces/:workspace_id/audit/recent-firings`. Backend at
     * `crates/agentum-api/src/routes/firing_correlations.rs`. Default
     * window is the last 24h when `from`/`to` are absent. Returns up to
     * 50 firings; `truncated:true` flags the cap was hit.
     */
    recentFirings: (wsId: string, body?: RecentFiringsBody) =>
      req<RecentFiringsResponse>(
        `/workspaces/${wsId}/audit/recent-firings`,
        { method: "POST", body: JSON.stringify(body ?? {}) },
      ),

    // ── workspace-rollup audit list.
    /**
     * `GET /workspaces/:workspace_id/audit/events`. Backend at
     * `crates/agentum-api/src/routes/workspace_audit.rs`. Cedar-gated
     * on `WorkspaceAuditRead` — distinct from the tenant-wide
     * `/tenant/audit/events?workspace_id=…` path which requires
     * `TenantAuditReadCrossWorkspace`. Response envelope echoes
     * `workspace_id` so consumers can sanity-check the response against
     * the URL it requested; the `AuditResponse` typing covers the four
     * fields the FE actually reads.
     */
    auditEvents: (wsId: string, params?: AuditQuery) => {
      // V01b: `dim` is bracket-encoded outside the flat scalar map so the
      // axum `parse_dim_filters` helper can decode it. The rest stay on
      // the default flat shape that `Query<WorkspaceAuditQuery>` reads.
      const { dim, ...rest } = params ?? {};
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      );
      appendDimParams(search, dim);
      const q = search.toString();
      return req<AuditResponse>(`/workspaces/${wsId}/audit/events${q ? `?${q}` : ""}`);
    },

    // ── project-scoped audit list (kind-dispatched).
    /**
     * `GET /workspaces/:ws/projects/:p/audit/events`. Backend at
     * `crates/agentum-api/src/routes/projects_audit.rs`. Dispatches on
     * the project's `kind` (`agent` → SDK plane, `endpoint` → endpoint
     * plane) and returns a `{ kind, events, total, … }` envelope. Cedar-
     * gated on `ProjectAuditRead`. Distinct from `api.audit.list(wsId,
     * pId, …)` because the response shape carries the `kind`
     * discriminator the endpoint-plane consumers rely on.
     */
    projectAuditEvents: (wsId: string, pId: string, params?: AuditQuery) => {
      // V01b: `dim` is bracket-encoded; same rationale as `auditEvents`
      // above. Without the `{ dim, ...rest }` split, the
      // `Object.entries(...).map(... String(v))` flatten would coerce
      // the dim map to `[object Object]` and land it on the wire as
      // `dim=[object+Object]`, which the backend silently drops (not a
      // `dim[<key>]=` shape) — leaving the route un-narrowed.
      const { dim, ...rest } = params ?? {};
      const search = new URLSearchParams(
        Object.fromEntries(Object.entries(rest).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
      );
      appendDimParams(search, dim);
      const q = search.toString();
      return req<ProjectAuditEventsResponse>(
        `/workspaces/${wsId}/projects/${pId}/audit/events${q ? `?${q}` : ""}`,
      );
    },

    // ── GOV-4: workspace drift-summary aggregate + bulk-promote. ──
    /**
     * `GET /workspaces/:ws/declared-tools/drift-summary`. ONE call that
     * replaces the old client-side N+1 fan-out (`declaredToolsCandidates` +
     * `mcpServerCandidates` per agent). Returns each agent's DRIFT candidates
     * (observed-but-undeclared tools; already-declared excluded) plus workspace
     * totals. Cedar-gated on `WorkspaceAuditRead`. Backend
     * `workspace_declared_tools_drift_summary` (`routes/agents.rs`).
     */
    declaredToolsDriftSummary: (wsId: string) =>
      req<import("./types").WorkspaceDriftSummary>(
        `/workspaces/${wsId}/declared-tools/drift-summary`,
      ),
    /**
     * `POST /workspaces/:ws/declared-tools/bulk-promote`. Promote observed
     * tool-calls into `declared_tools` for a batch of agents in one action.
     * Per-agent RBAC (`ProjectAgentConfigure` on THAT agent's project) +
     * per-agent observed-tool validation are enforced server-side; each item is
     * best-effort so partial failures are reported (`forbidden` / `rejected` /
     * `error`) and the batch continues. Each dispatch routes through the
     * Revisions orchestrator, so an agent under `require_two_person` comes back
     * `queued_awaiting_approval` (NOT applied). Backend
     * `workspace_bulk_promote_declared_tools`.
     */
    bulkPromoteDeclaredTools: (wsId: string, body: import("./types").BulkPromoteBody) =>
      req<import("./types").BulkPromoteResponse>(
        `/workspaces/${wsId}/declared-tools/bulk-promote`,
        { method: "POST", body: JSON.stringify(body) },
      ),
  },
  projects: {
    list: (
      wsId: string,
      params?: {
        /** Case-insensitive substring filter on name or slug. */
        q?: string
        /** Page size. Omit to fetch all (switcher / pickers rely on this). */
        limit?: number
        offset?: number
      },
    ) => {
      const qs = new URLSearchParams(
        Object.fromEntries(
          Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]),
        ),
      ).toString()
      return req<ProjectsListResponse>(`/workspaces/${wsId}/projects${qs ? `?${qs}` : ""}`)
    },
    get: (wsId: string, pId: string) =>
      req<Project>(`/workspaces/${wsId}/projects/${pId}`),
    /**
     * R57/R58 — audit counts overview for the "gradual control" strip.
     * Backend: `GET /workspaces/:ws/projects/:p/audit/counts`. Returns
     * `{ by_kind, by_severity, total, window }` over the `from`..`to`
     * window. The backend computes the distribution scope-only (it
     * ignores kind/severity/search) so the strip always shows the full
     * picture to drill from; we still send the window so the totals track
     * the time-range picker.
     */
    auditCounts: (
      wsId: string,
      pId: string,
      window?: { from?: string | null; to?: string | null },
      /** Comma-joined diagnostic kinds to hide, so the counts strip stays
       *  consistent with the list when "Show diagnostics" is off. */
      excludeKind?: string,
    ): Promise<AuditCountsResponse> => {
      const qp: Record<string, string> = {};
      if (window?.from) qp.from = window.from;
      if (window?.to) qp.to = window.to;
      if (excludeKind) qp.exclude_kind = excludeKind;
      const qs = new URLSearchParams(qp).toString();
      return req<AuditCountsResponse>(
        `/workspaces/${wsId}/projects/${pId}/audit/counts${qs ? `?${qs}` : ""}`,
      );
    },
    create: (wsId: string, body: CreateProjectRequest) =>
      req<CreateProjectResponse>(`/workspaces/${wsId}/projects`, { method: "POST", body: JSON.stringify(body) }),
    /**
     * Z23 / Z52-BE — PATCH `/workspaces/:ws/projects/:p`. Body is a
     * partial; only fields the operator wants to change need to be
     * present. `approval_threshold_role` controls the cascade threshold
     * for the approval policy (Owner = most restrictive default; Admin =
     * cascade to admins).
     *
     * Z52-FE — `name`, `slug`, and `description` are surfaced for the
     * inline-edit controls on the settings page. The Z52-BE handler
     * (commit `67cd7cbc`) now routes the response through the Revisions
     * orchestrator and returns a `ProposalOutcome` envelope of the same
     * shape used by Z25 (`{ outcome, revision_id, ... }`). The legacy
     * `Project`-shaped response is still possible from any pre-Z52-BE
     * variant of the route; callers MUST narrow on the presence of
     * `outcome` rather than the union literal alone.
     */
    update: (
      wsId: string,
      pId: string,
      body: Partial<{
        name: string
        slug: string
        description: string
        approval_threshold_role: "Owner" | "Admin"
      }>,
    ) =>
      req<
        | {
            outcome: "applied_live" | "queued_awaiting_approval"
            revision_id: string
          }
        | Project
      >(`/workspaces/${wsId}/projects/${pId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    delete: (wsId: string, pId: string) =>
      req<void>(`/workspaces/${wsId}/projects/${pId}`, { method: "DELETE" }),
    onboardAgent: (wsId: string, pId: string, body: OnboardAgentRequest) =>
      req<RegisterAgentResponse>(
        `/workspaces/${wsId}/projects/${pId}/onboard-agent`,
        { method: "POST", body: JSON.stringify(body) },
      ),
    /**
     * R56 — discovered endpoint agents for a project. Backend:
     * `GET /workspaces/:ws/projects/:p/discovered-agents`
     * (`crates/agentum-api/src/routes/projects.rs:2421`, Cedar-gated by
     * `ProjectDevicesRead`). Returns the project's primary agent plus every
     * `ep:*` per-binary agent R52 auto-created on the project's devices
     * (`project_id IS NULL` rows that are otherwise invisible).
     */
    discoveredAgents: (wsId: string, pId: string) =>
      req<DiscoveredAgentsResponse>(
        `/workspaces/${wsId}/projects/${pId}/discovered-agents`,
      ),
    // ── project members ──────────────────────
    // The `USE_STUBS` branch was removed from every method here once the
    // backend shipped.
    members: {
      list: (wsId: string, pId: string) =>
        req<WorkspaceMembersResponse>(
          `/workspaces/${wsId}/projects/${pId}/members`,
        ),
      invite: (
        wsId: string,
        pId: string,
        body: { operator_email: string; role: string },
      ) =>
        req<WorkspaceMember>(
          `/workspaces/${wsId}/projects/${pId}/members`,
          { method: "POST", body: JSON.stringify(body) },
        ),
      update: (
        wsId: string,
        pId: string,
        email: string,
        body: { role: string },
      ) =>
        req<WorkspaceMember>(
          `/workspaces/${wsId}/projects/${pId}/members/${encodeURIComponent(email)}`,
          { method: "PATCH", body: JSON.stringify(body) },
        ),
      remove: (wsId: string, pId: string, email: string) =>
        req<void>(
          `/workspaces/${wsId}/projects/${pId}/members/${encodeURIComponent(email)}`,
          { method: "DELETE" },
        ),
    },
    // ── effective access for a project (direct + group + cascade) ─
    // `GET /api/v1/workspaces/{wsId}/projects/{pId}/access`.
    access: {
      list: (wsId: string, pId: string) =>
        req<ProjectAccessResponse>(
          `/workspaces/${wsId}/projects/${pId}/access`,
        ),
    },
  },
  addons: {
    // The project-effective read so project layouts can pass an
    // `EffectiveAddonsResponse` into context. The `USE_STUBS` branches
    // were removed once the backend shipped.
    //
    // PASS2-FE-02 Item 10 (VERIFIED) — the flat `/addons/effective/:pId`
    // (`get_effective_unscoped`, `addons.rs:782`) and the workspace-nested
    // `getProjectAddons` (`get_project_addons`, `addons.rs:853`) resolve the
    // SAME inheritance chain: both call
    // `resolver::effective_all_for_project(project_id, workspace_id, tenant_id,
    // archetype, kind)` with identical args and the same
    // `dismissed_recommendation` enrichment. The only difference is that the
    // unscoped variant looks up `workspace_id` from the `projects` table while
    // the nested one reads it off the path. They are equivalent — no need to
    // switch this caller to the nested variant.
    getEffective: (pId: string) =>
      req<EffectiveAddonsResponse>(`/addons/effective/${pId}`),
    /**
     * Read-only catalog used by the project-creation wizard's
     * archetype-recommendation step. Backend route is `GET
     * /api/v1/addons/catalog`.
     *
     * Optional `?kind=agent|endpoint` filter narrows the response to
     * entries whose `allowed_kinds` includes the requested kind (or is
     * empty — cross-plane neutrals). Omit to fetch all 20 entries
     * (pre-mode-choice callers stay unchanged).
     */
    getCatalog: (kind?: ProjectKind) => {
      const q = kind ? `?kind=${encodeURIComponent(kind)}` : "";
      return req<AddonCatalogResponse>(`/addons/catalog${q}`);
    },
    /**
     * PATCH a project-scoped add-on override. Replaces config wholesale
     * (no merge with inherited config). A `null` `enabled` clears the
     * project-level override and falls back to inherited state.
     *
     * Returns the `ProposalOutcome` envelope merged with addon detail
     * (`outcome`/`revision_id` + `addon_id`/`enabled`/`config`/`source`),
     * per the R38 Revisions routing — NOT the historical `{ ok: true }`,
     * which never existed on the wire. Pass the raw value straight to
     * `handleProposalOutcome`.
     */
    patchProject: (
      wsId: string,
      pId: string,
      addonId: string,
      body: { enabled?: boolean | null; config?: Record<string, unknown> },
    ) =>
      req<AddonPatchResponse>(
        `/workspaces/${wsId}/projects/${pId}/addons/${addonId}`,
        { method: "PATCH", body: JSON.stringify(body) },
      ),
    /** GET workspace-scoped effective add-on state. */
    getWorkspace: (wsId: string) =>
      req<EffectiveAddonsResponse>(`/workspaces/${wsId}/addons`),
    /** PATCH a workspace-scoped add-on override. Returns the same
     *  `ProposalOutcome`-merged envelope as `patchProject`. */
    patchWorkspace: (
      wsId: string,
      addonId: string,
      body: { enabled?: boolean | null; config?: Record<string, unknown> },
    ) =>
      req<AddonPatchResponse>(`/workspaces/${wsId}/addons/${addonId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    /**
     * GET tenant-scoped effective add-on state. The BFF derives
     * `tenant_id` from the operator session, so this is parameter-less.
     * Mounted by the `/tenant/` route shell.
     */
    getTenant: () => {
      return req<EffectiveAddonsResponse>(`/tenant/addons`)
    },
    /** PATCH a tenant-scoped add-on override. Returns the same
     *  `ProposalOutcome`-merged envelope as `patchProject`. */
    patchTenant: (
      addonId: string,
      body: { enabled?: boolean | null; config?: Record<string, unknown> },
    ) => {
      return req<AddonPatchResponse>(`/tenant/addons/${addonId}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      })
    },
    /**
     * Dismiss a recommended add-on for a project so it stops appearing in
     * the recommended strip. Idempotent POST per backend; second call is
     * a no-op.
     */
    dismissRecommendation: (wsId: string, pId: string, addonId: string) =>
      req<{ ok: true }>(
        `/workspaces/${wsId}/projects/${pId}/addons/${addonId}/dismiss-recommendation`,
        { method: "POST" },
      ),
    /**
     * Undismiss a previously-dismissed recommendation. DELETEs the
     * dismissal row; the addon re-surfaces in the recommended strip.
     */
    undismissRecommendation: (wsId: string, pId: string, addonId: string) =>
      req<{ ok: true }>(
        `/workspaces/${wsId}/projects/${pId}/addons/${addonId}/dismiss-recommendation`,
        { method: "DELETE" },
      ),
  },

  // ── Revision push principals ─────────────────────────────────
  // The console wrapper around the `agent_revisions_push_principals`
  // table. Backend routes mount as
  //   GET    /api/v1/agents/:agent_id/push-principals
  //   POST   /api/v1/agents/:agent_id/push-principals
  //   DELETE /api/v1/agents/:agent_id/push-principals      ← JSON body, not URL params
  // The DELETE shape is JSON-bodied because the composite key contains
  // slashes, colons, and asterisks that double-URL-encode badly. RFC 9110
  // §9.3.5 permits DELETE-with-body; axum and `fetch` both handle it
  // cleanly. See `crates/agentum-api/src/routes/push_principals.rs` for
  // the rationale.
  revisions: {
    pushPrincipals: {
      /** List active + revoked principals for `agentId`. */
      list: (agentId: string) =>
        req<import("./types").PushPrincipalsListResponse>(
          `/agents/${agentId}/push-principals`,
        ),
      /** Add a new principal. Backend validates the sub pattern. */
      add: (
        agentId: string,
        body: { oidc_iss: string; oidc_sub_pattern: string; description?: string },
      ) =>
        req<import("./types").PushPrincipal>(
          `/agents/${agentId}/push-principals`,
          { method: "POST", body: JSON.stringify(body) },
        ),
      /**
       * Revoke an active principal by composite key. Sends the key in the
       * JSON body — DO NOT switch to URL params. 204 on success.
       */
      revoke: (
        agentId: string,
        body: { oidc_iss: string; oidc_sub_pattern: string },
      ) =>
        req<void>(`/agents/${agentId}/push-principals`, {
          method: "DELETE",
          body: JSON.stringify(body),
        }),
    },

    // ── Revision detail, diff, approve ───────────
    //
    // The backend mounts:
    //   GET  /api/v1/revisions/:id                                    (flat)
    //   GET  /api/v1/revisions/:id/diff                               (flat)
    //   GET  /api/v1/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes
    //   POST /api/v1/revisions/:id/approve                            (flat)
    //
    // The flat routes resolve the tenant via `load_and_authorize`; `wsId` +
    // `projectId` are accepted on the FE wrappers so callers can pin scoped
    // TanStack Query keys per `frontend/CLAUDE.md` §Query Key Conventions
    // without the wrapper having to re-derive them. Only `canonicalBytes`
    // routes through the project-scoped path (gated by `ProjectRevisionRead`
    // at the router layer — `revisions.rs:161-162`).

    /** `GET /api/v1/revisions/:id` — read a single revision row. */
    get: (_wsId: string, _projectId: string, revisionId: string) =>
      req<import("./types").Revision>(`/revisions/${revisionId}`),

    /**
     * `GET /api/v1/revisions/:id/diff` — diff against parent revision.
     *
     * The wire shape today returns only `{from_revision_id, to_revision_id,
     * diff_class}` (`revisions.rs:592-598`). `blocks[]` + `summary` are
     * spec'd as a backend follow-up; the diff panel renders a graceful
     * "Per-block diff not yet available" view until that lands.
     */
    diff: (_wsId: string, _projectId: string, revisionId: string) =>
      req<import("./types").RevisionDiffResponse>(
        `/revisions/${revisionId}/diff`,
      ),

    /**
     * `GET /api/v1/workspaces/:ws/projects/:p/revisions/:id/canonical-bytes`
     * — returns the canonical byte sequence + SHA-256 the approver is
     * signing.
     *
     * Backend handler at `revisions.rs:1020-1033`. Gated by
     * `ProjectRevisionRead`. The approval page surfaces a "Canonical bytes
     * unavailable" error card and disables Sign & approve on failure.
     */
    canonicalBytes: (wsId: string, projectId: string, revisionId: string) =>
      req<import("./types").RevisionCanonicalBytes>(
        `/workspaces/${wsId}/projects/${projectId}/revisions/${revisionId}/canonical-bytes`,
      ),

    /**
     * `GET /api/v1/revisions/:id/signing-key` — tenant's active
     * approval key as it applies to this revision.
     *
     * Soft prereq: until the backend ships this call 404s; the approval
     * page renders "—" in the fingerprint slot but Sign & approve still
     * works (the backend resolves the active key inside
     * `record_approval_decision`).
     */
    signingKey: (_wsId: string, _projectId: string, revisionId: string) =>
      req<import("./types").RevisionSigningKey>(
        `/revisions/${revisionId}/signing-key`,
      ),

    /**
     * `POST /api/v1/revisions/:id/approve` — record a signed approval
     * decision. Body shape pinned at `revisions.rs:650-666`.
     *
     * Backend error map (mirrors `approval_error_to_response` at
     * `revisions.rs:1403-1434`):
     *   - 409 → duplicate_decision (same approver, same class)
     *   - 422 → segregation_of_duties_violation
     *   - 422 → no_active_approval_key
     *   - 422 → unknown attestation_class / canonical_bytes mismatch
     *   - 500 → other
     */
    approve: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
      body: import("./types").ApproveRevisionRequest,
    ) => {
      // Remap the FE-canonical `webauthn_assertion` onto the backend's wire
      // field name (centralized in `WEBAUTHN_ASSERTION_FIELD`). For the default
      // contract this is a no-op; it only matters if the backend renamed the
      // field. `server_attested` / `break_glass` bodies are unaffected.
      const { webauthn_assertion, ...rest } = body
      const wire: Record<string, unknown> = { ...rest }
      if (webauthn_assertion !== undefined) {
        wire[WEBAUTHN_ASSERTION_FIELD] = webauthn_assertion
      }
      return req<import("./types").ApprovalDecisionResponse>(
        `/revisions/${revisionId}/approve`,
        { method: "POST", body: JSON.stringify(wire) },
      )
    },

    /**
     * Task I — `POST /api/v1/revisions/:id/approve-and-apply`. Same body as
     * `approve`. Runs the real approve then the real apply. 409
     * `approve_and_apply_unavailable` ⇒ nothing recorded (use `approve`);
     * 409 with `approved: true` ⇒ approved but the apply failed (re-propose).
     */
    approveAndApply: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
      body: import("./types").ApproveRevisionRequest,
    ) => {
      const { webauthn_assertion, ...rest } = body
      const wire: Record<string, unknown> = { ...rest }
      if (webauthn_assertion !== undefined) {
        wire[WEBAUTHN_ASSERTION_FIELD] = webauthn_assertion
      }
      return req<import("./types").ApproveAndApplyResponse>(
        `/revisions/${revisionId}/approve-and-apply`,
        { method: "POST", body: JSON.stringify(wire) },
      )
    },

    /**
     * CAPSTONE-WEBAUTHN — `POST /api/v1/revisions/:id/approve/webauthn/begin`.
     *
     * Mints the WebAuthn assertion challenge bound to the revision's canonical
     * bytes (challenge = SHA-256(canonical_bytes)) and returns the
     * `allowCredentials` for the calling operator. The dialog/panel rehydrates
     * `publicKey` (via `lib/webauthn.ts`), runs `navigator.credentials.get()`,
     * and posts the serialized assertion back through `approve`.
     *
     * `wsId`/`projectId` are accepted for call-site symmetry; the underlying
     * route is flat and resolves the tenant via `load_and_authorize`.
     */
    approveWebauthnBegin: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
    ) =>
      req<import("./types").WebauthnAssertBeginResponse>(
        `/revisions/${revisionId}/approve/webauthn/begin`,
        { method: "POST", body: JSON.stringify({}) },
      ),

    /**
     * `POST /api/v1/revisions/:id/simulate` — validate + dry-run a revision
     * in `validating` (or `simulating`) state. On success the backend advances
     * the revision to `awaiting_approval`; on validation failure it stays put
     * and the issues are returned. Backend handler `simulate_revision`
     * (`revisions.rs:2170`). Flat route — wsId/projectId kept for call-site
     * symmetry + scoped invalidation. Closes the `validating` UI dead-end
     * (F-21).
     */
    simulate: (_wsId: string, _projectId: string, revisionId: string) =>
      req<import("./types").RevisionSimulationReport>(
        `/revisions/${revisionId}/simulate`,
        { method: "POST" },
      ),

    /**
     * `POST /api/v1/revisions/:id/apply` — applies an `approved` revision,
     * flipping it to `live` and demoting the previous live revision to
     * `superseded`. Backend handler at `revisions.rs:743-849`. wsId /
     * projectId are present so the caller can drive scoped invalidations
     * without re-deriving them; the underlying route itself is flat.
     *
     * Error map (mirrors `apply_error_to_response`):
     *   - 412 → quorum_no_longer_met
     *   - 422 → revision_not_in_approved_state
     *   - 500 → other
     */
    apply: (_wsId: string, _projectId: string, revisionId: string) =>
      req<import("./types").AppliedRevisionResponse>(
        `/revisions/${revisionId}/apply`,
        { method: "POST" },
      ),

    /**
     * `POST /api/v1/revisions/:id/reject` — record a rejection (veto) on
     * an `awaiting_approval` revision. Body is optional pending the
     * backend wiring (`revisions.rs:1509-1520` is currently a stub
     * returning 501); the FE sends `{ reason }` when supplied so the call
     * matches the wire shape downstream work will land. Until fully wired,
     * the page surfaces the error via `toast.error(err.message)` and
     * rolls back any optimistic state.
     */
    reject: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
      body?: { reason?: string },
    ) =>
      req<unknown>(`/revisions/${revisionId}/reject`, {
        method: "POST",
        body: JSON.stringify(body ?? {}),
      }),

    /**
     * `POST /api/v1/revisions/:id/rollback` — POLR-1 revert-as-forward
     * rollback of a `live` revision back to its parent. The revision id is
     * in the PATH; the optional `reason` is the only body field. Backend
     * handler `rollback_revision` → `perform_rollback`
     * (`crates/agentum-api/src/routes/revisions.rs`). History is never
     * mutated — a NEW revert-revision is created and goes live; the
     * `RollbackResponse` carries its `new_revision_id`.
     */
    rollback: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
      reason?: string,
    ) =>
      req<import("./types").RollbackResponse>(
        `/revisions/${revisionId}/rollback`,
        { method: "POST", body: JSON.stringify({ reason }) },
      ),

    /**
     * `POST /api/v1/revisions/emergency-rollback` — POLR-1 Owner-level
     * break-glass revert. Same revert-as-forward pipeline as `rollback`,
     * but the URL is VERB-ONLY (the incident pathway can't assume the
     * operator clicked through to a specific revision detail page) so the
     * `revision_id` to roll back travels in the BODY, alongside an optional
     * `reason`. Backend handler `emergency_rollback` → `perform_rollback`
     * (`crates/agentum-api/src/routes/revisions.rs`). Response carries
     * `new_revision_id` of the freshly-created revert row so the FE can
     * navigate straight to it. `wsId`/`projectId` are kept for call-site
     * symmetry (toasts/links) but are not part of the URL.
     */
    emergencyRollback: (
      _wsId: string,
      _projectId: string,
      revisionId: string,
      reason: string,
    ) =>
      req<import("./types").RollbackResponse>(
        `/revisions/emergency-rollback`,
        {
          method: "POST",
          body: JSON.stringify({ revision_id: revisionId, reason }),
        },
      ),

    // ── list + push-token mint ──────────────────────
    //
    // The backend mounts the list endpoint flat at
    //   GET /api/v1/revisions?agent_id=...&state=...&limit=...&offset=...
    // and the push-token mint at
    //   POST /api/v1/auth/revision-push-token
    // (`crates/agentum-api/src/routes/revisions.rs:128` and
    // `crates/agentum-api/src/routes/push_token.rs:133`). Both are
    // operator-authenticated; the list page filters client-side after a
    // single agent-scoped fetch.

    /**
     * `GET /api/v1/revisions?agent_id=...` — list revisions for an agent.
     *
     * Returns a bare `Revision[]` (no envelope). The page resolves
     * `project.agent_id` from `useProjectContext()` and passes it as the
     * `agent_id` query param. `state` is optional; the page filters
     * client-side after a single fetch (page size <200), so the FE rarely
     * sets it.
     */
    list: (
      _wsId: string,
      _projectId: string,
      params: { agent_id: string; state?: string; limit?: number; offset?: number },
    ) => {
      const sp = new URLSearchParams({ agent_id: params.agent_id })
      if (params.state) sp.set("state", params.state)
      if (params.limit !== undefined) sp.set("limit", String(params.limit))
      if (params.offset !== undefined) sp.set("offset", String(params.offset))
      return req<import("./types").Revision[]>(`/revisions?${sp.toString()}`)
    },
    // GOV-1: all pending revisions for the tenant (no agent filter), for the
    // workspace Approvals inbox. Filter to the active workspace client-side via
    // Revision.workspace_id (populated by the list endpoint). Defaults to the
    // awaiting_approval state.
    listPending: (params?: { state?: string; limit?: number }) => {
      const sp = new URLSearchParams()
      sp.set("state", params?.state ?? "awaiting_approval")
      if (params?.limit !== undefined) sp.set("limit", String(params.limit))
      return req<import("./types").Revision[]>(`/revisions?${sp.toString()}`)
    },

    /**
     * `POST /api/v1/auth/revision-push-token` — mint a short-lived JWT
     * the operator can paste into a CI pipeline to push manifest
     * revisions. The backend resolves the operator session itself; the
     * FE supplies `{agent_id, ttl_secs?}`. `ttl_secs` is optional;
     * omitting it lets the backend apply `DEFAULT_PUSH_TOKEN_TTL_SECS`.
     *
     * The returned `token` is shown once on screen and never re-fetched
     * (the mint endpoint never returns the same `jti` twice). The dialog
     * warns the user accordingly.
     */
    issuePushToken: (agentId: string, ttl_secs?: number) =>
      req<import("./types").PushTokenResponse>(`/auth/revision-push-token`, {
        method: "POST",
        body: JSON.stringify({
          agent_id: agentId,
          ...(ttl_secs !== undefined ? { ttl_secs } : {}),
        }),
      }),

    // ── R41 — console capability-definition editor support ───────────
    //
    // Three calls drive the structured-form → manifest-revision flow:
    //   1. `currentManifest` — fetch the live (or newest) manifest as
    //      YAML + JSON plus the seed `revision_id` (forwarded as
    //      `parent_revision_id` for the mid-air-collision guard).
    //   2. `pushToken` — mint the short-lived push JWT (thin alias over
    //      `issuePushToken`; the `/revisions` route is mounted OUTSIDE the
    //      operator-API-key middleware and ONLY accepts this token).
    //   3. `push` — POST the merged manifest YAML with the token as a
    //      `Authorization: Bearer` header. `proxy.ts` forwards the inbound
    //      `Authorization` header verbatim (it clones `req.headers`), so
    //      the Bearer reaches the Rust push-token middleware.

    /**
     * `GET /api/v1/workspaces/:ws/projects/:p/manifest` — the live (or
     * newest) manifest for the project's bound agent. Backend handler
     * `get_project_manifest` at `revisions.rs:1127`. Gated by
     * `ProjectRevisionRead`. The editor merges into `manifest_json` and
     * re-emits the full manifest; `revision_id` becomes the next push's
     * `parent_revision_id`.
     */
    currentManifest: (wsId: string, projectId: string) =>
      req<import("./types").ProjectManifestResponse>(
        `/workspaces/${wsId}/projects/${projectId}/manifest`,
      ),

    /**
     * `POST /api/v1/auth/revision-push-token` — alias of `issuePushToken`
     * named per the R41 spec. Returns the push JWT used as the Bearer on
     * `push`.
     */
    pushToken: (agentId: string, ttl_secs?: number) =>
      req<import("./types").PushTokenResponse>(`/auth/revision-push-token`, {
        method: "POST",
        body: JSON.stringify({
          agent_id: agentId,
          ...(ttl_secs !== undefined ? { ttl_secs } : {}),
        }),
      }),

    /**
     * `POST /api/v1/revisions` — push a manifest revision. Authenticated
     * by the push JWT (NOT the operator API key) supplied as a Bearer
     * token. Body is `CreateRevisionBody`; the merged manifest goes in
     * `manifest_yaml` with `parent_revision_id` set for collision
     * detection. Returns the new revision id + state (`validating` →
     * `awaiting_approval` → `applied`).
     *
     * The default `req` spread lets `options.headers` fully replace the
     * implicit `Content-Type`, so both headers are set explicitly here.
     */
    push: (body: import("./types").CreateRevisionBody, token: string) =>
      req<import("./types").CreateRevisionResponse>(`/revisions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      }),
  },

  // ── CAPSTONE-WEBAUTHN — operator security keys (passkeys) ─────────
  //
  // Per-operator authenticator enrollment + management. The two-ceremony
  // flow (registration begin/finish, assertion begin/finish) is documented
  // in `.claude/plan/issues/CAPSTONE-WEBAUTHN-CLIENT-ATTESTED.md`. These are
  // the credential-management endpoints used by the Security keys settings
  // page; the per-revision assertion-begin lives under `revisions.*`.
  //
  // Assumed RESTful contract (reconcile with the backend agent):
  //   POST   /api/v1/webauthn/credentials/register/begin
  //   POST   /api/v1/webauthn/credentials/register/finish
  //   GET    /api/v1/webauthn/credentials
  //   DELETE /api/v1/webauthn/credentials/:credential_pk
  webauthn: {
    /**
     * `POST /api/v1/webauthn/credentials/register/begin` — mint
     * `PublicKeyCredentialCreationOptions` for `navigator.credentials.create`.
     */
    registerBegin: () =>
      req<import("./types").WebauthnRegisterBeginResponse>(
        `/webauthn/credentials/register/begin`,
        { method: "POST", body: JSON.stringify({}) },
      ),

    /**
     * `POST /api/v1/webauthn/credentials/register/finish` — verify the
     * attestation and persist the credential. The serialized attestation
     * field name is centralized via `WEBAUTHN_ATTESTATION_FIELD` so a backend
     * rename is a one-line change.
     */
    registerFinish: (body: {
      ceremony_id: string
      credential: unknown
      label?: string
    }) =>
      req<import("./types").WebauthnCredential>(
        `/webauthn/credentials/register/finish`,
        {
          method: "POST",
          body: JSON.stringify({
            ceremony_id: body.ceremony_id,
            [WEBAUTHN_ATTESTATION_FIELD]: body.credential,
            ...(body.label !== undefined ? { label: body.label } : {}),
          }),
        },
      ),

    /** `GET /api/v1/webauthn/credentials` — the caller's enrolled keys. */
    listCredentials: () =>
      req<import("./types").WebauthnCredentialsResponse>(
        `/webauthn/credentials`,
      ),

    /**
     * `DELETE /api/v1/webauthn/credentials/:credential_pk` — revoke a key.
     * 204 on success.
     */
    revokeCredential: (credentialPk: string) =>
      req<void>(
        `/webauthn/credentials/${encodeURIComponent(credentialPk)}`,
        { method: "DELETE" },
      ),
  },

  // ── Global cross-workspace search ─────────────────────────────────
  // `GET /api/v1/search?q=…&kind=…&limit=…`. Backend shipped at
  // `crates/agentum-api/src/routes/search.rs` (registered in lib.rs).
  // The USE_STUBS branch was removed once the route landed.
  search: {
    query: (params: { q: string; kind?: string; limit?: number }) => {
      const sp = new URLSearchParams({
        q: params.q,
        ...(params.kind ? { kind: params.kind } : {}),
        ...(params.limit !== undefined ? { limit: String(params.limit) } : {}),
      })
      return req<SearchResponse>(`/search?${sp.toString()}`)
    },
  },

  // ── Stateful landing ────────────────────────────────
  // Backend at `crates/agentum-api/src/routes/meta.rs`.
  me: {
    /**
     * `GET /api/v1/me/home` — role-aware default landing scope. Consumed
     * by the NextAuth `redirect` callback in `auth.ts` on first login,
     * and by any client component that wants to surface a "go home"
     * action without recomputing the resolution table.
     */
    home: () => req<MeHomeResponse>(`/me/home`),
    /**
     * Live action-resolver used by `useEffectiveActions` /
     * `<ActionGate>`. Backend in
     * `crates/agentum-api/src/routes/meta.rs`. Returns the operator's
     * PascalCase action set at the requested scope after the full Cedar
     * ladder is applied (direct grants + group grants + workspace→project
     * cascade + break-glass + tenant-wildcard). 30s server cache TTL.
     *
     * `signal` propagates the React Query queryFn AbortSignal so a
     * stale query can cancel the in-flight fetch (see `fetchWithTimeout`
     * AbortSignal.any() merge at lib/api.ts:89).
     */
    effectiveActions: (
      scope: ActionScope,
      options?: { signal?: AbortSignal },
    ) =>
      req<MeEffectiveActionsResponse>(
        `/me/effective-actions?scope_kind=${encodeURIComponent(scope.kind)}&scope_id=${encodeURIComponent(scope.id)}`,
        options?.signal ? { signal: options.signal } : undefined,
      ),
  },

  /**
   * SEC-9 — audit integrity-SIGNING key inventory (Ed25519,
   * `audit_integrity_keys`). Distinct from the HMAC/DEK masking keys
   * (`tenant_audit_keys`). The list endpoint returns either a single-key
   * object or a `{ keys: [] }` envelope — `listIntegrityKeys` normalizes both
   * to a flat array. Read gate = Viewer; rotate gate = Admin.
   */
  auditKeys: {
    listIntegrityKeys: async (tenantId: string): Promise<AuditIntegrityKey[]> => {
      const raw = await parsed(
        auditIntegrityKeysEnvelopeSchema,
        req<unknown>(`/audit/integrity/public-key/${encodeURIComponent(tenantId)}`),
        "audit-integrity-keys",
      );
      // Normalize: `{ keys: [...] }` envelope vs a bare single-key object.
      if ("keys" in raw) return raw.keys;
      return [raw];
    },
    rotateIntegrityKey: (tenantId: string): Promise<AuditIntegrityRotateResponse> =>
      req<AuditIntegrityRotateResponse>(
        `/audit/integrity/rotate-key/${encodeURIComponent(tenantId)}`,
        { method: "POST" },
      ),
  },

  /**
   * N26 — tenant approval (revision-signing) keys. Backend
   * `crates/agentum-api/src/routes/admin_approval_keys.rs`:
   *   GET  /tenants/:tenant_id/approval-keys          (list)
   *   GET  /tenants/:tenant_id/approval-keys/current  (active key + fingerprint)
   *   POST /tenants/:tenant_id/approval-keys/mint     (no body; Admin+)
   */
  approvalKeys: {
    list: (tenantId: string) =>
      req<import("./types").ApprovalKeysListResponse>(
        `/tenants/${encodeURIComponent(tenantId)}/approval-keys`,
      ),
    current: (tenantId: string) =>
      req<import("./types").CurrentApprovalKey>(
        `/tenants/${encodeURIComponent(tenantId)}/approval-keys/current`,
      ),
    mint: (tenantId: string) =>
      req<import("./types").ApprovalKey>(
        `/tenants/${encodeURIComponent(tenantId)}/approval-keys/mint`,
        { method: "POST" },
      ),
  },

  /**
   * N28 — grant a tenant role to an operator by email so a Zitadel login
   * provisioned via Team › Add User has EFFECTIVE actions (`role_grants`).
   * `POST /api/v1/tenant/operators/grants` `{ email, role }` — contract
   * being added by the backend; until it ships the route 404s and the
   * caller surfaces that (see `lib/operator-grants.ts`).
   */
  operatorGrants: {
    create: (body: import("./operator-grants").OperatorGrantRequest) =>
      req<import("./operator-grants").OperatorGrantResponse | undefined>(
        `/tenant/operators/grants`,
        { method: "POST", body: JSON.stringify(body) },
      ),
  },

  /**
   * MISSING-8 — self-serve tenant quota/usage. `GET /api/v1/tenant/quota`
   * (`crates/agentum-api/src/routes/quota.rs::get_tenant_quota`) — the
   * caller's OWN tenant only (no path/body override), NOT the SuperAdmin
   * `/superadmin/tenants/:id/limits` surface.
   */
  tenantQuota: {
    get: () => req<TenantQuota>(`/tenant/quota`),
  },

  // ── Tenant-scoped endpoints (forward-compat) ──────────────────────
  // The backend endpoints below are not yet shipped; calls will 404 until
  // the matching routes land. The tenant overview page degrades gracefully
  // (the placeholder card already does not depend on the response).
  tenant: {
    // G2 — platform-scoped tenant directory. Same source the
    // `/tenant/platform/tenants` admin page reads (`GET /api/v1/tenants`).
    // Superadmin-gated server-side; used by the shell's cross-tenant
    // switcher to populate the picker.
    platform: {
      tenants: (limit = 500) =>
        req<{ tenants: TenantDetail[]; total: number }>(`/tenants?limit=${limit}`),
    },
    // ── operators (moved from top-level `/operators` to
    // `/tenant/operators`). The backend 308-redirects the old path during
    // rollout; this client points straight at the new one.
    operators: {
      list: (params?: { tenant_id?: string; role?: string; active_only?: boolean; limit?: number; offset?: number }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null && `${v}` !== "").map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<OperatorsResponse>(`/tenant/operators${q ? `?${q}` : ""}`);
      },
      get:    (id: string) => req<Operator>(`/tenant/operators/${id}`),
      create: (body: CreateOperatorRequest) =>
        reqAuth<Operator>(`/api/operator-mgmt`, { method: "POST", body: JSON.stringify(body) }),
      update: (id: string, body: UpdateOperatorRequest) => req<Operator>(`/tenant/operators/${id}`, { method: "PUT", body: JSON.stringify(body) }),
      delete: (id: string) => req<{ deactivated: boolean; operator_id: string }>(`/tenant/operators/${id}`, { method: "DELETE" }),
      resetPassword: (id: string, newPassword: string) =>
        reqAuth<{ ok: boolean }>(`/api/operator-mgmt/${id}/password`, { method: "PUT", body: JSON.stringify({ new_password: newPassword }) }),
      /**
       * Forward-compat. Backend `GET /api/v1/tenant/operators/me`
       * (with `effective_actions: string[]`) is not yet shipped.
       * The tenant sidebar gates on `session.user.role` in v1; this method
       * exists so the sidebar can swap to a fine-grained gate in a
       * one-line follow-up once the backend lands.
       */
      me: () => req<OperatorSelfResponse>(`/tenant/operators/me`),
    },

    // ── SIEM config (moved from `/siem/*` to `/tenant/siem/*`). ──
    siem: {
      getConfig: () => req<{
        configured: boolean;
        config: {
          id: string; tenant_id: string;
          backend: string; endpoint_url: string;
          enabled_triggers: string;
          risk_threshold: number; max_retries: number; enabled: boolean;
          created_at: string; updated_at: string;
          sentinel_dce_host: string | null;
          sentinel_dcr_immutable_id: string | null;
          sentinel_stream_name: string | null;
          sentinel_aad_tenant_id: string | null;
          sentinel_aad_client_id: string | null;
          sentinel_aad_client_secret_configured: boolean;
        } | null;
      }>(`/tenant/siem/config`),
      updateConfig: (body: {
        backend: string;
        endpoint_url: string;
        auth_token?: string;
        enabled: boolean;
        enabled_triggers: string[];
        risk_threshold: number;
        max_retries?: number;
        sentinel_dce_host?: string;
        sentinel_dcr_immutable_id?: string;
        sentinel_stream_name?: string;
        sentinel_aad_tenant_id?: string;
        sentinel_aad_client_id?: string;
        sentinel_aad_client_secret?: string;
      }) => req<{ status: string }>(`/tenant/siem/config`, { method: "PUT", body: JSON.stringify(body) }),
      test: () => req<{ ok: boolean; message?: string; latency_ms?: number }>(`/tenant/siem/test`, { method: "POST" }),
      status: () => req<{
        events_sent: number; events_failed: number; events_dlq: number;
        last_success_at: string | null; last_error: string | null;
      }>(`/tenant/siem/metrics`),
      dlq: () => req<{
        entries: { id: string; trigger_type: string; tenant: string; error: string; created_at: string }[];
        total: number;
      }>(`/tenant/siem/dlq`),
      retryDlq: (id: string) => req<{ ok: boolean }>(`/tenant/siem/dlq/${id}/retry`, { method: "POST" }),
      discardDlq: (id: string) => req<{ ok: boolean }>(`/tenant/siem/dlq/${id}`, { method: "DELETE" }),
    },

    // ── Compliance (moved from `/compliance/*` to
    // `/tenant/compliance/*`). ──
    compliance: {
      report: (params?: { type?: string; from?: string; to?: string; format?: string }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null) as [string, string][])
        ).toString();
        return req<{ report_type: string; generated_at: string; evidence: unknown }>(`/tenant/compliance/report${q ? `?${q}` : ""}`);
      },
      /** Fetch the raw report body (JSON or CSV) as a Blob — routes through the BFF so the HMAC operator header is injected. Use this for downloads instead of a bare anchor href, which would 401. */
      reportBlob: async (params?: { type?: string; from?: string; to?: string; format?: string }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null) as [string, string][])
        ).toString()
        const res = await fetch(`/api/v1/tenant/compliance/report${q ? `?${q}` : ""}`)
        if (!res.ok) throw new Error(`compliance report ${res.status}`)
        return res.blob()
      },
      soc2:   () => req<unknown>(`/tenant/compliance/soc2`),
      pciDss: () => req<unknown>(`/tenant/compliance/pci-dss`),
      hipaa:  () => req<unknown>(`/tenant/compliance/hipaa`),
      governanceScore: (windowDays?: number) => {
        const q = windowDays ? `?window_days=${windowDays}` : "";
        return req<import("./types").GovernanceScore>(`/tenant/compliance/governance-score${q}`);
      },
      frameworkMapping: (windowDays?: number) => {
        const q = windowDays ? `?window_days=${windowDays}` : "";
        return req<import("./types").FrameworkMappingResponse>(`/tenant/compliance/framework-mapping${q}`);
      },
      agentGaps: (windowDays?: number) => {
        const q = windowDays ? `?window_days=${windowDays}` : "";
        return req<{ agents: import("./types").AgentGap[]; total: number; window_days: number; computed_at: string }>(`/tenant/compliance/agent-gaps${q}`);
      },
      evidenceRiver: (windowDays?: number) => {
        const q = windowDays ? `?window_days=${windowDays}` : "";
        return req<import("./types").EvidenceRiverResponse>(`/tenant/compliance/evidence-river${q}`);
      },
      governanceReport: (opts?: { windowDays?: number; scope?: "all" | "agent" | "group"; scopeId?: string }) => {
        const params = new URLSearchParams();
        if (opts?.windowDays) params.set("window_days", String(opts.windowDays));
        if (opts?.scope) params.set("scope", opts.scope);
        if (opts?.scopeId) params.set("scope_id", opts.scopeId);
        const q = params.toString();
        return req<unknown>(`/tenant/compliance/governance-report${q ? `?${q}` : ""}`);
      },
      // Continuous evidence subscription.
      // Returns attestations (signed integrity batches) since cursor, for GRC automation.
      evidenceSince: (params?: { cursor?: string; max_batches?: number }) => {
        const q = new URLSearchParams(
          Object.fromEntries(Object.entries(params ?? {}).filter(([, v]) => v != null).map(([k, v]) => [k, String(v)]))
        ).toString();
        return req<{
          cursor_next: string | null;
          batches: Array<{
            batch_id: number;
            merkle_root: string;
            signature: string | null;
            signing_key_id: string | null;
            signed_at: string | null;
            sequence_no_first: number | null;
            sequence_no_last: number | null;
            first_ts: string;
            last_ts: string;
            anchor_receipts: Array<{
              anchor_backend: string;
              rekor_uuid?: string;
              rekor_log_index?: number;
              s3_version_id?: string;
              anchored_at: string;
            }>;
          }>;
          public_keys_snapshot: Array<{
            key_id: string;
            public_key_pem: string;
            created_at: string;
          }>;
          schema_version: string;
        }>(`/tenant/compliance/evidence/since${q ? `?${q}` : ""}`);
      },
    },

    // ── Groups (moved from flat `/groups/...` to
    // `/tenant/groups/...`). Re-fetch the list after a `grants.create` — the
    // POST response does NOT include the resolved `scope_name` (server-side
    // JOIN runs only on the list endpoint). The wire shape for `members.add`
    // is `{ operator_emails: [string] }` (plural array), per
    // crates/agentum-api/src/routes/groups.rs:393.
    groups: {
      list: () =>
        req<GroupsListResponse>(`/tenant/groups`),
      get: (id: string) =>
        req<Group>(`/tenant/groups/${id}`),
      create: (body: { name: string; description?: string }) =>
        req<Group>(`/tenant/groups`, {
          method: "POST",
          body: JSON.stringify(body),
        }),
      update: (id: string, body: { name?: string; description?: string }) =>
        req<Group>(`/tenant/groups/${id}`, {
          method: "PATCH",
          body: JSON.stringify(body),
        }),
      delete: (id: string) =>
        req<void>(`/tenant/groups/${id}`, { method: "DELETE" }),
      members: {
        list: (id: string) =>
          req<GroupMembersResponse>(`/tenant/groups/${id}/members`),
        add: (id: string, email: string) =>
          // backend's `AddMembersBody` wants `operator_emails: Vec<String>`
          // (plural).
          req<void>(`/tenant/groups/${id}/members`, {
            method: "POST",
            body: JSON.stringify({ operator_emails: [email] }),
          }),
        remove: (id: string, email: string) =>
          req<void>(`/tenant/groups/${id}/members/${encodeURIComponent(email)}`, {
            method: "DELETE",
          }),
      },
      grants: {
        list: (id: string) =>
          req<GroupGrantsResponse>(`/tenant/groups/${id}/grants`),
        create: (
          id: string,
          body: { scope_kind: "workspace" | "project"; scope_id: string; role: string },
        ) =>
          req<GroupGrant>(`/tenant/groups/${id}/grants`, {
            method: "POST",
            body: JSON.stringify(body),
          }),
        delete: (id: string, grantId: string) =>
          req<void>(`/tenant/groups/${id}/grants/${grantId}`, {
            method: "DELETE",
          }),
      },
    },

    /**
     * `GET /api/v1/tenant/usage?from&to&group_by` — time-series usage rollup
     * over `usage_events` (`tenant_usage.rs`). `from`/`to` are RFC3339 and
     * required; `group_by` is one of `addon|workspace|project` (defaults to
     * `addon` server-side). PASS2-FE-02 Item 3 — fixed the caller to pass the
     * required query params and the return type to match `UsageResponse`.
     */
    usage: (params: { from: string; to: string; group_by?: "addon" | "workspace" | "project" }) => {
      const qs = new URLSearchParams({ from: params.from, to: params.to })
      if (params.group_by) qs.set("group_by", params.group_by)
      return req<TenantUsageResponse>(`/tenant/usage?${qs.toString()}`)
    },
    /**
     * `GET /api/v1/tenants/:id` returns the tenant incl. `tier`.
     * Operator-self-readable: non-superadmin operators may read their OWN
     * tenant (`tenants.rs:108-114` — `require_role(Viewer)` + self-read
     * gate). Consumed by `useTenantTier()` to drive the advisory
     * tier-locked integration-card state.
     */
    get: (tenantId: string) =>
      req<TenantDetail>(`/tenants/${encodeURIComponent(tenantId)}`),
    /**
     * `GET /api/v1/tenant/addon-rollup`. Cross-scope addon-enablement
     * aggregate. Used by the Marketplace card's usage badge when
     * scope=tenant or scope=workspace.
     */
    addonRollup: () => req<AddonRollupResponse>(`/tenant/addon-rollup`),
    /**
     * `GET /api/v1/tenant/break-glass/active`. Returns currently-in-effect
     * break-glass grants across the tenant for visibility on the tenant
     * overview. Backend gates this on `Action::TenantRead`.
     * `workspace_name` and `expires_at` are nullable per the backend
     * contract; UI must guard.
     */
    breakGlassActive: () =>
      req<BreakGlassActiveResponse>(`/tenant/break-glass/active`),

    /**
     * Tenant-wide audit chip vocabulary.
     * `GET /api/v1/tenants/:tenant_id/schema/dimensions` returns the
     * deduplicated union of every live per-agent schema's `dimensions[]`
     * for the tenant. Feeds the audit-filter chip popover on
     * `/tenant/audit` and `/workspaces/[ws]/audit` (no `agent_id` in
     * scope). Backend handler at `crates/agentum-api/src/routes/schema.rs`
     * `list_tenant_dimensions`.
     */
    schemaDimensions: (tenantId: string) =>
      req<import("./types").TenantDimensionsResponse>(
        `/tenants/${encodeURIComponent(tenantId)}/schema/dimensions`,
      ),

    // ── Cross-workspace audit (TenantAuditor surface) ────────────
    // Backend gates all four endpoints on
    // `Action::TenantAuditReadCrossWorkspace` (granted to
    // TenantSuperAdmin via tenant wildcard, to TenantOwner via the
    // enumerated rule, and to the dedicated TenantAuditor rule). See
    // `crates/agentum-api/src/routes/tenant_audit.rs`.
    //
    // Server-side narrowing: `workspace_id` / `project_id` are passed
    // through to the backend (was client-side-only).
    audit: {
      events: (
        params: {
          agent_id?: string
          event_type?: string
          from?: string
          to?: string
          user_email?: string
          user_trust?: string
          resource_id?: string
          workspace_id?: string // server-side enforcement
          project_id?: string
          limit?: number
          offset?: number
          exclude_inbound_super_admin?: boolean
          /** U2 / AUD-2 — server-side free-text search (`?q=`, ≤128 chars). */
          q?: string
          /** U2 / AUD-1 — include "Test a command" dry runs (hidden by default). */
          include_simulated?: boolean
          /**
           * V01b — server-side dimension-filter pushdown for the
           * cross-workspace audit route. Bracket-encoded as
           * `?dim[<key>]=<value>` (see `appendDimParams`).
           */
          dim?: Record<string, string>
        } = {},
      ) => {
        const { dim, ...rest } = params
        const search = new URLSearchParams(
          Object.fromEntries(
            Object.entries(rest)
              .filter(([, v]) => v != null && `${v}` !== "")
              .map(([k, v]) => [k, String(v)]),
          ),
        )
        appendDimParams(search, dim)
        const q = search.toString()
        return req<TenantAuditEventsResponse>(
          `/tenant/audit/events${q ? `?${q}` : ""}`,
        )
      },
      timeline: (
        params: {
          agent_id?: string
          from?: string
          to?: string
          bucket?: "hour" | "day" | "week"
        } = {},
      ) => {
        const q = new URLSearchParams(
          Object.fromEntries(
            Object.entries(params)
              .filter(([, v]) => v != null && `${v}` !== "")
              .map(([k, v]) => [k, String(v)]),
          ),
        ).toString()
        return req<TenantAuditTimelineResponse>(
          `/tenant/audit/timeline${q ? `?${q}` : ""}`,
        )
      },
      trace: (eventId: string) =>
        req<{ event: AuditEvent }>(
          `/tenant/audit/trace/${encodeURIComponent(eventId)}`,
        ),
      eventVolume: (
        params: { from?: string; to?: string; bucket?: "hour" | "day" } = {},
      ) => {
        const q = new URLSearchParams(
          Object.fromEntries(
            Object.entries(params)
              .filter(([, v]) => v != null && `${v}` !== "")
              .map(([k, v]) => [k, String(v)]),
          ),
        ).toString()
        return req<TenantAuditEventVolumeResponse>(
          `/tenant/audit/event-volume${q ? `?${q}` : ""}`,
        )
      },
      // ── change-only audit feed (GET /tenant/audit/changes).
      // Same response shape as the events endpoint, narrowed server-side to
      // configuration/access-change events. Optional scope + time-window
      // params mirror the events endpoint.
      changes: {
        list: (
          params?: {
            workspace_id?: string
            project_id?: string
            from?: string
            to?: string
            limit?: number
            offset?: number
          },
        ) => {
          const q = new URLSearchParams(
            Object.fromEntries(
              Object.entries(params ?? {})
                .filter(([, v]) => v != null && `${v}` !== "")
                .map(([k, v]) => [k, String(v)]),
            ),
          ).toString()
          return req<TenantAuditEventsResponse>(
            `/tenant/audit/changes${q ? `?${q}` : ""}`,
          )
        },
      },
      // ── cross-workspace lookups moved here from
      // the project-scoped `api.audit.*` namespace.
      /**
       * Trace-ID reverse lookup. Returns ALL events for a trace, not
       * just one. The existing `api.tenant.audit.trace(eventId)` is a
       * different endpoint (single-event by id); `byTrace` walks the
       * trace_id index.
       */
      byTrace: (traceId: string) =>
        req<{ trace_id: string; events: AuditEvent[]; count: number }>(`/tenant/audit/trace/${traceId}`),
      /**
       * Non-throwing variant of `byTrace`. The trace fan-out is a
       * tenant-cross-workspace-only surface by backend design
       * (`Action::TenantAuditReadCrossWorkspace`); workspace/project-scoped
       * operators (WorkspaceOwner, ProjectAdmin, WorkspaceViewer) lack the
       * grant and 403. Because the detail panel renders under the global
       * `<AccessDeniedBoundary>`, a thrown `AccessDeniedError` would escalate
       * to a whole-page takeover and break event inspection (R28 / G25).
       * This variant swallows ONLY the 403, returning `{ restricted: true }`
       * so the trace section can degrade to an inline note while the rest of
       * the panel renders. Non-403 errors still throw.
       */
      byTraceSafe: async (
        traceId: string,
      ): Promise<{
        trace_id: string;
        events: AuditEvent[];
        count: number;
        restricted: boolean;
      }> => {
        try {
          const r = await req<{ trace_id: string; events: AuditEvent[]; count: number }>(
            `/tenant/audit/trace/${traceId}`,
          );
          return { ...r, restricted: false };
        } catch (err) {
          if (err instanceof AccessDeniedError) {
            return { trace_id: traceId, events: [], count: 0, restricted: true };
          }
          throw err;
        }
      },
      captureStatus: (sessionId: string) =>
        req<{ triggers: Array<{ trigger_id: string; scope: string; active: boolean; expires_at: string; reason: string }>; count: number }>(
          `/tenant/audit/capture?scope=session:${sessionId}`,
        ),
      /**
       * Non-throwing variant of `captureStatus`. `/tenant/audit/capture` is a
       * tenant-cross-workspace surface; workspace/project-scoped operators
       * 403. Like `byTraceSafe`, this swallows ONLY the 403 so the
       * Replay-session widget in the detail panel degrades silently (renders
       * disabled) instead of tripping the global `<AccessDeniedBoundary>`
       * (R28 / G25). Non-403 errors still throw.
       */
      captureStatusSafe: async (
        sessionId: string,
      ): Promise<{
        triggers: Array<{ trigger_id: string; scope: string; active: boolean; expires_at: string; reason: string }>;
        count: number;
      }> => {
        try {
          return await req<{ triggers: Array<{ trigger_id: string; scope: string; active: boolean; expires_at: string; reason: string }>; count: number }>(
            `/tenant/audit/capture?scope=session:${sessionId}`,
          );
        } catch (err) {
          if (err instanceof AccessDeniedError) {
            return { triggers: [], count: 0 };
          }
          throw err;
        }
      },
      heldSubjects: () =>
        req<{
          holds: Array<{
            hold_id: string;
            subject_kind: "tenant" | "agent" | "user" | "session" | "trace";
            subject_id: string;
            opened_at: string;
            opened_by: string;
            reason: string;
            expires_at: string | null;
          }>;
          count: number;
        }>(`/tenant/audit/legal-holds`),
    },
    // ── tenant-scoped surfaces moved from flat /policies and /alerts.
    policies: {
      reload: () => req<unknown>(`/tenant/policies/reload`, { method: "POST" }),
      /**
       * GET the currently-active tenant-wide Cedar policy snapshot
       * (`/tenant/policies/active/:tenant_id`). Read-only; Viewer or higher.
       * An operator may read their own tenant; SuperAdmin may pass any tenant.
       */
      active: (tenantId: string) =>
        req<TenantPolicyInfo>(
          `/tenant/policies/active/${encodeURIComponent(tenantId)}`,
        ),
      /**
       * POST a tenant-wide inline Cedar policy (`/tenant/policies/load`). The
       * write goes through the revision-approval flow; the response indicates
       * whether it applied live or was queued for approval.
       */
      load: (body: LoadTenantPolicyRequest) =>
        req<LoadTenantPolicyResponse>(`/tenant/policies/load`, {
          method: "POST",
          body: JSON.stringify(body),
        }),
    },
    alerts: {
      dlq: () => req<{ dlq: Record<string, unknown>[]; total: number }>(`/tenant/alerts/dlq`),
    },
  },

  /**
   * SEC-7 — tenant-freeze kill-switch (backend shipped in `e5177bbf`,
   * `crates/agentum-api/src/routes/tenant_freeze.rs`). Destructive,
   * tenant-wide emergency control: `freeze` suspends every currently-active
   * agent in the tenant; `unfreeze` reactivates exactly the agents that
   * freeze suspended. All three routes gate on
   * `Action::TenantWorkspaceBreakGlass` (same authority as break-glass).
   * `reason` must be ≥10 trimmed chars — the backend 400s otherwise; the UI
   * mirrors that guard so the destructive button stays disabled until met.
   */
  tenantFreeze: {
    /**
     * `GET /api/v1/tenant/freeze/active`. Returns the active freeze row, or
     * `null` when the tenant is not frozen (backend serializes `null`).
     */
    getActive: () =>
      req<TenantFreezeActive | null>(`/tenant/freeze/active`),
    /** `POST /api/v1/tenant/freeze` — body `{ reason }`. */
    freeze: (reason: string) =>
      req<TenantFreezeResult>(`/tenant/freeze`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      }),
    /** `POST /api/v1/tenant/unfreeze` — body `{ reason }`. */
    unfreeze: (reason: string) =>
      req<TenantUnfreezeResult>(`/tenant/unfreeze`, {
        method: "POST",
        body: JSON.stringify({ reason }),
      }),
  },

  /**
   * Task 1.3 — posture time-series.
   *
   * Workspace-scope: `GET /workspaces/:ws/posture/series`
   * Project-scope:   `GET /workspaces/:ws/projects/:p/posture/series`
   *
   * Backend shipped in Task 0.3 (commit `39a7f669`). `since` is required;
   * `until`, `fleet`, `endpoint`, and `kind` are optional. Array params
   * (`fleet`, `endpoint`, `kind`) are appended as repeatable query params
   * (one `key=value` pair per element) to match the backend's multi-value
   * param convention.
   */
  /**
   * Task 2.1 — risk-driven observability client. Four GETs over the
   * `RiskResponse` envelope (see types.ts), one per scope level:
   * tenant → workspace → project → fleet. Each returns `self` (this
   * entity's band + breakdown + sparkline) plus `children` (the next
   * level down, used to render the rollup table).
   *
   * Backend routes shipped in Phase 1 (tasks 1.1–1.5):
   *   - GET /api/v1/tenant/risk
   *   - GET /api/v1/workspaces/:ws/risk
   *   - GET /api/v1/workspaces/:ws/projects/:p/risk
   *   - GET /api/v1/workspaces/:ws/projects/:p/fleets/:f/risk
   */
  observability: {
    risk: {
      tenant: (): Promise<RiskResponse> =>
        req<RiskResponse>("/tenant/risk"),
      workspace: (wsId: string): Promise<RiskResponse> =>
        req<RiskResponse>(`/workspaces/${encodeURIComponent(wsId)}/risk`),
      project: (wsId: string, projectId: string): Promise<RiskResponse> =>
        req<RiskResponse>(
          `/workspaces/${encodeURIComponent(wsId)}/projects/${encodeURIComponent(projectId)}/risk`,
        ),
      fleet: (
        wsId: string,
        projectId: string,
        fleetId: string,
      ): Promise<RiskResponse> =>
        req<RiskResponse>(
          `/workspaces/${encodeURIComponent(wsId)}/projects/${encodeURIComponent(projectId)}/fleets/${encodeURIComponent(fleetId)}/risk`,
        ),
    },
  },

  posture: {
    series: (params: {
      workspaceId: string
      projectId?: string
      since: string
      until?: string
      fleet?: string[]
      endpoint?: string[]
      kind?: string[]
    }): Promise<PostureSeries> => {
      const { workspaceId, projectId, since, until, fleet, endpoint, kind } = params
      const base = projectId
        ? `/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}/posture/series`
        : `/workspaces/${encodeURIComponent(workspaceId)}/posture/series`
      const parts: string[] = [`since=${encodeURIComponent(since)}`]
      if (until) parts.push(`until=${encodeURIComponent(until)}`)
      for (const f of fleet ?? []) parts.push(`fleet=${encodeURIComponent(f)}`)
      for (const e of endpoint ?? []) parts.push(`endpoint=${encodeURIComponent(e)}`)
      for (const k of kind ?? []) parts.push(`kind=${encodeURIComponent(k)}`)
      const qs = parts.join("&")
      return req<PostureSeries>(`${base}?${qs}`)
    },
    /**
     * Tenant-wide posture series — `GET /tenant/posture/series?since=`.
     *
     * Aggregates governed activity across every workspace in the tenant into
     * the same bucketed shape as `series`. Backed by the cross-workspace
     * `TenantAuditReadCrossWorkspace` gate (same as `/tenant/risk`).
     */
    tenantSeries: (since: string): Promise<PostureSeries> =>
      req<PostureSeries>(`/tenant/posture/series?since=${encodeURIComponent(since)}`),
  },

  /**
   * Phase 4 Task 4.3 — Endpoint activity list.
   *
   * Project-scope route: `GET /workspaces/:ws/projects/:p/activity`
   * Device-scope route:  `GET /workspaces/:ws/projects/:p/devices/:d/activity`
   *
   * Both routes return the same `ActivityResponse` shape (see
   * `crates/agentum-api/src/routes/endpoint_activity.rs:143`). Backend
   * defaults the time window to the last 24h when both `from_ts` and
   * `to_ts` are absent, so the helper omits unset filters rather than
   * synthesising defaults.
   */
  activity: {
    list: (
      scope: EndpointActivityScope,
      filters?: EndpointActivityFilters,
    ): Promise<ActivityResponse> => {
      const path =
        scope.kind === "device"
          ? `/workspaces/${encodeURIComponent(scope.workspaceId)}/projects/${encodeURIComponent(scope.projectId)}/devices/${encodeURIComponent(scope.deviceId)}/activity`
          : `/workspaces/${encodeURIComponent(scope.workspaceId)}/projects/${encodeURIComponent(scope.projectId)}/activity`
      const qs = buildActivityQueryString(filters ?? {})
      return req<ActivityResponse>(`${path}${qs ? `?${qs}` : ""}`)
    },
  },

  // ── Task 7.1 — workspace-scoped alerts (list / heatmap / timeline / detail) ─
  // Backs the new workspace-wide alerts page (`/workspaces/[ws]/alerts`).
  // Routes through `req()` so every call inherits the BFF/HMAC path, the
  // 401-redirect, the 30s timeout and the typed error extraction — the same
  // way every other namespace in this file talks to `/api/v1/*`.
  //
  // Response types are intentionally `unknown` for the v1 wire-up: the
  // server route shapes are still being iterated (see plan
  // `2026-06-07-workspace-alerts-page.md` Task 7.1). Hook consumers narrow
  // with explicit assertion functions at the call site until the shapes
  // stabilise and move into `lib/types.ts`.
  workspaceAlerts: {
    list: (
      ws: string,
      params: {
        scope?: string
        window?: string
        status?: string
        severity?: string
        limit?: number
        cursor?: string
      } = {},
    ) => {
      const qs = new URLSearchParams()
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== null && `${v}` !== "") qs.append(k, String(v))
      })
      const q = qs.toString()
      return req<unknown>(
        `/workspaces/${encodeURIComponent(ws)}/alerts${q ? `?${q}` : ""}`,
      )
    },
    heatmap: (
      ws: string,
      params: { dim: string; window: string; scope?: string },
    ) => {
      const qs = new URLSearchParams()
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== null && `${v}` !== "") qs.append(k, String(v))
      })
      const q = qs.toString()
      return req<unknown>(
        `/workspaces/${encodeURIComponent(ws)}/alerts/heatmap${q ? `?${q}` : ""}`,
      )
    },
    timeline: (
      ws: string,
      params: { window: string; bucket: string; scope?: string },
    ) => {
      const qs = new URLSearchParams()
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== null && `${v}` !== "") qs.append(k, String(v))
      })
      const q = qs.toString()
      return req<unknown>(
        `/workspaces/${encodeURIComponent(ws)}/alerts/timeline${q ? `?${q}` : ""}`,
      )
    },
    // R95-3 — the workspace firing header lives at
    // `GET /workspaces/:ws/firings/:alert_id` (`routes/firings.rs`); there is
    // no `/workspaces/:ws/alerts/:id` route (that path 404s).
    firingDetail: (ws: string, firingId: string) =>
      req<unknown>(
        `/workspaces/${encodeURIComponent(ws)}/firings/${encodeURIComponent(firingId)}`,
      ),
  },
};

/**
 * Phase 4 Task 4.3 — query-string filter set for the activity list. All
 * fields are optional; the backend treats absent values as "no filter".
 * Arrays are CSV-joined by `buildActivityQueryString` only when
 * non-empty.
 */
export interface EndpointActivityFilters {
  sni?: string[]
  verdict?: string[]
  kind?: string[]
  /** Phase 4.5 Task 4.5.1 — restrict to this set of `event_id`s. Capped
   *  at 200 entries server-side; over-cap requests return 422.
   *  Serialised as a single CSV `event_id_in=` param to mirror the
   *  backend's `parse_csv_param` convention. */
  event_id_in?: string[]
  from_ts?: string
  to_ts?: string
  has_firing?: boolean
  limit?: number
}

/**
 * Build the URL-encoded query string for `api.activity.list`. Each CSV
 * filter is encoded as one `key=v1,v2,…` pair; empty arrays are dropped.
 * `has_firing` is emitted as the literal `true` / `false`. Timestamps
 * pass through unchanged (callers supply RFC3339).
 */
export function buildActivityQueryString(filters: EndpointActivityFilters): string {
  const parts: string[] = []
  const csv = (key: keyof EndpointActivityFilters, vals: string[] | undefined) => {
    if (!vals || vals.length === 0) return
    parts.push(`${key}=${vals.map(encodeURIComponent).join(",")}`)
  }
  csv("sni", filters.sni)
  csv("verdict", filters.verdict)
  csv("kind", filters.kind)
  csv("event_id_in", filters.event_id_in)
  if (filters.from_ts) parts.push(`from_ts=${encodeURIComponent(filters.from_ts)}`)
  if (filters.to_ts) parts.push(`to_ts=${encodeURIComponent(filters.to_ts)}`)
  if (filters.has_firing === true || filters.has_firing === false) {
    parts.push(`has_firing=${filters.has_firing ? "true" : "false"}`)
  }
  if (filters.limit != null) parts.push(`limit=${filters.limit}`)
  return parts.join("&")
}

// ── @deprecated top-level aliases ───────────────────────────────
// These namespaces moved under `api.tenant.*` (operators/siem/compliance/
// groups → `/tenant/*`). The aliases keep any missed call site resolving for
// one release. REMOVE BY 2026-08-01 once all call sites are confirmed migrated.
/** @deprecated Use `api.tenant.operators` — removal: 2026-08-01. */
export const operators = api.tenant.operators;
/** @deprecated Use `api.tenant.siem` — removal: 2026-08-01. */
export const siem = api.tenant.siem;
/** @deprecated Use `api.tenant.compliance` — removal: 2026-08-01. */
export const compliance = api.tenant.compliance;
/** @deprecated Use `api.tenant.groups` — removal: 2026-08-01. */
export const groups = api.tenant.groups;

// ── named-export wrappers ─────────────────────────────────────────────────
// The pre-reorg named-export wrappers (`getAgents`, `killAgent`,
// `simulatePolicy`, `getPostureStats`, etc.) have been deleted. They
// wrapped now-scoped operator functions and could not accept the new
// `(wsId, pId, ...)` signatures cleanly. Callers now use the namespaced
// `api.*` form directly with `wsId` + `pId` from `useProjectContext()` (or
// `params.ws` / `params.p` in Server Components). The `getShadowAgents` /
// `promoteShadow` wrappers were also dropped for symmetry — shadow detection
// is still a flat tenant-aggregate surface, but the inline call is clearer.
//
// `reloadPolicies()` now lives at `api.tenant.policies.reload()`.

export async function getPostureStats(wsId: string): Promise<PostureStats> {
  const [statsData, shadowData] = await Promise.all([
    api.agents.stats(wsId),
    api.shadow.list(),
  ]);
  return {
    active:      statsData.active,
    suspended:   statsData.suspended,
    quarantined: statsData.quarantined,
    shadow:      shadowData.shadow_agents?.filter((s: { promoted: boolean }) => !s.promoted).length ?? 0,
  };
}
