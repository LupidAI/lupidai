/**
 * R12c (issue #4) — client side of the unified events API
 * (`GET /workspaces/:ws/projects/:p/events`, `/workspaces/:ws/events`,
 * `/tenant/events`; backend `crates/agentum-api/src/routes/events.rs`).
 *
 * Responses are validated with Zod at the boundary (#4 item 13): a shape
 * drift becomes an explicit error state instead of a crash deep in a view.
 */
import { z } from "zod"

import { statusFor, type Intent } from "@/lib/status"

export const PLANES = ["sdk", "proxy", "endpoint"] as const
export type Plane = (typeof PLANES)[number]

export const unifiedEventSchema = z.object({
  id: z.string(),
  ts: z.string(),
  plane: z.enum(PLANES),
  event_type: z.string(),
  summary: z.string(),
  outcome: z.string(),
  agent_id: z.string().nullish(),
  agent_name: z.string().nullish(),
  device_id: z.string().nullish(),
  device_name: z.string().nullish(),
  session_id: z.string().nullish(),
  workspace_id: z.string().nullish(),
  workspace_name: z.string().nullish(),
  project_id: z.string().nullish(),
  project_name: z.string().nullish(),
  tool: z.string().nullish(),
  resource: z.string().nullish(),
  reason: z.string().nullish(),
  risk_score: z.number().nullish(),
  severity: z.string().nullish(),
  decision_source: z.string().nullish(),
  policy_hash: z.string().nullish(),
  advice: z.string().nullish(),
  user_email: z.string().nullish(),
  trace_id: z.string().nullish(),
  raw: z.unknown(),
  cursor: z.string(),
})
export type UnifiedEvent = z.infer<typeof unifiedEventSchema>

const bucketSchema = z.object({
  value: z.string(),
  count: z.number(),
  label: z.string().nullish(),
})
export type FacetBucket = z.infer<typeof bucketSchema>

export const facetsSchema = z.object({
  plane: z.array(bucketSchema),
  event_type: z.array(bucketSchema),
  outcome: z.array(bucketSchema),
  agent: z.array(bucketSchema),
  device: z.array(bucketSchema),
  severity: z.array(bucketSchema),
})
export type Facets = z.infer<typeof facetsSchema>

export const unifiedPageSchema = z.object({
  events: z.array(unifiedEventSchema),
  next_cursor: z.string().nullish(),
  head_cursor: z.string().nullish(),
  total: z.number(),
  facets: facetsSchema.nullish(),
})
export type UnifiedPage = z.infer<typeof unifiedPageSchema>

export type EventsScope =
  | { kind: "project"; workspaceId: string; projectId: string }
  | { kind: "workspace"; workspaceId: string }
  | { kind: "tenant" }

export function eventsPath(scope: EventsScope): string {
  switch (scope.kind) {
    case "project":
      return `/workspaces/${encodeURIComponent(scope.workspaceId)}/projects/${encodeURIComponent(scope.projectId)}/events`
    case "workspace":
      return `/workspaces/${encodeURIComponent(scope.workspaceId)}/events`
    case "tenant":
      return "/tenant/events"
  }
}

/** Relative time windows offered by the explorer ("all" = no lower bound). */
export const RANGES = ["1h", "24h", "7d", "30d", "all"] as const
export type Range = (typeof RANGES)[number]

const RANGE_MS: Record<Exclude<Range, "all">, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
}

export interface EventFilters {
  planes: Plane[]
  eventTypes: string[]
  outcomes: string[]
  agents: string[]
  devices: string[]
  /** Fleet ids — the server narrows to the fleets' member devices. */
  fleets: string[]
  severities: string[]
  /** Specific events (deep links). */
  eventIds: string[]
  q: string
  range: Range
  /** Explicit window; overrides `range` when set (e.g. an alert's window). */
  from?: string
  to?: string
  sessionId?: string
  /** `dim[k]=v` pivots (e.g. a customer drill-down). */
  dims: Record<string, string>
  includeSimulated: boolean
}

export const EMPTY_FILTERS: EventFilters = {
  planes: [],
  eventTypes: [],
  outcomes: [],
  agents: [],
  devices: [],
  fleets: [],
  severities: [],
  eventIds: [],
  q: "",
  range: "7d",
  dims: {},
  includeSimulated: false,
}

/** True when the operator narrowed anything beyond the default window. */
export function hasActiveFilters(f: EventFilters): boolean {
  return (
    f.planes.length + f.eventTypes.length + f.outcomes.length + f.agents.length +
      f.devices.length + f.fleets.length + f.severities.length + f.eventIds.length > 0 ||
    f.q.trim() !== "" ||
    !!f.sessionId ||
    Object.keys(f.dims).length > 0
  )
}

/**
 * Wire query for one request. `now` is injectable for tests. Lists are
 * comma-joined; dims use the `dim[k]=v` form the backend parses.
 */
export function buildEventsQuery(
  f: EventFilters,
  opts: { before?: string | null; after?: string | null; limit?: number; facets?: boolean; now?: number } = {},
): URLSearchParams {
  const p = new URLSearchParams()
  const put = (k: string, v: string[]) => v.length && p.set(k, v.join(","))
  put("plane", f.planes)
  put("event_type", f.eventTypes)
  put("outcome", f.outcomes)
  put("agent_id", f.agents)
  put("device_id", f.devices)
  put("fleet_id", f.fleets)
  put("severity", f.severities)
  put("event_id", f.eventIds)
  if (f.q.trim()) p.set("q", f.q.trim())
  if (f.sessionId) p.set("session_id", f.sessionId)
  if (f.from) {
    p.set("from", f.from)
  } else if (f.range !== "all") {
    p.set("from", new Date((opts.now ?? Date.now()) - RANGE_MS[f.range]).toISOString())
  }
  if (f.to) p.set("to", f.to)
  if (f.includeSimulated) p.set("include_simulated", "true")
  for (const [k, v] of Object.entries(f.dims)) p.set(`dim[${k}]`, v)
  if (opts.before) p.set("before", opts.before)
  if (opts.after) p.set("after", opts.after)
  p.set("limit", String(opts.limit ?? 50))
  if (opts.facets) p.set("facets", "true")
  return p
}

/** Prepend live events newest-first, de-duplicated by id. */
export function mergeLive(existing: UnifiedEvent[], incoming: UnifiedEvent[]): UnifiedEvent[] {
  const seen = new Set(existing.map((e) => e.id))
  const fresh = incoming.filter((e) => !seen.has(e.id))
  return [...fresh, ...existing]
}

/** Human labels for planes. */
export const PLANE_LABEL: Record<Plane, string> = {
  sdk: "SDK",
  proxy: "LLM proxy",
  endpoint: "Endpoint",
}

/** Chip tone for a normalised outcome — one status registry (`statusFor("outcome")`). */
export function outcomeTone(outcome: string): "ok" | "warn" | "danger" | "info" | "muted" {
  return TONE_FOR_INTENT[outcomeIntent(outcome)]
}

const TONE_FOR_INTENT: Record<Intent, "ok" | "warn" | "danger" | "info" | "muted"> = {
  ok: "ok",
  warn: "warn",
  pending: "warn",
  danger: "danger",
  info: "info",
  neutral: "muted",
}

/** Registry intent of a raw outcome string. */
export function outcomeIntent(outcome: string | null | undefined): Intent {
  return statusFor("outcome", outcome).intent
}

/**
 * Icon kind for an event's category — shell, LLM, MCP, identity, policy or
 * the plane itself — resolved by `iconFor()` (lib/entity-icons).
 */
export function eventIconKind(ev: Pick<UnifiedEvent, "plane" | "event_type" | "tool">): string {
  const t = `${ev.event_type} ${ev.tool ?? ""}`.toLowerCase()
  if (/mcp/.test(t)) return "mcp"
  if (/shell|command|exec|process|bash|spawn/.test(t)) return "shell"
  if (/llm|prompt|completion|model|chat|token_usage/.test(t) || ev.plane === "proxy") return "llm"
  if (/identity|api_key|credential|token|enrol|regist|login|auth|session|user/.test(t)) return "identity"
  if (/policy|decision|deny|denied|allow|hitl|approval|chain_break/.test(t)) return "policy_decision"
  if (/device|heartbeat|silent|offline/.test(t)) return "device"
  return ev.plane === "endpoint" ? "endpoint" : "sdk"
}

/** Consecutive events that read the same (type + summary + device). */
export interface EventBurst {
  /** The first (newest) event — the one a collapsed row stands for. */
  head: UnifiedEvent
  events: UnifiedEvent[]
  /** ISO of the newest and oldest events in the burst. */
  newest: string
  oldest: string
}

function burstKey(ev: UnifiedEvent): string {
  return `${ev.event_type}\u0000${ev.summary}\u0000${ev.device_id ?? ""}`
}

/**
 * Collapse consecutive rows with the same event_type + summary + device into
 * one burst (newest-first input). Single events become bursts of one.
 */
export function collapseBursts(rows: readonly UnifiedEvent[]): EventBurst[] {
  const out: EventBurst[] = []
  let prevKey: string | null = null
  for (const ev of rows) {
    const k = burstKey(ev)
    const last = out[out.length - 1]
    if (last && k === prevKey) {
      last.events.push(ev)
      const t = Date.parse(ev.ts)
      if (Number.isFinite(t)) {
        if (!Number.isFinite(Date.parse(last.oldest)) || t < Date.parse(last.oldest)) last.oldest = ev.ts
        if (!Number.isFinite(Date.parse(last.newest)) || t > Date.parse(last.newest)) last.newest = ev.ts
      }
    } else {
      out.push({ head: ev, events: [ev], newest: ev.ts, oldest: ev.ts })
      prevKey = k
    }
  }
  return out
}

/** Columns of the CSV export, in order. */
export const CSV_COLUMNS = [
  "ts", "plane", "event_type", "outcome", "summary", "agent_name", "agent_id",
  "device_name", "device_id", "tool", "resource", "reason", "policy_hash",
  "decision_source", "risk_score", "severity", "user_email", "session_id",
  "trace_id", "workspace_id", "project_id", "id",
] as const satisfies ReadonlyArray<keyof UnifiedEvent>

function csvCell(v: unknown): string {
  if (v === null || v === undefined) return ""
  let s = String(v)
  // Neutralise spreadsheet formula injection (CWE-1236).
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

/** RFC 4180 CSV of events (header row first). */
export function eventsToCsv(events: UnifiedEvent[]): string {
  const rows = [CSV_COLUMNS.join(",")]
  for (const e of events) rows.push(CSV_COLUMNS.map((c) => csvCell(e[c])).join(","))
  return rows.join("\r\n") + "\r\n"
}

/** Upper bound on rows one CSV export pages through. */
export const CSV_EXPORT_MAX = 10_000

/**
 * Page through every event matching `f` (newest first, up to `max`) with
 * the same keyset cursor the list uses. `fetchPage` is the API call.
 */
export async function collectForExport(
  fetchPage: (params: URLSearchParams) => Promise<UnifiedPage>,
  f: EventFilters,
  max: number = CSV_EXPORT_MAX,
  now: number = Date.now(),
): Promise<{ events: UnifiedEvent[]; truncated: boolean }> {
  const out: UnifiedEvent[] = []
  let before: string | null = null
  for (;;) {
    const page = await fetchPage(buildEventsQuery(f, { before, limit: 500, now }))
    out.push(...page.events)
    if (out.length >= max) return { events: out.slice(0, max), truncated: true }
    if (!page.next_cursor) return { events: out, truncated: false }
    before = page.next_cursor
  }
}

const FIRING_PAD_MS = 5 * 60_000

/** An alert firing's window padded ± 5 min; `range: "all"` when unknown. */
export function firingWindow(first?: string | null, last?: string | null): Partial<EventFilters> {
  const f = first ? Date.parse(first) : NaN
  if (Number.isNaN(f)) return { range: "all" }
  const l = last ? Date.parse(last) : NaN
  return {
    from: new Date(f - FIRING_PAD_MS).toISOString(),
    to: Number.isNaN(l) ? undefined : new Date(l + FIRING_PAD_MS).toISOString(),
  }
}

/**
 * Observability horizon (`1h` / `24h` / `7d` / `30d` or an ISO start) plus
 * optional ISO end → explorer filters.
 */
export function horizonFilters(since: string, until?: string | null): Partial<EventFilters> {
  if ((RANGES as readonly string[]).includes(since)) {
    return until ? { from: undefined, range: since as Range, to: until } : { range: since as Range }
  }
  const f = Date.parse(since)
  if (Number.isNaN(f)) return { range: "7d" }
  return { from: new Date(f).toISOString(), to: until ?? undefined }
}

/** Read-only view of URL search params (`URLSearchParams` / Next's). */
interface ParamsLike {
  get(name: string): string | null
}

/**
 * Explorer filters from an audit page's URL — the deep links other pages
 * build (`?agent=`, `?agent_id=`, `?session_id=`, `?device_id=`,
 * `?event=` / `?event_id=`, `?event_type=`, `?outcome=`, `?plane=`, `?q=`,
 * `?from=` / `?after=`, `?to=`, `?fleet_id=`, `?agent_user_id=`, and the
 * legacy `?anomaly=` alias of `?event_type=`).
 */
export function filtersFromSearchParams(sp: ParamsLike | null | undefined): Partial<EventFilters> {
  if (!sp) return {}
  const csv = (k: string) => (sp.get(k) ?? "").split(",").map((v) => v.trim()).filter(Boolean)
  const out: Partial<EventFilters> = {}
  const agents = [...csv("agent"), ...csv("agent_id")]
  if (agents.length) out.agents = agents
  const devices = csv("device_id")
  if (devices.length) out.devices = devices
  const fleets = csv("fleet_id")
  if (fleets.length) out.fleets = fleets
  // `anomaly=chain_break` is the old bookmark form of `event_type=chain_break`.
  const types = Array.from(new Set([...csv("event_type"), ...csv("anomaly")]))
  if (types.length) out.eventTypes = types
  const outcomes = csv("outcome")
  if (outcomes.length) out.outcomes = outcomes
  const planes = csv("plane").filter((p): p is Plane => (PLANES as readonly string[]).includes(p))
  if (planes.length) out.planes = planes
  const ids = [...csv("event"), ...csv("event_id")]
  if (ids.length) {
    out.eventIds = ids
    out.range = "all"
  }
  const session = sp.get("session_id")
  if (session) out.sessionId = session
  // No dedicated agent-user filter: fall back to free text.
  const q = sp.get("q") ?? sp.get("agent_user_id")
  if (q) out.q = q
  const from = sp.get("from") ?? sp.get("after")
  if (from && !Number.isNaN(Date.parse(from))) out.from = new Date(Date.parse(from)).toISOString()
  const to = sp.get("to")
  if (to && !Number.isNaN(Date.parse(to))) out.to = new Date(Date.parse(to)).toISOString()
  if (out.sessionId && !out.from) out.range = "all"
  return out
}
