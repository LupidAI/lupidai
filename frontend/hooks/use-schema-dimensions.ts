"use client"

/**
 * Chip-vocabulary hook for `<AuditDimensionFilter>`.
 *
 * Returns the list of declared identity-schema dimensions for the chip
 * vocabulary popover. Bound values (when present on the schema) drive
 * the value-picker; unbound dimensions fall through to the free-text
 * branch.
 *
 * Two source-of-truths, picked by scope:
 *
 *   1. **Tenant audit / workspace audit** — no single agent in scope, so
 *      pass `undefined` for `agentId`. The hook calls the tenant-wide
 *      `GET /api/v1/tenants/:tenant_id/schema/dimensions` endpoint and
 *      projects its `TenantDimensionEntry[]` shape onto the chip
 *      vocabulary. `tenantId` is read from `useAuth()`.
 *
 *   2. **Project audit / agent schema viewer** — a single agent is in
 *      scope, so pass the `agentId`. The hook calls the per-agent
 *      `GET /api/v1/agents/:agent_id/schema?live=true` endpoint and
 *      projects `definition.dimensions[]` onto the chip vocabulary.
 *
 * Fail-CLOSED toward "empty vocabulary" (free-text branch only) on any
 * error, missing tenant context, or an agent with no live schema.
 *
 * The per-agent read goes through `fetchLiveAgentSchema`, which asks the
 * always-200 `/schema/history` endpoint first and only requests
 * `/schema?live=true` when a live row exists, so an agent without a schema
 * (e.g. an endpoint project's declared agent) never logs a 404.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import type {
  Dimension,
  DimensionPiiMode,
} from "@/components/audit/dimension-filter"
import type {
  SchemaDimension,
  SchemaHistoryEntry,
  SchemaPiiMode,
  SchemaResponse,
  TenantDimensionEntry,
  TenantDimensionPiiMode,
} from "@/lib/types"
import { useAuth } from "@/hooks/use-auth"

const SCHEMA_DIMENSIONS_STALE_MS = 5 * 60_000

/**
 * The history endpoint returns at most this many rows by default
 * (`HISTORY_LIMIT_DEFAULT` in `crates/agentum-api/src/routes/schema.rs`).
 * A full page without a live row might have the live row past the end, so
 * we fall through to the live read in that case.
 */
const SCHEMA_HISTORY_PAGE = 20

function isLiveEntry(e: SchemaHistoryEntry): boolean {
  return !!e.applied_at && !e.retired_at
}

/**
 * Read an agent's live identity schema, or `null` when it has none.
 *
 * `GET /agents/:id/schema?live=true` answers 404 for an agent without a live
 * schema, which the browser logs as a console error even though the page
 * handles it. To keep that noise out, ask `GET /agents/:id/schema/history`
 * (200 with an empty list when nothing is installed) first and fetch the live
 * row only when the history shows one. A 404 from the live read (schema
 * retired in between) still maps to `null`; other errors propagate.
 *
 * Shared by every query on the `["schema", "dimensions", "agent", id]` key so
 * the cached value is always `SchemaResponse | null`.
 */
export async function fetchLiveAgentSchema(agentId: string): Promise<SchemaResponse | null> {
  let mayHaveLive = true
  try {
    const history = await api.agents.schemaHistory(agentId)
    const entries = history?.entries ?? []
    mayHaveLive = entries.some(isLiveEntry) || entries.length >= SCHEMA_HISTORY_PAGE
  } catch {
    // History unavailable: fall back to the live read below.
    mayHaveLive = true
  }
  if (!mayHaveLive) return null
  try {
    return await api.agents.schema(agentId)
  } catch (err) {
    if (isApiStatus(err, 404)) return null
    throw err
  }
}

// Map enum-style PII modes (`hash`/`tokenize`/`drop`) to the chip-popover
// vocabulary (`masked`/`redacted`/`forbidden`). Surface as an informational
// label; not used for enforcement.
function piiFromEnum(
  mode: SchemaPiiMode | TenantDimensionPiiMode | undefined,
): DimensionPiiMode | undefined {
  if (!mode) return undefined
  switch (mode) {
    case "none":
      return "none"
    case "hash":
      return "masked"
    case "tokenize":
      return "redacted"
    case "drop":
      return "forbidden"
    default:
      return undefined
  }
}

function labelize(name: string): string {
  if (!name) return name
  return name
    .split(/[_\s]+/)
    .filter((p) => p.length > 0)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join(" ")
}

// ─── Per-agent projection (project audit path) ────────────────────────────

function projectAgentDimension(d: SchemaDimension): Dimension {
  // Cedar bindings can carry an `enum` list of allowed values; if the
  // schema doesn't bind values we fall back to the empty list and the
  // popover renders the free-text editor for that dimension.
  const cedar = d.cedar as
    | { type?: string; values?: unknown; enum?: unknown }
    | undefined
  let values: string[] = []
  if (cedar) {
    const raw = (cedar.values ?? cedar.enum) as unknown
    if (Array.isArray(raw)) {
      values = raw.filter((v): v is string => typeof v === "string")
    }
  }
  return {
    key: d.name,
    label: labelize(d.name),
    values,
    pii_mode: piiFromEnum(d.pii),
  }
}

// ─── Tenant-wide projection (tenant + workspace audit path) ──────────────
//
// The tenant-dimensions endpoint already deduplicates across every live
// per-agent schema and returns the strictest PII mode + max cardinality.
// Bounded values are intentionally NOT returned today (the endpoint
// reserves `values_observed` for a v1.1 ClickHouse-distinct pull); the
// popover therefore falls through to the free-text branch for every
// chip until that lands.

function projectTenantDimension(d: TenantDimensionEntry): Dimension {
  return {
    key: d.name,
    label: labelize(d.name),
    values: Array.isArray(d.values_observed) ? d.values_observed : [],
    pii_mode: piiFromEnum(d.pii_mode),
  }
}

export interface UseSchemaDimensionsResult {
  dimensions: Dimension[] | undefined
  isLoading: boolean
  isError: boolean
}

/**
 * Resolve the dimension vocabulary for the chip filter.
 *
 * @param agentId — the agent whose live schema declares the vocabulary,
 *   for project-audit and agent-schema-viewer scopes. Pass `undefined`
 *   from pages where no single agent is in scope (tenant audit,
 *   workspace audit); the hook then falls back to the tenant-wide
 *   schema-dimensions endpoint, using the operator's tenant_id from
 *   `useAuth()`.
 */
export function useSchemaDimensions(
  agentId: string | undefined,
): UseSchemaDimensionsResult {
  const auth = useAuth()
  const tenantId = auth.user?.tenant_id

  // ── Per-agent path ─────────────────────────────────────────────────────
  const agentQ = useQuery({
    queryKey: ["schema", "dimensions", "agent", agentId ?? null],
    queryFn: () => {
      if (!agentId) return Promise.resolve(null)
      return fetchLiveAgentSchema(agentId)
    },
    enabled: !!agentId,
    staleTime: SCHEMA_DIMENSIONS_STALE_MS,
    // No live schema resolves to `null` ("no vocabulary"); any other error
    // surfaces as empty rather than an error toast.
    retry: false,
  })

  // ── Tenant-wide path ───────────────────────────────────────────────────
  // Only fires when `agentId` is absent AND the auth context has loaded a
  // tenant_id. While the auth context is loading we report `loading=true`
  // so the popover renders a "loading vocabulary" indicator.
  const tenantQ = useQuery({
    queryKey: ["schema", "dimensions", "tenant", tenantId ?? null],
    queryFn: () => {
      if (!tenantId) return Promise.resolve(null)
      return api.tenant.schemaDimensions(tenantId)
    },
    enabled: !agentId && !!tenantId,
    staleTime: SCHEMA_DIMENSIONS_STALE_MS,
    retry: false,
  })

  // Per-agent scope (project audit).
  if (agentId) {
    if (agentQ.isLoading) {
      return { dimensions: undefined, isLoading: true, isError: false }
    }
    if (agentQ.isError || !agentQ.data) {
      return { dimensions: [], isLoading: false, isError: agentQ.isError }
    }
    const dims = (agentQ.data.definition?.dimensions ?? []).map(
      projectAgentDimension,
    )
    return { dimensions: dims, isLoading: false, isError: false }
  }

  // Tenant-wide scope (tenant + workspace audit).
  if (auth.isLoading || (!tenantId && auth.isAuthenticated === false)) {
    // Auth is still resolving, or operator is unauthenticated and the
    // page-level gate will redirect; either way we report empty so the
    // chip bar renders without a popover hang.
    if (auth.isLoading) {
      return { dimensions: undefined, isLoading: true, isError: false }
    }
    return { dimensions: [], isLoading: false, isError: false }
  }
  if (!tenantId) {
    return { dimensions: [], isLoading: false, isError: false }
  }
  if (tenantQ.isLoading) {
    return { dimensions: undefined, isLoading: true, isError: false }
  }
  if (tenantQ.isError || !tenantQ.data) {
    return { dimensions: [], isLoading: false, isError: tenantQ.isError }
  }
  const dims = (tenantQ.data.dimensions ?? []).map(projectTenantDimension)
  return { dimensions: dims, isLoading: false, isError: false }
}
