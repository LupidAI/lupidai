"use client"
/**
 * S1-FE-CUSTOMERS-TAB — Customers tab on the agent page.
 *
 * Lists distinct values of the agent's scoping dimension (e.g. for the
 * a multi-tenant SaaS copilot: every `account_id`). One row per `(dimension,
 * scope_value)`; click-through opens the per-customer drilldown.
 *
 * Data source: `api.agents.scopes(agentId, dimension, { limit, search })`,
 * backed by `crates/agentum-api/src/routes/scopes.rs:429`
 * (`list_scopes_for_agent`). The route is Cedar-gated via
 * `Action::ProjectScopesRead` — operators with project audit read can read
 * scope summaries (see `middleware/scope_access.rs`).
 *
 * Visibility is the parent agent-page's responsibility; this component
 * assumes it is only rendered when:
 *   1. `project.kind === "agent"`,
 *   2. the agent has a `scoping_dimension` declared on its live schema.
 *
 * Pagination + search mirror the F18 workspace-home pattern at
 * `components/observability/posture-dashboard.tsx` (9 per page, 300 ms
 * debounce). Sort is fixed `last_seen_at DESC, scope_value ASC` from the
 * server (see DAO at `crates/agentum-identity/src/scope_index/store.rs`).
 */
import { useEffect, useMemo, useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  AlertTriangle,
  Archive,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
  Users as UsersIcon,
  X,
} from "lucide-react"

import { CustomerClassifyControl } from "@/components/agent/customer-classify-control"
import { Button } from "@/components/ui/button"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import type { ScopeEntry } from "@/lib/types"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { sentenceCase } from "@/lib/humanize"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 9
const SEARCH_DEBOUNCE_MS = 300

// B2B2B-TIER-FIRSTCLASS P3 — the class filter reads the SAME server-emitted
// `class` field the per-row badge reads (plus `all`). There is no client-side
// re-derivation: the backend now emits `anonymous`/`unclassified` directly, so
// the badge label, the dropdown label, and the dropdown count can never
// diverge. (Previously `anonymous` was a client-only split of `unattributed`,
// which is exactly what made the badge say "Unattributed" while the dropdown
// counted it as "Anonymous".)
type ClassFilter = "all" | NonNullable<ScopeEntry["class"]>

// The full set of server-emitted class values, in the order they appear in
// the filter dropdown. Kept as a const so the dropdown and the counters stay
// in lock-step.
const CLASS_ORDER = [
  "customer",
  "free",
  "unclassified",
  "unattributed",
  "anonymous",
] as const

/**
 * Server-emitted class → chip styling. Mirrors the design's
 * `classMetaCust` palette at `design/lib/data-customers.jsx:73`:
 * customer = green (signal), free = amber (noise but identified),
 * unclassified = amber-muted (has traffic, awaiting operator tier),
 * unattributed / anonymous = muted (noise + unresolved / absent id).
 */
const CLASS_CHIPS: Record<
  NonNullable<ScopeEntry["class"]>,
  { label: string; className: string }
> = {
  customer: {
    label: "Customer",
    className:
      "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  free: {
    label: "Free",
    className:
      "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  // NEW (P3): a customer with traffic the operator hasn't tiered yet. Distinct
  // from `unattributed` (no tier + no signal) and `anonymous` (no id at all).
  unclassified: {
    label: "Unclassified",
    className:
      "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  },
  unattributed: {
    label: "Unattributed",
    className:
      "border-border bg-muted/30 text-muted-foreground",
  },
  anonymous: {
    label: "Anonymous",
    className:
      "border-border bg-muted/20 text-fg-secondary",
  },
}

/**
 * Defensive chip lookup. The model-aware backend classifier
 * (`classify_scope_entry_with_model`) can emit a CUSTOM class string outside
 * the 5 known keys (an identity-model rule class). Falling through to the
 * `unattributed` chip keeps an unknown class from crashing the row render by
 * reading `.className` / `.label` off `undefined`.
 */
function classChip(cls: string): { label: string; className: string } {
  return (
    CLASS_CHIPS[cls as NonNullable<ScopeEntry["class"]>] ??
    CLASS_CHIPS.unattributed
  )
}
/**
 * LOG-R3 — governed end-user tier → chip tint. The scope list now carries
 * the real audit-plane tier in `metadata.customer_tier` (enterprise / pro /
 * free / …). When present we render the concrete tier badge instead of the
 * coarse `unattributed` class chip. enterprise → emerald, pro → amber,
 * free/other → slate.
 */
function tierChipTint(tier: string): string {
  switch (tier.toLowerCase()) {
    case "enterprise":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
    case "pro":
      return "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
    default:
      return "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300"
  }
}

// Server-side `limit` for the fetch. We fetch a generous slice and
// paginate client-side; matches the workspace-home pattern at
// `posture-dashboard.tsx:62`. 500 is the BE-side `LIST_LIMIT_MAX` and is
// ample for any realistic per-agent customer cardinality at v1.
const FETCH_LIMIT = 500

export interface CustomersTabProps {
  /** The agent whose scope_index rows are listed. */
  agentId: string
  /** Live-schema scoping dimension name (e.g. `"account_id"`). */
  scopingDimension: string
  /**
   * LOG-R3d — the customer-identity dimensions the operator can list the
   * tab by. The scoping dimension is always first; additional declared
   * customer dims (e.g. `derived_customer`) are served by the backend
   * audit fallback. Defaults to `[scopingDimension]` — a single-element
   * list renders no selector (no regression).
   */
  customerDimensions?: string[]
  workspaceId: string
  projectId: string
  /**
   * R36 — tenant the agent belongs to (`project.tenant_id`). Required
   * for the classify/archive write path, which targets the
   * tenant-aggregate `/tenants/:tid/scopes/...` routes rather than the
   * per-agent read route.
   */
  tenantId: string
  /**
   * M3/G14 — singular customer-dimension label from the tenant's identity
   * model (e.g. `"Merchant"`, `"Account"`). Optional: the server returns a
   * blank-string row (never 404) for an unconfigured agent, so an
   * empty/absent value falls back to `"Customer"`.
   */
  label?: string
  /** M3/G14 — plural identity-model label (e.g. `"Merchants"`). Falls back to `"Customers"`. */
  labelPlural?: string
}

/**
 * LOG-R3d — operator-friendly labels for the customer-dimension selector.
 * Falls back to the raw dimension name for any dim not in this map.
 */
const DIMENSION_LABELS: Record<string, string> = {
  customer_id: "Customer ID",
  derived_customer: "Derived (email domain)",
  customer: "Customer",
}

function dimensionLabel(dimension: string): string {
  return DIMENSION_LABELS[dimension] ?? sentenceCase(dimension)
}

/**
 * A dimension label for mid-sentence use ("by customer ID"): lowercase only
 * the first letter so acronyms survive (`customer_id` → "customer ID", not
 * "customer id"). A label that opens with an acronym ("IP address") is kept
 * as-is.
 */
export function inlineDimensionLabel(dimension: string): string {
  const label = dimensionLabel(dimension)
  const firstWord = label.split(/\s+/, 1)[0] ?? ""
  if (firstWord.length > 1 && firstWord === firstWord.toUpperCase() && /[A-Z]/.test(firstWord)) {
    return label
  }
  return label.charAt(0).toLowerCase() + label.slice(1)
}

/**
 * UX-53 — the human noun for a customer dimension, for "Account: Acme Corp"
 * style labels: `account_id` → "Account", `merchantId` → "Merchant",
 * `derived_customer` → "Customer". Falls back to "Customer".
 */
export function customerDimensionLabel(dimension: string | null | undefined): string {
  if (!dimension) return "Customer"
  if (dimension === "derived_customer") return "Customer"
  const stem = dimension
    .trim()
    .replace(/^dim_/, "")
    .replace(/(?:[_\s.-]+id|Id|ID)$/, "")
  return sentenceCase(stem) || "Customer"
}

/** Pull a string out of the JSONB metadata bag, ignoring non-string values. */
function readMetaString(
  metadata: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!metadata) return undefined
  const v = metadata[key]
  return typeof v === "string" && v.length > 0 ? v : undefined
}

function displayNameOf(entry: ScopeEntry): string {
  return readMetaString(entry.metadata, "display_name") ?? entry.value
}

/**
 * LOG-R3 — the governed end-user tier the backend folds into
 * `metadata.customer_tier` (from the audit plane, or operator-curated).
 * Undefined when neither source resolved a tier — in which case the row
 * falls back to the coarse `class` chip (incl. `unattributed`).
 */
function governedTierOf(entry: ScopeEntry): string | undefined {
  return readMetaString(entry.metadata, "customer_tier")
}

/**
 * B2B2B-TIER-FIRSTCLASS P3 — the one class value every consumer reads (the
 * per-row badge, the filter dropdown label, and the dropdown count). It is the
 * server-emitted `class` verbatim, defaulting to `unattributed` only for older
 * agentum-api builds that pre-date the field. No client-side re-derivation, so
 * badge and dropdown can never disagree.
 */
function classOf(entry: ScopeEntry): NonNullable<ScopeEntry["class"]> {
  return entry.class ?? "unattributed"
}

/**
 * M3/G14 — the class-chip label. `CLASS_CHIPS` is a module const so the
 * tenant's identity-model singular label is substituted at render time for
 * the `customer` class rather than baked into the const. `free` /
 * `unattributed` keep their static labels for now.
 */
function classChipLabel(
  cls: NonNullable<ScopeEntry["class"]>,
  singularLabel: string,
): string {
  return cls === "customer" ? singularLabel : classChip(cls).label
}

export function CustomersTab({
  agentId,
  scopingDimension,
  customerDimensions,
  workspaceId,
  projectId,
  tenantId,
  label,
  labelPlural,
}: CustomersTabProps): React.JSX.Element {
  const { isOperator } = useAuth()

  // M3/G14 — resolve the tenant's customer-dimension labels, guarding the
  // blank-string default row the server returns for an unconfigured agent.
  const singularLabel = label?.trim() || "Customer"
  const pluralLabel = labelPlural?.trim() || "Customers"
  const queryClient = useQueryClient()
  const [searchInput, setSearchInput] = useState("")
  const [query, setQuery] = useState("")
  const [page, setPage] = useState(0)
  const [classFilter, setClassFilter] = useState<ClassFilter>("all")

  // LOG-R3d — the customer dimension the tab is currently listing. Defaults
  // to the scoping dimension; the selector below (only rendered when more
  // than one dimension is available) drives it.
  const [activeDimension, setActiveDimension] = useState(scopingDimension)

  // Normalize the available dimensions: always start from the scoping
  // dimension, dedupe, and fall back to just the scoping dimension when the
  // parent didn't pass a list.
  const dimensions = useMemo(() => {
    const seen = new Set<string>()
    const ordered: string[] = []
    for (const dim of [scopingDimension, ...(customerDimensions ?? [])]) {
      if (dim && !seen.has(dim)) {
        seen.add(dim)
        ordered.push(dim)
      }
    }
    return ordered
  }, [scopingDimension, customerDimensions])

  // 300 ms debounce on the search input → server-side `search` prefix
  // match. Trim and lowercase for stability; the BE does ILIKE so case
  // doesn't matter on the wire but it does matter for the React Query
  // cache key.
  useEffect(() => {
    const t = setTimeout(
      () => setQuery(searchInput.trim().toLowerCase()),
      SEARCH_DEBOUNCE_MS,
    )
    return () => clearTimeout(t)
  }, [searchInput])

  // Reset to the first page whenever the active query changes.
  useEffect(() => {
    setPage(0)
  }, [query])

  const { data, isLoading, isError, refetch, isFetching } = useQuery({
    queryKey: ["agents", agentId, "scopes", activeDimension, query],
    queryFn: () =>
      api.agents.scopes(agentId, activeDimension, {
        limit: FETCH_LIMIT,
        search: query || undefined,
      }),
    // The scope_index is updated by the populator on a cadence; 60 s
    // staleness is well under any user-perceptible refresh expectation
    // and keeps the BE load low.
    staleTime: 60_000,
    // SUC-UI-5 — auto-refresh on the same ~60 s scope_index cadence so the
    // Customers tab stays live like every other surface (was manual-Refresh
    // only). `refetchIntervalInBackground:false` pauses polling on a hidden tab.
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
    retry: false,
  })

  // R36 — invalidate every scope query for this (agent, dimension)
  // regardless of the trailing `query` search term, so a classify or
  // archive reflects across all paginated/searched views immediately.
  const scopeQueryKeyPrefix = useMemo(
    () => ["agents", agentId, "scopes", activeDimension] as const,
    [agentId, activeDimension],
  )

  // R36 — soft-archive a scope entry. No populator-flush route exists;
  // archive + a fresh fetch is the whole story. Tracked per-value so the
  // table can disable just the row being archived.
  const [archivingValue, setArchivingValue] = useState<string | null>(null)
  const archiveMutation = useMutation({
    mutationFn: (value: string) =>
      api.customers.archive(tenantId, activeDimension, value),
    onMutate: (value) => setArchivingValue(value),
    onSettled: () => {
      setArchivingValue(null)
      void queryClient.invalidateQueries({ queryKey: scopeQueryKeyPrefix })
    },
  })

  const rawEntries: ScopeEntry[] = data?.entries ?? []

  // Class filter is client-side: scope_index volumes are small enough
  // (caps at FETCH_LIMIT=500) that we don't want a server round-trip
  // for every chip toggle. The breakdown counters below also need the
  // unfiltered set, so this happens at render time, not in a useQuery
  // key.
  const entries = useMemo(() => {
    if (classFilter === "all") return rawEntries
    return rawEntries.filter((e) => classOf(e) === classFilter)
  }, [rawEntries, classFilter])

  // Per-class counters for the filter dropdown badges. Built off the
  // unfiltered set (so "All (N)" is stable) and off the SAME `classOf`
  // the per-row badge uses — the count for "Anonymous (N)" therefore always
  // equals the number of rows whose badge reads "Anonymous" (P3).
  const classCounts = useMemo(() => {
    const counts: Record<ClassFilter, number> = {
      all: rawEntries.length,
      customer: 0,
      free: 0,
      unclassified: 0,
      unattributed: 0,
      anonymous: 0,
    }
    for (const e of rawEntries) {
      const c = classOf(e)
      counts[c] = (counts[c] ?? 0) + 1
    }
    return counts
  }, [rawEntries])

  // Reset to page 0 when the class filter changes so the operator
  // doesn't land on an empty page after a narrowing toggle.
  useEffect(() => {
    setPage(0)
  }, [classFilter])

  const totalEntries = entries.length
  const pageCount = Math.max(1, Math.ceil(totalEntries / PAGE_SIZE))
  const safePage = Math.min(page, pageCount - 1)
  const pageStart = safePage * PAGE_SIZE
  const visibleEntries = entries.slice(pageStart, pageStart + PAGE_SIZE)
  const rangeStart = totalEntries === 0 ? 0 : pageStart + 1
  const rangeEnd = pageStart + visibleEntries.length

  return (
    <div className="flex flex-col gap-4" data-testid="customers-tab">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <UsersIcon className="size-4 text-muted-foreground" aria-hidden />
          <h2 className="text-sm font-semibold text-foreground">{pluralLabel}</h2>
          <span
            data-testid="customers-tab-total"
            className="text-xs text-muted-foreground tabular-nums"
          >
            {totalEntries}
          </span>
          <span
            className="text-meta text-fg-tertiary"
            title={activeDimension}
            data-testid="customers-tab-dimension-label"
          >
            by {inlineDimensionLabel(activeDimension)}
          </span>
        </div>

        {dimensions.length > 1 && (
          <div className="flex items-center gap-2">
            <label
              className="text-meta text-fg-tertiary"
              htmlFor="customers-tab-dimension"
            >
              {singularLabel} key
            </label>
            <select
              id="customers-tab-dimension"
              data-testid="customers-tab-dimension"
              value={activeDimension}
              onChange={(e) => {
                setActiveDimension(e.target.value)
                // Reset view state so the operator lands on a clean first
                // page when switching which dimension the tab lists.
                setPage(0)
                setSearchInput("")
              }}
              className={cn(
                "h-7 rounded-md border border-border bg-card px-2 text-xs",
                "focus:border-primary/40 focus:outline-none",
              )}
            >
              {dimensions.map((dim) => (
                <option key={dim} value={dim}>
                  {dimensionLabel(dim)}
                </option>
              ))}
            </select>
          </div>
        )}

        <div className="flex items-center gap-2">
          <label className="sr-only" htmlFor="customers-tab-class-filter">
            Filter by class
          </label>
          <select
            id="customers-tab-class-filter"
            data-testid="customers-tab-class-filter"
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value as ClassFilter)}
            className={cn(
              "h-7 rounded-md border border-border bg-card px-2 text-xs",
              "focus:border-primary/40 focus:outline-none",
            )}
          >
            <option value="all">All ({classCounts.all})</option>
            {CLASS_ORDER.map((cls) => (
              <option key={cls} value={cls}>
                {/* Same label the per-row badge shows: the `customer` class
                    takes the tenant's identity-model plural label, everything
                    else its static `CLASS_CHIPS` label. Count also comes from
                    `classOf`, so badge/label/count agree by construction. */}
                {cls === "customer" ? pluralLabel : classChip(cls).label} (
                {classCounts[cls]})
              </option>
            ))}
          </select>
        </div>

        <div
          data-testid="customers-tab-search"
          className={cn(
            "group relative flex items-center gap-2 rounded-md border border-border bg-card",
            "h-7 w-full max-w-[280px] px-2",
            "focus-within:border-primary/40",
          )}
        >
          <Search
            className="size-3.5 shrink-0 text-fg-secondary"
            aria-hidden
          />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter by value prefix…"
            aria-label="Filter customers"
            data-testid="customers-tab-search-input"
            className={cn(
              "min-w-0 flex-1 bg-transparent text-xs outline-none",
              "placeholder:text-fg-tertiary",
            )}
          />
          {searchInput && (
            <button
              type="button"
              onClick={() => setSearchInput("")}
              aria-label="Clear filter"
              data-testid="customers-tab-search-clear"
              className="shrink-0 text-fg-secondary hover:text-foreground"
            >
              <X className="size-3.5" aria-hidden />
            </button>
          )}
        </div>

        {/* R36 — refresh re-queries the scope_index. The populator runs
            on a 60 s loop with no flush endpoint, so this just refetches
            the latest persisted state (and reflects classify/archive
            writes immediately). */}
        <Button
          type="button"
          variant="outline"
          size="xs"
          onClick={() => void refetch()}
          disabled={isFetching}
          aria-label="Refresh customers"
          data-testid="customers-tab-refresh"
        >
          <RefreshCw
            aria-hidden
            className={cn(isFetching && "animate-spin")}
          />
          Refresh
        </Button>
      </div>

      {isLoading ? (
        <div
          data-testid="customers-tab-loading"
          className="space-y-2"
          aria-busy="true"
        >
          {Array.from({ length: 4 }).map((_, i) => (
            <div
              key={i}
              className="h-10 bg-muted/20 animate-pulse rounded-none"
            />
          ))}
        </div>
      ) : isError ? (
        <div
          data-testid="customers-tab-error"
          role="alert"
          className="rounded-md border border-rose-500/30 bg-rose-500/10 p-4 text-body"
        >
          <p className="text-rose-700 dark:text-rose-300">
            Failed to load customers.
          </p>
          <button
            type="button"
            onClick={() => refetch()}
            className="mt-2 text-meta text-rose-700 dark:text-rose-300 underline underline-offset-2 hover:text-rose-800"
          >
            Try again
          </button>
        </div>
      ) : totalEntries === 0 ? (
        <p
          data-testid="customers-tab-empty"
          className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-muted-foreground"
        >
          {classFilter === "all"
            ? "No customers have used this agent yet."
            : `No ${(classFilter === "customer" ? pluralLabel : classChip(classFilter).label).toLowerCase()} scopes match this filter.`}
        </p>
      ) : (
        <>
          <div className="rounded-none border border-border overflow-hidden">
            <table className="w-full">
              <thead>
                <tr className="bg-muted/30 border-b border-border">
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
                    {pluralLabel}
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
                    First seen
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
                    Last seen
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                    Events
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                    Users
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                    Sessions
                  </th>
                  <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                    Deny rate
                  </th>
                  {isOperator && (
                    <th
                      className="text-meta font-medium text-fg-secondary h-9 px-3 text-right"
                      data-testid="customers-tab-actions-col"
                    >
                      Actions
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {visibleEntries.map((entry) => {
                  const name = displayNameOf(entry)
                  const ownerEmail = readMetaString(
                    entry.metadata,
                    "owner_email",
                  )
                  const href = `/workspaces/${workspaceId}/projects/${projectId}/agent/customers/${encodeURIComponent(entry.value)}`
                  return (
                    <tr
                      key={entry.value}
                      data-testid={`customers-tab-row-${entry.value}`}
                      className="border-b border-border/30 hover:bg-muted/30 transition-colors"
                    >
                      <td className="px-3 py-2.5">
                        <Link
                          href={href}
                          className="block min-w-0"
                          data-testid={`customers-tab-link-${entry.value}`}
                        >
                          <span className="flex items-center gap-1.5 min-w-0">
                            <span className="text-body font-medium text-foreground truncate">
                              {name}
                            </span>
                            {/* LOG-R3 — prefer the concrete operator-declared
                                tier (enterprise/pro/free) over the coarse class
                                chip. Falls back to the class chip when no tier
                                resolved. The class chip reads `classOf(entry)`
                                — the SAME field the class-filter dropdown labels
                                and counts read — so the per-row badge, the
                                dropdown label, and the dropdown count can never
                                disagree (B2B2B-TIER-FIRSTCLASS P3). */}
                            {(() => {
                              const tier = governedTierOf(entry)
                              if (tier) {
                                return (
                                  <span
                                    data-testid={`customers-tab-tier-${entry.value}`}
                                    className={cn(
                                      "shrink-0 inline-flex items-center rounded-full border px-1.5 py-0 text-meta font-medium",
                                      tierChipTint(tier),
                                    )}
                                    title={`Tier: ${tier}`}
                                  >
                                    {sentenceCase(tier)}
                                  </span>
                                )
                              }
                              const cls = classOf(entry)
                              return (
                                <span
                                  data-testid={`customers-tab-class-${entry.value}`}
                                  className={cn(
                                    "shrink-0 inline-flex items-center rounded-full border px-1.5 py-0 text-meta font-medium",
                                    classChip(cls).className,
                                  )}
                                  title={`Class: ${classChipLabel(cls, singularLabel)}`}
                                >
                                  {classChipLabel(cls, singularLabel)}
                                </span>
                              )
                            })()}
                            {entry.abuse_by_volume && (
                              <span
                                data-testid={`customers-tab-abuse-${entry.value}`}
                                className="shrink-0 inline-flex items-center gap-0.5 rounded-full border border-rose-500/40 bg-rose-500/10 px-1.5 py-0 text-meta font-medium text-rose-700 dark:text-rose-300"
                                title="High event volume on a non-paying class — review for abuse"
                              >
                                <AlertTriangle className="size-2.5" aria-hidden />
                                Abuse
                              </span>
                            )}
                          </span>
                          {name !== entry.value && (
                            <span className="block font-mono text-meta text-fg-secondary truncate">
                              {entry.value}
                            </span>
                          )}
                          {ownerEmail && (
                            <span className="block text-meta text-fg-tertiary truncate">
                              {ownerEmail}
                            </span>
                          )}
                        </Link>
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          className="text-xs text-muted-foreground tabular-nums"
                          title={fmtDateTime(entry.first_seen_at)}
                        >
                          {fmtRelative(entry.first_seen_at)}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          className="text-xs text-fg-secondary tabular-nums"
                          title={fmtDateTime(entry.last_seen_at)}
                        >
                          {fmtRelative(entry.last_seen_at)}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <span className="font-mono text-xs tabular-nums">
                          {entry.event_count.toLocaleString()}
                        </span>
                      </td>
                      {/* SUC-UI-4b — per-customer footprint roll-ups. `user_count`
                          / `session_count` default to 0 on the customer dim;
                          `deny_rate` is ABSENT ("no data") vs 0 (measured,
                          nothing denied) — undefined renders "—", not "0%". */}
                      <td
                        className="px-3 py-2.5 text-right"
                        data-testid={`customers-tab-users-${entry.value}`}
                      >
                        <span className="font-mono text-xs tabular-nums text-muted-foreground">
                          {(entry.user_count ?? 0).toLocaleString()}
                        </span>
                      </td>
                      <td
                        className="px-3 py-2.5 text-right"
                        data-testid={`customers-tab-sessions-${entry.value}`}
                      >
                        <span className="font-mono text-xs tabular-nums text-muted-foreground">
                          {(entry.session_count ?? 0).toLocaleString()}
                        </span>
                      </td>
                      <td
                        className="px-3 py-2.5 text-right"
                        data-testid={`customers-tab-deny-${entry.value}`}
                      >
                        {entry.deny_rate === undefined ? (
                          <span className="text-meta text-fg-tertiary">
                            &mdash;
                          </span>
                        ) : (
                          <span
                            className={cn(
                              "inline-flex items-center rounded-md px-1.5 py-0 text-meta font-mono",
                              entry.deny_rate >= 0.34
                                ? "border border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                                : entry.deny_rate > 0
                                  ? "border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                                  : "text-fg-secondary",
                            )}
                          >
                            {(entry.deny_rate * 100).toFixed(0)}%
                          </span>
                        )}
                      </td>
                      {isOperator && (
                        <td className="px-3 py-2.5">
                          <div className="flex items-center justify-end gap-1.5">
                            <CustomerClassifyControl
                              tenantId={tenantId}
                              agentId={agentId}
                              dimension={activeDimension}
                              entry={entry}
                              invalidateKeys={[scopeQueryKeyPrefix]}
                              size="xs"
                            />
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`Archive ${entry.value}`}
                              data-testid={`customers-tab-archive-${entry.value}`}
                              disabled={
                                archiveMutation.isPending &&
                                archivingValue === entry.value
                              }
                              onClick={() =>
                                archiveMutation.mutate(entry.value)
                              }
                            >
                              <Archive aria-hidden />
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {(pageCount > 1 || totalEntries > PAGE_SIZE) && (
            <div
              data-testid="customers-tab-pagination"
              className="flex items-center justify-between gap-2 pt-1 text-xs text-muted-foreground"
            >
              <span
                data-testid="customers-tab-page-range"
                className="tabular-nums"
              >
                Showing {rangeStart}&ndash;{rangeEnd} of {totalEntries}
              </span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={safePage === 0}
                  aria-label="Previous page"
                  data-testid="customers-tab-prev"
                  className={cn(
                    "inline-flex h-6 items-center gap-1 rounded-md border border-border px-1.5",
                    "hover:bg-muted/40 disabled:cursor-not-allowed disabled:opacity-40",
                  )}
                >
                  <ChevronLeft className="size-3.5" aria-hidden />
                </button>
                <span
                  data-testid="customers-tab-page-indicator"
                  className="tabular-nums px-1"
                >
                  {safePage + 1} / {pageCount}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setPage((p) => Math.min(pageCount - 1, p + 1))
                  }
                  disabled={safePage >= pageCount - 1}
                  aria-label="Next page"
                  data-testid="customers-tab-next"
                  className={cn(
                    "inline-flex h-6 items-center gap-1 rounded-md border border-border px-1.5",
                    "hover:bg-muted/40 disabled:cursor-not-allowed disabled:opacity-40",
                  )}
                >
                  <ChevronRight className="size-3.5" aria-hidden />
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}

// Re-export helpers so tests + the drilldown route can compose the same
// `display_name ?? scope_value` rule without duplicating logic.
export { displayNameOf, readMetaString }
