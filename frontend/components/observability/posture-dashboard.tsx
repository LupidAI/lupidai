"use client"

/**
 * Workspace Posture orchestrator.
 *
 * Single TanStack Query against
 *   GET /api/v1/workspaces/:wsId/posture
 * Drives the whole dashboard
 * — stat band, hot firings rail, per-project cards — with one round-trip.
 * 30 s `refetchInterval`; no SSE. TanStack's default `refetchIntervalInBackground`
 * is `false`, so polling pauses when the tab is hidden.
 *
 * Query key contract:
 *   ["workspace", workspaceId, "posture"]
 * This is the key `alerts-list` invalidates after ack/suppress and
 * the key the device detail view anticipates for drift detection — keep it
 * in lockstep with `hooks/use-alerts-stream.ts:89` and
 * `components/alerts/alerts-list.tsx:180`.
 *
 * Cedar gate: `WorkspaceAuditRead` (matches the backend's gate at
 * `crates/agentum-api/src/routes/workspace_posture.rs::router`). When the
 * operator lacks the action, `<ActionGate fallback="hide">` renders a
 * denied placeholder — the BFF would otherwise round-trip and throw
 * `AccessDeniedError` mid-request.
 *
 * Timeout / 5xx fallback:
 *   The dashboard renders with zeroed stats + empty lists + a single
 *   "Posture data temporarily unavailable" chip. Polling continues; when
 *   the next tick succeeds the dashboard hydrates without a full reload.
 *
 * Search + pagination + tighter top:
 *   - 300 ms debounced search by name/slug — client-side over the
 *     already-loaded `view.projects[]`, no extra round-trip.
 *   - 9-per-page pagination with Showing X–Y of N + Prev/Next.
 *   - Section gap tightened from gap-6 to gap-4; degraded chip floated
 *     into the section heading row so it never costs a row of its own.
 *
 * W6P-T5 — "Policy out of date" says what it counts. The backend counts
 * devices whose record hasn't been touched (no check-in, no policy push) for
 * 24 h (`workspace_posture.rs`, `STALE_POLICY_THRESHOLD_SECS`) — not a policy
 * hash comparison. The tenant Enforcement fleet card counts those same
 * devices as Offline / Never connected, so the tile's caption names the
 * 24 h rule instead of implying a version mismatch.
 */
import { useEffect, useMemo, useState } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import {
  AlertCircle,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Search,
  X,
} from "lucide-react"

import { api } from "@/lib/api"
import type { WorkspacePosture } from "@/lib/types"
import { ActionGate } from "@/components/action-gate"
import { cn } from "@/lib/utils"

import { StatTile } from "@/components/ui/stat-tile"
import { StatGrid } from "@/components/dashboard/stat-grid"

import { postureStatCells } from "./posture-stat-band"
import { HotFiringsList } from "./hot-firings-list"
import { ProjectHealthCard } from "./project-health-card"
import { WorstDevicesWidget } from "./worst-devices-widget"

const POLL_INTERVAL_MS = 30_000
const PAGE_SIZE = 9
const SEARCH_DEBOUNCE_MS = 300

const EMPTY_POSTURE: WorkspacePosture = {
  stat_band: {
    open_alerts_by_severity: {},
    silent_devices: 0,
    stale_policy_devices: 0,
    audit_anomalies_24h: 0,
  },
  hot_firings: [],
  projects: [],
}

export interface PostureDashboardProps {
  workspaceId: string
  /**
   * W3-T1 — the Posture details page mounts the observability page next
   * to this dashboard, whose projects rail already lists every project;
   * pass `false` there to drop the duplicate project grid. Defaults to
   * `true` so other mounts keep the grid.
   */
  showProjects?: boolean
}

export function PostureDashboard({ workspaceId, showProjects = true }: PostureDashboardProps) {
  return (
    <ActionGate
      action="WorkspaceAuditRead"
      scope={{ kind: "workspace", id: workspaceId }}
      fallback="hide"
    >
      <PostureDashboardInner workspaceId={workspaceId} showProjects={showProjects} />
    </ActionGate>
  )
}

function PostureDashboardInner({ workspaceId, showProjects = true }: PostureDashboardProps) {
  const { data, isError, isLoading } = useQuery<WorkspacePosture>({
    queryKey: ["workspace", workspaceId, "posture"],
    queryFn: () => api.workspaces.getPosture(workspaceId),
    refetchInterval: POLL_INTERVAL_MS,
    // 30s freshness matches the poll cadence — avoids back-to-back fetches
    // on the same render pass when the dashboard mounts during a refetch.
    staleTime: POLL_INTERVAL_MS,
    // Never throw the whole dashboard away. We surface the
    // "Posture data temporarily unavailable" chip immediately on error
    // and rely on the 30s `refetchInterval` to re-hydrate when the next
    // tick succeeds. Setting `retry: false` here also lets test wraps
    // observe the error state without waiting through TanStack's
    // exponential-backoff retry schedule.
    retry: false,
  })

  // Resolved view — either the live response or a zeroed placeholder.
  const view: WorkspacePosture = data ?? EMPTY_POSTURE
  const degraded = isError

  // Search + pagination over `view.projects`.
  const [searchInput, setSearchInput] = useState("")
  const [query, setQuery] = useState("")
  const [page, setPage] = useState(0)

  // Debounce input → query.
  useEffect(() => {
    const t = setTimeout(
      () => setQuery(searchInput.trim().toLowerCase()),
      SEARCH_DEBOUNCE_MS,
    )
    return () => clearTimeout(t)
  }, [searchInput])

  // Reset to first page whenever the active query changes.
  useEffect(() => {
    setPage(0)
  }, [query])

  const filteredProjects = useMemo(() => {
    if (!query) return view.projects
    // ProjectHealthSummary carries `name` only — `slug` lives on the
    // full Project record, not on the posture-list rollup (see
    // `frontend/lib/types.ts::ProjectHealthSummary`). Searching by name
    // is sufficient because operators recognise projects by display name.
    return view.projects.filter((p) => p.name.toLowerCase().includes(query))
  }, [view.projects, query])

  const totalProjects = filteredProjects.length
  const pageCount = Math.max(1, Math.ceil(totalProjects / PAGE_SIZE))
  const visibleProjects = filteredProjects.slice(
    page * PAGE_SIZE,
    (page + 1) * PAGE_SIZE,
  )
  const rangeStart = totalProjects === 0 ? 0 : page * PAGE_SIZE + 1
  const rangeEnd = Math.min(
    totalProjects,
    page * PAGE_SIZE + visibleProjects.length,
  )

  return (
    <section
      data-testid="posture-dashboard"
      className="flex flex-col gap-4"
      aria-busy={isLoading ? "true" : undefined}
    >
      <PostureBand workspaceId={workspaceId} band={view.stat_band} />

      {degraded && !showProjects && <StaleDataChip />}

      <WorstDevicesWidget workspaceId={workspaceId} firings={view.hot_firings} />

      <HotFiringsList workspaceId={workspaceId} firings={view.hot_firings} />

      {showProjects && (
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-subhead font-semibold text-foreground">Projects</h2>
            <span
              data-testid="posture-projects-total"
              className="text-xs text-muted-foreground tabular-nums"
            >
              {totalProjects}
              {query && totalProjects !== view.projects.length
                ? ` of ${view.projects.length}`
                : ""}
            </span>
            {degraded && <StaleDataChip />}
          </div>
          {view.projects.length > 0 && (
            <div
              data-testid="posture-projects-search"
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
                placeholder="Filter by name…"
                aria-label="Filter projects"
                data-testid="posture-projects-search-input"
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
                  data-testid="posture-projects-search-clear"
                  className="shrink-0 text-fg-secondary hover:text-foreground"
                >
                  <X className="size-3.5" aria-hidden />
                </button>
              )}
            </div>
          )}
        </div>

        {view.projects.length === 0 ? (
          <p
            data-testid="posture-projects-empty"
            className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-muted-foreground"
          >
            No projects in this workspace yet.
          </p>
        ) : visibleProjects.length === 0 ? (
          <p
            data-testid="posture-projects-no-match"
            className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-muted-foreground"
          >
            No projects match &ldquo;{query}&rdquo;.
          </p>
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {visibleProjects.map((p) => (
                <ProjectHealthCard
                  key={p.project_id}
                  workspaceId={workspaceId}
                  project={p}
                />
              ))}
            </div>

            {(pageCount > 1 || totalProjects > PAGE_SIZE) && (
              <div
                data-testid="posture-projects-pagination"
                className="flex items-center justify-between gap-2 pt-1 text-xs text-muted-foreground"
              >
                <span data-testid="posture-projects-page-range" className="tabular-nums">
                  Showing {rangeStart}&ndash;{rangeEnd} of {totalProjects}
                </span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    disabled={page === 0}
                    aria-label="Previous page"
                    data-testid="posture-projects-prev"
                    className={cn(
                      "inline-flex h-6 items-center gap-1 rounded-md border border-border px-1.5",
                      "hover:bg-muted/40 disabled:cursor-not-allowed disabled:opacity-40",
                    )}
                  >
                    <ChevronLeft className="size-3.5" aria-hidden />
                  </button>
                  <span
                    data-testid="posture-projects-page-indicator"
                    className="tabular-nums px-1"
                  >
                    {page + 1} / {pageCount}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setPage((p) => Math.min(pageCount - 1, p + 1))
                    }
                    disabled={page >= pageCount - 1}
                    aria-label="Next page"
                    data-testid="posture-projects-next"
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
      )}

      <Link
        href={`/workspaces/${workspaceId}/audit`}
        data-testid="posture-audit-hint"
        className="inline-flex items-center gap-1 self-start text-xs text-muted-foreground hover:text-foreground"
      >
        View activity
        <ArrowRight className="size-3" aria-hidden />
      </Link>
    </section>
  )
}

/** Caption for the "Policy out of date" tile — the rule the backend applies. */
export const STALE_POLICY_CAPTION = "No check-in or policy update in 24 hours"

/**
 * The 4-cell stat band (same cells, links and test ids as
 * `<PostureStatBand>`), with the "Policy out of date" caption naming the 24 h
 * rule it actually counts (W6P-T5).
 */
function PostureBand({
  workspaceId,
  band,
}: {
  workspaceId: string
  band: WorkspacePosture["stat_band"]
}) {
  const cells = postureStatCells(workspaceId, band).map((c) =>
    c.id === "stale_policy" ? { ...c, caption: STALE_POLICY_CAPTION } : c,
  )
  return (
    <StatGrid testId="posture-stat-band" className="sm:grid-cols-2 lg:grid-cols-4">
      {cells.map((cell) => (
        <StatTile
          key={cell.id}
          label={cell.label}
          value={cell.value}
          icon={cell.icon}
          intent="auto"
          positiveIntent={cell.positiveIntent}
          caption={cell.caption}
          href={cell.href}
          testId={`posture-stat-${cell.id}`}
        />
      ))}
    </StatGrid>
  )
}

/** "Posture data temporarily unavailable" marker (polling continues). */
function StaleDataChip() {
  return (
    <span
      data-testid="posture-unavailable-chip"
      role="alert"
      className={cn(
        "inline-flex w-fit items-center gap-1 rounded-md border border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] px-2 py-0.5",
        "text-meta font-medium text-[var(--status-warn-fg)]",
      )}
    >
      <AlertCircle className="size-3" aria-hidden />
      Stale data
    </span>
  )
}
