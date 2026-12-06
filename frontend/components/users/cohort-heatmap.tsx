"use client"

/**
 * CohortHeatmap — primary surface of the U01b /users page. Rows = users
 * (sorted `last_seen_at DESC` server-side), columns = days, cells coloured
 * by `request_count` intensity. Empty cells fall back to a faint grey so
 * lapsing users (no cells on the right edge of the strip) are visually
 * obvious without a bespoke "lapsed" badge.
 *
 * **Tailwind v4 JIT cannot statically discover dynamic opacity classes** like
 * `bg-emerald-500/${x}`, so the heatmap colour is computed at runtime as an
 * rgba string and applied via inline `style`. This mirrors `heatColor` at
 * `frontend/app/(dashboard)/page.tsx:75` (deny-pressure heatmap) and the
 * inline-style usage at `:2158`. Do NOT switch to template-literal Tailwind
 * classes — cells will silently render with no background.
 *
 * Hex `#3A7045` (58,112,69) is the Verdigris swatch from the Copper Forge
 * palette (`globals.css:184` `--color-emerald-500`). Hardcoding it bypasses
 * the CSS-variable ladder and reads acceptably in both light + dark mode.
 */

import { useMemo } from "react"
import { Skeleton } from "@/components/ui/skeleton"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/empty-state"
import { cn } from "@/lib/utils"
import type { UserActivityMatrix, UserTrust } from "@/lib/types"

// ─── Helpers (pure — extracted for cheap future Jest+RTL coverage) ──────────

/**
 * Enumerate ISO date strings (YYYY-MM-DD) between `from` and `to` inclusive,
 * UTC-anchored. Backend buckets are date-only so we deliberately avoid
 * timezone-aware Date arithmetic that could shift a bucket by one day.
 */
export function enumerateDates(from: string, to: string): string[] {
  if (!from || !to) return []
  const start = new Date(`${from}T00:00:00Z`)
  const end = new Date(`${to}T00:00:00Z`)
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return []
  if (end < start) return []
  const out: string[] = []
  const cursor = new Date(start)
  // Hard cap at 366 days so a misconfigured range can't render 10K columns.
  let safety = 0
  while (cursor <= end && safety < 366) {
    out.push(cursor.toISOString().slice(0, 10))
    cursor.setUTCDate(cursor.getUTCDate() + 1)
    safety += 1
  }
  return out
}

/** Build an O(1) `${userId}:${date}` → cell lookup map. */
export function indexCellsByUserAndDate(
  cells: UserActivityMatrix["cells"],
): Map<string, UserActivityMatrix["cells"][number]> {
  const out = new Map<string, UserActivityMatrix["cells"][number]>()
  for (const c of cells) out.set(`${c.agent_user_id}:${c.date}`, c)
  return out
}

/**
 * Map `request_count` → rgba intensity. Empty cells: a faint grey matching
 * the deny-pressure heatmap (`frontend/app/(dashboard)/page.tsx:76`). Active
 * cells: Verdigris (`#3A7045`) with alpha modulated 0.20 → 0.80 against the
 * page's max request count so a single hot user doesn't flatten everyone
 * else into the empty-cell band.
 */
export function userHeatColor(requestCount: number, max: number): string {
  if (requestCount <= 0) return "rgba(128,128,128,0.06)"
  const t = Math.min(requestCount / Math.max(max, 1), 1)
  return `rgba(58,112,69,${0.2 + t * 0.6})`
}

function formatDateShort(iso: string): string {
  // "2026-05-12" → "May 12"
  const d = new Date(`${iso}T00:00:00Z`)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" })
}

// ─── Trust badge dot ────────────────────────────────────────────────────────

function TrustDot({ trust }: { trust: UserTrust | null }) {
  const cls = (() => {
    switch (trust) {
      case "trusted":   return "bg-emerald-500"
      case "verified":  return "bg-sky-500"
      case "service":   return "bg-amber-500"
      case "anonymous": return "bg-zinc-500"
      default:          return "bg-muted-foreground/40"
    }
  })()
  return <span className={cn("inline-block size-2 rounded-full shrink-0", cls)} aria-hidden />
}

// ─── Component ─────────────────────────────────────────────────────────────

interface Props {
  data: UserActivityMatrix | null | undefined
  trustFilter: UserTrust | "all"
  /**
   * Tenant-defined tier value to filter on, or "all" (F-15). The matrix
   * endpoint does not carry per-user tier, so the parent threads in a
   * `agent_user_id → tier` lookup derived from the per-agent users list.
   * Both must be present for the heatmap grid to filter consistently with
   * the Recent-Users panel.
   */
  tierFilter?: string | "all"
  /** `agent_user_id → tenant tier` (nullable). Sourced from the users-list query. */
  tierByUser?: Map<string, string | null>
  onUserClick: (user: UserActivityMatrix["users"][number]) => void
  isLoading: boolean
  /** Called when the operator clicks "Show more users". Receives the next offset. */
  onLoadMore?: (nextOffset: number) => void
}

export function CohortHeatmap({
  data,
  trustFilter,
  tierFilter = "all",
  tierByUser,
  onUserClick,
  isLoading,
  onLoadMore,
}: Props) {
  const dates = useMemo(
    () => (data ? enumerateDates(data.from, data.to) : []),
    [data],
  )
  const cellIndex = useMemo(
    () => (data ? indexCellsByUserAndDate(data.cells) : new Map()),
    [data],
  )
  const maxRequests = useMemo(() => {
    if (!data || data.cells.length === 0) return 1
    return Math.max(1, ...data.cells.map(c => c.request_count))
  }, [data])

  if (isLoading) {
    return <Skeleton className="h-[400px] w-full" data-testid="cohort-heatmap-skeleton" />
  }

  if (!data || data.users.length === 0) {
    return (
      <div className="bg-card border border-border rounded-md" data-testid="cohort-heatmap-empty">
        <EmptyState
          title="No users yet"
          description="Once an agent starts authenticating sessions, canonical users appear here."
          eyebrow="cohort heatmap"
        />
      </div>
    )
  }

  // Apply BOTH the trust and the tier predicate to the grid rows so the
  // heatmap filters consistently with the Recent-Users panel (F-15). Tier is
  // resolved via the parent-supplied `agent_user_id → tier` lookup since the
  // matrix payload itself carries no tier; mirror the panel's null handling.
  const filteredUsers = data.users.filter(u => {
    if (trustFilter !== "all" && u.user_trust !== trustFilter) return false
    if (tierFilter !== "all" && ((tierByUser?.get(u.agent_user_id) ?? null) !== tierFilter)) return false
    return true
  })

  if (filteredUsers.length === 0) {
    const filterDesc = trustFilter !== "all" && tierFilter !== "all"
      ? `No users with trust = "${trustFilter}" and tier = "${tierFilter}" in this range.`
      : tierFilter !== "all"
        ? `No users with tier = "${tierFilter}" in this range.`
        : `No users with trust = "${trustFilter}" in this range.`
    return (
      <div className="bg-card border border-border rounded-md" data-testid="cohort-heatmap-empty-filter">
        <EmptyState
          title="No users match the filter"
          description={filterDesc}
          eyebrow="cohort heatmap"
        />
      </div>
    )
  }

  // Sticky 200px label column; remaining strip distributes columns evenly.
  const gridTemplate = `200px repeat(${dates.length}, minmax(14px, 1fr))`

  return (
    <div
      className="bg-card border border-border rounded-md p-4 space-y-3"
      data-testid="cohort-heatmap"
    >
      <div className="flex items-center justify-between">
        <span className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
          {filteredUsers.length} user{filteredUsers.length === 1 ? "" : "s"} · {dates.length} day{dates.length === 1 ? "" : "s"}
        </span>
        <span className="text-meta text-muted-foreground tabular-nums">
          peak {maxRequests.toLocaleString()} req/day
        </span>
      </div>
      <div className="overflow-x-auto" role="grid" aria-label="User activity cohort heatmap">
        <div className="min-w-[600px]">
          {/* Column headers — dates. Every 5th column gets a label so a 30-day
              strip shows 6 ticks instead of 30 overlapping ones. */}
          <div className="grid sticky top-0 bg-card pb-1" style={{ gridTemplateColumns: gridTemplate }}>
            <div />
            {dates.map((d, i) => (
              <div
                key={d}
                className="text-eyebrow text-fg-secondary text-center tabular-nums"
                role="columnheader"
              >
                {i === 0 || i === dates.length - 1 || i % 5 === 0 ? formatDateShort(d) : ""}
              </div>
            ))}
          </div>
          {filteredUsers.map(user => (
            <button
              key={user.agent_user_id}
              type="button"
              className="grid w-full hover:bg-muted/30 transition-colors text-left rounded-sm"
              style={{ gridTemplateColumns: gridTemplate }}
              onClick={() => onUserClick(user)}
              data-testid="cohort-heatmap-row"
              data-user-id={user.agent_user_id}
              aria-label={`Open user ${user.display_name ?? user.canonical_user_id}`}
            >
              <div className="flex items-center gap-2 px-2 py-1 text-body truncate">
                <TrustDot trust={user.user_trust} />
                <span className="truncate text-fg-secondary">
                  {user.display_name ?? user.canonical_user_id}
                </span>
              </div>
              {dates.map(d => {
                const cell = cellIndex.get(`${user.agent_user_id}:${d}`)
                const requests = cell?.request_count ?? 0
                const sessions = cell?.session_count ?? 0
                // SUC-UI-5 — surface the per-day IP spread + peak latency the
                // snapshots always carried. Only appended when present so cells
                // for older snapshots (no data) stay clean.
                const ips = cell?.unique_ips ?? 0
                const peak = cell?.peak_latency_ms ?? 0
                const extra = cell
                  ? `${ips > 0 ? `, ${ips} IP${ips === 1 ? "" : "s"}` : ""}${peak > 0 ? `, peak ${peak}ms` : ""}`
                  : ""
                const label = `${user.display_name ?? user.canonical_user_id}, ${d}: ${requests} requests, ${sessions} sessions${extra}`
                return (
                  <div
                    key={d}
                    className="h-6 m-[1px] transition-colors hover:ring-1 hover:ring-foreground/20 focus:ring-2 focus:ring-foreground/40 focus:outline-none"
                    style={{ background: userHeatColor(requests, maxRequests) }}
                    role="gridcell"
                    title={label}
                    aria-label={label}
                  />
                )
              })}
            </button>
          ))}
        </div>
      </div>
      {/* Offset-based "load more". When the server returned a full page we
          assume there may be more rows — match the rest of the crate's
          paging idiom. */}
      {onLoadMore && data.users.length >= data.limit && (
        <Button
          variant="outline"
          size="sm"
          onClick={() => onLoadMore(data.offset + data.limit)}
          data-testid="cohort-heatmap-load-more"
        >
          Show more users
        </Button>
      )}
    </div>
  )
}
