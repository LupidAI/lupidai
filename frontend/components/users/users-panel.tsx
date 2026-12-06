"use client"

/**
 * UsersPanel — the shared Users surface used by BOTH:
 *   - the project-scoped Users page
 *     (`/workspaces/[ws]/projects/[p]/users`), and
 *   - the agent submodule "Users" tab (agent detail page).
 *
 * Extracted from the former project Users page body (SUC-UI-2) so the agent
 * submodule gains the full KPI strip + filter strip it previously lacked
 * (it had only the cohort heatmap + active grid). Layout, filters, queries,
 * and live-refresh are preserved so the project page renders identically with
 * default props.
 *
 * KPI strip → filter strip → cohort heatmap (primary visualization) →
 * active-user grid + recent-users panel (paired split). User-drawer attaches
 * at the bottom.
 *
 * Date range is held as a Day-count preset (7 / 14 / 30 / 90). The actual
 * `from` / `to` are derived once per render and serialized to ISO strings
 * BEFORE entering the TanStack Query keys — `Date` objects are reference types
 * and break structural sharing / dedupe.
 *
 * Auto-refresh cadence is 30 s on all queries.
 *
 * Props:
 *   - `ws` / `p`: workspace + project ids (accepted for a uniform panel
 *     signature; API scoping uses `useProjectContext`).
 *   - `agentId?`: optional explicit agent scope. When omitted, the project's
 *     single agent (`project.agent_id`) is used.
 *   - `embedded?`: trims the page chrome (heading) when rendered inside the
 *     agent submodule tab, which already frames the surface.
 */

import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { PageOpener } from "@/components/page-opener"
import { LastRefreshed } from "@/components/last-refreshed"
import { UserKpiStrip } from "@/components/users/user-kpi-strip"
import { UserFilterStrip } from "@/components/users/user-filter-strip"
import { CohortHeatmap } from "@/components/users/cohort-heatmap"
import { ActiveUserGrid } from "@/components/users/active-user-grid"
import { RecentUsersPanel } from "@/components/users/recent-users-panel"
import { UserDrawer } from "@/components/users/user-drawer"
import { api } from "@/lib/api"
import type { UserTrust } from "@/lib/types"
import { cn } from "@/lib/utils"
import { useProjectContext } from "@/contexts/project-context"

type TrustOption = UserTrust | "all"
type TierOption = string | "all"
type RangeDays = 7 | 14 | 30 | 90

const HEATMAP_LIMIT = 100

export interface UsersPanelProps {
  /** Workspace id — accepted for a uniform panel signature. */
  ws: string
  /** Project id — accepted for a uniform panel signature. */
  p: string
  /**
   * Optional explicit agent scope. When omitted, the project's single agent
   * (`project.agent_id`) is used — the historical project-page behaviour.
   */
  agentId?: string
  /**
   * Trims the page chrome (heading) when rendered inside the agent submodule
   * tab, which already frames the surface.
   */
  embedded?: boolean
}

export function UsersPanel({ agentId, embedded = false }: UsersPanelProps) {
  const { project } = useProjectContext()
  // Resolve the agent scope: explicit prop wins, otherwise the project's
  // single agent (present because a project is created with its agent
  // atomically; `?? ""` is a safe narrowing fallback).
  const scopedAgentId = agentId ?? project.agent_id ?? ""

  const [trustFilter, setTrustFilter] = useState<TrustOption>("all")
  const [tierFilter, setTierFilter] = useState<TierOption>("all")
  const [rangeDays, setRangeDays] = useState<RangeDays>(30)
  const [matrixOffset, setMatrixOffset] = useState(0)
  const [drawerUserId, setDrawerUserId] = useState<string | null>(null)

  // Serialize the date window once. Pure derivation from `rangeDays`, so the
  // query keys stay stable for cache hits across re-renders.
  const { fromISO, toISO } = useMemo(() => {
    const to = new Date()
    const from = new Date(to.getTime() - rangeDays * 24 * 60 * 60 * 1000)
    return {
      fromISO: from.toISOString().slice(0, 10),
      toISO:   to.toISOString().slice(0, 10),
    }
  }, [rangeDays])

  // Reset pagination whenever the range changes — otherwise an offset from
  // the previous range leaks into the new query.
  useEffect(() => { setMatrixOffset(0) }, [rangeDays])

  // KPI strip + aggregate sparkline data — `bucket_size: "day"` only.
  const analyticsQuery = useQuery({
    queryKey: ["project", project.project_id, "user-analytics", scopedAgentId, fromISO, toISO],
    queryFn: () => api.agents.analytics(project.workspace_id, project.project_id, scopedAgentId, { from: fromISO, to: toISO }),
    refetchInterval: 30_000,
  })

  // Cohort-heatmap data — per-user-per-day cells. ISO strings in the key
  // (NOT raw Date objects; see file-level comment).
  const matrixQuery = useQuery({
    queryKey: ["project", project.project_id, "user-activity-matrix", scopedAgentId, fromISO, toISO, matrixOffset],
    queryFn: () => api.agents.activityMatrix(project.workspace_id, project.project_id, scopedAgentId, {
      from: fromISO,
      to: toISO,
      limit: HEATMAP_LIMIT,
      offset: matrixOffset,
    }),
    refetchInterval: 30_000,
  })

  // Per-agent canonical users (powers the recent-users panel + the
  // ActiveUserGrid via its own internal query).
  const usersQuery = useQuery({
    queryKey: ["project", project.project_id, "agent-users-list", scopedAgentId],
    queryFn: () => api.agents.users(project.workspace_id, project.project_id, scopedAgentId, { limit: 50 }),
    refetchInterval: 30_000,
  })

  // Distinct tenant-defined tier values observed in the current user set —
  // drives the tier filter chips. Sorted for stable chip order.
  const tierOptions = useMemo(() => {
    const set = new Set<string>()
    for (const u of usersQuery.data?.users ?? []) {
      if (u.tier && u.tier.trim()) set.add(u.tier)
    }
    return [...set].sort((a, b) => a.localeCompare(b))
  }, [usersQuery.data])

  // If the selected tier is no longer present in the set (e.g. it aged out of
  // the window), treat the filter as "all" rather than silently hiding every
  // row. Derived during render — no setState-in-effect needed; the stale
  // `tierFilter` state is harmless because `effectiveTier` gates all reads.
  const effectiveTier: TierOption =
    tierFilter !== "all" && !tierOptions.includes(tierFilter) ? "all" : tierFilter

  // F-15 — the cohort heatmap (`activityMatrix`) payload carries no per-user
  // tier, so the tier predicate can't be applied to its rows directly. Build
  // an `agent_user_id → tier` lookup from the per-agent users list and thread
  // it into the heatmap so selecting a tier filters BOTH the heatmap grid and
  // the Recent-Users panel consistently (was: grid ignored the tier filter).
  const tierByUser = useMemo(() => {
    const map = new Map<string, string | null>()
    for (const u of usersQuery.data?.users ?? []) {
      map.set(u.agent_user_id, u.tier ?? null)
    }
    return map
  }, [usersQuery.data])

  // Resolve the fixed project agent's display name for the read-only chip in
  // the filter strip. Single-agent fetch (the project has exactly one) — not a
  // list query for a selector.
  const agentQuery = useQuery({
    queryKey: ["project", project.project_id, "agent", scopedAgentId],
    queryFn: () => api.agents.get(project.workspace_id, project.project_id, scopedAgentId),
    enabled: !!scopedAgentId,
    staleTime: 5 * 60_000,
  })

  return (
    // data-testid hooks for Playwright assertions. The wrapper carries
    // `project-users-page` so the e2e harness can scope queries to this
    // surface (retained across both mount contexts).
    <div
      className={cn("space-y-4", !embedded && "px-6 py-6 lg:px-8")}
      data-testid="project-users-page"
    >
      {!embedded && (
        <PageOpener
          eyebrow={["FLEET"]}
          title="Users"
          description="Canonical end-user identities, scoped to this project's agent. Anonymous sessions appear here when the agent's auth mode is `public`."
          actions={
            <LastRefreshed
              dataUpdatedAt={matrixQuery.dataUpdatedAt}
              onRefresh={() => matrixQuery.refetch()}
              isRefetching={matrixQuery.isRefetching}
            />
          }
        />
      )}

      <UserKpiStrip
        analytics={analyticsQuery.data}
        isLoading={analyticsQuery.isLoading}
      />

      <UserFilterStrip
        agentId={scopedAgentId}
        agentName={agentQuery.data?.name}
        trust={trustFilter}
        onTrustChange={setTrustFilter}
        tierOptions={tierOptions}
        tier={effectiveTier}
        onTierChange={setTierFilter}
        rangeDays={rangeDays}
        onRangeChange={setRangeDays}
      />

      <CohortHeatmap
        data={matrixQuery.data ?? undefined}
        trustFilter={trustFilter}
        tierFilter={effectiveTier}
        tierByUser={tierByUser}
        onUserClick={(u) => setDrawerUserId(u.agent_user_id)}
        isLoading={matrixQuery.isLoading}
        onLoadMore={(next) => setMatrixOffset(next)}
      />

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <ActiveUserGrid
          wsId={project.workspace_id}
          pId={project.project_id}
          agentId={scopedAgentId}
          onUserClick={(u) => setDrawerUserId(u.agent_user_id)}
        />
        <RecentUsersPanel
          users={usersQuery.data?.users ?? []}
          trustFilter={trustFilter}
          tierFilter={effectiveTier}
          onUserClick={(u) => setDrawerUserId(u.agent_user_id)}
          isLoading={usersQuery.isLoading}
        />
      </div>

      <UserDrawer
        wsId={project.workspace_id}
        pId={project.project_id}
        agentUserId={drawerUserId}
        onClose={() => setDrawerUserId(null)}
      />
    </div>
  )
}
