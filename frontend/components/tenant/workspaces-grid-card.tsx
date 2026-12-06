"use client"

/**
 * Tenant-landing workspaces grid card.
 *
 * Each workspace card: name + slug + member/project counts + cascade
 * pill + two inline SVG sparklines (7d unacked alerts, 7d pending HITL).
 *
 * Inline SVG sparklines (over Recharts `<LineChart>`) intentionally —
 * at 10+ workspaces, 20+ Recharts instances would each ship a
 * `ResponsiveContainer` resize observer + axis/grid machinery this
 * 80×24px surface doesn't need. The math is trivial; SVG keeps render
 * cost flat as the workspace count scales.
 */

import { useMemo } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { ArrowRight, AlertTriangle, ShieldQuestion, type LucideIcon } from "lucide-react"

import type { RiskBand, Workspace } from "@/lib/types"
import { api } from "@/lib/api"
import { DashboardCard } from "@/components/dashboard/dashboard-card"
import {
  useWorkspaceSparklinesQuery,
  type SparklinePoint,
} from "@/hooks/use-workspace-sparklines-query"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { useOutcomeColors } from "@/hooks/use-outcome-colors"
import { cn } from "@/lib/utils"

/** Worst-first ordering weight + the left-accent / dot color per risk band. */
const BAND_WEIGHT: Record<RiskBand, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  ok: 3,
}

const BAND_ACCENT: Record<RiskBand, { bar: string; label: string }> = {
  critical: { bar: "bg-red-500", label: "Critical risk" },
  high: { bar: "bg-orange-500", label: "High risk" },
  medium: { bar: "bg-amber-400", label: "Medium risk" },
  ok: { bar: "bg-emerald-500", label: "Healthy" },
}

interface WorkspacesGridCardProps {
  workspaces: Workspace[]
  isLoading?: boolean
}

export function WorkspacesGridCard({
  workspaces,
  isLoading = false,
}: WorkspacesGridCardProps) {
  // Reuse the tenant risk aggregate (same query key as TenantRiskCard, so
  // React Query dedupes to a single fetch) to color + worst-first sort the
  // workspace rows — folding in the signal the deleted WorkspacesRail carried.
  const { data: risk } = useQuery({
    queryKey: ["observability", "risk", "tenant"],
    queryFn: () => api.observability.risk.tenant(),
    staleTime: 30_000,
    retry: false,
  })

  const bandById = useMemo(() => {
    const m = new Map<string, RiskBand>()
    for (const child of risk?.children ?? []) {
      if (child.kind === "workspace") m.set(child.id, child.band)
    }
    return m
  }, [risk])

  const sorted = useMemo(() => {
    return [...workspaces].sort((a, b) => {
      const wa = BAND_WEIGHT[bandById.get(a.workspace_id) ?? "ok"]
      const wb = BAND_WEIGHT[bandById.get(b.workspace_id) ?? "ok"]
      if (wa !== wb) return wa - wb
      return a.name.localeCompare(b.name)
    })
  }, [workspaces, bandById])

  return (
    <DashboardCard
      title="Workspaces"
      subtitle={
        isLoading
          ? "Loading…"
          : `${workspaces.length} total · risk-sorted · 7d signals`
      }
      cta={
        <Link
          href="/tenant/workspaces"
          className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
          data-testid="workspaces-grid-cta"
        >
          All
          <ArrowRight className="size-3" aria-hidden />
        </Link>
      }
      testId="workspaces-grid"
    >
      {workspaces.length === 0 ? (
        <div className="text-sm text-muted-foreground">
          {isLoading ? "Loading workspaces…" : "No workspaces yet."}
        </div>
      ) : (
        <ul
          className="grid grid-cols-1 gap-2"
          data-testid="workspaces-grid-rows"
        >
          {sorted.map((ws) => (
            <WorkspaceCardRow
              key={ws.workspace_id}
              workspace={ws}
              band={bandById.get(ws.workspace_id) ?? "ok"}
            />
          ))}
        </ul>
      )}
    </DashboardCard>
  )
}

interface RowProps {
  workspace: Workspace
  band: RiskBand
}

function WorkspaceCardRow({ workspace, band }: RowProps) {
  const accent = BAND_ACCENT[band]
  // Gate the per-workspace sparkline fetch behind the operator's
  // effective actions at this workspace. Tenant SuperAdmins (and tenant
  // operators in general) do NOT auto-grant workspace-plane reads
  // without a break-glass window or explicit grant — without this gate
  // the dashboard fires `workspaces/:id/alerts` and `/hitl/requests`
  // for every workspace card and 403s pollute the browser console on
  // every render.
  const { actions } = useEffectiveActions({
    kind: "workspace",
    id: workspace.workspace_id,
  })
  const canViewSignals =
    actions === undefined
      ? false
      : actions.has("WorkspaceAlertsView") || actions.has("WorkspaceHitlView")
  const { data, isLoading } = useWorkspaceSparklinesQuery(
    workspace.workspace_id,
    { enabled: canViewSignals },
  )

  return (
    <li
      className="flex items-stretch gap-3 rounded-md border border-border bg-card px-3 py-2 hover:border-border/80"
      data-testid="workspace-grid-card"
      data-workspace-id={workspace.workspace_id}
      data-band={band}
    >
      <span
        className={cn("w-0.5 shrink-0 self-stretch rounded-full", accent.bar)}
        title={accent.label}
        data-testid="workspace-grid-card-band"
      />
      <div className="min-w-0 flex-1 self-center">
        <div className="flex items-center gap-2">
          <Link
            href={`/workspaces/${workspace.workspace_id}`}
            className="truncate text-sm font-medium text-foreground hover:underline"
            data-testid="workspace-grid-card-name"
          >
            {workspace.name}
          </Link>
          {workspace.cascade_tenant_admins && (
            <span
              className="inline-flex items-center rounded-full border border-blue-500/30 bg-blue-500/10 px-1.5 py-0 text-meta font-medium text-blue-700 dark:text-blue-300"
              data-testid="workspace-grid-card-cascade"
              title="Tenant admins cascade into this workspace"
            >
              cascade
            </span>
          )}
        </div>
        <div className="mt-0.5 flex items-center gap-3 text-xs text-muted-foreground">
          <span className="font-mono truncate">{workspace.slug}</span>
          <span className="tabular-nums">
            {workspace.project_count} proj
          </span>
          <span className="tabular-nums">
            {workspace.member_count} mem
          </span>
        </div>
      </div>
      <SparklinePair
        alerts={data?.alerts7d}
        hitl={data?.hitl7d}
        isLoading={isLoading}
        canViewSignals={canViewSignals}
      />
    </li>
  )
}

interface SparklinePairProps {
  alerts?: SparklinePoint[]
  hitl?: SparklinePoint[]
  isLoading: boolean
  /** False when the operator lacks alert/HITL read at this workspace. */
  canViewSignals: boolean
}

function SparklinePair({
  alerts,
  hitl,
  isLoading,
  canViewSignals,
}: SparklinePairProps) {
  // DS-2: alerts=deny, HITL=flag — resolve the theme-tuned tokens at runtime
  // (Recharts stroke is an SVG attribute; var(...) won't resolve).
  const outcomeColors = useOutcomeColors()
  // A gated-off operator must NOT see a flat baseline — that reads as
  // "all clear" when it actually means "no visibility". Show an explicit
  // no-access marker instead so quiet ≠ blind.
  if (!canViewSignals) {
    return (
      <span
        className="shrink-0 self-center text-meta uppercase tracking-wide text-fg-tertiary"
        title="No alert / HITL signal access at this workspace"
        data-testid="workspace-grid-card-no-access"
      >
        no access
      </span>
    )
  }
  return (
    <div
      className={cn(
        "flex shrink-0 items-center gap-3 self-center",
        isLoading && "opacity-60",
      )}
      data-testid="workspace-grid-card-sparklines"
    >
      {outcomeColors && (
        <>
          <Sparkline
            points={alerts ?? []}
            stroke={outcomeColors.deny}
            ariaLabel="Unacked alerts last 7 days"
            icon={AlertTriangle}
            iconClassName="text-red-600 dark:text-red-400"
            testId="workspace-grid-card-alerts-sparkline"
          />
          <Sparkline
            points={hitl ?? []}
            stroke={outcomeColors.flag}
            ariaLabel="Pending approvals last 7 days"
            icon={ShieldQuestion}
            iconClassName="text-amber-600 dark:text-amber-400"
            testId="workspace-grid-card-hitl-sparkline"
          />
        </>
      )}
    </div>
  )
}

interface SparklineProps {
  points: SparklinePoint[]
  /** Alarm colour, used only when the 7-day total is non-zero. */
  stroke: string
  ariaLabel: string
  icon: LucideIcon
  /** Alarm colour classes for the icon, used only when the total is non-zero. */
  iconClassName: string
  testId: string
}

const SPARK_W = 64
const SPARK_H = 18

/**
 * A count of 0 is neutral (UX overhaul Principle 3): with nothing in the
 * window the icon and the baseline are drawn in the tertiary foreground, not
 * red / amber — an alarm-coloured underline under "0" reads as a problem.
 * Exported for unit tests.
 */
export function Sparkline({
  points,
  stroke,
  ariaLabel,
  icon: Icon,
  iconClassName,
  testId,
}: SparklineProps) {
  const total = points.reduce((s, p) => s + p.n, 0)
  const zero = total === 0
  // Build polyline path. Empty / all-zero → flat baseline.
  const max = Math.max(1, ...points.map((p) => p.n))
  const path =
    points.length > 1
      ? points
          .map((p, i) => {
            const x = (i / (points.length - 1)) * SPARK_W
            const y = SPARK_H - (p.n / max) * (SPARK_H - 2) - 1
            return `${i === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`
          })
          .join(" ")
      : `M0,${SPARK_H - 1} L${SPARK_W},${SPARK_H - 1}`

  return (
    <div
      className="flex flex-col items-end gap-0.5"
      data-testid={testId}
      data-zero={zero || undefined}
      title={`${ariaLabel} — ${total} in 7d`}
    >
      <div className="flex items-center gap-1">
        <Icon
          className={cn("size-3", zero ? "text-fg-tertiary" : iconClassName)}
          aria-hidden
          data-testid={`${testId}-icon`}
        />
        <span className="text-meta font-mono tabular-nums text-muted-foreground">
          {total}
        </span>
      </div>
      <svg
        width={SPARK_W}
        height={SPARK_H}
        viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
        role="img"
        aria-label={ariaLabel}
        className={zero ? "text-fg-tertiary" : undefined}
      >
        <path
          d={path}
          fill="none"
          // currentColor resolves through the class above (an SVG attribute
          // can't take var(...), but it does inherit `color`).
          stroke={zero ? "currentColor" : stroke}
          strokeWidth={1.25}
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  )
}
