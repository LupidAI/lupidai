"use client"

/**
 * Tenant-overview KPI row (W6-T1 / UX-56, UX-07; Principle 1 "signal before
 * text").
 *
 * Five StatTiles, left → right: Workspaces · Agents · Open alerts · Pending
 * approvals · Risk. A count of 0 is neutral grey; alarm colour only appears
 * for a non-zero value (Principle 3). Loading renders a skeleton, never a
 * "…"/"•••" placeholder; a source that failed or isn't readable renders "—"
 * with "Unavailable" instead of a misleading 0.
 *
 * Data, all existing endpoints (no new backend):
 *   - Workspaces / projects / members: the `workspaces` prop (the page's
 *     workspace list). Project and member totals ride the Workspaces caption
 *     and keep their historical `stat-card-tenant-stat-{projects,members}`
 *     test-ids.
 *   - Agents: `GET /tenant/quota` → `usage.agents` (query key
 *     `["tenant","quota"]`, shared with the Plan page's quota card).
 *   - Risk: `GET /tenant/risk` → `self.band` + its 24h band series (query key
 *     `["observability","risk","tenant"]`, shared with the workspaces card).
 *     The band is computed from alerts, device health, waiting approvals and
 *     new capabilities only — denied requests are the policy working and
 *     never raise it, and the enforcement fleet isn't part of it. So the
 *     caption states that basis, and enforcement points that are off policy
 *     or never connected (`GET /agents/engine-fleet-health`, query key
 *     `["engine-fleet-health"]`, shared with the page's Needs attention and
 *     fleet roll-up) are factored in: a "Healthy" band with fleet problems
 *     shows "Attention" in amber, never a green "Healthy" beside a Needs
 *     attention entry. See `riskTileView`.
 *   - Open alerts / Pending approvals: there is no tenant-wide alerts or
 *     approvals endpoint. The tiles sum per-workspace values from the query
 *     the Workspaces card already fetches (`["workspace-sparklines", ws]`):
 *     Open alerts sums each workspace's uncapped server count `openAlerts`
 *     (the alerts list itself is capped at 200 rows and only its last 7 days
 *     are bucketed, so summing the sparkline undercounts — and the count must
 *     match the posture-based "Open alerts" tile on workspace Home); Pending
 *     approvals sums the 7-day `hitl7d` series. Both are read by
 *     OBSERVING those cache entries (`skipToken`) rather than fetching them
 *     again, and only for workspaces where the operator's effective actions
 *     (`["me","effective-actions","workspace", ws]`, also fetched by that
 *     card) include that tile's read action — `WorkspaceAlertsView` for Open
 *     alerts, `WorkspaceHitlView` for Pending approvals, tracked separately.
 *     Workspaces the operator can't read are excluded and the caption says so.
 */

import { skipToken, useQueries, useQuery } from "@tanstack/react-query"
import { Gauge } from "lucide-react"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { StatTile, formatQuota, type StatIntent } from "@/components/ui/stat-tile"
import type { WorkspaceSparklines } from "@/hooks/use-workspace-sparklines-query"
import type { Action } from "@/lib/actions"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type {
  EngineFleetHealth,
  MeEffectiveActionsResponse,
  RiskBand,
  RiskResponse,
  TenantQuota,
  Workspace,
} from "@/lib/types"

interface TenantStatStripProps {
  workspaces: Workspace[]
  /** True while the workspace list is loading. */
  isLoading?: boolean
}

export const RISK_BAND_META: Record<
  RiskBand,
  { label: string; intent: StatIntent; rank: number }
> = {
  ok: { label: "Healthy", intent: "ok", rank: 0 },
  medium: { label: "Medium", intent: "warn", rank: 1 },
  high: { label: "High", intent: "danger", rank: 2 },
  critical: { label: "Critical", intent: "danger", rank: 3 },
}

/** What the risk band is computed from — shown under the Risk tile. */
export const RISK_BASIS_CAPTION =
  "From alerts, devices, approvals and anomalies · 24h. Denied requests don't count."

export interface RiskTileView {
  value: string | null
  intent: StatIntent
  caption: string | undefined
}

function finiteCount(n: number | undefined): number {
  return typeof n === "number" && Number.isFinite(n) ? n : 0
}

/**
 * Value, colour and caption for the Risk tile from the tenant band and the
 * enforcement-fleet health. The fleet is folded in because the band never
 * sees it: a green "Healthy" next to "1 enforcement point never connected"
 * in Needs attention is a contradiction. A failed or missing fleet read
 * leaves the band as is. Exported for unit tests.
 */
export function riskTileView(
  band: RiskBand | null | undefined,
  fleet: EngineFleetHealth | null | undefined,
  riskError = false,
): RiskTileView {
  if (riskError) return { value: null, intent: "neutral", caption: "Unavailable" }
  if (!band) return { value: null, intent: "neutral", caption: undefined }
  const meta = RISK_BAND_META[band]
  const offPolicy = fleet ? finiteCount(fleet.stale) + finiteCount(fleet.drifted) : 0
  const never = fleet ? finiteCount(fleet.never_heartbeated) : 0
  const fleetNotes: string[] = []
  if (offPolicy > 0)
    fleetNotes.push(`${plural(offPolicy, "enforcement point", "enforcement points")} on an old policy`)
  if (never > 0)
    fleetNotes.push(`${plural(never, "enforcement point", "enforcement points")} never connected`)
  if (fleetNotes.length === 0) {
    return { value: meta.label, intent: meta.intent, caption: RISK_BASIS_CAPTION }
  }
  const fleetCaption = `${fleetNotes.join(" · ")}. ${RISK_BASIS_CAPTION}`
  if (band === "ok") return { value: "Attention", intent: "warn", caption: fleetCaption }
  return { value: meta.label, intent: meta.intent, caption: fleetCaption }
}

function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
}

function sumSeries(points: { n: number }[]): number {
  return points.reduce((s, p) => s + p.n, 0)
}

/** One KPI's total across the workspaces where that signal is readable. */
export interface WorkspaceSignalTotal {
  /** Sum across readable workspaces; `null` when none is readable. */
  value: number | null
  loading: boolean
  /** Workspaces where the operator can read this signal. */
  readable: number
}

export interface WorkspaceSignalTotals {
  /** Needs `WorkspaceAlertsView` per workspace. */
  alerts: WorkspaceSignalTotal
  /** Needs `WorkspaceHitlView` per workspace. */
  approvals: WorkspaceSignalTotal
  total: number
}

/**
 * Sum the per-workspace open-alert counts / 7-day approval series without
 * fetching anything: both are observed from the cache entries the Workspaces
 * card's rows populate.
 *
 * Readability is tracked PER SIGNAL. The sparklines query swallows a 403 on
 * either half into `[]`, so a workspace where the operator can read approvals
 * but not alerts would otherwise contribute a confident 0 to "Open alerts"
 * (and vice versa). Each tile only counts workspaces whose effective actions
 * include that signal's read action.
 */
export function useWorkspaceSignalTotals(
  workspaces: Workspace[],
  workspacesLoading: boolean,
): WorkspaceSignalTotals {
  const ids = workspaces.map((w) => w.workspace_id)
  const actionsQs = useQueries({
    queries: ids.map((id) => ({
      queryKey: ["me", "effective-actions", "workspace", id],
      queryFn: skipToken,
    })),
  }) as Array<{ data: MeEffectiveActionsResponse | undefined; isError: boolean }>
  const signalQs = useQueries({
    queries: ids.map((id) => ({
      queryKey: ["workspace-sparklines", id],
      queryFn: skipToken,
    })),
  }) as Array<{ data: WorkspaceSparklines | undefined; isError: boolean }>

  const alerts: WorkspaceSignalTotal = { value: 0, loading: workspacesLoading, readable: 0 }
  const approvals: WorkspaceSignalTotal = { value: 0, loading: workspacesLoading, readable: 0 }

  const add = (
    acc: WorkspaceSignalTotal,
    i: number,
    action: Action,
    count: (s: WorkspaceSparklines) => number,
  ) => {
    // A failed lookup means "can't tell": treat the workspace as unreadable
    // rather than leaving the tile on a skeleton forever.
    if (actionsQs[i]?.isError) return
    const actions = actionsQs[i]?.data?.actions
    if (actions === undefined) {
      acc.loading = true
      return
    }
    if (!actions.includes(action)) return
    if (signalQs[i]?.isError) return
    const signals = signalQs[i]?.data
    if (!signals) {
      acc.loading = true
      return
    }
    acc.readable += 1
    acc.value = (acc.value ?? 0) + count(signals)
  }

  ids.forEach((_, i) => {
    // Open alerts: the server's uncapped, unwindowed count — never the sum of
    // the (row-capped, 7-day) sparkline. An entry cached before `openAlerts`
    // existed falls back to the series sum rather than NaN.
    add(alerts, i, "WorkspaceAlertsView", (s) =>
      typeof s.openAlerts === "number" ? s.openAlerts : sumSeries(s.alerts7d),
    )
    add(approvals, i, "WorkspaceHitlView", (s) => sumSeries(s.hitl7d))
  })
  if (alerts.readable === 0) alerts.value = null
  if (approvals.readable === 0) approvals.value = null

  return { alerts, approvals, total: ids.length }
}

export function TenantStatStrip({
  workspaces,
  isLoading = false,
}: TenantStatStripProps) {
  const quotaQ = useQuery<TenantQuota>({
    queryKey: ["tenant", "quota"],
    queryFn: () => api.tenantQuota.get(),
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const riskQ = useQuery<RiskResponse>({
    queryKey: ["observability", "risk", "tenant"],
    queryFn: () => api.observability.risk.tenant(),
    staleTime: 30_000,
    refetchInterval: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  // Same key and options as the page's Needs attention / fleet roll-up, so
  // React Query dedupes it to one request.
  const fleetQ = useQuery<EngineFleetHealth>({
    queryKey: ["engine-fleet-health"],
    queryFn: () => api.agents.engineFleetHealth(),
    refetchInterval: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const signals = useWorkspaceSignalTotals(workspaces, isLoading)

  const projectCount = workspaces.reduce((s, w) => s + (w.project_count ?? 0), 0)
  const memberCount = workspaces.reduce((s, w) => s + (w.member_count ?? 0), 0)

  // Single workspace → the tile can drill straight into its list.
  const onlyWs = workspaces.length === 1 ? workspaces[0]?.workspace_id : undefined

  // Each tile gets its own caption from its own readable count. `window`
  // says what the number covers: Open alerts is a live total ("Open now"),
  // Pending approvals is the 7-day series.
  const signalCaption = (what: string, readable: number, window: string) => {
    if (signals.total === 0) return "No workspaces yet"
    if (readable === 0) return `You can't see ${what} in any workspace`
    if (readable < signals.total)
      return `${window} · ${readable} of ${signals.total} workspaces`
    return signals.total === 1 ? window : `${window} · ${plural(signals.total, "workspace", "workspaces")}`
  }

  const quota = quotaQ.data
  const agentQuota = quota ? formatQuota(quota.usage.agents, quota.effective_limits.max_agents) : null

  const risk = riskQ.data?.self
  const riskView = riskTileView(risk?.band, fleetQ.isError ? null : fleetQ.data, riskQ.isError)
  const riskTrend = risk?.sparkline_24h.map((p) => RISK_BAND_META[p.band]?.rank ?? 0)

  return (
    <StatGrid
      testId="tenant-kpis"
      className="sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5"
    >
      <StatTile
        label="Workspaces"
        value={workspaces.length}
        icon={ENTITY_ICONS.workspace}
        intent="neutral"
        href="/tenant/workspaces"
        loading={isLoading}
        caption={
          <span className="flex flex-wrap gap-x-1">
            <span data-testid="stat-card-tenant-stat-projects">
              {plural(projectCount, "project", "projects")}
            </span>
            <span aria-hidden>·</span>
            <span data-testid="stat-card-tenant-stat-members">
              {plural(memberCount, "member", "members")}
            </span>
          </span>
        }
        testId="stat-card-tenant-stat-workspaces"
      />
      <StatTile
        label="Agents"
        value={quotaQ.isError ? null : (quota?.usage.agents ?? null)}
        icon={ENTITY_ICONS.agent}
        intent="neutral"
        href="/tenant/settings/plan"
        loading={quotaQ.isLoading}
        caption={
          quotaQ.isError
            ? "Unavailable"
            : agentQuota?.unlimited
              ? "No plan limit"
              : agentQuota
                ? `${agentQuota.text} on your plan`
                : undefined
        }
        testId="tenant-stat-agents"
      />
      <StatTile
        label="Open alerts"
        value={signals.alerts.value}
        icon={ENTITY_ICONS.alert}
        intent="auto"
        positiveIntent="danger"
        href={onlyWs ? `/workspaces/${onlyWs}/alerts` : undefined}
        loading={signals.alerts.loading}
        caption={signalCaption("alerts", signals.alerts.readable, "Open now")}
        testId="tenant-stat-open-alerts"
      />
      <StatTile
        label="Pending approvals"
        value={signals.approvals.value}
        icon={ENTITY_ICONS.approval}
        intent="auto"
        positiveIntent="warn"
        href={onlyWs ? `/workspaces/${onlyWs}/approvals` : undefined}
        loading={signals.approvals.loading}
        caption={signalCaption("approvals", signals.approvals.readable, "Last 7 days")}
        testId="tenant-stat-pending-approvals"
      />
      <StatTile
        label="Risk"
        value={riskView.value}
        icon={Gauge}
        intent={riskView.intent}
        trend={riskTrend && riskTrend.length > 1 ? riskTrend : undefined}
        loading={riskQ.isLoading}
        caption={riskView.caption}
        // Keeps the historical `tenant-risk` anchor (the risk band used to be
        // its own full-width card).
        testId="tenant-risk"
      />
    </StatGrid>
  )
}
