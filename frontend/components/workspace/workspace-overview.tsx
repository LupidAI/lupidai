"use client"

/**
 * Workspace Home (UX overhaul W3-T1).
 *
 * Answers "what's wrong / what was blocked / what needs me" in the first
 * viewport (plan §2 principle 1):
 *
 *   1. GetStartedChecklist while the workspace is still being set up.
 *   2. PageHeader — workspace icon, name, description; "New project"
 *      primary, "Invite" secondary.
 *   3. "Needs attention" StatGrid — Blocked · 24h, Pending approvals,
 *      Open alerts, Unhealthy devices, Policy out of date, Audit
 *      anomalies. Every tile drills into a filtered page; all-zero shows
 *      one success row.
 *   4. Two columns — the observability trend (compact ObservabilityPage)
 *      and a "Critical alerts and devices" list (critical open alerts +
 *      worst devices).
 *   5. Project cards — plane icon, kind badge, status row; slug in the
 *      tooltip only.
 *
 * Data (all existing endpoints, no new backend):
 *   - `api.projects.list`            `["projects", ws]`
 *   - `api.workspaces.getPosture`    `["workspace", ws, "posture"]`   (shared
 *     with the posture dashboard + nav badges)
 *   - `api.workspaces.hitl.list`     `["approvals-hitl", ws]`         (shared
 *     with the nav badges)
 *   - `api.events.list` (workspace)  denied events, 24h count + 7-day trend
 *   - `useWorkspaceSparklinesQuery`  alerts / approvals 7-day trends
 *   - `api.addons.getEffective`      `["project", p, "addons", "effective"]`
 *     (shared with the project layout + nav): when the Approvals / Alerts
 *     add-on is off in every project, those tiles show "—" + "add-on is
 *     off" instead of a confident 0 (issue #27).
 *   - `api.devices.list` (workspace) `["devices", "list", "workspace", ws]`
 *     (shared with the posture rail): hostnames for "Devices trending worst".
 *
 * Gated on `WorkspaceRead` by the page; the posture and events queries are
 * gated server-side on `WorkspaceAuditRead` and degrade to "Unavailable"
 * tiles when denied.
 */
import { useMemo, useState } from "react"
import Link from "next/link"
import { useQueries, useQuery } from "@tanstack/react-query"
import {
  ArrowRight,
  Ban,
  CheckCircle2,
  Clock,
  FileWarning,
  FolderGit2,
  Plus,
  ShieldAlert,
  Siren,
  UserPlus,
  WifiOff,
} from "lucide-react"

import { api } from "@/lib/api"
import type {
  DevicesResponse,
  EffectiveAddonsResponse,
  FiringSummary,
  HitlRequest,
  Project,
  ProjectHealthSummary,
  Workspace,
  WorkspacePosture,
} from "@/lib/types"
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"
import { fmtRelative } from "@/lib/format"
import type { Intent } from "@/lib/status"
import { cn } from "@/lib/utils"
import { ActionGate } from "@/components/action-gate"
import { EmptyState } from "@/components/empty-state"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { StatTile } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { Button } from "@/components/ui/button"
import { GetStartedChecklist } from "@/components/onboarding/get-started-checklist"
import { ObservabilityPage } from "@/components/observability/page/observability-page"
import { WorstDevicesList } from "@/components/observability/worst-devices-list"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { useWorkspaceSparklinesQuery } from "@/hooks/use-workspace-sparklines-query"

const POLL_INTERVAL_MS = 30_000
const DAY_MS = 24 * 60 * 60 * 1000
const TREND_DAYS = 7
const MAX_PROJECT_DENY_QUERIES = 12
const ATTENTION_LIST_LIMIT = 5
const HITL_ADDON_ID = "addon.policy.hitl"
const ALERTS_ADDON_ID = "addon.detection.alerts"
const ADDON_OFF_TILE_CLASS = "border-dashed"

export interface WorkspaceOverviewProps {
  workspace: Workspace
}

// ─── Project kind presentation ───────────────────────────────────────────────

type Kind = NonNullable<Project["kind"]>

const KIND: Record<Kind, { label: string; icon: typeof PLANE_ICONS.sdk }> = {
  agent: { label: "SDK", icon: PLANE_ICONS.sdk },
  endpoint: { label: "Endpoint", icon: PLANE_ICONS.endpoint },
  infra: { label: "Cluster", icon: PLANE_ICONS.infra },
}

// ─── Denied-events helpers ──────────────────────────────────────────────────

interface DeniedSummary {
  last24h: number
  trend7d: number[]
}

function dayStarts(now: number): number[] {
  const d = new Date(now)
  const todayStart = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
  const starts: number[] = []
  for (let i = TREND_DAYS - 1; i >= 0; i--) starts.push(todayStart - i * DAY_MS)
  return starts
}

/** Bucket ISO timestamps into the last 7 calendar days (oldest first). */
export function bucketByDay(timestamps: ReadonlyArray<string>, now: number = Date.now()): number[] {
  const starts = dayStarts(now)
  const counts = new Array<number>(starts.length).fill(0)
  for (const ts of timestamps) {
    const t = new Date(ts).getTime()
    if (!Number.isFinite(t)) continue
    for (let i = starts.length - 1; i >= 0; i--) {
      if (t >= starts[i]!) {
        counts[i]! += 1
        break
      }
    }
  }
  return counts
}

function deniedParams(fromMs: number, limit: number): URLSearchParams {
  return new URLSearchParams({
    outcome: "denied",
    from: new Date(fromMs).toISOString(),
    limit: String(limit),
  })
}

// ─── Approvals helpers ──────────────────────────────────────────────────────

function pendingOf(requests: ReadonlyArray<HitlRequest> | undefined): HitlRequest[] {
  return (requests ?? []).filter((r) => r.status === "pending")
}

function oldestPending(pending: ReadonlyArray<HitlRequest>): HitlRequest | null {
  let oldest: HitlRequest | null = null
  let oldestMs = Number.POSITIVE_INFINITY
  for (const r of pending) {
    const ms = Date.parse(r.created_at)
    if (Number.isNaN(ms) || ms >= oldestMs) continue
    oldestMs = ms
    oldest = r
  }
  return oldest
}

// ─── Add-on helpers ─────────────────────────────────────────────────────────

/**
 * True only when we KNOW `addonId` is off in every project of the
 * workspace: there is at least one project, every project's effective
 * add-ons loaded (`states` covers all `projectCount` projects), and none
 * has it enabled. Anything unknown (loading, a failed read, projects past
 * the fan-out cap) is `false`, so the tile keeps its normal count.
 */
export function addonOffEverywhere(
  projectCount: number,
  states: ReadonlyArray<EffectiveAddonsResponse | undefined>,
  addonId: string,
): boolean {
  if (projectCount === 0 || states.length < projectCount) return false
  return states.every((s) => s !== undefined && s.addons?.[addonId]?.enabled !== true)
}

function sumOpenAlerts(posture: WorkspacePosture | undefined): number | null {
  if (!posture) return null
  const by = posture.stat_band.open_alerts_by_severity
  return (by.critical ?? 0) + (by.warning ?? 0)
}

// ─── Component ──────────────────────────────────────────────────────────────

export function WorkspaceOverview({ workspace }: WorkspaceOverviewProps) {
  const workspaceId = workspace.workspace_id
  const base = `/workspaces/${workspaceId}`
  // `undefined` while the effective actions load (CTA hidden, neutral copy).
  const { actions: wsActions } = useEffectiveActions({ kind: "workspace", id: workspaceId })
  const canCreateProject = wsActions === undefined ? undefined : wsActions.has("WorkspaceProjectCreate")

  const projectsQ = useQuery({
    queryKey: ["projects", workspaceId],
    queryFn: () => api.projects.list(workspaceId),
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: POLL_INTERVAL_MS,
  })

  const postureQ = useQuery<WorkspacePosture>({
    queryKey: ["workspace", workspaceId, "posture"],
    queryFn: () => api.workspaces.getPosture(workspaceId),
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: POLL_INTERVAL_MS,
    retry: false,
  })

  const hitlQ = useQuery({
    queryKey: ["approvals-hitl", workspaceId],
    queryFn: () => api.workspaces.hitl.list(workspaceId),
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: POLL_INTERVAL_MS / 2,
    retry: false,
    // The tile shows "unavailable" on error; a 403 must stay in the tile (R18).
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })

  const deniedQ = useQuery<DeniedSummary>({
    queryKey: ["workspace-denied", workspaceId],
    queryFn: async () => {
      const now = Date.now()
      const scope = { kind: "workspace", workspaceId } as const
      const [day, week] = await Promise.all([
        api.events.list(scope, deniedParams(now - DAY_MS, 1)),
        api.events.list(scope, deniedParams(dayStarts(now)[0]!, 1000)),
      ])
      return {
        last24h: day.total,
        trend7d: bucketByDay(week.events.map((e) => e.ts), now),
      }
    },
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: POLL_INTERVAL_MS,
    retry: false,
  })

  const sparklinesQ = useWorkspaceSparklinesQuery(workspaceId)

  const projects: Project[] = useMemo(() => projectsQ.data?.projects ?? [], [projectsQ.data])
  const posture = postureQ.data
  const pending = useMemo(() => pendingOf(hitlQ.data?.requests), [hitlQ.data])
  const oldest = useMemo(() => oldestPending(pending), [pending])

  // Per-project blocked · 24h, bounded fan-out over the existing events API.
  const denySample = useMemo(() => projects.slice(0, MAX_PROJECT_DENY_QUERIES), [projects])
  const projectDenies = useQueries({
    queries: denySample.map((p) => ({
      queryKey: ["project-denied-24h", workspaceId, p.project_id],
      queryFn: () =>
        api.events.list(
          { kind: "project", workspaceId, projectId: p.project_id },
          deniedParams(Date.now() - DAY_MS, 1),
        ),
      refetchInterval: POLL_INTERVAL_MS,
      staleTime: POLL_INTERVAL_MS,
      retry: false,
    })),
  })
  const deniesByProject = useMemo(() => {
    const m = new Map<string, number>()
    denySample.forEach((p, i) => {
      const total = projectDenies[i]?.data?.total
      if (typeof total === "number") m.set(p.project_id, total)
    })
    return m
  }, [denySample, projectDenies])

  const pendingByProject = useMemo(() => {
    const m = new Map<string, number>()
    for (const r of pending) {
      if (!r.project_id) continue
      m.set(r.project_id, (m.get(r.project_id) ?? 0) + 1)
    }
    return m
  }, [pending])

  // Effective add-ons per project (same key as the project layout), so the
  // workspace tiles can tell "0" from "add-on off".
  const projectAddons = useQueries({
    queries: denySample.map((p) => ({
      queryKey: ["project", p.project_id, "addons", "effective"],
      queryFn: () => api.addons.getEffective(p.project_id),
      staleTime: POLL_INTERVAL_MS,
      retry: false,
    })),
  })
  const addonStates = projectAddons.map((q) => q.data)
  const hitlOff = addonOffEverywhere(projects.length, addonStates, HITL_ADDON_ID)
  const alertsOff = addonOffEverywhere(projects.length, addonStates, ALERTS_ADDON_ID)

  // Hostnames for "Devices trending worst" (the posture rollup ships ids).
  const devicesQ = useQuery<DevicesResponse>({
    queryKey: ["devices", "list", "workspace", workspaceId],
    queryFn: () => api.devices.list({ workspace_id: workspaceId }),
    staleTime: 60_000,
    retry: false,
  })
  const hostnames = useMemo(() => {
    const m = new Map<string, string>()
    for (const d of devicesQ.data?.devices ?? []) {
      if (d.machine_hostname) m.set(d.device_id, d.machine_hostname)
    }
    return m
  }, [devicesQ.data])

  const healthByProject = useMemo(() => {
    const m = new Map<string, ProjectHealthSummary>()
    for (const p of posture?.projects ?? []) m.set(p.project_id, p)
    return m
  }, [posture])

  // ── Needs-attention numbers ──
  const blocked24h = deniedQ.data?.last24h ?? null
  // An add-on that is off everywhere has nothing to count: "—", not a
  // confident 0. A real non-zero count still shows (never hide data).
  const rawPending = hitlQ.isError ? null : pending.length
  const pendingOff = hitlOff && !rawPending
  const pendingCount = pendingOff ? null : rawPending
  const rawOpenAlerts = sumOpenAlerts(posture)
  const alertsTileOff = alertsOff && !rawOpenAlerts
  const openAlerts = alertsTileOff ? null : rawOpenAlerts
  const unhealthy = posture ? posture.stat_band.silent_devices : null
  const stalePolicy = posture ? posture.stat_band.stale_policy_devices : null
  const anomalies = posture ? posture.stat_band.audit_anomalies_24h : null

  const attentionLoading =
    postureQ.isLoading || hitlQ.isLoading || deniedQ.isLoading
  // Tiles for an add-on that is off don't count against "all clear".
  const attentionValues = [
    blocked24h,
    ...(pendingOff ? [] : [pendingCount]),
    ...(alertsTileOff ? [] : [openAlerts]),
    unhealthy,
    stalePolicy,
    anomalies,
  ]
  const allClear =
    !attentionLoading && attentionValues.every((v) => v === 0)

  const unavailable = "Unavailable"
  const postureCaption = postureQ.isError ? unavailable : undefined

  // ── Project filter ──
  const [query, setQuery] = useState("")
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return projects
    return projects.filter(
      (p) => p.name.toLowerCase().includes(q) || p.slug.toLowerCase().includes(q),
    )
  }, [projects, query])

  const criticalFirings = useMemo(
    () =>
      (posture?.hot_firings ?? [])
        .filter((f) => f.status === "open" && f.severity === "critical")
        .slice(0, ATTENTION_LIST_LIMIT),
    [posture],
  )

  return (
    <section
      data-testid="workspace-overview"
      className="flex flex-col gap-6"
      aria-busy={projectsQ.isLoading ? "true" : undefined}
    >
      <GetStartedChecklist workspace={workspace} />

      <PageHeader
        icon={ENTITY_ICONS.workspace}
        title={workspace.name}
        description={workspace.description}
        testId="workspace-home-header"
        meta={
          <>
            <span data-testid="workspace-overview-project-count">
              <span className="font-medium text-foreground tabular-nums">
                {workspace.project_count}
              </span>{" "}
              {workspace.project_count === 1 ? "project" : "projects"}
            </span>
            <span aria-hidden>·</span>
            <span data-testid="workspace-overview-member-count">
              <span className="font-medium text-foreground tabular-nums">
                {workspace.member_count}
              </span>{" "}
              {workspace.member_count === 1 ? "member" : "members"}
            </span>
          </>
        }
        primaryAction={
          <ActionGate
            action="WorkspaceProjectCreate"
            scope={{ kind: "workspace", id: workspaceId }}
            fallback="hide"
          >
            <Button
              render={<Link href={`${base}/projects/new`} />}
              nativeButton={false}
              data-testid="workspace-home-new-project"
            >
              <Plus aria-hidden />
              New project
            </Button>
          </ActionGate>
        }
        secondaryActions={
          <Button
            variant="outline"
            render={<Link href={`${base}/members`} />}
            nativeButton={false}
            data-testid="workspace-home-invite"
          >
            <UserPlus aria-hidden />
            Invite
          </Button>
        }
      />

      {/* ── Needs attention ─────────────────────────────────────────── */}
      <div className="flex flex-col gap-3" data-testid="workspace-home-attention">
        <h2 className="text-subhead font-semibold text-foreground">Needs attention</h2>
        {allClear && (
          <div
            data-testid="workspace-home-all-clear"
            role="status"
            className="flex items-center gap-2 rounded-lg border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] px-4 py-2.5 text-body text-[var(--status-ok-fg)]"
          >
            <CheckCircle2 className="size-4 shrink-0" aria-hidden />
            All clear: nothing blocked or waiting in the last 24h.
          </div>
        )}
        <StatGrid
          testId="workspace-home-kpis"
          className="sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6"
        >
          <StatTile
            label="Blocked · 24h"
            value={blocked24h}
            icon={Ban}
            intent="auto"
            positiveIntent="danger"
            trend={deniedQ.data?.trend7d}
            href={`${base}/audit?outcome=denied`}
            caption={deniedQ.isError ? unavailable : "Denied actions across all projects"}
            loading={deniedQ.isLoading}
            testId="workspace-home-kpi-blocked"
          />
          <StatTile
            label="Pending approvals"
            value={pendingCount}
            icon={ENTITY_ICONS.approval}
            intent="auto"
            positiveIntent="warn"
            trend={pendingOff ? undefined : sparklinesQ.data?.hitl7d.map((p) => p.n)}
            href={pendingOff ? undefined : `${base}/approvals`}
            caption={
              pendingOff
                ? "Approvals add-on is off"
                : hitlQ.isError
                  ? unavailable
                  : oldest
                    ? `Oldest waiting ${fmtRelative(oldest.created_at)}`
                    : "Nothing waiting on you"
            }
            loading={hitlQ.isLoading && !pendingOff}
            className={pendingOff ? ADDON_OFF_TILE_CLASS : undefined}
            testId="workspace-home-kpi-approvals"
          />
          <StatTile
            label="Open alerts"
            value={openAlerts}
            icon={Siren}
            intent="auto"
            positiveIntent="danger"
            trend={alertsTileOff ? undefined : sparklinesQ.data?.alerts7d.map((p) => p.n)}
            href={alertsTileOff ? undefined : `${base}/alerts?status=open`}
            caption={
              alertsTileOff ? "Alerts add-on is off" : (postureCaption ?? "Critical and warning")
            }
            loading={postureQ.isLoading && !alertsTileOff}
            className={alertsTileOff ? ADDON_OFF_TILE_CLASS : undefined}
            testId="workspace-home-kpi-alerts"
          />
          <StatTile
            label="Unhealthy devices"
            value={unhealthy}
            icon={WifiOff}
            intent="auto"
            positiveIntent="warn"
            href={`${base}/agents?status=silent`}
            caption={postureCaption ?? "No heartbeat recently"}
            loading={postureQ.isLoading}
            testId="workspace-home-kpi-devices"
          />
          <StatTile
            label="Policy out of date"
            value={stalePolicy}
            icon={Clock}
            intent="auto"
            positiveIntent="warn"
            href={`${base}/agents?status=stale_policy`}
            caption={postureCaption ?? "Devices not on the latest policy"}
            loading={postureQ.isLoading}
            testId="workspace-home-kpi-stale-policy"
          />
          <StatTile
            label="Audit anomalies · 24h"
            value={anomalies}
            icon={FileWarning}
            intent="auto"
            positiveIntent="danger"
            href={`${base}/audit?event_type=chain_break`}
            caption={postureCaption ?? "Audit chain breaks"}
            loading={postureQ.isLoading}
            testId="workspace-home-kpi-anomalies"
          />
        </StatGrid>
      </div>

      {/* ── Trend + needs-attention list ───────────────────────────── */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <SectionCard
          title="Trend"
          icon={ENTITY_ICONS.posture}
          description="Allowed, denied and pending over time"
          testId="workspace-home-trend"
          actions={
            <Link
              href={`${base}/posture`}
              data-testid="workspace-overview-posture-hint"
              className="inline-flex items-center gap-1 text-meta font-medium text-primary hover:underline"
            >
              Posture details
              <ArrowRight className="size-3" aria-hidden />
            </Link>
          }
          contentClassName="min-w-0"
        >
          <ObservabilityPage
            scope="workspace"
            workspaceId={workspaceId}
            eventsScope={{ kind: "workspace", workspaceId }}
            compact
          />
        </SectionCard>

        <SectionCard
          title="Critical alerts and devices"
          icon={ShieldAlert}
          description="Critical open alerts and the devices trending worst"
          testId="workspace-home-attention-list"
        >
          <AttentionList
            workspaceId={workspaceId}
            firings={criticalFirings}
            posture={posture}
            hostnames={hostnames}
            unavailable={postureQ.isError}
          />
        </SectionCard>
      </div>

      {/* ── Projects ───────────────────────────────────────────────── */}
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-subhead font-semibold text-foreground">Projects</h2>
            <span className="text-meta text-fg-secondary tabular-nums">
              {filtered.length}
              {query && filtered.length !== projects.length ? ` of ${projects.length}` : ""}
            </span>
          </div>
          {projects.length > 0 && (
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by name…"
              aria-label="Filter projects"
              data-testid="workspace-overview-search"
              className={cn(
                "h-8 w-full max-w-[280px] rounded-md border border-border bg-card px-2",
                "text-meta outline-none placeholder:text-fg-tertiary",
                "focus:border-primary/40",
              )}
            />
          )}
        </div>

        {projectsQ.isLoading ? null : projects.length === 0 ? (
          <EmptyState
            icon={FolderGit2}
            title="No projects yet"
            description={
              canCreateProject === false
                ? "Projects hold this workspace's agents and devices. Ask a workspace owner or admin to create one."
                : "Create a project to onboard an agent into this workspace."
            }
            // Same gate as the header's "New project" (WorkspaceProjectCreate);
            // hidden while the effective actions load and on deny.
            primaryAction={
              canCreateProject
                ? {
                    label: "New project",
                    href: `${base}/projects/new`,
                    icon: Plus,
                    testId: "workspace-overview-empty-new-project",
                  }
                : undefined
            }
          />
        ) : filtered.length === 0 ? (
          <p
            data-testid="workspace-overview-no-match"
            className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-meta text-fg-secondary"
          >
            No projects match &ldquo;{query}&rdquo;.
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {filtered.map((p) => (
              <ProjectCard
                key={p.project_id}
                base={base}
                project={p}
                health={healthByProject.get(p.project_id)}
                denies24h={deniesByProject.get(p.project_id)}
                pendingApprovals={pendingByProject.get(p.project_id) ?? 0}
              />
            ))}
          </div>
        )}
      </div>
    </section>
  )
}

// ─── Needs-attention list ───────────────────────────────────────────────────

function AttentionList({
  workspaceId,
  firings,
  posture,
  hostnames,
  unavailable,
}: {
  workspaceId: string
  firings: FiringSummary[]
  posture: WorkspacePosture | undefined
  hostnames: ReadonlyMap<string, string>
  unavailable: boolean
}) {
  if (unavailable) {
    return (
      <EmptyState
        variant="inline"
        tone="locked"
        title="Posture data unavailable"
        description="You need audit access on this workspace to see alerts and device health."
        testId="workspace-home-attention-unavailable"
      />
    )
  }
  if (!posture) return null

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <h3 className="text-meta font-medium text-fg-secondary">Critical open alerts</h3>
        {firings.length === 0 ? (
          <p className="text-meta text-fg-tertiary" data-testid="workspace-home-critical-empty">
            No open critical alerts.
          </p>
        ) : (
          <ul className="flex flex-col divide-y divide-border">
            {firings.map((f) => (
              <li key={f.alert_id}>
                <Link
                  href={`/workspaces/${workspaceId}/projects/${f.project_id}/alerts/${f.alert_id}`}
                  data-testid={`workspace-home-critical-${f.alert_id}`}
                  className="-mx-2 flex items-center gap-3 rounded px-2 py-2 text-body transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
                >
                  <StatusBadge domain="severity" value={f.severity} variant="dot" />
                  <span className="min-w-0 flex-1 truncate font-medium text-foreground">
                    {f.rule_name || "Unnamed rule"}
                  </span>
                  <span className="hidden truncate text-meta text-fg-secondary sm:inline">
                    {f.project_name || "—"}
                  </span>
                  <span className="shrink-0 text-meta tabular-nums text-fg-tertiary">
                    {fmtRelative(f.last_seen_at)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="flex flex-col gap-1.5">
        <h3 className="text-meta font-medium text-fg-secondary">Devices trending worst</h3>
        <WorstDevicesList
          variant="leading"
          workspaceId={workspaceId}
          posture={posture}
          hostnames={hostnames}
          limit={ATTENTION_LIST_LIMIT}
        />
      </div>
    </div>
  )
}

// ─── Project card ───────────────────────────────────────────────────────────

function StatusDot({ intent, label, testId }: { intent: Intent; label: string; testId?: string }) {
  return <StatusBadge intent={intent} label={label} variant="dot" size="sm" testId={testId} />
}

function ProjectCard({
  base,
  project: p,
  health,
  denies24h,
  pendingApprovals,
}: {
  base: string
  project: Project
  health: ProjectHealthSummary | undefined
  denies24h: number | undefined
  pendingApprovals: number
}) {
  const kind: Kind = p.kind ?? "agent"
  const meta = KIND[kind]
  const PlaneIcon = meta.icon
  const devices = health?.device_count ?? null
  const silent = health?.silent_devices ?? 0
  const openAlerts = health ? health.open_critical + health.open_warning : null

  return (
    <Link
      href={`${base}/projects/${p.project_id}`}
      data-testid={`workspace-overview-project-${p.project_id}`}
      title={p.slug}
      className={cn(
        "group flex flex-col gap-3 rounded-lg border border-border bg-card p-4 shadow-card",
        "transition-colors hover:bg-surface-2",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            aria-hidden
            className="flex size-7 shrink-0 items-center justify-center rounded-md bg-surface-2 text-fg-secondary"
          >
            <PlaneIcon className="size-4" strokeWidth={1.75} />
          </span>
          <h3 className="truncate text-body font-semibold text-foreground">{p.name}</h3>
        </div>
        <ArrowRight className="size-3.5 shrink-0 text-fg-tertiary transition-colors group-hover:text-foreground" />
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge
          intent="neutral"
          icon={null}
          label={meta.label}
          testId={`workspace-overview-project-kind-${p.project_id}`}
        />
        {health?.has_audit_anomaly && (
          <StatusBadge intent="danger" label="Audit anomaly" size="sm" />
        )}
      </div>

      <div
        className="flex flex-wrap items-center gap-x-3 gap-y-1"
        data-testid={`workspace-overview-project-status-${p.project_id}`}
      >
        {kind === "endpoint" ? (
          <>
            {devices != null && (
              <StatusDot
                intent={devices > 0 ? "ok" : "neutral"}
                label={`${devices} ${devices === 1 ? "device" : "devices"}`}
              />
            )}
            {silent > 0 && <StatusDot intent="warn" label={`${silent} silent`} />}
            {devices == null && silent === 0 && <StatusDot intent="neutral" label="Devices —" />}
          </>
        ) : (
          <StatusDot
            intent={p.agent_id ? "ok" : "neutral"}
            label={p.agent_id ? "Agent connected" : "No agent"}
          />
        )}
        {openAlerts != null && openAlerts > 0 && (
          <StatusDot intent="danger" label={`${openAlerts} open ${openAlerts === 1 ? "alert" : "alerts"}`} />
        )}
        {denies24h != null && (
          <StatusDot
            intent={denies24h > 0 ? "danger" : "neutral"}
            label={`${denies24h} blocked · 24h`}
          />
        )}
        {pendingApprovals > 0 && (
          <StatusDot intent="warn" label={`${pendingApprovals} pending ${pendingApprovals === 1 ? "approval" : "approvals"}`} />
        )}
      </div>
    </Link>
  )
}
