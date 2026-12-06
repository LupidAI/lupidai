"use client"

/**
 * Tenant overview (W6-T1 / UX-56, UX-07).
 *
 * Signal before text (Principle 1) — top → bottom:
 *   0. Active-freeze banner (`<TenantFreezeControl placement="banner">`), only
 *      while the tenant is frozen, with Unfreeze.
 *   1. PageHeader — tenant icon + tenant name.
 *   2. KPI row (`<TenantStatStrip>`): Workspaces · Agents · Open alerts ·
 *      Pending approvals · Risk. Skeletons while loading, never "•••".
 *   3. `<BreakGlassActiveWidget>` — active break-glass grants (self-hides).
 *   4. Two columns: "Needs attention" (risk drivers, at-risk workspaces,
 *      enforcement points off the current policy) + the enforcement-fleet
 *      roll-up │ the tenant posture trend.
 *   5. Two columns: Workspaces (risk-sorted) │ Team (people who can sign in,
 *      "Manage team →").
 *   6. Danger zone (`<TenantFreezeControl placement="danger-zone">`), only
 *      for owners with break-glass authority while not frozen.
 *
 * Team source (W2P note): the Team card and its count come from the identity
 * provider directory (`/api/auth/users`, the Team page's source and query
 * key), so the two always agree; Lupid's operator records only add each
 * person's grants and serve as a labelled fallback when the identity provider
 * is unreachable.
 *
 * W1-T8 query gating is preserved: the freeze query only runs for break-glass
 * holders and is `accessDenied: "local"`; the workspace list degrades from
 * `include=all` to `include=member` on a 403 instead of tripping the global
 * access-denied panel; every widget query added here is `accessDenied:
 * "local"` too, so one denied widget never blanks the page.
 *
 * Preserves `data-testid="tenant-overview"` on the outer wrapper.
 */

import { useMemo } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { ArrowRight, CheckCircle2, ShieldAlert } from "lucide-react"

import { api } from "@/lib/api"
import { apiFetch } from "@/lib/utils"
import { AccessDeniedError } from "@/lib/errors"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { EngineFleetHealth, RiskBand, RiskResponse } from "@/lib/types"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { BreakGlassActiveWidget } from "@/components/break-glass-active-widget"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import type { Intent } from "@/lib/status"
import { TenantFreezeControl } from "@/components/tenant/tenant-freeze-control"
import {
  OperatorsTable,
  type OperatorsTableError,
  type TeamUser,
} from "@/components/tenant/operators-table"
import { WorkspacesGridCard } from "@/components/tenant/workspaces-grid-card"
import { RISK_BAND_META, TenantStatStrip } from "@/components/tenant/tenant-stat-strip"
import { TenantTrendCard } from "@/components/tenant/tenant-trend-card"
import { EngineFleetRollup } from "@/components/engine-fleet-rollup"

export default function TenantOverviewPage() {
  const { data: session, status: sessionStatus } = useSession()
  const tenantId = session?.user?.tenant_id

  // Tenant display name for the header and the freeze typed-confirm. Same
  // key as the workspace switcher's crumb, so it's usually already cached.
  const tenantQ = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => api.tenant.get(tenantId as string),
    enabled: !!tenantId,
    staleTime: 60 * 60 * 1000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const tenantName = tenantQ.data?.name ?? null
  // Skeleton (not a generic title flash) until we know the name or know we
  // can't get it.
  const tenantNamePending = !tenantName && (sessionStatus === "loading" || tenantQ.isLoading)

  // `include=all` is the tenant-admin payload, but it requires the
  // `tenant.workspace.list` action (workspaces.rs:1056 → 403 otherwise). A
  // scoped operator (e.g. a single-workspace owner) lacks it, and an
  // unguarded 403 would surface as a typed `AccessDeniedError`, tripping the
  // global `<AccessDeniedBoundary>` and replacing the WHOLE overview with an
  // "Access denied" panel. Degrade instead: fall back to the `include=member`
  // subset the operator is allowed to see, so the overview always renders.
  const workspacesQ = useQuery({
    queryKey: ["workspaces", "list", "tenant-overview"],
    queryFn: async () => {
      try {
        return await api.workspaces.list({ include: "all" })
      } catch (err) {
        if (err instanceof AccessDeniedError) {
          return api.workspaces.list({ include: "member" })
        }
        throw err
      }
    },
    staleTime: 30_000,
  })
  // Lupid operator records — only used for per-person grants on the Team
  // card, and as its fallback list when the identity provider is down.
  const operatorsQ = useQuery({
    queryKey: ["tenant", "operators"],
    queryFn: () => api.tenant.operators.list(),
    staleTime: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  // The people who can sign in: the identity-provider directory, same source
  // and query key (`["dashboard-users"]`) as the Team page.
  const dashboardUsersQ = useQuery({
    queryKey: ["dashboard-users"],
    queryFn: async () => {
      const json = await apiFetch<{ users: TeamUser[] }>("/api/auth/users")
      return json.users
    },
    staleTime: 30_000,
    // W2P-T6 — a 502 here means the identity provider is down or not
    // deployed; automatic retries only multiply the failing calls. The Team
    // card offers a manual Retry instead.
    retry: false,
  })

  const workspaces = workspacesQ.data?.workspaces ?? []
  const operators = operatorsQ.data?.operators ?? []
  const teamLoading =
    dashboardUsersQ.isLoading || (!!dashboardUsersQ.error && operatorsQ.isLoading)

  // Never let a failed load masquerade as "No one yet". The identity provider
  // failing is its own, recoverable state; the card still shows Lupid's
  // records (labelled) when it has any.
  const teamError: OperatorsTableError | null = dashboardUsersQ.error
    ? {
        title: "Can't reach the identity provider",
        description:
          "People can still sign in. Retry, or check Platform → Identity provider.",
        details: errorMessage(dashboardUsersQ.error),
      }
    : null
  // The directory loaded but Lupid's records (each person's grants) didn't:
  // the card must say so rather than show "no grants" for everyone.
  const grantsError = operatorsQ.isError && operatorsQ.data === undefined
  const retryTeam = () => {
    void dashboardUsersQ.refetch()
    void operatorsQ.refetch()
  }

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-overview">
      {/* SEC-7 — only while frozen: the red banner with Unfreeze leads. */}
      <TenantFreezeControl placement="banner" tenantName={tenantName} />

      <PageHeader
        icon={ENTITY_ICONS.tenant}
        title={
          tenantName ??
          (tenantNamePending ? <Skeleton className="h-7 w-48" /> : "Tenant overview")
        }
        description="What needs you across every workspace in this tenant."
        testId="tenant-overview-header"
      />

      {workspacesQ.error && (
        <div
          className="rounded-lg border border-[var(--status-danger-border)] bg-[var(--status-danger-bg)] p-3 text-body text-[var(--status-danger-fg)]"
          data-testid="tenant-overview-error"
          role="alert"
        >
          Couldn&apos;t load workspaces: {errorMessage(workspacesQ.error)}
        </div>
      )}

      <TenantStatStrip workspaces={workspaces} isLoading={workspacesQ.isLoading} />

      {/* WS-29 — active break-glass grants. Self-hides on empty. */}
      <BreakGlassActiveWidget />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <div className="flex min-w-0 flex-col gap-4">
          <NeedsAttention />
          {/* MISSING-3 — tenant-wide enforcement-fleet sync roll-up. */}
          <EngineFleetRollup />
        </div>
        <div className="min-w-0">
          <TenantTrendCard />
        </div>
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        {/* Wrapped so each card keeps its own height (the cards are h-full). */}
        <div className="min-w-0">
          <WorkspacesGridCard workspaces={workspaces} isLoading={workspacesQ.isLoading} />
        </div>
        <div className="min-w-0">
          <OperatorsTable
            users={dashboardUsersQ.data ?? null}
            operators={operators}
            isLoading={teamLoading}
            error={teamError}
            grantsError={grantsError}
            onRetry={retryTeam}
          />
        </div>
      </div>

      {/* SEC-7 — the Freeze trigger, last on the page (Principle 9). */}
      <TenantFreezeControl placement="danger-zone" tenantName={tenantName} />
    </div>
  )
}

// ─── Needs attention ──────────────────────────────────────────────────────

interface AttentionItem {
  key: string
  label: string
  intent: Intent
  statusLabel: string
  href?: string
  testId: string
}

const BAND_INTENT: Record<RiskBand, Intent> = {
  ok: "ok",
  medium: "warn",
  high: "danger",
  critical: "danger",
}

function count(n: number | undefined): number {
  return typeof n === "number" && Number.isFinite(n) ? n : 0
}

function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`
}

/**
 * The tenant's open problems, worst first, built from the tenant risk
 * aggregate (`["observability","risk","tenant"]`, shared with the KPI row and
 * the Workspaces card) and the enforcement-fleet roll-up
 * (`["engine-fleet-health"]`, shared with `<EngineFleetRollup>`), so it adds
 * no requests of its own.
 */
function NeedsAttention() {
  const riskQ = useQuery<RiskResponse>({
    queryKey: ["observability", "risk", "tenant"],
    queryFn: () => api.observability.risk.tenant(),
    staleTime: 30_000,
    refetchInterval: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const fleetQ = useQuery<EngineFleetHealth>({
    queryKey: ["engine-fleet-health"],
    queryFn: () => api.agents.engineFleetHealth(),
    refetchInterval: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })

  const items = useMemo<AttentionItem[]>(() => {
    const out: AttentionItem[] = []
    const self = riskQ.data?.self
    if (self) {
      const b = self.breakdown
      const alertsCritical = count(b.alerts.counts.critical_count)
      const alertsHigh = count(b.alerts.counts.high_count)
      const devicesBroken = count(b.shield.counts.broken_count)
      const devicesQuiet = count(b.shield.counts.quiet_count)
      const waitingLong = count(b.hitl.counts.waiting_long_count)
      const newCaps = count(b.anomaly.counts.new_capability_count)
      if (alertsCritical > 0)
        out.push({
          key: "alerts-critical",
          label: plural(alertsCritical, "critical alert", "critical alerts"),
          intent: "danger",
          statusLabel: "Critical",
          testId: "tenant-attention-alerts-critical",
        })
      if (alertsHigh > 0)
        out.push({
          key: "alerts-high",
          label: plural(alertsHigh, "high-severity alert", "high-severity alerts"),
          intent: "danger",
          statusLabel: "High",
          testId: "tenant-attention-alerts-high",
        })
      if (devicesBroken > 0)
        out.push({
          key: "devices-broken",
          label: `${plural(devicesBroken, "device", "devices")} not enforcing`,
          intent: "danger",
          statusLabel: "Broken",
          testId: "tenant-attention-devices-broken",
        })
      if (devicesQuiet > 0)
        out.push({
          key: "devices-quiet",
          label: `${plural(devicesQuiet, "device", "devices")} gone silent`,
          intent: "warn",
          statusLabel: "Silent",
          testId: "tenant-attention-devices-silent",
        })
      if (waitingLong > 0)
        out.push({
          key: "approvals-waiting",
          label: `${plural(waitingLong, "approval", "approvals")} waiting a long time`,
          intent: "warn",
          statusLabel: "Waiting",
          testId: "tenant-attention-approvals-waiting",
        })
      if (newCaps > 0)
        out.push({
          key: "new-capabilities",
          label: `${plural(newCaps, "new capability", "new capabilities")} seen`,
          intent: "info",
          statusLabel: "New",
          testId: "tenant-attention-new-capabilities",
        })
    }
    const fleet = fleetQ.data
    if (fleet) {
      const offPolicy = count(fleet.stale) + count(fleet.drifted)
      if (offPolicy > 0)
        out.push({
          key: "fleet-off-policy",
          label: `${plural(offPolicy, "enforcement point", "enforcement points")} on an old policy`,
          intent: "danger",
          statusLabel: "Policy out of date",
          testId: "tenant-attention-fleet-outdated",
        })
      const never = count(fleet.never_heartbeated)
      if (never > 0)
        out.push({
          key: "fleet-never",
          label: `${plural(never, "enforcement point", "enforcement points")} never connected`,
          intent: "warn",
          statusLabel: "Never connected",
          testId: "tenant-attention-fleet-never-connected",
        })
    }
    // Workspaces at risk, worst first, each a drill-down.
    const atRisk = (riskQ.data?.children ?? [])
      .filter((c) => c.kind === "workspace" && c.band !== "ok")
      .sort((a, b) => RISK_BAND_META[b.band].rank - RISK_BAND_META[a.band].rank)
    for (const ws of atRisk) {
      out.push({
        key: `ws-${ws.id}`,
        label: ws.name,
        intent: BAND_INTENT[ws.band],
        statusLabel: `${RISK_BAND_META[ws.band].label} risk`,
        href: `/workspaces/${ws.id}`,
        testId: "tenant-attention-workspace",
      })
    }
    return out
  }, [riskQ.data, fleetQ.data])

  const loading = riskQ.isLoading || fleetQ.isLoading
  const unavailable = riskQ.isError && fleetQ.isError
  // Exactly one source failed: an empty list only means "nothing found in
  // what loaded", never an all-clear.
  const riskOnlyFailed = riskQ.isError && !fleetQ.isError
  const fleetOnlyFailed = fleetQ.isError && !riskQ.isError

  return (
    <SectionCard
      title="Needs attention"
      icon={ShieldAlert}
      description="Open problems across the tenant, worst first"
      meta={
        !loading && items.length > 0 ? (
          <span className="text-meta tabular-nums text-fg-secondary">{items.length}</span>
        ) : undefined
      }
      testId="tenant-attention"
    >
      {loading ? (
        <div className="flex flex-col gap-2" data-testid="tenant-attention-loading">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-3/4" />
        </div>
      ) : unavailable ? (
        <p className="text-body text-fg-secondary" data-testid="tenant-attention-unavailable">
          Risk and fleet signals are unavailable right now.
        </p>
      ) : items.length === 0 && (riskOnlyFailed || fleetOnlyFailed) ? (
        <p className="text-body text-fg-secondary" data-testid="tenant-attention-partial">
          Nothing found in the signals that loaded, but not everything could be checked.
        </p>
      ) : items.length === 0 ? (
        <div
          role="status"
          data-testid="tenant-attention-all-clear"
          className="flex items-center gap-2 rounded-lg border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] px-3 py-2 text-body text-[var(--status-ok-fg)]"
        >
          <CheckCircle2 className="size-4 shrink-0" aria-hidden />
          Nothing needs attention right now.
        </div>
      ) : (
        <ul className="flex flex-col divide-y divide-border" data-testid="tenant-attention-list">
          {items.map((item) => {
            const body = (
              <>
                <StatusBadge intent={item.intent} label={item.statusLabel} size="sm" />
                <span className="min-w-0 flex-1 truncate text-body text-foreground">
                  {item.label}
                </span>
                {item.href && (
                  <ArrowRight className="size-3.5 shrink-0 text-fg-tertiary" aria-hidden />
                )}
              </>
            )
            return (
              <li key={item.key} data-testid={item.testId}>
                {item.href ? (
                  <Link
                    href={item.href}
                    className="-mx-2 flex items-center gap-3 rounded-md px-2 py-2 hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {body}
                  </Link>
                ) : (
                  <div className="flex items-center gap-3 py-2">{body}</div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {!loading && riskOnlyFailed && (
        <p className="mt-2 text-meta text-fg-tertiary" data-testid="tenant-attention-risk-unavailable">
          Risk signals are unavailable, so alerts, devices and approvals aren&apos;t listed.
        </p>
      )}
      {!loading && fleetOnlyFailed && (
        <p className="mt-2 text-meta text-fg-tertiary" data-testid="tenant-attention-fleet-unavailable">
          Enforcement-fleet status is unavailable, so enforcement points on an old policy
          aren&apos;t listed.
        </p>
      )}
    </SectionCard>
  )
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "unknown error"
}
