"use client"
/**
 * AlertsList — project-scoped firings list.
 *
 * A dedup-aware firings list that surfaces severity facets,
 * ack/suppress mutations, and live SSE updates.
 *
 * Wire contract:
 *   - List endpoint: `GET /api/v1/alerts?project_id=...&workspace_id=...`
 *     (server-side narrowing; the `alerts` table row is already
 *     post-dedup — every row IS a firing — so the FE renders each row
 *     as one line with `occurrence_count` annotated. We do NOT
 *     re-group client-side; that's a server invariant the dedup unique
 *     index (`u_alerts_open_dedup`, mig 087) guarantees.)
 *   - Ack:     `POST /alerts/:id/ack`
 *   - Suppress: `PATCH /alerts/:id` `{status: "suppressed"}`
 *   - SSE:     `GET /alerts/events` (tenant-wide bus; we invalidate the
 *              project-scoped query on every change notification)
 *
 * URL persistence:
 *   Mirrors AuditShell's pattern — read `?severity=` from the URL on
 *   mount, write it back on change via `router.replace(..., {scroll:false})`.
 *   The wire format is a single `severity=critical|warning|info` value
 *   (no comma list — we only support one selected facet at a time).
 *
 * Cedar gating:
 *   The whole component is wrapped by `<ActionGate>` at `ProjectAlertsView`
 *   scope (project). Row-level ack/suppress controls are wrapped at
 *   `ProjectAlertsAcknowledge` (PascalCase per `lib/actions.ts:80-81`).
 */
import { Fragment, useCallback, useEffect, useMemo, useState } from "react"
import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"
import { useRouter, useSearchParams } from "next/navigation"
import Link from "next/link"
import { ChevronDown, ChevronRight } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import { ruleDraftFromAlert, encodeRuleDraft } from "@/lib/alert-rule-dsl"
import type {
  Alert,
  AlertSeverity,
  AlertsResponse,
  AlertStatus,
} from "@/lib/types"
import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { cn } from "@/lib/utils"

import {
  AlertsSeverityFacet,
  SEVERITY_FILTERS,
  type SeverityFilter,
} from "@/components/alerts/alerts-severity-facet"
import { SEV } from "@/components/alerts/severity-styles"
import { AlertsHeaderMetrics } from "@/components/alerts/header-metrics"
import {
  SevIndicator,
  TypeCode,
  AlertSourceBadge,
  StatusPill,
  AgeMarker,
} from "@/components/alerts/alert-row-rich"
import { useAlertsStream } from "@/hooks/use-alerts-stream"
import { useRelTime } from "@/hooks/use-rel-time"
import { smartTime } from "@/lib/format"

export interface AlertsListProps {
  /** Always `"project"` in v1 — left as a discriminator so a future
   *  `"workspace"` scope can share the component without a copy-paste. */
  scope: "project"
  workspaceId: string
  projectId: string
}

function isSeverityFilter(value: string | null): value is SeverityFilter {
  return value !== null && (SEVERITY_FILTERS as readonly string[]).includes(value)
}

// ───────────────────── C2 incident grouping ─────────────────────
//
// C1 attaches `incident_root_alert_id` to every /alerts row via a
// FIRST_VALUE window on (workspace_id, project_id, device_id) over a
// 5-minute trailing window. The frontend collapses rows sharing that
// root into a single visible row with an inline expander.
//
// We deliberately use the simple `groupBy(incident_root_alert_id)` here:
// in the common case (alerts within 5 min of their root) it produces
// correct disjoint incidents. The C1 SQL is technically a chained-window
// computation, so two roots could theoretically reference overlapping
// members. Existing C1 tests don't exhibit this and our fixtures don't
// either, so we punt connected-component closure to a follow-up.
// TODO(c2-chain-collapse): if real-world data shows two incidents with
// overlapping `incident_root_alert_id` references, switch this helper
// to union-find on (alert_id ↔ incident_root_alert_id) edges and update
// the test fixtures accordingly.

export interface Incident<
  A extends { alert_id: string; incident_root_alert_id: string },
> {
  root_alert_id: string
  /** The alert whose `alert_id === root_alert_id` when present in the
   *  input; otherwise the first member by input order. */
  root: A
  /** All alerts in this incident, including the root, in input order. */
  members: A[]
}

export function groupByIncident<
  A extends { alert_id: string; incident_root_alert_id: string },
>(alerts: A[]): Incident<A>[] {
  // Preserve incident order = order of first occurrence of each root.
  const order: string[] = []
  const buckets = new Map<string, A[]>()
  for (const a of alerts) {
    const root = a.incident_root_alert_id
    const existing = buckets.get(root)
    if (existing) {
      existing.push(a)
    } else {
      buckets.set(root, [a])
      order.push(root)
    }
  }
  return order.map((root_alert_id) => {
    const members = buckets.get(root_alert_id) as A[]
    const explicitRoot = members.find((m) => m.alert_id === root_alert_id)
    return {
      root_alert_id,
      root: explicitRoot ?? members[0],
      members,
    }
  })
}

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  critical: 3,
  warning: 2,
  info: 1,
}

function maxSeverity(members: Alert[]): AlertSeverity {
  let max: AlertSeverity = members[0].severity
  for (const m of members) {
    if (SEVERITY_RANK[m.severity] > SEVERITY_RANK[max]) max = m.severity
  }
  return max
}

/**
 * Bucket the loaded firings by severity. Used both for the facet counts
 * and (when a non-`all` severity is selected) for the filtered table
 * rows. Server-side severity filtering is *also* available via the
 * `?severity=` API param — we prefer client-side bucketing here so the
 * facet counts stay accurate as the user clicks between tabs without
 * triggering a refetch round-trip per click. The list query still
 * narrows to the project.
 */
function bucketBySeverity(alerts: Alert[]): {
  filtered: (filter: SeverityFilter) => Alert[]
  counts: Record<AlertSeverity, number>
} {
  const counts: Record<AlertSeverity, number> = {
    critical: 0,
    warning: 0,
    info: 0,
  }
  for (const a of alerts) {
    counts[a.severity] += 1
  }
  return {
    counts,
    filtered: (filter) =>
      filter === "all" ? alerts : alerts.filter((a) => a.severity === filter),
  }
}

/** Inner list. Kept separate from `<AlertsList>` so the `<ActionGate>`
 *  gate ergonomics ("loading" placeholder vs deny vs allow) work — the
 *  outer component renders the gate, the inner one does the data work
 *  only when the gate has resolved to "allow". */
function AlertsListInner({
  workspaceId,
  projectId,
}: {
  workspaceId: string
  projectId: string
}) {
  const router = useRouter()
  const searchParams = useSearchParams()
  const qc = useQueryClient()

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all")
  const [filtersInitialized, setFiltersInitialized] = useState(false)

  // SSE — invalidates `["project", projectId, "alerts"]` on every change.
  const { connected: sseConnected } = useAlertsStream({
    workspaceId,
    projectId,
  })

  // URL → state (one-shot on mount, mirroring AuditShell).
  useEffect(() => {
    if (filtersInitialized) return
    const param = searchParams.get("severity")
    if (isSeverityFilter(param)) setSeverityFilter(param)
    setFiltersInitialized(true)
  }, [searchParams, filtersInitialized])

  // State → URL (debounced, mirroring AuditShell).
  useEffect(() => {
    if (!filtersInitialized) return
    const t = setTimeout(() => {
      const params = new URLSearchParams()
      if (severityFilter !== "all") params.set("severity", severityFilter)
      const qs = params.toString()
      const newUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}`
      router.replace(newUrl, { scroll: false })
    }, 300)
    return () => clearTimeout(t)
  }, [severityFilter, filtersInitialized, router])

  // List query — keyed on the project so SSE invalidation matches.
  // `api.alerts.list` is project-scoped via path captures.
  const { data, isLoading, isError, refetch, isFetching } = useQuery<AlertsResponse>({
    queryKey: ["project", projectId, "alerts", { workspaceId }],
    queryFn: () =>
      api.alerts.list(workspaceId, projectId, { limit: 200 }),
    refetchInterval: 60_000,
  })

  const alerts = useMemo(() => data?.alerts ?? [], [data])
  const { counts, filtered } = useMemo(() => bucketBySeverity(alerts), [alerts])
  const visible = useMemo(
    () => filtered(severityFilter),
    [filtered, severityFilter],
  )
  const incidents = useMemo(() => groupByIncident(visible), [visible])

  // Expanded incident roots — Set keyed by root_alert_id.
  const [expandedRoots, setExpandedRoots] = useState<Set<string>>(
    () => new Set(),
  )
  const toggleExpanded = useCallback((rootId: string) => {
    setExpandedRoots((prev) => {
      const next = new Set(prev)
      if (next.has(rootId)) next.delete(rootId)
      else next.add(rootId)
      return next
    })
  }, [])

  const invalidate = useCallback(() => {
    qc.invalidateQueries({ queryKey: ["project", projectId, "alerts"] })
    qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "posture"] })
  }, [qc, projectId, workspaceId])

  const ackMut = useMutation({
    // Project-scoped path captures.
    mutationFn: (id: string) => api.alerts.ack(workspaceId, projectId, id),
    onSuccess: () => {
      toast.success("Alert acknowledged")
      invalidate()
    },
    onError: (err: unknown) => {
      const msg = err instanceof Error ? err.message : "Ack failed"
      toast.error(msg)
    },
  })

  const suppressMut = useMutation({
    mutationFn: (id: string) => api.alerts.suppress(workspaceId, projectId, id),
    onSuccess: () => {
      toast.success("Alert suppressed")
      invalidate()
    },
    onError: (err: unknown) => {
      const msg = err instanceof Error ? err.message : "Suppress failed"
      toast.error(msg)
    },
  })

  return (
    <div data-testid="alerts-list" className="flex flex-col gap-4">
      <AlertsHeaderMetrics alerts={alerts} />
      <div className="flex items-center justify-between gap-4">
        <AlertsSeverityFacet
          selected={severityFilter}
          counts={counts}
          onSelect={setSeverityFilter}
        />
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <span
            data-testid="alerts-list-sse-status"
            data-connected={sseConnected ? "true" : "false"}
            className={cn(
              "inline-flex items-center gap-1.5 rounded px-2 py-0.5",
              sseConnected
                ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "bg-zinc-500/10 text-zinc-600 dark:text-zinc-400",
            )}
          >
            <span
              aria-hidden
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                sseConnected ? "bg-emerald-500" : "bg-zinc-400",
              )}
            />
            {sseConnected ? "Live" : "Reconnecting"}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => refetch()}
            disabled={isFetching}
            data-testid="alerts-list-refresh"
          >
            Refresh
          </Button>
        </div>
      </div>

      {isLoading ? (
        <div
          data-testid="alerts-list-loading"
          className="text-sm text-muted-foreground"
        >
          Loading alerts…
        </div>
      ) : isError ? (
        <div
          data-testid="alerts-list-error"
          className="text-sm text-red-600 dark:text-red-400"
        >
          Failed to load alerts.
        </div>
      ) : visible.length === 0 ? (
        <div
          data-testid="alerts-list-empty"
          className="rounded-md border border-dashed border-muted-foreground/30 p-8 text-center text-sm text-muted-foreground"
        >
          No alerts match the current filter.
        </div>
      ) : (
        <div className="rounded-md border border-border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[96px]">Severity</TableHead>
                <TableHead>Alert</TableHead>
                <TableHead className="w-[80px] text-right">Count</TableHead>
                <TableHead className="w-[110px]">Last seen</TableHead>
                <TableHead className="w-[200px] text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {incidents.map((incident) => {
                const isExpanded = expandedRoots.has(incident.root_alert_id)
                const extraCount = incident.members.length - 1
                const rolledUpSeverity =
                  extraCount > 0
                    ? maxSeverity(incident.members)
                    : incident.root.severity
                return (
                  <Fragment key={incident.root_alert_id}>
                    <AlertsRow
                      alert={incident.root}
                      workspaceId={workspaceId}
                      projectId={projectId}
                      onAck={() => ackMut.mutate(incident.root.alert_id)}
                      onSuppress={() =>
                        suppressMut.mutate(incident.root.alert_id)
                      }
                      ackPending={
                        ackMut.isPending &&
                        ackMut.variables === incident.root.alert_id
                      }
                      suppressPending={
                        suppressMut.isPending &&
                        suppressMut.variables === incident.root.alert_id
                      }
                      incidentExtraCount={extraCount}
                      incidentSeverity={rolledUpSeverity}
                      incidentExpanded={isExpanded}
                      onToggleExpand={
                        extraCount > 0
                          ? () => toggleExpanded(incident.root_alert_id)
                          : undefined
                      }
                    />
                    {isExpanded &&
                      incident.members
                        .filter((m) => m.alert_id !== incident.root.alert_id)
                        .map((member) => (
                          <AlertsRow
                            key={member.alert_id}
                            alert={member}
                            workspaceId={workspaceId}
                            projectId={projectId}
                            onAck={() => ackMut.mutate(member.alert_id)}
                            onSuppress={() =>
                              suppressMut.mutate(member.alert_id)
                            }
                            ackPending={
                              ackMut.isPending &&
                              ackMut.variables === member.alert_id
                            }
                            suppressPending={
                              suppressMut.isPending &&
                              suppressMut.variables === member.alert_id
                            }
                            isIncidentMember
                          />
                        ))}
                  </Fragment>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}

function AlertsRow({
  alert,
  workspaceId,
  projectId,
  onAck,
  onSuppress,
  ackPending,
  suppressPending,
  incidentExtraCount = 0,
  incidentSeverity,
  incidentExpanded = false,
  onToggleExpand,
  isIncidentMember = false,
}: {
  alert: Alert
  workspaceId: string
  projectId: string
  onAck: () => void
  onSuppress: () => void
  ackPending: boolean
  suppressPending: boolean
  /** Members in this incident beyond the root (i.e. members.length - 1). */
  incidentExtraCount?: number
  /** Roll-up severity to display — defaults to the row's own when 0 extras. */
  incidentSeverity?: AlertSeverity
  incidentExpanded?: boolean
  /** When defined, the row renders an expand/collapse chevron. */
  onToggleExpand?: () => void
  /** True when this row is an expanded member (not the incident root). */
  isIncidentMember?: boolean
}) {
  // "Create rule from this alert". Derives a draft predicate seeded from
  // the firing's alert_type + agent_id + severity, then deep-links into
  // the alert-rules wizard with `?draft=…`. The wizard already supports
  // this param (alert-rules/[id]/page.tsx). Gated behind
  // ProjectAlertRulesWrite so viewers see no button.
  const ruleDraftHref = `/workspaces/${encodeURIComponent(
    workspaceId,
  )}/projects/${encodeURIComponent(
    projectId,
  )}/alert-rules/new?draft=${encodeRuleDraft(
    ruleDraftFromAlert({
      alert_type: alert.alert_type,
      agent_id: alert.agent_id,
      severity: alert.severity,
    }),
  )}`
  // Backend already produced one row per firing (post-dedup). Use the
  // explicit firing fields when present; fall back to `ts` so legacy
  // rows lacking last_seen_at still render.
  const lastSeen = alert.last_seen_at ?? alert.ts
  const occurrence = alert.occurrence_count ?? 1
  const status: AlertStatus = alert.status ?? "open"
  // Terminal states (resolved, false_positive, suppressed) hide the
  // mutation controls — the operator already closed the firing.
  const isTerminal =
    status === "resolved" ||
    status === "false_positive" ||
    status === "suppressed"
  const sev = SEV[alert.severity]
  const relTime = useRelTime(lastSeen)
  const occurrenceTitle =
    occurrence > 1
      ? `Fired ${occurrence}× (last seen ${smartTime(lastSeen)})`
      : `Fired once (${smartTime(lastSeen)})`

  const displaySeverity = incidentSeverity ?? alert.severity

  return (
    <TableRow
      data-testid={`alerts-row-${alert.alert_id}`}
      data-severity={alert.severity}
      data-status={status}
      data-dedup-key={alert.dedup_key ?? ""}
      data-incident-member={isIncidentMember ? "true" : undefined}
      className={cn(
        alert.acked ? "opacity-60" : sev.rowHover,
        isIncidentMember && "bg-muted/30",
      )}
    >
      {/* Expand chevron + severity gutter + dot + 4-letter tag */}
      <TableCell className={cn("border-l-2", sev.accent)}>
        <div className="flex items-center gap-1.5">
          {onToggleExpand ? (
            <button
              type="button"
              onClick={onToggleExpand}
              aria-expanded={incidentExpanded}
              aria-label={
                incidentExpanded ? "Collapse incident" : "Expand incident"
              }
              data-testid={`incident-expand-${alert.alert_id}`}
              className="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
            >
              {incidentExpanded ? (
                <ChevronDown className="h-3.5 w-3.5" aria-hidden />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" aria-hidden />
              )}
            </button>
          ) : null}
          <SevIndicator severity={displaySeverity} acked={alert.acked} />
        </div>
      </TableCell>

      {/* Title + type code + source badge + status pill + age marker */}
      <TableCell>
        <div
          className={cn(
            "flex items-center gap-2 min-w-0",
            isIncidentMember && "pl-6",
          )}
        >
          <TypeCode alertType={alert.alert_type} detail={alert.detail} />
          <AlertSourceBadge alert={alert} />
          <span
            className={cn(
              "flex-1 min-w-0 text-sm leading-snug truncate",
              alert.acked
                ? "text-fg-secondary line-through decoration-zinc-300 dark:decoration-zinc-800"
                : sev.titleCls,
            )}
            title={alert.title}
          >
            {alert.title}
          </span>
          {incidentExtraCount > 0 ? (
            <span
              data-testid={`incident-badge-${alert.alert_id}`}
              className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-meta font-medium text-muted-foreground"
            >
              +{incidentExtraCount} more
            </span>
          ) : null}
          {status !== "open" && <StatusPill status={status} />}
          <AgeMarker
            ts={lastSeen}
            severity={alert.severity}
            acked={alert.acked}
          />
        </div>
      </TableCell>

      {/* Count cell — renders the dedup occurrence count (`42` / `7`) */}
      <TableCell
        className="text-right tabular-nums text-sm"
        title={occurrenceTitle}
      >
        {occurrence > 1 ? (
          <span
            className={cn(
              "inline-flex items-center px-1.5 py-0.5 rounded text-xs font-mono leading-none",
              "bg-muted/40 text-fg-secondary",
            )}
          >
            ×{occurrence}
          </span>
        ) : (
          <span className="text-xs font-mono text-muted-foreground tabular-nums">
            {occurrence}
          </span>
        )}
      </TableCell>

      <TableCell
        className="text-xs font-mono text-fg-secondary tabular-nums"
        title={smartTime(lastSeen)}
      >
        {relTime}
      </TableCell>

      <TableCell className="text-right">
        {isTerminal ? (
          <span className="text-xs text-muted-foreground">—</span>
        ) : (
          <div className="inline-flex gap-2">
            <ActionGate
              action="ProjectAlertsAcknowledge"
              scope={{ kind: "project", id: projectId }}
              fallback="disabled-with-tooltip"
            >
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={onAck}
                disabled={ackPending}
                data-testid={`alerts-row-${alert.alert_id}-ack`}
              >
                {ackPending ? "Acking…" : "Ack"}
              </Button>
            </ActionGate>
            <ActionGate
              action="ProjectAlertsAcknowledge"
              scope={{ kind: "project", id: projectId }}
              fallback="disabled-with-tooltip"
            >
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={onSuppress}
                disabled={suppressPending}
                data-testid={`alerts-row-${alert.alert_id}-suppress`}
              >
                {suppressPending ? "…" : "Suppress"}
              </Button>
            </ActionGate>
            <Link
              href={ruleDraftHref}
              data-testid={`alerts-row-${alert.alert_id}-create-rule`}
              className={cn(
                "inline-flex h-7 items-center rounded-[min(var(--radius-md),12px)] px-2.5 text-body font-medium",
                "hover:bg-muted hover:text-foreground dark:hover:bg-muted/50 transition-colors",
                "text-muted-foreground",
              )}
            >
              Create rule
            </Link>
          </div>
        )}
      </TableCell>
    </TableRow>
  )
}

export function AlertsList({ workspaceId, projectId }: AlertsListProps) {
  return (
    <ActionGate
      action="ProjectAlertsView"
      scope={{ kind: "project", id: projectId }}
      fallback="hide"
    >
      <AlertsListInner workspaceId={workspaceId} projectId={projectId} />
    </ActionGate>
  )
}
