"use client"

/**
 * Project alerts page (W3-T5).
 *
 * Composes the threat-monitor sections:
 *   AlertsHeader → AlertsToolbar (+ rule chip, dimension filter)
 *   → AlertCategories → GroupedAlerts → AlertsHeatmap → WebhookDlq
 *   + BulkActionBar and AlertDetailDrawer.
 *
 * The page owns URL-synced filter state, the alert queries, the derived
 * groups (so the keyboard handler and the list agree) and the bulk
 * lifecycle mutation.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { X } from "lucide-react"

import {
  AlertsToolbar,
  alertsWindow,
  isAlertsSeverityFilter,
  isAlertsSourceFilter,
  isAlertsWindow,
  type AlertsSeverityFilter,
  type AlertsSourceFilter,
  type AlertsWindow,
} from "@/components/alerts/alerts-toolbar"
import { AlertCategories } from "@/components/alerts/threat-monitor/alert-categories"
import { AlertDetailDrawer } from "@/components/alerts/threat-monitor/alert-detail-drawer"
import { AlertsHeader } from "@/components/alerts/threat-monitor/alerts-header"
import { AlertsHeatmap } from "@/components/alerts/threat-monitor/alerts-heatmap"
import { BulkActionBar } from "@/components/alerts/threat-monitor/bulk-action-bar"
import { GroupedAlerts } from "@/components/alerts/threat-monitor/grouped-alerts"
import {
  GROUP_PAGE_SIZE,
  buildGroups,
  eventsPerMinute,
  filterGroups,
  hourlyDelta,
  isAlertCategoryId,
  isGroupSort,
  medianTimeToResolve,
  severityLevel,
  sortGroups,
  type AlertCategoryId,
  type AlertsDataState,
  type GroupSort,
} from "@/components/alerts/threat-monitor/model"
import { WebhookDlq } from "@/components/alerts/threat-monitor/webhook-dlq"
import {
  AuditDimensionFilter,
  buildChipPredicate,
  type Chip as DimensionChip,
} from "@/components/audit/dimension-filter"
import { AddonOffBanner } from "@/components/addon-off-banner"
import { ErrorState } from "@/components/error-state"
import { Button } from "@/components/ui/button"
import { useProjectContext } from "@/contexts/project-context"
import { useAlertsStream } from "@/hooks/use-alerts-stream"
import { useAuditSavedViews } from "@/hooks/use-audit-saved-views"
import { useSchemaDimensions } from "@/hooks/use-schema-dimensions"
import { api } from "@/lib/api"
import { normalizeSeverity } from "@/lib/status"
import type { Alert, AlertStatus } from "@/lib/types"

/**
 * How long the live stream may stay down before the page stops retrying
 * and shows "Paused — refresh to update". The SSE hook retries every 4s,
 * so this is ~15 failed attempts; a manual refresh re-arms the stream.
 */
const STREAM_GIVE_UP_MS = 60_000

// URL-state hook — filter state that survives a refresh and is shareable.
function useUrlState<T>(
  key: string,
  defaultValue: T,
  parse: (s: string) => T | null,
  stringify: (v: T) => string | null,
): [T, (v: T) => void] {
  const [value, setValue] = useState<T>(() => {
    if (typeof window === "undefined") return defaultValue
    const raw = new URLSearchParams(window.location.search).get(key)
    if (raw === null) return defaultValue
    const parsed = parse(raw)
    return parsed === null ? defaultValue : parsed
  })
  const set = useCallback(
    (next: T) => {
      setValue(next)
      if (typeof window === "undefined") return
      const url = new URL(window.location.href)
      const s = stringify(next)
      if (s === null) url.searchParams.delete(key)
      else url.searchParams.set(key, s)
      window.history.replaceState({}, "", url.toString())
    },
    [key, stringify],
  )
  return [value, set]
}

function AlertsPageInner() {
  const { project, effectiveAddons } = useProjectContext()

  // ── Filter state (URL-synced) ──────────────────────────────────────
  const [windowKey, setWindowKey] = useUrlState<AlertsWindow>(
    "scope",
    "24h",
    (s) => (isAlertsWindow(s) ? s : null),
    (v) => (v === "24h" ? null : v),
  )
  const [categoryFilter, setCategoryFilter] = useUrlState<AlertCategoryId | null>(
    "vector",
    null,
    (s) => (isAlertCategoryId(s) ? s : null),
    (v) => v,
  )
  // Legacy links used the backend vocabulary (?sev=warning); fold it onto
  // the one scale so old bookmarks still work.
  const [severityFilter, setSeverityFilter] = useUrlState<AlertsSeverityFilter>(
    "sev",
    "all",
    (s) => (isAlertsSeverityFilter(s) ? s : normalizeSeverity(s)),
    (v) => (v === "all" ? null : v),
  )
  const [search, setSearch] = useUrlState<string>("q", "", (s) => s, (v) => (v.trim() === "" ? null : v))
  const [sort, setSort] = useUrlState<GroupSort>(
    "sort",
    "velocity",
    (s) => (isGroupSort(s) ? s : null),
    (v) => (v === "velocity" ? null : v),
  )
  const [showResolved, setShowResolved] = useUrlState<boolean>("resolved", false, (s) => s === "1", (v) => (v ? "1" : null))
  const [sourceFilter, setSourceFilter] = useUrlState<AlertsSourceFilter>(
    "source",
    "all",
    (s) => (isAlertsSourceFilter(s) ? s : null),
    (v) => (v === "all" ? null : v),
  )
  // Scope the page to one custom alert rule (?rule=<rule_id>).
  const [ruleFilter, setRuleFilter] = useUrlState<string | null>("rule", null, (s) => (s.trim() === "" ? null : s), (v) => v)
  const windowSpec = useMemo(() => alertsWindow(windowKey), [windowKey])

  // ── Transient state ────────────────────────────────────────────────
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null)
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set())
  const [focusedKey, setFocusedKey] = useState<string | null>(null)
  const [groupPage, setGroupPage] = useState(0)
  // Dimension chips narrow client-side (the alerts API has no `dimensions`
  // param yet), same pattern as the tenant audit page.
  const [dimensionChips, setDimensionChips] = useState<DimensionChip[]>([])
  // Endpoint projects carry a synthetic device agent with no identity
  // schema, so the per-agent `/schema?live=true` call would only ever 404.
  // Fall back to the tenant-wide dimension vocabulary for them.
  const { dimensions: schemaDimensions } = useSchemaDimensions(
    project.kind === "endpoint" ? undefined : (project.agent_id ?? undefined),
  )
  const { savedViews, saveView, deleteView, storageTooltip } = useAuditSavedViews()
  const searchRef = useRef<HTMLInputElement>(null)
  const qc = useQueryClient()

  // SSE — `useAlertsStream` reconnects on error and invalidates the alerts
  // query; the header's LiveStatus reads its `connected` flag. After
  // STREAM_GIVE_UP_MS without a connection the page stops retrying (the
  // hook has backoff but no attempt cap) and shows "Paused"; the minute
  // poll keeps the data fresh and a manual refresh re-arms the stream.
  const [streamPaused, setStreamPaused] = useState(false)
  const { connected: streamConnected } = useAlertsStream({
    workspaceId: project.workspace_id,
    projectId: project.project_id,
    enabled: !streamPaused,
  })
  useEffect(() => {
    if (streamConnected || streamPaused) return
    const id = setTimeout(() => setStreamPaused(true), STREAM_GIVE_UP_MS)
    return () => clearTimeout(id)
  }, [streamConnected, streamPaused])

  // `source` / `rule_id` are server-side filters, folded into the query key.
  const listParams = useMemo(
    () => ({
      ...(sourceFilter !== "all" ? { source: sourceFilter } : {}),
      ...(ruleFilter ? { rule_id: ruleFilter } : {}),
    }),
    [sourceFilter, ruleFilter],
  )

  const { data, isError, error, refetch, isFetching, dataUpdatedAt } = useQuery({
    queryKey: ["project", project.project_id, "alerts", "unacked", listParams],
    queryFn: () => api.alerts.list(project.workspace_id, project.project_id, { limit: 200, acked: false, ...listParams }),
    refetchInterval: 60_000,
  })

  const { data: ackedData } = useQuery({
    queryKey: ["project", project.project_id, "alerts", "acked", listParams],
    queryFn: () => api.alerts.list(project.workspace_id, project.project_id, { limit: 50, acked: true, ...listParams }),
    enabled: showResolved,
    refetchInterval: 120_000,
  })

  const lastFetched = useMemo(() => (dataUpdatedAt ? new Date(dataUpdatedAt) : null), [dataUpdatedAt])

  const refresh = useCallback(() => {
    setStreamPaused(false)
    void refetch()
  }, [refetch])

  // Every section reads this so none of them shows an earned-looking
  // "all clear" while `allAlerts` is merely empty because the query has
  // not answered (or failed). Error wins over stale data: a failed refetch
  // means the page can no longer vouch for what it shows.
  const dataState: AlertsDataState = isError ? "error" : data === undefined ? "loading" : "ready"

  const chipPredicate = useMemo(() => buildChipPredicate(dimensionChips), [dimensionChips])
  const allAlerts = useMemo(() => {
    const unackedRows = data?.alerts ?? []
    const acked = ackedData?.alerts ?? []
    let merged: Alert[]
    if (!showResolved || !acked.length) {
      merged = unackedRows
    } else {
      const seen = new Set(unackedRows.map((a) => a.alert_id))
      merged = [...unackedRows, ...acked.filter((a) => !seen.has(a.alert_id))]
    }
    // `Alert` is structurally compatible with the audit-like shape the
    // predicate reads (`agent_id` + `detail`).
    return merged.filter((a) => chipPredicate(a as unknown as Parameters<typeof chipPredicate>[0]))
  }, [data, ackedData, showResolved, chipPredicate])

  // 60s "now" tick so rolling-window metrics take `now` as a memo input.
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(id)
  }, [])

  const counts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, info: 0 }
    for (const a of allAlerts) {
      if (a.acked) continue
      const level = severityLevel(a.severity)
      if (level === "critical") c.critical += 1
      else if (level === "high") c.high += 1
      else if (level === "medium") c.medium += 1
      else c.info += 1
    }
    return c
  }, [allAlerts])
  const mttr = useMemo(() => medianTimeToResolve(allAlerts, now), [allAlerts, now])
  const perMin = useMemo(() => eventsPerMinute(allAlerts, now), [allAlerts, now])
  const delta = useMemo(() => hourlyDelta(allAlerts, now), [allAlerts, now])

  const onSelectAlert = useCallback((a: Alert) => {
    setSelectedAlert((prev) => (prev?.alert_id === a.alert_id ? null : a))
  }, [])

  // One workspace-scoped round-trip to bulk-transition; the backend
  // reports `updated < requested` when a row was skipped.
  const bulkTransitionMut = useMutation({
    mutationFn: ({ ids, status }: { ids: string[]; status: AlertStatus }) =>
      api.alerts.bulkTransition(project.workspace_id, { alert_ids: ids, status }),
    onSuccess: ({ updated, requested }, { status }) => {
      const verb = status === "suppressed" ? "Suppressed" : "Resolved"
      const failed = requested - updated
      const noun = (n: number) => (n === 1 ? "alert" : "alerts")
      if (failed === 0) toast.success(`${verb} ${updated} ${noun(updated)}`)
      else if (updated === 0) toast.error(`Could not ${verb.toLowerCase()} ${requested} ${noun(requested)}`)
      else toast.warning(`${verb} ${updated} · ${failed} skipped`)
      setSelectedKeys(new Set())
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "alerts"] })
    },
    onError: () => toast.error("Bulk action failed"),
  })

  // ── Groups (filtered + sorted once, shared by the list and the keys) ─
  const allGroups = useMemo(() => buildGroups(allAlerts, now), [allAlerts, now])
  const groups = useMemo(
    () =>
      sortGroups(
        filterGroups(allGroups, { showResolved, category: categoryFilter, severity: severityFilter, search }),
        sort,
      ),
    [allGroups, showResolved, categoryFilter, severityFilter, search, sort],
  )
  const hasGroupFilter = severityFilter !== "all" || !!search.trim() || showResolved || categoryFilter !== null
  const clearGroupFilters = useCallback(() => {
    setSeverityFilter("all")
    setSearch("")
    setShowResolved(false)
    setCategoryFilter(null)
  }, [setSeverityFilter, setSearch, setShowResolved, setCategoryFilter])
  const groupPageCount = Math.max(1, Math.ceil(groups.length / GROUP_PAGE_SIZE))
  const safeGroupPage = Math.min(groupPage, groupPageCount - 1)

  // Keyboard triage — see KeyboardHelp for the list. Skipped while typing.
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return
      const target = e.target as HTMLElement
      const tag = target?.tagName
      if (tag === "INPUT" || tag === "TEXTAREA" || target?.isContentEditable) return

      if (e.key === "/") {
        e.preventDefault()
        searchRef.current?.focus()
        return
      }
      if (e.key === "r") {
        refresh()
        return
      }
      if (e.key === "Escape") {
        if (selectedAlert) {
          setSelectedAlert(null)
          return
        }
        if (selectedKeys.size > 0) {
          setSelectedKeys(new Set())
          return
        }
        setFocusedKey(null)
        setSearch("")
        return
      }
      if (!groups.length) return
      const idx = groups.findIndex((g) => g.key === focusedKey)
      const focused = idx >= 0 ? groups[idx] : null

      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault()
        const nextIdx = Math.min(idx + 1, groups.length - 1)
        setFocusedKey((groups[nextIdx] ?? groups[0]).key)
        setGroupPage(Math.floor(nextIdx / GROUP_PAGE_SIZE))
        return
      }
      if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault()
        const prevIdx = Math.max(idx - 1, 0)
        setFocusedKey((groups[prevIdx] ?? groups[0]).key)
        setGroupPage(Math.floor(prevIdx / GROUP_PAGE_SIZE))
        return
      }
      if (e.key === "Enter" && focused) {
        // Enter on a focused link or button inside the page (e.g. the
        // group row's agent link) keeps its own default; only a bare Enter
        // opens the focused group.
        if (tag === "A" || tag === "BUTTON" || target?.closest?.("a, button")) return
        e.preventDefault()
        onSelectAlert(focused.representative)
        return
      }
      if (e.key === " " && focused) {
        e.preventDefault()
        const next = new Set(selectedKeys)
        if (next.has(focused.key)) next.delete(focused.key)
        else next.add(focused.key)
        setSelectedKeys(next)
        return
      }
      if (e.key === "x" && focused && !focused.acked) {
        e.preventDefault()
        const ids = focused.alerts.filter((a) => !a.acked).map((a) => a.alert_id)
        if (ids.length) bulkTransitionMut.mutate({ ids, status: "resolved" })
        return
      }
      if (e.key === "a") {
        e.preventDefault()
        setSelectedKeys(new Set(groups.map((g) => g.key)))
        return
      }
      if (e.key === "A") {
        e.preventDefault()
        setSelectedKeys(new Set())
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [groups, refresh, focusedKey, selectedAlert, selectedKeys, onSelectAlert, bulkTransitionMut, setSearch])

  const onBulkTransition = useCallback(
    (status: AlertStatus) => {
      const ids: string[] = []
      for (const g of allGroups) {
        if (!selectedKeys.has(g.key)) continue
        for (const a of g.alerts) if (!a.acked) ids.push(a.alert_id)
      }
      if (ids.length === 0) {
        toast.info("Nothing to do — the selected groups are already resolved")
        return
      }
      bulkTransitionMut.mutate({ ids, status })
    },
    [allGroups, selectedKeys, bulkTransitionMut],
  )

  return (
    <div className="flex flex-col gap-6" data-testid="project-alerts-page">
      {/* W6-T9 — the sidebar locks Alerts while its add-on is off; a direct
          visit keeps the page but says so up front, with the way to turn it on. */}
      <AddonOffBanner
        addon="addon.detection.alerts"
        label="Alerts"
        effectiveAddons={effectiveAddons}
        enableHref={`/workspaces/${project.workspace_id}/projects/${project.project_id}/integrations`}
        testId="alerts-addon-off-banner"
      />
      <AlertsHeader
        critical={counts.critical}
        high={counts.high}
        medium={counts.medium}
        info={counts.info}
        mttrMs={mttr}
        eventsPerMin={perMin}
        hourlyDelta={delta}
        dataState={dataState}
        streamConnected={streamConnected}
        streamPaused={streamPaused}
        isFetching={isFetching}
        lastFetched={lastFetched}
        onRefresh={refresh}
      />

      <AlertsToolbar
        scope="project"
        window={windowKey}
        onWindowChange={setWindowKey}
        severity={severityFilter}
        onSeverityChange={(v) => {
          setSeverityFilter(v)
          setGroupPage(0)
        }}
        source={{ value: sourceFilter, onChange: setSourceFilter }}
      >
        {ruleFilter && (
          <span
            data-testid="alert-rule-chip"
            className="inline-flex h-6 items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 pl-2.5 pr-1 font-sans text-meta font-medium text-primary"
          >
            <span className="text-fg-secondary">Rule</span>
            <span className="max-w-[16rem] truncate font-mono normal-case" title={ruleFilter}>
              {ruleFilter}
            </span>
            <Button
              variant="ghost"
              size="icon-xs"
              className="size-5"
              data-testid="alert-rule-chip-clear"
              aria-label="Clear rule filter"
              onClick={() => setRuleFilter(null)}
            >
              <X aria-hidden />
            </Button>
          </span>
        )}
      </AlertsToolbar>

      {/* Dimension chips AND with the toolbar, category and search filters. */}
      <AuditDimensionFilter
        dimensions={schemaDimensions}
        chips={dimensionChips}
        onChipsChange={(next) => {
          setDimensionChips(next)
          setGroupPage(0)
        }}
        title="Filter by dimension"
        savedViews={savedViews}
        onSaveView={(name) => saveView(name, dimensionChips)}
        onApplyView={(view) => {
          setDimensionChips(view.chips)
          setGroupPage(0)
        }}
        onDeleteView={deleteView}
        saveViewTooltip={storageTooltip}
      />

      {isError && (
        <ErrorState
          title="Couldn't load alerts"
          description="The alerts service didn't respond. Try again in a moment."
          details={error instanceof Error ? error : undefined}
          onRetry={() => void refetch()}
          testId="alerts-error"
        />
      )}

      <AlertCategories
        alerts={allAlerts}
        window={windowSpec}
        selected={categoryFilter}
        onSelect={setCategoryFilter}
        dataState={dataState}
      />

      <GroupedAlerts
        groups={groups}
        dataState={dataState}
        totalGroups={allGroups.length}
        hasFilter={hasGroupFilter}
        onClearFilters={clearGroupFilters}
        selectedKeys={selectedKeys}
        setSelectedKeys={setSelectedKeys}
        focusedKey={focusedKey}
        setFocusedKey={setFocusedKey}
        onSelect={onSelectAlert}
        openAlertId={selectedAlert?.alert_id ?? null}
        search={search}
        setSearch={setSearch}
        sort={sort}
        setSort={setSort}
        showResolved={showResolved}
        setShowResolved={setShowResolved}
        searchRef={searchRef}
        page={safeGroupPage}
        onPageChange={setGroupPage}
        now={now}
      />

      <AlertsHeatmap alerts={allAlerts} dataState={dataState} />

      <WebhookDlq />

      {selectedKeys.size > 0 && (
        <BulkActionBar
          count={selectedKeys.size}
          isPending={bulkTransitionMut.isPending}
          onResolve={() => onBulkTransition("resolved")}
          onSuppress={() => onBulkTransition("suppressed")}
          onClear={() => setSelectedKeys(new Set())}
        />
      )}

      {selectedAlert && (
        <AlertDetailDrawer
          alert={selectedAlert}
          allAlerts={allAlerts}
          onClose={() => setSelectedAlert(null)}
          onOpenAlert={setSelectedAlert}
        />
      )}
    </div>
  )
}

export default function AlertsPage() {
  return <AlertsPageInner />
}
