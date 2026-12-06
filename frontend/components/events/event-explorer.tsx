"use client"

/**
 * R12c (issue #4) — ONE event explorer for every onboarded agent's activity
 * across all planes (SDK, LLM proxy, endpoint), used on the project,
 * workspace, tenant, agent, device, alert and endpoint-activity pages.
 *
 * Everything the old views did in the browser happens on the server
 * (`GET …/events`, `lib/events.ts`): filters (several values each), facet
 * counts over the whole result set, an exact total, keyset paging ("Load
 * older"), and live updates by polling `after=<head>` — which reads
 * ClickHouse, so it works across API replicas and appends new rows instead
 * of refetching the page.
 *
 * UX overhaul W3-T4 (UX-37/12/13/08): readable rows (aligned grid, sticky
 * column header, a left rule by outcome, a category icon, summary first and
 * the humanised type second, names via EntityLink, StatusBadge outcome, a
 * severity dot, a fading ring on new live rows), bursts of identical rows
 * collapsed into one expandable row, an outcome SegmentedBar plus an
 * EventVolumeBar histogram over the loaded window (brushing sets the
 * window), facets with proportional bars / coloured dots / human labels /
 * a hover "Only" action / an Attention group, and a toolbar that keeps the
 * view controls apart from the export and scope tools. `asPageHeader`
 * renders the title through PageHeader as the page h1.
 */

import { useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react"
import Link from "next/link"
import { useInfiniteQuery, useQuery } from "@tanstack/react-query"
import { ChevronDown, ChevronRight, Download, Loader2, Pause, Play, RefreshCw, Search, X } from "lucide-react"
import { toast } from "sonner"

import { bucketEvents, EventVolumeBar, normalizeVolumeOutcome, VOLUME_OUTCOME_LABELS, VOLUME_OUTCOMES, type VolumeOutcome } from "@/components/charts/event-volume-bar"
import { SegmentedBar, type Segment } from "@/components/charts/segmented-bar"
import { EntityIcon, EntityLink } from "@/components/entity-link"
import { PageHeader } from "@/components/page-header"
import { Separator } from "@/components/ui/separator"
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { StatusBadge } from "@/components/ui/status-badge"
import { useTz } from "@/hooks/use-tz"
import { api } from "@/lib/api"
import { iconFor } from "@/lib/entity-icons"
import {
  EMPTY_FILTERS,
  PLANE_LABEL,
  RANGES,
  buildEventsQuery,
  collapseBursts,
  collectForExport,
  eventIconKind,
  eventsToCsv,
  hasActiveFilters,
  mergeLive,
  outcomeIntent,
  type EventBurst,
  type EventFilters,
  type EventsScope,
  type FacetBucket,
  type Facets,
  type Plane,
  type UnifiedEvent,
} from "@/lib/events"
import { humanizeEventType, humanizeIdentifier } from "@/lib/humanize"
import { severityRank, statusFor, type Intent } from "@/lib/status"
import { formatTimeWithTz, formatWithTz, tzLabel } from "@/lib/time"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 50
const LIVE_INTERVAL_MS = 5_000
/** How long a freshly arrived live row keeps its ring. */
const NEW_ROW_RING_MS = 2_000
const VOLUME_BUCKETS = 48

type ListKey = "planes" | "eventTypes" | "outcomes" | "agents" | "devices" | "fleets" | "severities" | "eventIds"

export interface EventExplorerProps {
  scope: EventsScope
  /** Starting filters the operator may change (e.g. an alert's window). */
  initialFilters?: Partial<EventFilters>
  /** Filters the operator cannot remove (e.g. this device / this customer). */
  forcedFilters?: Partial<Pick<EventFilters, ListKey | "dims" | "sessionId">>
  title?: string
  /** One-line context under the title (page-header mode only). */
  description?: string
  /**
   * Render the title through `PageHeader` as the page's h1 (the audit
   * pages). Off by default: embedded explorers keep an h2.
   */
  asPageHeader?: boolean
  /** Start with live updates on (default true). */
  liveDefault?: boolean
  /** Scope-specific actions rendered in the toolbar (e.g. integrity verify). */
  tools?: ReactNode
  /** Reports the exact match count (e.g. for a tab badge). */
  onTotal?: (total: number) => void
  testId?: string
}

function withForced(f: EventFilters, forced: EventExplorerProps["forcedFilters"]): EventFilters {
  if (!forced) return f
  const out: EventFilters = { ...f, dims: { ...f.dims, ...(forced.dims ?? {}) } }
  for (const k of ["planes", "eventTypes", "outcomes", "agents", "devices", "fleets", "severities", "eventIds"] as ListKey[]) {
    const v = forced[k]
    if (v && v.length) (out[k] as string[]) = Array.from(new Set([...(v as string[])]))
  }
  if (forced.sessionId) out.sessionId = forced.sessionId
  return out
}

function scopeKey(scope: EventsScope): string {
  return scope.kind === "project"
    ? `p:${scope.workspaceId}:${scope.projectId}`
    : scope.kind === "workspace"
      ? `w:${scope.workspaceId}`
      : "t"
}

const TOOLBAR_CONTROL =
  "inline-flex h-8 items-center gap-1 rounded-md border border-border bg-background px-2 text-meta text-foreground disabled:opacity-50"

export function EventExplorer({
  scope,
  initialFilters,
  forcedFilters,
  title = "Activity",
  description,
  asPageHeader = false,
  liveDefault = true,
  tools,
  onTotal,
  testId = "event-explorer",
}: EventExplorerProps) {
  const { mode: tz, toggle: toggleTz } = useTz()
  const [filters, setFilters] = useState<EventFilters>({ ...EMPTY_FILTERS, ...initialFilters })
  const [qDraft, setQDraft] = useState(filters.q)
  const [live, setLive] = useState(liveDefault)
  const [selected, setSelected] = useState<UnifiedEvent | null>(null)
  // Below `md` the facet rail collapses behind a toggle so the events stay
  // above the fold; from `md` up it is a fixed left column.
  const [facetsOpen, setFacetsOpen] = useState(false)

  // Debounce free text.
  useEffect(() => {
    const t = setTimeout(() => setFilters((f) => (f.q === qDraft ? f : { ...f, q: qDraft })), 350)
    return () => clearTimeout(t)
  }, [qDraft])

  const effective = useMemo(() => withForced(filters, forcedFilters), [filters, forcedFilters])
  const queryKey = ["events", scopeKey(scope), effective] as const

  const pages = useInfiniteQuery({
    queryKey,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) =>
      api.events.list(
        scope,
        buildEventsQuery(effective, { before: pageParam, limit: PAGE_SIZE, facets: pageParam === null }),
      ),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    staleTime: 15_000,
    // Nothing loaded yet → no head cursor to poll `after=`; re-poll the
    // (single, empty) first page instead so the first events still arrive.
    // Once it has a head, the `after=` poll below takes over.
    refetchInterval: (q) => (live && !q.state.data?.pages[0]?.head_cursor ? LIVE_INTERVAL_MS : false),
  })

  // Live: poll for rows newer than the newest one we hold; append, never refetch.
  const firstHead = pages.data?.pages[0]?.head_cursor ?? null
  const [liveRows, setLiveRows] = useState<UnifiedEvent[]>([])
  const [liveHead, setLiveHead] = useState<string | null>(null)
  const [liveKey, setLiveKey] = useState("")
  const keyStr = JSON.stringify(queryKey)
  if (keyStr !== liveKey) {
    // Filters / scope changed: drop live rows (render-time reset, no effect).
    setLiveKey(keyStr)
    setLiveRows([])
    setLiveHead(null)
  }
  const head = liveHead ?? firstHead
  const liveQ = useQuery({
    queryKey: ["events-live", keyStr, head],
    enabled: live && !!head && pages.isSuccess,
    refetchInterval: LIVE_INTERVAL_MS,
    queryFn: () =>
      api.events.list(scope, buildEventsQuery(effective, { after: head, limit: 200 })),
  })
  const liveData = liveQ.data
  const [seenLive, setSeenLive] = useState<typeof liveData>(undefined)
  if (liveData && liveData !== seenLive) {
    setSeenLive(liveData)
    if (liveData.events.length) {
      setLiveRows((prev) => mergeLive(prev, liveData.events))
      if (liveData.head_cursor) setLiveHead(liveData.head_cursor)
    }
  }

  const rows = useMemo(() => {
    const paged = pages.data?.pages.flatMap((p) => p.events) ?? []
    return mergeLive(paged, liveRows)
  }, [pages.data, liveRows])
  const bursts = useMemo(() => collapseBursts(rows), [rows])
  const volume = useMemo(() => bucketEvents(rows, VOLUME_BUCKETS), [rows])
  // A deep link to one event opens it once it has loaded.
  const deepLinkId = initialFilters?.eventIds?.length === 1 ? initialFilters.eventIds[0] : null
  const [openedDeepLink, setOpenedDeepLink] = useState(false)
  if (deepLinkId && !openedDeepLink) {
    const hit = rows.find((r) => r.id === deepLinkId)
    if (hit) {
      setOpenedDeepLink(true)
      setSelected(hit)
    }
  }
  const facets: Facets | null | undefined = pages.data?.pages[0]?.facets
  const total = (pages.data?.pages[0]?.total ?? 0) + liveRows.length
  useEffect(() => {
    if (pages.isSuccess) onTotal?.(total)
  }, [onTotal, pages.isSuccess, total])

  const toggle = (key: ListKey, value: string) =>
    setFilters((f) => {
      const cur = f[key] as string[]
      return { ...f, [key]: cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value] }
    })
  /** Replace a list filter wholesale (facet "Only", attention and outcome-bar clicks). */
  const setList = (key: ListKey, values: string[]) => setFilters((f) => ({ ...f, [key]: values }))
  const forcedHas = (key: ListKey, value: string) =>
    ((forcedFilters?.[key] as string[] | undefined) ?? []).includes(value)
  const [exporting, setExporting] = useState(false)
  const exportCsv = async () => {
    setExporting(true)
    try {
      const { events, truncated } = await collectForExport((p) => api.events.list(scope, p), effective)
      const blob = new Blob([eventsToCsv(events)], { type: "text/csv;charset=utf-8" })
      const url = URL.createObjectURL(blob)
      const a = document.createElement("a")
      a.href = url
      a.download = `events-${new Date().toISOString().replace(/[:.]/g, "-")}.csv`
      a.click()
      URL.revokeObjectURL(url)
      if (truncated) toast.warning(`Exported the newest ${events.length.toLocaleString()} events — narrow the filters for the rest.`)
      else toast.success(`Exported ${events.length.toLocaleString()} events`)
    } catch (e) {
      toast.error(`Export failed: ${(e as Error).message}`)
    } finally {
      setExporting(false)
    }
  }
  const clearAll = () => {
    setFilters({ ...EMPTY_FILTERS, range: filters.range, from: undefined, to: undefined })
    setQDraft("")
  }
  const brush = (fromIso: string, toIso: string) => setFilters((f) => ({ ...f, from: fromIso, to: toIso }))

  const totalLabel = pages.isSuccess ? `${total.toLocaleString()} event${total === 1 ? "" : "s"}` : ""

  const toolbar = (
    <div data-testid="events-toolbar" className="flex flex-wrap items-center gap-2">
      <div className="relative">
        <Search className="pointer-events-none absolute left-2 top-2 size-3.5 text-fg-tertiary" aria-hidden />
        <input
          data-testid="events-search"
          value={qDraft}
          onChange={(e) => setQDraft(e.target.value)}
          placeholder="Search events"
          aria-label="Search events"
          className="h-8 w-56 rounded-md border border-border bg-background pl-7 pr-2 text-meta"
        />
      </div>
      <div role="group" aria-label="View" className="flex flex-wrap items-center gap-1.5">
        <select
          data-testid="events-range"
          aria-label="Time range"
          value={filters.from ? "custom" : filters.range}
          onChange={(e) =>
            setFilters((f) => ({ ...f, range: e.target.value as EventFilters["range"], from: undefined, to: undefined }))
          }
          className={TOOLBAR_CONTROL}
        >
          {filters.from && <option value="custom">Custom window</option>}
          {RANGES.map((r) => (
            <option key={r} value={r}>
              {r === "all" ? "All time" : `Last ${r}`}
            </option>
          ))}
        </select>
        <button type="button" data-testid="events-tz-toggle" onClick={toggleTz} className={TOOLBAR_CONTROL}>
          {tzLabel(tz)}
        </button>
        <label className={cn(TOOLBAR_CONTROL, "cursor-pointer gap-1.5 text-fg-secondary")}>
          <input
            type="checkbox"
            data-testid="events-include-simulated"
            checked={filters.includeSimulated}
            onChange={(e) => setFilters((f) => ({ ...f, includeSimulated: e.target.checked }))}
          />
          Simulations
        </label>
        <button
          type="button"
          data-testid="events-live-toggle"
          onClick={() => setLive((v) => !v)}
          className={TOOLBAR_CONTROL}
          aria-pressed={live}
        >
          {live ? <Pause className="size-3.5" aria-hidden /> : <Play className="size-3.5" aria-hidden />}
          {live ? "Live" : "Paused"}
        </button>
      </div>
      <Separator orientation="vertical" className="hidden h-6 sm:block" />
      <button
        type="button"
        data-testid="events-export-csv"
        onClick={exportCsv}
        disabled={exporting || !pages.isSuccess || total === 0}
        className={TOOLBAR_CONTROL}
      >
        {exporting ? <Loader2 className="size-3.5 animate-spin" aria-hidden /> : <Download className="size-3.5" aria-hidden />}
        Export CSV
      </button>
      {tools}
      <span data-testid="events-total" className="ml-auto text-meta text-fg-secondary tabular-nums">
        {totalLabel}
      </span>
    </div>
  )

  return (
    <section data-testid={testId} className="flex flex-col gap-3">
      {asPageHeader ? (
        <>
          <PageHeader
            as="h1"
            icon={iconFor("event")}
            title={title}
            description={description ?? "Every event from the SDK, the LLM proxy and endpoints in this scope, newest first."}
            testId={`${testId}-header`}
          />
          {toolbar}
        </>
      ) : (
        <header className="flex flex-wrap items-center gap-2">
          <h2 className="mr-2 text-body font-semibold text-foreground">{title}</h2>
          <div className="min-w-0 flex-1">{toolbar}</div>
        </header>
      )}

      <ActiveChips filters={effective} forced={forcedFilters} facets={facets} onToggle={toggle} onClear={clearAll} />

      <button
        type="button"
        data-testid="events-facets-toggle"
        onClick={() => setFacetsOpen((v) => !v)}
        aria-expanded={facetsOpen}
        className={cn(TOOLBAR_CONTROL, "w-fit md:hidden")}
      >
        {facetsOpen ? "Hide filters" : "Filters"}
      </button>
      <div className="grid gap-3 md:grid-cols-[14rem_minmax(0,1fr)]">
        <FacetRailScroller className={facetsOpen ? "" : "hidden md:block"}>
          <FacetRail facets={facets} filters={effective} onToggle={toggle} onSet={setList} forcedHas={forcedHas} />
        </FacetRailScroller>
        <div className={cn("min-w-0", EVENTS_CONTAINER)}>
          {pages.isSuccess && rows.length > 0 && (
            <VolumeSummary
              facets={facets}
              filters={effective}
              volume={volume}
              loaded={rows.length}
              onOutcome={(values) => setList("outcomes", values)}
              onBrush={brush}
            />
          )}
          {pages.isLoading ? (
            <div data-testid="events-loading" className="flex items-center gap-2 p-6 text-meta text-fg-secondary">
              <Loader2 className="size-4 animate-spin" aria-hidden /> Loading events…
            </div>
          ) : pages.isError ? (
            <div data-testid="events-error" className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-meta">
              <p className="font-medium text-status-danger-fg">Couldn&apos;t load events</p>
              <p className="mt-1 text-fg-secondary">{(pages.error as Error).message}</p>
              <button
                type="button"
                onClick={() => pages.refetch()}
                className="mt-2 inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-1"
              >
                <RefreshCw className="size-3.5" aria-hidden /> Retry
              </button>
            </div>
          ) : rows.length === 0 ? (
            <div data-testid="events-empty" className="rounded-lg border border-dashed border-border p-6 text-center text-meta text-fg-secondary">
              {hasActiveFilters(effective) || filters.range !== "all" ? (
                <>
                  No events match these filters
                  {filters.range !== "all" ? ` in the selected window` : ""}.{" "}
                  <button type="button" className="underline" onClick={clearAll}>
                    Clear filters
                  </button>
                </>
              ) : (
                "No events yet — activity appears here as soon as an onboarded agent or device acts."
              )}
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-card">
              <div
                data-testid="events-list-header"
                aria-hidden
                className={cn(
                  "sticky top-0 z-10 hidden h-9 items-center gap-x-3 border-b border-border bg-surface-2 pl-[calc(0.75rem+3px)] pr-3 text-meta font-medium text-fg-secondary @3xl/events:grid",
                  ROW_GRID,
                )}
              >
                <span>Time</span>
                <span>Event</span>
                <span>Agent / Device</span>
                <span>Outcome</span>
                <span>Severity</span>
              </div>
              <ol data-testid="events-list" className="divide-y divide-border">
                {bursts.map((b) =>
                  b.events.length === 1 ? (
                    <EventRow
                      key={b.head.id}
                      ev={b.head}
                      tz={tz}
                      showProject={scope.kind !== "project"}
                      onOpen={() => setSelected(b.head)}
                      isNew={liveRows.includes(b.head)}
                    />
                  ) : (
                    <BurstRow
                      key={b.head.id}
                      burst={b}
                      tz={tz}
                      showProject={scope.kind !== "project"}
                      onOpen={setSelected}
                      isNew={liveRows.includes(b.head)}
                      liveRows={liveRows}
                    />
                  ),
                )}
              </ol>
            </div>
          )}
          {pages.hasNextPage && (
            <button
              type="button"
              data-testid="events-load-older"
              onClick={() => pages.fetchNextPage()}
              disabled={pages.isFetchingNextPage}
              className="mt-2 w-full rounded-md border border-border py-2 text-meta hover:bg-muted disabled:opacity-50"
            >
              {pages.isFetchingNextPage ? "Loading…" : "Load older events"}
            </button>
          )}
          {liveQ.isError && (
            <p data-testid="events-live-error" className="mt-2 text-meta text-status-warn-fg">
              Live updates paused: {(liveQ.error as Error).message}
            </p>
          )}
        </div>
      </div>

      <EventDetail ev={selected} tz={tz} onClose={() => setSelected(null)} onFilter={(k, v) => toggle(k, v)} />
    </section>
  )
}

// ── Summary strip: outcome bar + volume histogram ───────────────────────

const OUTCOME_SERIES_INTENT: Record<VolumeOutcome, Intent> = {
  blocked: "danger",
  would_block: "warn",
  pending: "pending",
  observed: "info",
  allowed: "ok",
  other: "neutral",
}

/** Server outcome facets grouped by registry series → bar segments + raw values. */
export function outcomeSegments(facets: Facets | null | undefined): Array<Segment & { values: string[] }> {
  const groups = new Map<VolumeOutcome, { count: number; values: string[] }>()
  for (const b of facets?.outcome ?? []) {
    const k = normalizeVolumeOutcome(b.value)
    const g = groups.get(k) ?? { count: 0, values: [] }
    g.count += b.count
    g.values.push(b.value)
    groups.set(k, g)
  }
  return VOLUME_OUTCOMES.filter((k) => k !== "other" || groups.has(k)).map((k) => {
    const g = groups.get(k)
    return { key: k, label: VOLUME_OUTCOME_LABELS[k], count: g?.count ?? 0, intent: OUTCOME_SERIES_INTENT[k], values: g?.values ?? [] }
  })
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length || a.length === 0) return false
  const s = new Set(a)
  return b.every((v) => s.has(v))
}

function VolumeSummary({
  facets,
  filters,
  volume,
  loaded,
  onOutcome,
  onBrush,
}: {
  facets: Facets | null | undefined
  filters: EventFilters
  volume: ReturnType<typeof bucketEvents>
  loaded: number
  onOutcome: (values: string[]) => void
  onBrush: (fromIso: string, toIso: string) => void
}) {
  const segments = useMemo(() => outcomeSegments(facets), [facets])
  const selectedKey = segments.find((s) => sameSet(s.values, filters.outcomes))?.key ?? null
  const hasOutcomes = segments.some((s) => s.count > 0)
  if (!hasOutcomes && volume.length === 0) return null
  return (
    <div data-testid="events-summary" className="mb-3 flex flex-col gap-3 rounded-lg border border-border bg-card p-3">
      {hasOutcomes && (
        <SegmentedBar
          testId="events-outcome-bar"
          label="Events by outcome"
          segments={segments}
          selectedKey={selectedKey}
          onSelect={(key) => {
            const seg = segments.find((s) => s.key === key)
            if (!seg) return
            onOutcome(selectedKey === key ? [] : seg.values)
          }}
        />
      )}
      {volume.length > 0 && (
        // `relative min-w-0 [&_table.sr-only]:table-fixed`: EventVolumeBar's
        // sr-only data table is absolutely positioned and, with auto table
        // layout, lays out ~770px wide and widens <main> at phone widths
        // (horizontal page scroll). `table-layout: fixed` makes the sr-only
        // 1px width hold, so nothing needs clipping. No `overflow-*` here:
        // `overflow-hidden` hides the chart's hover/focus tooltip above the
        // bars (`bottom-full`), and `overflow-x-clip` cut it off at the sides
        // on narrow charts (the tooltip is `min-w-40` and centred on the
        // bucket, so near-edge buckets push it past the wrapper). The sr-only
        // `<caption>` inherits `white-space: nowrap`, which would set the
        // table's min-content width (~290px) and cause a 10px horizontal
        // scroll at 320px (WCAG 1.4.10), so it is allowed to wrap.
        <div className="relative min-w-0 [&_table.sr-only]:table-fixed [&_table.sr-only_caption]:whitespace-normal">
          <EventVolumeBar testId="events-volume" label="Event volume over the loaded window" buckets={volume} onBrush={onBrush} />
          <p className="mt-1 text-meta text-fg-tertiary">
            Based on the {loaded.toLocaleString()} most recent events loaded. Drag across the bars to narrow the window.
          </p>
        </div>
      )}
    </div>
  )
}

// ── Rows ─────────────────────────────────────────────────────────────────

/**
 * Column template shared by the sticky header and every row. It switches on
 * by *container* width (`@container/events` on the list column), not the
 * viewport: the list sits beside the facet rail (and the app sidebar), so a
 * viewport breakpoint would turn the grid on while the list is still ~600px
 * and collapse the Event column to 0. At `@3xl` (48rem) every column has room:
 * 10 + 12 + 8 + 7.5 + 6rem + 4 × 0.75rem gaps + 1.5rem padding = 48rem.
 */
const EVENTS_CONTAINER = "@container/events"
const ROW_GRID = "@3xl/events:grid-cols-[10rem_minmax(12rem,1fr)_minmax(8rem,11rem)_7.5rem_6rem]"

const RULE_FOR_INTENT: Record<Intent, string> = {
  danger: "border-l-status-danger-fg",
  warn: "border-l-status-warn-fg",
  pending: "border-l-status-warn-fg",
  ok: "border-l-transparent",
  info: "border-l-transparent",
  neutral: "border-l-transparent",
}

function who(ev: UnifiedEvent): string | null {
  return ev.agent_name || (ev.agent_id ? `agent ${ev.agent_id.slice(0, 8)}…` : null)
}

function projectLabel(ev: UnifiedEvent): string | null {
  const ws = ev.workspace_name || (ev.workspace_id ? ev.workspace_id.slice(0, 8) : null)
  const p = ev.project_name || (ev.project_id ? ev.project_id.slice(0, 8) : null)
  return [ws, p].filter(Boolean).join(" / ") || null
}

/** True for ~2s after a live row arrives (the ring), then settles. */
function useFreshRing(isNew: boolean): boolean {
  const [ring, setRing] = useState(isNew)
  useEffect(() => {
    if (!isNew) return
    const t = setTimeout(() => setRing(false), NEW_ROW_RING_MS)
    return () => clearTimeout(t)
  }, [isNew])
  return ring
}

const ROW_BUTTON =
  "grid w-full gap-x-3 gap-y-1 px-3 py-2 text-left transition-[box-shadow,background-color] duration-1000 ease-out hover:bg-muted motion-reduce:transition-none @3xl/events:items-center"
const FRESH_RING = "ring-2 ring-inset ring-status-info-fg bg-status-info-bg duration-0"

function SeverityCell({ severity }: { severity: string | null | undefined }) {
  if (!severity) return <span className="text-meta text-fg-tertiary">—</span>
  return <StatusBadge domain="severity" value={severity} variant="dot" />
}

function WhoCell({ ev }: { ev: UnifiedEvent }) {
  const hasAgent = Boolean(ev.agent_id || ev.agent_name)
  const hasDevice = Boolean(ev.device_id || ev.device_name)
  if (!hasAgent && !hasDevice) return <span className="text-meta text-fg-tertiary">—</span>
  return (
    <div className="flex min-w-0 flex-col gap-0.5 text-meta">
      {hasAgent && (
        <EntityLink kind="agent" id={ev.agent_id ?? ev.agent_name ?? ""} name={ev.agent_name ? humanizeIdentifier(ev.agent_name) : null} />
      )}
      {hasDevice && <EntityLink kind="device" id={ev.device_id ?? ev.device_name ?? ""} name={ev.device_name} />}
    </div>
  )
}

function EventSummary({ ev, showProject, extra }: { ev: UnifiedEvent; showProject: boolean; extra?: ReactNode }) {
  const where = showProject ? projectLabel(ev) : null
  return (
    <div className="flex min-w-0 items-start gap-2">
      <EntityIcon kind={eventIconKind(ev)} className="mt-0.5" testId={`event-icon-${ev.id}`} />
      <div className="min-w-0 flex-1">
        <p className="flex min-w-0 items-center gap-2">
          <span className="min-w-0 truncate text-body text-foreground" title={ev.reason ? `${ev.summary} — ${ev.reason}` : ev.summary}>
            {ev.summary}
            {ev.reason && !ev.summary.includes(ev.reason) && (
              <span data-testid={`event-reason-${ev.id}`} className="text-fg-secondary"> — {ev.reason}</span>
            )}
          </span>
          {extra}
        </p>
        <p className="flex min-w-0 flex-wrap items-center gap-x-2 text-meta text-fg-secondary">
          <span title={ev.event_type}>{humanizeEventType(ev.event_type)}</span>
          {ev.policy_hash && (
            <span className="font-mono normal-case text-fg-tertiary" title={`policy ${ev.policy_hash}`}>
              policy {ev.policy_hash.slice(0, 8)}
            </span>
          )}
          {where && (
            <span data-testid={`event-project-${ev.id}`} className="rounded bg-surface-2 px-1.5 text-fg-secondary">
              {where}
            </span>
          )}
        </p>
      </div>
    </div>
  )
}

function EventRow({
  ev,
  tz,
  showProject,
  onOpen,
  isNew,
  nested = false,
}: {
  ev: UnifiedEvent
  tz: "utc" | "local"
  showProject: boolean
  onOpen: () => void
  isNew: boolean
  /** Inside an expanded burst: no left rule of its own, quieter background. */
  nested?: boolean
}) {
  const intent = outcomeIntent(ev.outcome)
  const fresh = useFreshRing(isNew)
  return (
    <li className={cn(!nested && "border-l-[3px]", !nested && RULE_FOR_INTENT[intent])} data-outcome-intent={intent}>
      <button
        type="button"
        data-testid={`event-row-${ev.id}`}
        data-fresh={fresh || undefined}
        onClick={onOpen}
        className={cn(ROW_BUTTON, ROW_GRID, fresh && FRESH_RING, nested && "bg-surface-2/60 pl-9")}
      >
        <time dateTime={ev.ts} className="font-mono text-meta tabular-nums text-fg-secondary">
          {formatWithTz(ev.ts, tz)}
        </time>
        <EventSummary ev={ev} showProject={showProject} />
        <WhoCell ev={ev} />
        <div>
          <StatusBadge domain="outcome" value={ev.outcome} data-testid={`event-outcome-${ev.id}`} />
        </div>
        <SeverityCell severity={ev.severity} />
      </button>
    </li>
  )
}

function BurstRow({
  burst,
  tz,
  showProject,
  onOpen,
  isNew,
  liveRows,
}: {
  burst: EventBurst
  tz: "utc" | "local"
  showProject: boolean
  onOpen: (ev: UnifiedEvent) => void
  isNew: boolean
  liveRows: UnifiedEvent[]
}) {
  const [open, setOpen] = useState(false)
  const { head } = burst
  const intent = outcomeIntent(head.outcome)
  const fresh = useFreshRing(isNew)
  const n = burst.events.length
  const sameDay = formatWithTz(burst.oldest, tz).slice(0, 12) === formatWithTz(burst.newest, tz).slice(0, 12)
  return (
    <li className={cn("border-l-[3px]", RULE_FOR_INTENT[intent])} data-outcome-intent={intent} data-testid={`event-burst-${head.id}`}>
      <button
        type="button"
        data-testid={`event-burst-toggle-${head.id}`}
        aria-expanded={open}
        data-fresh={fresh || undefined}
        onClick={() => setOpen((v) => !v)}
        className={cn(ROW_BUTTON, ROW_GRID, fresh && FRESH_RING)}
      >
        <time dateTime={burst.newest} className="font-mono text-meta tabular-nums text-fg-secondary">
          {formatWithTz(burst.oldest, tz)}
          <span className="text-fg-tertiary"> – </span>
          {sameDay ? formatTimeWithTz(burst.newest, tz) : formatWithTz(burst.newest, tz)}
        </time>
        <EventSummary
          ev={head}
          showProject={showProject}
          extra={
            <span className="inline-flex items-center gap-1">
              <span
                data-testid={`event-burst-count-${head.id}`}
                className="inline-flex h-5 items-center rounded-full border border-border bg-surface-2 px-1.5 text-meta font-medium tabular-nums text-foreground"
                title={`${n} identical events`}
              >
                ×{n}
              </span>
              {open ? (
                <ChevronDown className="size-3.5 text-fg-tertiary" aria-hidden />
              ) : (
                <ChevronRight className="size-3.5 text-fg-tertiary" aria-hidden />
              )}
            </span>
          }
        />
        <WhoCell ev={head} />
        <div>
          {/* Own id: the head event renders again as a nested EventRow when expanded. */}
          <StatusBadge domain="outcome" value={head.outcome} data-testid={`event-burst-outcome-${head.id}`} />
        </div>
        <SeverityCell severity={head.severity} />
      </button>
      {open && (
        <ol data-testid={`event-burst-rows-${head.id}`} className="divide-y divide-border border-t border-border">
          {burst.events.map((ev) => (
            <EventRow
              key={ev.id}
              ev={ev}
              tz={tz}
              showProject={showProject}
              onOpen={() => onOpen(ev)}
              isNew={liveRows.includes(ev)}
              nested
            />
          ))}
        </ol>
      )}
    </li>
  )
}

// ── Facets ───────────────────────────────────────────────────────────────

const FACET_SECTIONS: Array<{ key: keyof Facets; filter: ListKey; label: string }> = [
  { key: "plane", filter: "planes", label: "Plane" },
  { key: "outcome", filter: "outcomes", label: "Outcome" },
  { key: "event_type", filter: "eventTypes", label: "Event type" },
  { key: "agent", filter: "agents", label: "Agent" },
  { key: "device", filter: "devices", label: "Device" },
  { key: "severity", filter: "severities", label: "Severity" },
]

function bucketLabel(section: keyof Facets, b: FacetBucket): string {
  switch (section) {
    case "plane":
      return PLANE_LABEL[b.value as Plane] ?? b.value
    case "outcome":
      return statusFor("outcome", b.value).label
    case "severity":
      return statusFor("severity", b.value).label
    case "event_type":
      return humanizeEventType(b.value)
    default:
      return b.label ? humanizeIdentifier(b.label) : humanizeIdentifier(b.value)
  }
}

function bucketIntent(section: keyof Facets, b: FacetBucket): Intent | null {
  if (section === "outcome") return statusFor("outcome", b.value).intent
  if (section === "severity") return statusFor("severity", b.value).intent
  return null
}

const DOT_FOR_INTENT: Record<Intent, string> = {
  ok: "bg-status-ok-fg",
  warn: "bg-status-warn-fg",
  pending: "bg-status-warn-fg",
  danger: "bg-status-danger-fg",
  info: "bg-status-info-fg",
  neutral: "bg-status-neutral-fg",
}

const BAR_FOR_INTENT: Record<Intent, string> = {
  ok: "bg-status-ok-bg",
  warn: "bg-status-warn-bg",
  pending: "bg-status-warn-bg",
  danger: "bg-status-danger-bg",
  info: "bg-status-info-bg",
  neutral: "bg-surface-2",
}

function orderBuckets(section: keyof Facets, buckets: FacetBucket[]): FacetBucket[] {
  if (section !== "severity") return buckets
  return [...buckets].sort((a, b) => severityRank(b.value) - severityRank(a.value))
}

/** The Attention quick filters: raw facet values per group + their counts. */
export function attentionGroups(facets: Facets | null | undefined): Array<{
  key: "blocked" | "pending" | "high"
  label: string
  filter: ListKey
  values: string[]
  count: number
  intent: Intent
}> {
  const pick = (section: keyof Facets, test: (b: FacetBucket) => boolean) => {
    const hit = (facets?.[section] ?? []).filter(test)
    return { values: hit.map((b) => b.value), count: hit.reduce((s, b) => s + b.count, 0) }
  }
  const blocked = pick("outcome", (b) => statusFor("outcome", b.value).intent === "danger")
  const pending = pick("outcome", (b) => statusFor("outcome", b.value).intent === "pending")
  const high = pick("severity", (b) => severityRank(b.value) >= severityRank("high"))
  return [
    { key: "blocked", label: "Blocked", filter: "outcomes", intent: "danger", ...blocked },
    { key: "pending", label: "Needs approval", filter: "outcomes", intent: "pending", ...pending },
    { key: "high", label: "High+ severity", filter: "severities", intent: "danger", ...high },
  ]
}

/** Height of the fade at an edge that has more rows past it. */
const FACET_FADE = "2rem"

/**
 * Edge fades for a scroll box: fade the bottom while rows remain below,
 * the top once rows have scrolled above. Exported for unit tests.
 */
export function facetRailMask(fadeTop: boolean, fadeBottom: boolean): string | undefined {
  if (!fadeTop && !fadeBottom) return undefined
  const top = fadeTop ? `transparent 0, #000 ${FACET_FADE}` : "#000 0"
  const bottom = fadeBottom ? `#000 calc(100% - ${FACET_FADE}), transparent 100%` : "#000 100%"
  return `linear-gradient(to bottom, ${top}, ${bottom})`
}

/**
 * W6-T9 — the facet rail's sticky, height-capped scroll box (md and up).
 *
 * Sticks below the 48px top bar (`top-14`), caps at the viewport, and
 * scrolls on its own when the facets run long. A hard cut at the box edge
 * sliced a row in half and the second scrollbar read as broken, so the
 * scrollbar is hidden and the edge that has more rows past it fades
 * instead; at either end of the scroll that edge is crisp, so the first
 * and last rows are always shown whole. Below md the rail is a toggled
 * panel in the flow and never scrolls on its own, so it never fades.
 */
function FacetRailScroller({ className, children }: { className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement | null>(null)
  const [fade, setFade] = useState<{ top: boolean; bottom: boolean }>({ top: false, bottom: false })

  useEffect(() => {
    const el = ref.current
    if (!el) return
    const update = () => {
      const overflow = el.scrollHeight - el.clientHeight > 1
      const top = overflow && el.scrollTop > 1
      const bottom = overflow && el.scrollTop + el.clientHeight < el.scrollHeight - 1
      setFade((prev) => (prev.top === top && prev.bottom === bottom ? prev : { top, bottom }))
    }
    update()
    el.addEventListener("scroll", update, { passive: true })
    // Facets load after the first page and the viewport can change, so
    // re-measure when the box or its content resizes.
    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(update)
    ro?.observe(el)
    if (el.firstElementChild) ro?.observe(el.firstElementChild)
    return () => {
      el.removeEventListener("scroll", update)
      ro?.disconnect()
    }
  }, [])

  const mask = facetRailMask(fade.top, fade.bottom)
  const style: CSSProperties | undefined = mask ? { maskImage: mask, WebkitMaskImage: mask } : undefined
  return (
    <div
      ref={ref}
      data-testid="events-facets-scroll"
      data-fade-top={fade.top ? "true" : undefined}
      data-fade-bottom={fade.bottom ? "true" : undefined}
      style={style}
      className={cn(
        "no-scrollbar md:sticky md:top-14 md:max-h-[calc(100dvh-5rem)] md:self-start md:overflow-y-auto md:overscroll-contain",
        className,
      )}
    >
      {children}
    </div>
  )
}

function FacetRail({
  facets,
  filters,
  onToggle,
  onSet,
  forcedHas,
}: {
  facets: Facets | null | undefined
  filters: EventFilters
  onToggle: (k: ListKey, v: string) => void
  onSet: (k: ListKey, values: string[]) => void
  forcedHas: (k: ListKey, v: string) => boolean
}) {
  if (!facets) return <aside data-testid="events-facets" />
  const attention = attentionGroups(facets)
  return (
    <aside data-testid="events-facets" className="space-y-4">
      <div data-testid="events-facets-attention">
        <p className="mb-1 px-1.5 text-meta font-medium text-fg-secondary">Attention</p>
        <ul className="space-y-0.5">
          {attention.map((g) => {
            const active = sameSet(g.values, filters[g.filter] as string[])
            const zero = g.count === 0
            return (
              <li key={g.key}>
                <button
                  type="button"
                  data-testid={`facet-attention-${g.key}`}
                  aria-pressed={active}
                  disabled={zero}
                  onClick={() => onSet(g.filter, active ? [] : g.values)}
                  className={cn(
                    "flex w-full items-center justify-between rounded px-1.5 py-1 text-meta",
                    active ? "bg-accent font-medium" : "hover:bg-muted",
                    zero && "cursor-default text-fg-tertiary hover:bg-transparent",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    <span aria-hidden className={cn("size-2 shrink-0 rounded-full", zero ? "bg-border" : DOT_FOR_INTENT[g.intent])} />
                    <span className="truncate">{g.label}</span>
                  </span>
                  <span className="ml-2 tabular-nums text-fg-secondary">{g.count.toLocaleString()}</span>
                </button>
              </li>
            )
          })}
        </ul>
      </div>
      {FACET_SECTIONS.map(({ key, filter, label }) => {
        const buckets = orderBuckets(key, facets[key]).slice(0, 12)
        if (!buckets.length) return null
        const max = Math.max(1, ...buckets.map((b) => b.count))
        return (
          <div key={key}>
            <p className="mb-1 px-1.5 text-meta font-medium text-fg-secondary">{label}</p>
            <ul className="space-y-0.5">
              {buckets.map((b) => {
                const active = (filters[filter] as string[]).includes(b.value)
                const forced = forcedHas(filter, b.value)
                const intent = bucketIntent(key, b)
                const text = bucketLabel(key, b)
                const pct = Math.max(2, Math.round((b.count / max) * 100))
                return (
                  <li key={b.value} className="group/facet relative">
                    <button
                      type="button"
                      data-testid={`facet-${key}-${b.value}`}
                      disabled={forced}
                      aria-pressed={active}
                      title={text === b.value ? undefined : b.value}
                      onClick={() => onToggle(filter, b.value)}
                      className={cn(
                        "relative flex w-full items-center justify-between overflow-hidden rounded px-1.5 py-1 text-meta",
                        active ? "font-medium ring-1 ring-inset ring-border" : "hover:bg-muted",
                        forced && "cursor-default",
                      )}
                    >
                      <span
                        aria-hidden
                        className={cn("absolute inset-y-0 left-0 rounded-r", intent ? BAR_FOR_INTENT[intent] : "bg-surface-2", active && "opacity-100")}
                        style={{ width: `${pct}%` }}
                      />
                      <span className="relative flex min-w-0 items-center gap-1.5">
                        {intent && <span aria-hidden className={cn("size-2 shrink-0 rounded-full", DOT_FOR_INTENT[intent])} />}
                        <span className="truncate">{text}</span>
                      </span>
                      <span className="relative ml-2 tabular-nums text-fg-secondary group-hover/facet:invisible group-focus-within/facet:invisible">
                        {b.count.toLocaleString()}
                      </span>
                    </button>
                    {!forced && (
                      <button
                        type="button"
                        data-testid={`facet-only-${key}-${b.value}`}
                        aria-label={`Only ${text}`}
                        onClick={() => onSet(filter, [b.value])}
                        className="absolute right-1 top-1/2 -translate-y-1/2 rounded bg-background px-1 text-meta font-medium text-primary opacity-0 hover:underline focus-visible:opacity-100 group-hover/facet:opacity-100"
                      >
                        Only
                      </button>
                    )}
                  </li>
                )
              })}
            </ul>
          </div>
        )
      })}
    </aside>
  )
}

function ActiveChips({
  filters,
  forced,
  facets,
  onToggle,
  onClear,
}: {
  filters: EventFilters
  forced: EventExplorerProps["forcedFilters"]
  facets: Facets | null | undefined
  onToggle: (k: ListKey, v: string) => void
  onClear: () => void
}) {
  const label = (section: keyof Facets, v: string) => {
    const b = facets?.[section]?.find((x) => x.value === v)
    return bucketLabel(section, b ?? { value: v, count: 0 })
  }
  const chips: Array<{ k: ListKey; v: string; text: string; locked: boolean }> = []
  for (const { key, filter } of FACET_SECTIONS) {
    for (const v of filters[filter] as string[]) {
      chips.push({
        k: filter,
        v,
        text: label(key, v),
        locked: ((forced?.[filter] as string[] | undefined) ?? []).includes(v),
      })
    }
  }
  const dims = Object.entries(filters.dims)
  if (!chips.length && !dims.length && !filters.sessionId && !filters.from && !filters.eventIds.length) return null
  const chipClass = "inline-flex items-center gap-1 rounded-full border border-border bg-background px-2 py-0.5 text-meta"
  return (
    <div data-testid="events-active-filters" className="flex flex-wrap items-center gap-1.5">
      {chips.map((c) => (
        <span key={`${c.k}:${c.v}`} className={chipClass} title={c.text === c.v ? undefined : c.v}>
          {c.text}
          {!c.locked && (
            <button type="button" aria-label={`Remove ${c.text}`} onClick={() => onToggle(c.k, c.v)}>
              <X className="size-3" aria-hidden />
            </button>
          )}
        </span>
      ))}
      {dims.map(([k, v]) => (
        <span key={`dim:${k}`} className={chipClass}>
          {k} = {v}
        </span>
      ))}
      {filters.eventIds.length > 0 && (
        <span className={cn(chipClass, "font-mono normal-case")}>
          {filters.eventIds.length === 1 ? `event ${filters.eventIds[0].slice(0, 12)}` : `${filters.eventIds.length} events`}
        </span>
      )}
      {filters.sessionId && <span className={cn(chipClass, "font-mono normal-case")}>session {filters.sessionId.slice(0, 12)}</span>}
      {filters.from && (
        <span className={chipClass} data-testid="events-window-chip">
          window {new Date(filters.from).toLocaleString()} – {filters.to ? new Date(filters.to).toLocaleString() : "now"}
        </span>
      )}
      <button type="button" data-testid="events-clear" onClick={onClear} className="text-meta text-fg-secondary underline">
        Clear
      </button>
    </div>
  )
}

/** Links from an event to what it concerns. Exported for tests. */
export function eventLinks(ev: UnifiedEvent): Array<{ label: string; href: string; testId: string }> {
  const links: Array<{ label: string; href: string; testId: string }> = []
  if (!ev.workspace_id || !ev.project_id) return links
  const base = `/workspaces/${encodeURIComponent(ev.workspace_id)}/projects/${encodeURIComponent(ev.project_id)}`
  if (ev.plane !== "endpoint" && ev.agent_id) links.push({ label: "Agent", href: `${base}/agent`, testId: "event-link-agent" })
  if (ev.device_id) links.push({ label: "Device", href: `${base}/devices/${encodeURIComponent(ev.device_id)}`, testId: "event-link-device" })
  if (ev.session_id) links.push({ label: "Session", href: `${base}/sessions?session=${encodeURIComponent(ev.session_id)}`, testId: "event-link-session" })
  if (ev.policy_hash || ev.outcome === "denied") links.push({ label: "Policy", href: `${base}/policies`, testId: "event-link-policy" })
  if (/hitl|approval/.test(ev.event_type)) links.push({ label: "Approvals", href: `${base}/hitl`, testId: "event-link-hitl" })
  return links
}

function Field({ k, v, mono = true }: { k: string; v: string | number | null | undefined; mono?: boolean }) {
  if (v === null || v === undefined || v === "") return null
  return (
    <>
      <dt className="text-fg-secondary">{k}</dt>
      <dd className={cn("min-w-0 break-all text-foreground", mono && "font-mono normal-case")}>{String(v)}</dd>
    </>
  )
}

function EventDetail({
  ev,
  tz,
  onClose,
  onFilter,
}: {
  ev: UnifiedEvent | null
  tz: "utc" | "local"
  onClose: () => void
  onFilter: (k: ListKey, v: string) => void
}) {
  return (
    <Sheet open={!!ev} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl" data-testid="event-detail">
        {ev && (
          <>
            <SheetHeader>
              <SheetTitle className="flex flex-wrap items-center gap-2">
                <StatusBadge domain="outcome" value={ev.outcome} size="md" />
                <span className="text-subhead font-semibold" title={ev.event_type}>
                  {humanizeEventType(ev.event_type)}
                </span>
              </SheetTitle>
              <p className="font-mono text-meta normal-case text-fg-tertiary">{ev.event_type}</p>
            </SheetHeader>
            <div className="space-y-4 px-4 pb-6">
              <p data-testid="event-detail-summary" className="text-body text-foreground">{ev.summary}</p>
              <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-meta">
                <Field k="When" v={formatWithTz(ev.ts, tz)} />
                <Field k="Plane" v={PLANE_LABEL[ev.plane]} mono={false} />
                <Field k="Project" v={projectLabel(ev)} mono={false} />
                <Field k="Agent" v={ev.agent_name ? `${who(ev)} (${ev.agent_id})` : ev.agent_id} />
                <Field k="Device" v={ev.device_name ? `${ev.device_name} (${ev.device_id})` : ev.device_id} />
                <Field k="Tool" v={ev.tool} />
                <Field k="Resource" v={ev.resource} />
                <Field k="Reason" v={ev.reason} mono={false} />
                <Field k="Policy hash" v={ev.policy_hash} />
                <Field k="Advice" v={ev.advice} />
                <Field k="Decided by" v={ev.decision_source} />
                <Field k="Risk" v={ev.risk_score ?? undefined} />
                <Field k="Severity" v={ev.severity ? statusFor("severity", ev.severity).label : undefined} mono={false} />
                <Field k="User" v={ev.user_email} />
                <Field k="Session" v={ev.session_id} />
                <Field k="Trace" v={ev.trace_id} />
                <Field k="Event id" v={ev.id} />
              </dl>
              <div className="flex flex-wrap gap-2">
                {eventLinks(ev).map((l) => (
                  <Link key={l.testId} href={l.href} data-testid={l.testId} className="rounded-md border border-border px-2 py-1 text-meta hover:bg-muted">
                    Open {l.label} →
                  </Link>
                ))}
                {ev.agent_id && (
                  <button type="button" onClick={() => onFilter("agents", ev.agent_id as string)} className="rounded-md border border-border px-2 py-1 text-meta">
                    Only this agent
                  </button>
                )}
                {ev.device_id && (
                  <button type="button" onClick={() => onFilter("devices", ev.device_id as string)} className="rounded-md border border-border px-2 py-1 text-meta">
                    Only this device
                  </button>
                )}
              </div>
              <details>
                <summary className="cursor-pointer text-meta text-fg-secondary">Raw event</summary>
                <pre data-testid="event-detail-raw" className="mt-2 max-h-96 overflow-auto rounded-md bg-surface-2 p-2 font-mono text-meta normal-case">
                  {JSON.stringify(ev.raw, null, 2)}
                </pre>
              </details>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}
