"use client"

/**
 * GroupedAlerts — the primary triage list: one row per group (alerts
 * sharing a dedup key), with a 24h sparkline, counts, trend, multi-select
 * and client-side pagination. Filtering and sorting happen in the page
 * (so the keyboard handler and this list always agree); this component
 * owns search, sort, show-resolved, selection chrome and paging.
 */

import { useCallback, useMemo, type RefObject } from "react"
import { ChevronLeft, ChevronRight, Minus, Search, TrendingDown, TrendingUp, X } from "lucide-react"

import { agentPageHref } from "@/components/agent/endpoint-agent-identity"
import { EmptyState } from "@/components/empty-state"
import { EntityLink } from "@/components/entity-link"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useProjectContext } from "@/contexts/project-context"
import { useProjectAgentNames } from "@/hooks/use-project-agent-names"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtCompact } from "@/lib/format"
import { humanizeEventType } from "@/lib/humanize"
import type { Alert } from "@/lib/types"
import { cn } from "@/lib/utils"

import {
  GROUP_PAGE_SIZE,
  GROUP_SORTS,
  SEVERITY_MARK,
  ageLabel,
  isGroupSort,
  type AlertGroup,
  type AlertsDataState,
  type GroupSort,
} from "./model"

export interface GroupedAlertsProps {
  /** Filtered + sorted groups (the page applies the toolbar filters). */
  groups: readonly AlertGroup[]
  /**
   * Query state: skeleton rows while loading, a neutral notice on error.
   * The success "No open alerts" empty state renders only when ready.
   */
  dataState?: AlertsDataState
  /** Total groups before filters, for the "n of m" meta. */
  totalGroups: number
  hasFilter: boolean
  onClearFilters: () => void
  selectedKeys: Set<string>
  setSelectedKeys: (next: Set<string>) => void
  focusedKey: string | null
  setFocusedKey: (k: string | null) => void
  onSelect: (a: Alert) => void
  /** alert_id of the alert open in the drawer. */
  openAlertId: string | null
  search: string
  setSearch: (s: string) => void
  sort: GroupSort
  setSort: (s: GroupSort) => void
  showResolved: boolean
  setShowResolved: (v: boolean) => void
  searchRef?: RefObject<HTMLInputElement | null>
  page: number
  onPageChange: (p: number) => void
  now: number
}

export function GroupedAlerts({
  groups,
  dataState = "ready",
  totalGroups,
  hasFilter,
  onClearFilters,
  selectedKeys,
  setSelectedKeys,
  focusedKey,
  setFocusedKey,
  onSelect,
  openAlertId,
  search,
  setSearch,
  sort,
  setSort,
  showResolved,
  setShowResolved,
  searchRef,
  page,
  onPageChange,
  now,
}: GroupedAlertsProps) {
  // Names, not IDs (Principle 7): one lookup for the whole list, rows
  // read from the map and fall back to the short ID when no name is known.
  const { project } = useProjectContext()
  const agentNames = useProjectAgentNames(project.workspace_id, project.project_id)
  const agentHrefBase = `/workspaces/${project.workspace_id}/projects/${project.project_id}/agent`

  // Clamp at render time so a shrinking list never leaves the page index
  // out of bounds; the page's j/k handler keeps the focused row visible.
  const pageCount = Math.max(1, Math.ceil(groups.length / GROUP_PAGE_SIZE))
  const safePage = Math.min(page, pageCount - 1)
  const paged = groups.slice(safePage * GROUP_PAGE_SIZE, safePage * GROUP_PAGE_SIZE + GROUP_PAGE_SIZE)

  const visibleKeys = useMemo(() => paged.map((g) => g.key), [paged])
  const allVisibleSelected = visibleKeys.length > 0 && visibleKeys.every((k) => selectedKeys.has(k))
  const someVisibleSelected = visibleKeys.some((k) => selectedKeys.has(k))

  const toggleKey = useCallback(
    (key: string) => {
      const next = new Set(selectedKeys)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      setSelectedKeys(next)
    },
    [selectedKeys, setSelectedKeys],
  )

  const toggleAllVisible = useCallback(() => {
    const next = new Set(selectedKeys)
    if (allVisibleSelected) for (const k of visibleKeys) next.delete(k)
    else for (const k of visibleKeys) next.add(k)
    setSelectedKeys(next)
  }, [allVisibleSelected, visibleKeys, selectedKeys, setSelectedKeys])

  const countLabel =
    dataState === "loading"
      ? "Loading…"
      : dataState === "error"
        ? "Unavailable"
        : hasFilter
          ? `${groups.length} of ${totalGroups} ${totalGroups === 1 ? "group" : "groups"}`
          : `${groups.length} ${groups.length === 1 ? "group" : "groups"}`

  return (
    <SectionCard
      title="Grouped alerts"
      description="Alerts that share a signature are folded into one row so you can resolve them together."
      meta={<span className="font-sans text-meta tabular-nums text-fg-tertiary">{countLabel}</span>}
      actions={
        <div className="flex items-center gap-2">
          <span className="font-sans text-meta text-fg-tertiary">Sort</span>
          <Tabs
            value={sort}
            onValueChange={(v) => {
              if (isGroupSort(String(v))) setSort(String(v) as GroupSort)
            }}
          >
            <TabsList aria-label="Sort groups" className="h-7 rounded-md">
              {GROUP_SORTS.map((o) => (
                <TabsTrigger
                  key={o.key}
                  value={o.key}
                  className="h-6 flex-none rounded-md px-2 font-sans text-meta font-medium"
                  data-testid={`alerts-sort-${o.key}`}
                >
                  {o.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        </div>
      }
      contentClassName="p-0"
      testId="grouped-alerts"
    >
      {/* Search + show resolved + select-all */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border px-4 py-2">
        <label className="inline-flex cursor-pointer items-center gap-2 font-sans text-meta text-fg-secondary">
          <input
            type="checkbox"
            checked={allVisibleSelected}
            ref={(el) => {
              if (el) el.indeterminate = !allVisibleSelected && someVisibleSelected
            }}
            onChange={toggleAllVisible}
            className="size-3.5 cursor-pointer accent-primary"
            aria-label="Select all groups on this page"
          />
          {selectedKeys.size === 0 ? "Select all on this page" : `${selectedKeys.size} selected`}
        </label>
        {selectedKeys.size > 0 && (
          <button
            type="button"
            onClick={() => setSelectedKeys(new Set())}
            className="inline-flex items-center gap-1 font-sans text-meta text-fg-secondary transition-colors hover:text-foreground"
          >
            <X aria-hidden className="size-3" />
            Deselect all
          </button>
        )}

        <div className="relative min-w-[180px] max-w-md flex-1">
          <Search
            aria-hidden
            className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-fg-tertiary"
          />
          <input
            ref={searchRef}
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setSearch("")
                ;(e.target as HTMLInputElement).blur()
              }
            }}
            placeholder="Search by title, type or agent"
            aria-label="Search groups"
            className={cn(
              "h-7 w-full rounded-md border border-border bg-card pl-8 pr-7 font-sans text-meta text-foreground",
              "placeholder:text-fg-tertiary focus:border-ring focus:outline-none focus:ring-2 focus:ring-ring/40",
            )}
            data-testid="alerts-search"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-tertiary transition-colors hover:text-foreground"
              aria-label="Clear search"
            >
              <X aria-hidden className="size-3" />
            </button>
          )}
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 font-sans text-meta text-fg-secondary">
          <input
            type="checkbox"
            checked={showResolved}
            onChange={() => setShowResolved(!showResolved)}
            className="size-3.5 cursor-pointer accent-primary"
            data-testid="alerts-show-resolved"
          />
          Show resolved
        </label>

        {hasFilter && (
          <button
            type="button"
            onClick={onClearFilters}
            className="ml-auto inline-flex items-center gap-1 font-sans text-meta text-fg-secondary transition-colors hover:text-foreground"
            aria-label="Clear all filters"
          >
            <X aria-hidden className="size-3" />
            Clear
          </button>
        )}
      </div>

      {dataState === "loading" ? (
        <ul role="list" aria-busy className="divide-y divide-border/60" data-testid="grouped-alerts-skeleton">
          {Array.from({ length: 4 }, (_, i) => (
            <li key={i} className="grid items-center gap-3 px-4 py-3 grid-cols-[20px_auto_minmax(0,2.4fr)_minmax(0,1fr)_120px_88px_72px]">
              <Skeleton className="size-3.5" />
              <Skeleton className="size-2 rounded-full" />
              <div className="min-w-0">
                <Skeleton className="h-3 w-32" />
                <Skeleton className="mt-2 h-4 w-3/4" />
              </div>
              <div className="min-w-0">
                <Skeleton className="h-3.5 w-28" />
                <Skeleton className="mt-2 h-3 w-36" />
              </div>
              <Skeleton className="h-7 w-full" />
              <Skeleton className="ml-auto h-5 w-10" />
              <Skeleton className="ml-auto h-4 w-12" />
            </li>
          ))}
        </ul>
      ) : dataState === "error" ? (
        <EmptyState
          variant="panel"
          tone="neutral"
          icon={ENTITY_ICONS.alert}
          title="Alerts unavailable"
          description="Grouped alerts can't be shown until the alerts load. Retry from the error above."
          testId="grouped-alerts-unavailable"
        />
      ) : groups.length === 0 ? (
        <EmptyState
          variant="panel"
          tone={hasFilter ? "neutral" : "success"}
          icon={ENTITY_ICONS.alert}
          title={hasFilter ? "No groups match these filters" : "No open alerts"}
          description={
            hasFilter
              ? "Widen the window, change the severity or clear the search."
              : "Every alert in this project is resolved. New ones appear here as they fire."
          }
          secondaryAction={
            hasFilter ? { label: "Clear filters", onClick: onClearFilters, testId: "grouped-alerts-clear" } : undefined
          }
          testId="grouped-alerts-empty"
        />
      ) : (
        <>
          <ul role="list" className="divide-y divide-border/60">
            {paged.map((g) => (
              <GroupRow
                key={g.key}
                group={g}
                open={openAlertId === g.representative.alert_id}
                focused={focusedKey === g.key}
                checked={selectedKeys.has(g.key)}
                onSelect={() => {
                  setFocusedKey(g.key)
                  onSelect(g.representative)
                }}
                onToggle={() => toggleKey(g.key)}
                now={now}
                agentName={g.agent_id ? agentNames[g.agent_id] : undefined}
                agentHref={g.agent_id ? agentPageHref(agentHrefBase, g.agent_id) : undefined}
              />
            ))}
          </ul>
          {groups.length > GROUP_PAGE_SIZE && (
            <div
              data-testid="sig-pagination"
              className="flex items-center justify-between gap-3 border-t border-border px-4 py-2 font-sans text-meta text-fg-secondary"
            >
              <span className="tabular-nums">
                Showing {safePage * GROUP_PAGE_SIZE + 1}–
                {Math.min(groups.length, safePage * GROUP_PAGE_SIZE + paged.length)} of {groups.length}
              </span>
              <div className="inline-flex items-center gap-2">
                <Button
                  variant="ghost"
                  size="xs"
                  data-testid="sig-prev"
                  onClick={() => onPageChange(Math.max(0, safePage - 1))}
                  disabled={safePage <= 0}
                >
                  <ChevronLeft aria-hidden />
                  Previous
                </Button>
                <span data-testid="sig-page-indicator" className="tabular-nums">
                  Page {safePage + 1} of {pageCount}
                </span>
                <Button
                  variant="ghost"
                  size="xs"
                  data-testid="sig-next"
                  onClick={() => onPageChange(Math.min(pageCount - 1, safePage + 1))}
                  disabled={safePage >= pageCount - 1}
                >
                  Next
                  <ChevronRight aria-hidden />
                </Button>
              </div>
            </div>
          )}
        </>
      )}
    </SectionCard>
  )
}

function GroupRow({
  group,
  open,
  focused,
  checked,
  onSelect,
  onToggle,
  now,
  agentName,
  agentHref,
}: {
  group: AlertGroup
  open: boolean
  focused: boolean
  checked: boolean
  onSelect: () => void
  onToggle: () => void
  now: number
  agentName?: string
  agentHref?: string
}) {
  const mark = SEVERITY_MARK[group.severity]
  const alertsLabel = `${fmtCompact(group.alerts.length)} ${group.alerts.length === 1 ? "alert" : "alerts"}`
  const eventsLabel = `${fmtCompact(group.count)} ${group.count === 1 ? "event" : "events"}`
  return (
    <li
      onClick={onSelect}
      onKeyDown={(e) => {
        // Only Enter on the row itself opens the drawer. Enter on a focused
        // child (the agent link, the checkbox) must keep its own default —
        // the link navigates, the checkbox toggles.
        if (e.target !== e.currentTarget) return
        if (e.key === "Enter") {
          e.preventDefault()
          onSelect()
        }
      }}
      data-signature-key={group.key}
      data-selected={open}
      data-focused={focused}
      role="button"
      tabIndex={0}
      aria-label={`${group.title} — ${alertsLabel}`}
      className={cn(
        "group grid cursor-pointer items-center gap-3 px-4 py-3 transition-colors",
        // checkbox · severity · title block · agent block · sparkline · count · trend
        "grid-cols-[20px_auto_minmax(0,2.4fr)_minmax(0,1fr)_120px_88px_72px]",
        checked ? "bg-status-warn-bg/40" : open ? "bg-surface-2" : "hover:bg-surface-2/60",
        focused && !open && "outline outline-1 -outline-offset-1 outline-ring/60",
        group.acked && "opacity-60",
      )}
    >
      <label onClick={(e) => e.stopPropagation()} className="inline-flex cursor-pointer items-center justify-center">
        <input
          type="checkbox"
          checked={checked}
          onChange={onToggle}
          className="size-3.5 cursor-pointer accent-primary"
          aria-label={`Select ${group.title}`}
        />
      </label>

      <StatusBadge domain="severity" value={group.severity} size="sm" variant="dot" />

      <div className="min-w-0">
        <div className="flex min-w-0 items-center gap-2 font-sans text-meta text-fg-tertiary">
          <span className="shrink-0 rounded bg-surface-2 px-1.5 py-px text-fg-secondary" title={group.category.description}>
            {group.category.name}
          </span>
          <span className="truncate">{humanizeEventType(group.alert_type)}</span>
        </div>
        <div
          className={cn(
            "mt-1 truncate font-sans text-body font-medium",
            group.acked ? "text-fg-secondary line-through" : "text-foreground",
          )}
        >
          {group.title}
        </div>
      </div>

      <div className="min-w-0 font-sans text-meta text-fg-secondary">
        {group.agent_id ? (
          // Stop the row's open-drawer click; the link navigates instead.
          <span onClick={(e) => e.stopPropagation()} className="flex min-w-0">
            <EntityLink
              kind="agent"
              id={group.agent_id}
              name={agentName}
              href={agentHref}
              className="text-meta"
              testId="group-row-agent"
            />
          </span>
        ) : (
          <span className="text-fg-tertiary">No agent</span>
        )}
        <div className="mt-0.5 text-eyebrow tabular-nums text-fg-tertiary">
          First {ageLabel(now - group.firstSeen)} ago · last {ageLabel(now - group.lastSeen)} ago
        </div>
      </div>

      <div className="h-7" title="Hourly occurrences over the last 24 hours">
        <SparkBars values={group.spark} color={mark} />
      </div>

      <div className="text-right" title={`${eventsLabel} folded into ${alertsLabel}`}>
        <div className="font-display text-[18px] font-semibold leading-none tabular-nums text-foreground">
          {fmtCompact(group.alerts.length)}
        </div>
        <div className="mt-0.5 font-sans text-eyebrow text-fg-tertiary">
          {group.alerts.length === 1 ? "alert" : "alerts"} · {eventsLabel}
        </div>
      </div>

      <div className="text-right">
        <TrendChip pct={group.velocityPct} />
      </div>
    </li>
  )
}

function SparkBars({ values, color }: { values: number[]; color: string }) {
  const max = Math.max(1, ...values)
  return (
    <svg viewBox={`0 0 ${values.length} 24`} preserveAspectRatio="none" className="h-full w-full" aria-hidden>
      {values.map((v, i) => {
        if (v === 0) return null
        const h = (v / max) * 22
        return <rect key={i} x={i + 0.05} y={24 - h} width={0.9} height={h} fill={color} fillOpacity={0.78} />
      })}
    </svg>
  )
}

function TrendChip({ pct }: { pct: number }) {
  if (pct === 0) {
    return (
      <span className="inline-flex items-center gap-1 font-sans text-meta tabular-nums text-fg-tertiary" title="No change against the previous hour">
        <Minus aria-hidden className="size-3" /> 0%
      </span>
    )
  }
  const up = pct > 0
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-sans text-meta tabular-nums",
        up ? "text-status-danger-fg" : "text-status-ok-fg",
      )}
      title="Last hour compared with the hour before"
    >
      {up ? <TrendingUp aria-hidden className="size-3" /> : <TrendingDown aria-hidden className="size-3" />}
      {pct >= 999 ? "New" : `${up ? "+" : ""}${pct}%`}
    </span>
  )
}
