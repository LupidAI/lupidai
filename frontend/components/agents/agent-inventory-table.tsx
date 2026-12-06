"use client"

/**
 * Agent inventory table (UX plan W3-T2, UX-29) — one table of every SDK
 * agent, infrastructure agent and enrolled device in a workspace.
 *
 * Controlled: the page owns the filters (synced to the URL, e.g.
 * `?status=silent`) and passes every row; this component renders the
 * filter toolbar, applies `filterInventory` and renders the DataTable.
 * Rows come from `useWorkspaceAgentInventory`.
 */

import Link from "next/link"
import { createElement, useEffect, useMemo, useRef, useState } from "react"
import type { ColumnDef } from "@tanstack/react-table"
import { Eye, Search, ShieldCheck, X } from "lucide-react"

import { DataTable } from "@/components/data-table"
import { EmptyState } from "@/components/empty-state"
import { EntityLink } from "@/components/entity-link"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { StatusBadge } from "@/components/ui/status-badge"
import type { TableRowIntent } from "@/components/ui/table"
import {
  EMPTY_INVENTORY_FILTERS,
  INVENTORY_KINDS,
  INVENTORY_KIND_LABELS,
  INVENTORY_KIND_PLANE,
  INVENTORY_STATUSES,
  countByStatus,
  filterInventory,
  hasActiveInventoryFilters,
  inventoryStatusInfo,
  normalizeInventoryStatus,
  type InventoryFilters,
  type InventoryKind,
  type InventoryRow,
  type InventoryStatus,
} from "@/hooks/use-workspace-agent-inventory"
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"
import { formatLastSeen } from "@/lib/humanize"
import type { Project } from "@/lib/types"

const SEARCH_DEBOUNCE_MS = 250
const PAGE_SIZE = 25
const ALL = "all"

export interface AgentInventoryTableProps {
  workspaceId: string
  /** Every row (unfiltered). */
  rows: ReadonlyArray<InventoryRow>
  /** The workspace's projects, for the project filter. */
  projects: ReadonlyArray<Pick<Project, "project_id" | "name" | "kind">>
  filters: InventoryFilters
  onFiltersChange: (next: InventoryFilters) => void
  loading?: boolean
}

// ─── Cells ─────────────────────────────────────────────────────────────

function PlaneCell({ kind }: { kind: InventoryKind }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-body text-fg-secondary">
      {createElement(PLANE_ICONS[INVENTORY_KIND_PLANE[kind]], {
        className: "size-3.5 shrink-0 text-fg-tertiary",
        "aria-hidden": true,
      })}
      {INVENTORY_KIND_LABELS[kind]}
    </span>
  )
}

function PostureCell({ posture }: { posture: InventoryRow["posture"] }) {
  if (posture === "enforce") {
    return (
      <span className="inline-flex items-center gap-1.5 text-body text-foreground">
        <ShieldCheck className="size-3.5 shrink-0 text-fg-tertiary" aria-hidden />
        Enforce
      </span>
    )
  }
  if (posture === "observe") {
    return (
      <span className="inline-flex items-center gap-1.5 text-body text-foreground">
        <Eye className="size-3.5 shrink-0 text-fg-tertiary" aria-hidden />
        Observe
      </span>
    )
  }
  return (
    <span className="text-body text-fg-tertiary" title="Follows the project's default mode">
      Project default
    </span>
  )
}

function lastSeenMs(row: InventoryRow): number {
  if (!row.lastSeen) return 0
  const t = Date.parse(row.lastSeen)
  return Number.isNaN(t) ? 0 : t
}

function rowIntent(row: InventoryRow): TableRowIntent | undefined {
  const { intent } = inventoryStatusInfo(row.status)
  return intent === "danger" || intent === "warn" || intent === "pending" ? intent : undefined
}

function buildColumns(workspaceId: string): ColumnDef<InventoryRow>[] {
  return [
    {
      id: "name",
      header: "Name",
      accessorFn: (r) => r.name.toLowerCase(),
      cell: ({ row }) => {
        const r = row.original
        return (
          <EntityLink
            kind={r.kind === "device" ? "device" : "agent"}
            id={r.id}
            name={r.name}
            href={r.href}
            secondary={r.secondary}
            testId={`agent-inventory-name-${r.id}`}
          />
        )
      },
    },
    {
      id: "plane",
      header: "Plane",
      accessorFn: (r) => INVENTORY_KIND_LABELS[r.kind],
      cell: ({ row }) => <PlaneCell kind={row.original.kind} />,
    },
    {
      id: "status",
      header: "Status",
      // Sort problems first (the INVENTORY_STATUSES order).
      accessorFn: (r) => INVENTORY_STATUSES.indexOf(r.status),
      cell: ({ row }) => {
        const info = inventoryStatusInfo(row.original.status)
        return (
          <StatusBadge
            intent={info.intent}
            label={info.label}
            icon={info.icon}
            testId={`agent-inventory-status-${row.original.id}`}
            data-status={row.original.status}
          />
        )
      },
    },
    {
      id: "posture",
      header: "Posture",
      accessorFn: (r) => r.posture ?? "",
      cell: ({ row }) => <PostureCell posture={row.original.posture} />,
    },
    {
      id: "lastSeen",
      header: "Last seen",
      accessorFn: lastSeenMs,
      cell: ({ row }) => (
        <span
          className="text-body tabular-nums text-fg-secondary"
          title={row.original.lastSeen ?? undefined}
        >
          {formatLastSeen(row.original.lastSeen)}
        </span>
      ),
    },
    {
      id: "project",
      header: "Project",
      accessorFn: (r) => r.project.name.toLowerCase(),
      cell: ({ row }) => {
        const p = row.original.project
        return (
          <Link
            href={`/workspaces/${workspaceId}/projects/${p.id}`}
            className="inline-flex min-w-0 items-center gap-1.5 rounded-sm text-body text-fg-secondary underline-offset-4 hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <ENTITY_ICONS.project className="size-3.5 shrink-0 text-fg-tertiary" aria-hidden />
            <span className="truncate">{p.name}</span>
          </Link>
        )
      },
    },
  ]
}

// ─── Toolbar ───────────────────────────────────────────────────────────

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

/** "3 agents · 2 devices" (zero parts omitted; "0 agents" when empty). */
export function inventoryTotalLabel(rows: ReadonlyArray<InventoryRow>): string {
  const devices = rows.filter((r) => r.kind === "device").length
  const agents = rows.length - devices
  const parts: string[] = []
  if (agents > 0 || devices === 0) parts.push(plural(agents, "agent", "agents"))
  if (devices > 0) parts.push(plural(devices, "device", "devices"))
  return parts.join(" · ")
}

function statusLabel(value: string): string {
  if (value === ALL) return "Any status"
  return value
    .split(",")
    .map((s) => {
      const st = normalizeInventoryStatus(s)
      return st ? inventoryStatusInfo(st).label : s
    })
    .join(" or ")
}

function useDebouncedSearch(
  value: string,
  onCommit: (q: string) => void,
): [string, (v: string) => void, () => void] {
  const [draft, setDraft] = useState(value)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const commitRef = useRef(onCommit)
  useEffect(() => {
    commitRef.current = onCommit
  }, [onCommit])

  // Follow external changes (back/forward, "Clear filters") when not typing.
  useEffect(() => {
    if (timer.current === null) setDraft(value)
  }, [value])

  useEffect(
    () => () => {
      if (timer.current !== null) clearTimeout(timer.current)
    },
    [],
  )

  const update = (v: string) => {
    setDraft(v)
    if (timer.current !== null) clearTimeout(timer.current)
    timer.current = setTimeout(() => {
      timer.current = null
      commitRef.current(v)
    }, SEARCH_DEBOUNCE_MS)
  }
  /** Drop a pending commit and empty the box (for "Clear filters"). */
  const reset = () => {
    if (timer.current !== null) clearTimeout(timer.current)
    timer.current = null
    setDraft("")
  }
  return [draft, update, reset]
}

function InventoryToolbar({
  rows,
  projects,
  filters,
  onFiltersChange,
  shown,
}: {
  rows: ReadonlyArray<InventoryRow>
  projects: AgentInventoryTableProps["projects"]
  filters: InventoryFilters
  onFiltersChange: (next: InventoryFilters) => void
  shown: number
}) {
  const filtersRef = useRef(filters)
  useEffect(() => {
    filtersRef.current = filters
  }, [filters])
  const [search, setSearch, resetSearch] = useDebouncedSearch(filters.q, (q) =>
    onFiltersChange({ ...filtersRef.current, q }),
  )

  const counts = useMemo(() => countByStatus(rows), [rows])
  const statusValue = filters.status.length > 0 ? filters.status.join(",") : ALL
  const statusOptions = INVENTORY_STATUSES.filter(
    (s) => (counts[s] ?? 0) > 0 || filters.status.includes(s),
  )
  const multiStatus = filters.status.length > 1

  const projectNames = useMemo(() => {
    const m = new Map<string, string>()
    for (const p of projects) m.set(p.project_id, p.name)
    return m
  }, [projects])

  const active = hasActiveInventoryFilters(filters)

  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="agent-inventory-toolbar">
      <div className="relative w-full sm:w-72">
        <Search
          className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-tertiary"
          aria-hidden
        />
        <Input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search name, host or project"
          aria-label="Search agents and devices"
          data-testid="agent-inventory-search"
          className="pl-8"
        />
      </div>

      <Select
        value={statusValue}
        onValueChange={(v) => {
          const next = typeof v === "string" && v !== ALL ? v.split(",") : []
          onFiltersChange({
            ...filters,
            status: next
              .map((s) => normalizeInventoryStatus(s))
              .filter((s): s is InventoryStatus => s !== null),
          })
        }}
      >
        <SelectTrigger
          className="w-[190px]"
          data-testid="agent-inventory-status-filter"
          aria-label="Filter by status"
        >
          <SelectValue>
            {(v: unknown) => statusLabel(typeof v === "string" ? v : ALL)}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Any status</SelectItem>
          {multiStatus && <SelectItem value={statusValue}>{statusLabel(statusValue)}</SelectItem>}
          <SelectSeparator />
          {statusOptions.map((s) => (
            <SelectItem key={s} value={s}>
              <span className="flex w-full items-center justify-between gap-3">
                {inventoryStatusInfo(s).label}
                <span className="tabular-nums text-fg-tertiary">{counts[s] ?? 0}</span>
              </span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Select
        value={filters.plane ?? ALL}
        onValueChange={(v) =>
          onFiltersChange({
            ...filters,
            plane: INVENTORY_KINDS.includes(v as InventoryKind) ? (v as InventoryKind) : null,
          })
        }
      >
        <SelectTrigger
          className="w-[160px]"
          data-testid="agent-inventory-plane-filter"
          aria-label="Filter by plane"
        >
          <SelectValue>
            {(v: unknown) =>
              typeof v === "string" && v !== ALL
                ? INVENTORY_KIND_LABELS[v as InventoryKind] ?? "Any plane"
                : "Any plane"
            }
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={ALL}>Any plane</SelectItem>
          <SelectSeparator />
          {INVENTORY_KINDS.map((k) => (
            <SelectItem key={k} value={k}>
              <span className="inline-flex items-center gap-2">
                {createElement(PLANE_ICONS[INVENTORY_KIND_PLANE[k]], {
                  className: "size-3.5 text-fg-tertiary",
                  "aria-hidden": true,
                })}
                {INVENTORY_KIND_LABELS[k]}
              </span>
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      {projects.length > 1 || filters.project ? (
        <Select
          value={filters.project ?? ALL}
          onValueChange={(v) =>
            onFiltersChange({
              ...filters,
              project: typeof v === "string" && v !== ALL ? v : null,
            })
          }
        >
          <SelectTrigger
            className="w-[200px]"
            data-testid="agent-inventory-project-filter"
            aria-label="Filter by project"
          >
            <SelectValue>
              {(v: unknown) =>
                typeof v === "string" && v !== ALL
                  ? projectNames.get(v) ?? "Unknown project"
                  : "Any project"
              }
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any project</SelectItem>
            <SelectSeparator />
            {projects.map((p) => (
              <SelectItem key={p.project_id} value={p.project_id}>
                {p.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : null}

      {active && (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            resetSearch()
            onFiltersChange(EMPTY_INVENTORY_FILTERS)
          }}
          data-testid="agent-inventory-clear-filters"
        >
          <X aria-hidden />
          Clear filters
        </Button>
      )}

      <p
        className="ml-auto text-meta tabular-nums text-fg-secondary"
        aria-live="polite"
        data-testid="agent-inventory-count"
      >
        {active ? `${shown} of ${rows.length}` : inventoryTotalLabel(rows)}
      </p>
    </div>
  )
}

// ─── Table ─────────────────────────────────────────────────────────────

export function AgentInventoryTable({
  workspaceId,
  rows,
  projects,
  filters,
  onFiltersChange,
  loading = false,
}: AgentInventoryTableProps) {
  const filtered = useMemo(() => filterInventory(rows, filters), [rows, filters])
  const columns = useMemo(() => buildColumns(workspaceId), [workspaceId])

  return (
    <div className="flex flex-col gap-3" data-testid="agent-inventory">
      <InventoryToolbar
        rows={rows}
        projects={projects}
        filters={filters}
        onFiltersChange={onFiltersChange}
        shown={filtered.length}
      />
      <DataTable<InventoryRow>
        columns={columns}
        data={filtered}
        loading={loading}
        pageSize={PAGE_SIZE}
        statusAccessor={rowIntent}
        emptyState={
          <EmptyState
            variant="inline"
            icon={Search}
            title="No agents match these filters"
            description="Try a different status, plane or search, or clear the filters."
            primaryAction={{
              label: "Clear filters",
              onClick: () => onFiltersChange(EMPTY_INVENTORY_FILTERS),
              testId: "agent-inventory-empty-clear",
            }}
            testId="agent-inventory-no-matches"
          />
        }
      />
    </div>
  )
}
