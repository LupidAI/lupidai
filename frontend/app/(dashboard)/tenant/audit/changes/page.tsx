"use client"

/**
 * Access-changes tenant audit view.
 *
 * A thin, change-only wrapper over the cross-workspace audit feed
 * (`tenant/audit/page.tsx`). Consumes `GET /tenant/audit/changes` via
 * `api.tenant.audit.changes.list`, which the backend narrows server-side
 * to configuration/access-change events (`workspace.*` / `project.*` /
 * `group.*` / `role.*` / `tenant.*` tools). Answers the compliance
 * cardinal question: "who changed access in the last 30 days?"
 *
 * Mirrors the plain `<table>` of the parent audit page (no virtualizer —
 * virtualization is deferred). Access is gated by the SAME
 * `TenantAuditReadCrossWorkspace` action as the parent page, so no new
 * ActionGate vocabulary is introduced.
 *
 * Filters: `workspace_id` / `project_id` (server-side exact-match narrowing)
 * + a `from`/`to` ISO time window. There is NO `actor_email` param on this
 * endpoint — actor filtering is intentionally omitted. `from`/`to` are ISO
 * strings (Z-suffix — the backend rejects `+00:00`), defaulting to the last
 * 30 days.
 */

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { Loader2 } from "lucide-react"

import { api } from "@/lib/api"
import type { AuditEvent } from "@/lib/types"
import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { EmptyState } from "@/components/empty-state"
import { WorkspaceProjectBadges } from "@/components/audit/workspace-project-badges"
import { useWorkspaceProjectNames } from "@/hooks/use-workspace-project-names"
import { useTz } from "@/hooks/use-tz"
import { formatWithTz } from "@/lib/time"
import { formatDistanceToNow } from "@/lib/utils"

const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000

interface AccessChangesFilters {
  workspace_id?: string
  project_id?: string
  /** ISO 8601 (Z-suffix). */
  from: string
  /** ISO 8601 (Z-suffix). */
  to: string
}

function defaultFilters(): AccessChangesFilters {
  return {
    workspace_id: undefined,
    project_id: undefined,
    from: new Date(Date.now() - THIRTY_DAYS_MS).toISOString(),
    to: new Date().toISOString(),
  }
}

/** Pull a human-readable target (email or group/role name) from `detail`. */
function detailTarget(detail: Record<string, unknown>): string {
  const targetEmail = detail["target_email"]
  if (typeof targetEmail === "string" && targetEmail) return targetEmail
  const role = detail["role"]
  if (typeof role === "string" && role) return role
  return "—"
}

/** Optional role suffix (e.g. `→ admin`) when a role is present. */
function detailRole(detail: Record<string, unknown>): string | null {
  const role = detail["role"]
  return typeof role === "string" && role ? role : null
}

function buildCsv(events: AuditEvent[]): string {
  const header = [
    "timestamp",
    "actor",
    "action",
    "target",
    "role",
    "workspace_id",
    "project_id",
  ]
  const escape = (value: string): string => {
    if (/[",\n]/.test(value)) {
      return `"${value.replace(/"/g, '""')}"`
    }
    return value
  }
  const rows = events.map((e) => {
    const role = detailRole(e.detail)
    return [
      e.ts,
      e.actor ?? "system",
      e.tool,
      detailTarget(e.detail),
      role ?? "",
      e.workspace_id ?? "",
      e.project_id ?? "",
    ]
      .map((cell) => escape(String(cell)))
      .join(",")
  })
  return [header.join(","), ...rows].join("\n")
}

export default function AccessChangesPage() {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""

  return (
    <ActionGate
      action="TenantAuditReadCrossWorkspace"
      scope={{ kind: "tenant", id: tenantId }}
      fallback="hide"
    >
      <AccessChangesPageInner />
    </ActionGate>
  )
}

function AccessChangesPageInner() {
  const [filters, setFilters] = useState<AccessChangesFilters>(defaultFilters)
  const { tzMode } = useTz()

  const { data, isLoading } = useQuery({
    queryKey: ["tenant", "audit", "changes", filters],
    queryFn: () => api.tenant.audit.changes.list(filters),
    refetchInterval: 30_000,
  })

  const events = useMemo(() => data?.events ?? [], [data])
  const names = useWorkspaceProjectNames(events)

  const updateFilter = (key: keyof AccessChangesFilters, value: string) => {
    setFilters((prev) => ({
      ...prev,
      [key]: value.trim() === "" ? undefined : value,
    }))
  }

  const exportCsv = () => {
    const csv = buildCsv(events)
    const blob = new Blob([csv], { type: "text/csv" })
    const url = URL.createObjectURL(blob)
    const a = document.createElement("a")
    a.href = url
    a.download = "access-changes.csv"
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div
      className="flex flex-col gap-4 min-w-0"
      data-testid="access-changes-page"
    >
      <header className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Access changes</h1>
          <p className="text-sm text-muted-foreground mt-1">
            Every workspace, project, group, and role grant change in the
            selected window. Read-only view for TenantAuditor /
            TenantSuperAdmin / TenantOwner roles.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={exportCsv}
            disabled={isLoading || events.length === 0}
            data-testid="access-changes-export-csv"
          >
            Export CSV
          </Button>
        </div>
      </header>

      {/* Filter bar */}
      <section
        className="rounded border border-border bg-card p-4"
        data-testid="access-changes-filter-bar"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          <FilterField
            label="Workspace ID"
            value={filters.workspace_id ?? ""}
            onChange={(v) => updateFilter("workspace_id", v)}
            testid="access-changes-filter-workspace-id"
          />
          <FilterField
            label="Project ID"
            value={filters.project_id ?? ""}
            onChange={(v) => updateFilter("project_id", v)}
            testid="access-changes-filter-project-id"
          />
          <FilterField
            label="From (ISO 8601)"
            value={filters.from}
            onChange={(v) => updateFilter("from", v)}
            placeholder="2026-05-01T00:00:00Z"
            testid="access-changes-filter-from"
          />
          <FilterField
            label="To (ISO 8601)"
            value={filters.to}
            onChange={(v) => updateFilter("to", v)}
            placeholder="2026-05-28T00:00:00Z"
            testid="access-changes-filter-to"
          />
        </div>
      </section>

      {/* Table */}
      <section
        className="rounded border border-border overflow-hidden min-w-0"
        data-testid="access-changes-table-wrap"
      >
        <table className="w-full text-sm" data-testid="access-changes-table">
          <thead className="bg-muted/40 text-xs font-mono text-muted-foreground">
            <tr className="border-b border-border">
              <th className="text-left px-4 py-2.5 font-medium">When</th>
              <th className="text-left px-4 py-2.5 font-medium">Actor</th>
              <th className="text-left px-4 py-2.5 font-medium">Action</th>
              <th className="text-left px-4 py-2.5 font-medium">Target</th>
              <th className="text-left px-4 py-2.5 font-medium">Scope</th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={5} className="px-4 py-8">
                  <div
                    className="flex items-center justify-center gap-2 text-sm text-muted-foreground"
                    data-testid="access-changes-loading"
                  >
                    <Loader2 className="size-4 animate-spin" />
                    Loading access changes…
                  </div>
                </td>
              </tr>
            ) : events.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6">
                  <EmptyState
                    title="No access changes"
                    description="No access-control changes were recorded in the selected window."
                  />
                </td>
              </tr>
            ) : (
              events.map((event) => {
                const role = detailRole(event.detail)
                return (
                  <tr
                    key={event.event_id}
                    className="border-b border-border last:border-b-0 hover:bg-muted/40"
                    data-testid="access-changes-row"
                    data-event-id={event.event_id}
                  >
                    <td
                      className="px-4 py-2.5 font-mono text-xs tabular-nums whitespace-nowrap text-muted-foreground"
                      title={formatWithTz(event.ts, tzMode)}
                    >
                      {formatDistanceToNow(event.ts)}
                    </td>
                    <td
                      className="px-4 py-2.5 text-xs"
                      title={event.actor ?? "system"}
                    >
                      {event.actor ?? "system"}
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge variant="secondary" className="font-mono">
                        {event.tool}
                      </Badge>
                    </td>
                    <td className="px-4 py-2.5 text-xs">
                      {detailTarget(event.detail)}
                      {role ? (
                        <span className="text-muted-foreground"> → {role}</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-2.5">
                      <WorkspaceProjectBadges
                        workspaceId={event.workspace_id}
                        projectId={event.project_id}
                        names={names}
                      />
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </section>
    </div>
  )
}

interface FilterFieldProps {
  label: string
  value: string
  onChange: (next: string) => void
  placeholder?: string
  testid: string
}

function FilterField({
  label,
  value,
  onChange,
  placeholder,
  testid,
}: FilterFieldProps) {
  return (
    <div className="flex flex-col gap-1">
      <Label className="text-xs text-muted-foreground" htmlFor={testid}>
        {label}
      </Label>
      <Input
        id={testid}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="h-8 text-sm"
        data-testid={testid}
      />
    </div>
  )
}
