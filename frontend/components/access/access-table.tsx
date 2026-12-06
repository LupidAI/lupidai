"use client"

/**
 * Access provenance table (UX-52).
 *
 * Renders `AccessRow[]` (from the effective-access endpoints) with one row
 * per grant. Rows are grouped by email so an operator with several grants
 * (e.g. a direct grant *and* a group grant) reads as one person with
 * several provenance rows — sorted email-then-source so they sit together.
 * It answers "why does Alice have access here?".
 *
 * Same vocabulary as the Members table: Direct · Group · Inherited (the
 * backend's `cascade`), roles via `humanizeRole`, relative dates, inherited
 * rows muted with where they come from. A Source filter and a text filter
 * narrow large lists. Read-only — role changes live on the Members page.
 *
 * Test-ids: `access-table`, `access-filter`, `access-row`, and the source
 * badges `source-direct` / `source-group` (with the group link) /
 * `source-cascade`.
 */

import { Fragment, useMemo, useState } from "react"
import Link from "next/link"
import { Users } from "lucide-react"

import {
  SourceFilter,
  type SourceFilterValue,
} from "@/components/access/who-can-access-card"
import { EmptyState } from "@/components/empty-state"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { humanizeRole } from "@/lib/humanize"
import type { AccessRow as AccessRowType, AccessSource } from "@/lib/types"
import { cn, formatDistanceToNow } from "@/lib/utils"

const SOURCE_ORDER: Record<AccessSource, number> = {
  direct: 0,
  group: 1,
  cascade: 2,
}

const FILTER_SOURCE: Record<Exclude<SourceFilterValue, "all">, AccessSource> = {
  direct: "direct",
  group: "group",
  inherited: "cascade",
}

interface EmailGroup {
  email: string
  rows: AccessRowType[]
}

/** Bucket rows by email, then sort each bucket by source (direct → group → cascade). */
function groupByEmail(rows: AccessRowType[]): EmailGroup[] {
  const byEmail = new Map<string, AccessRowType[]>()
  for (const row of rows) {
    const bucket = byEmail.get(row.email)
    if (bucket) {
      bucket.push(row)
    } else {
      byEmail.set(row.email, [row])
    }
  }
  return Array.from(byEmail.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([email, groupRows]) => ({
      email,
      rows: [...groupRows].sort(
        (a, b) => SOURCE_ORDER[a.source] - SOURCE_ORDER[b.source],
      ),
    }))
}

interface AccessTableProps {
  rows: AccessRowType[]
  /**
   * Where an inherited (`cascade`) row comes from, e.g. "workspace Acme" or
   * "tenant Lupid". Omit to show just "Inherited".
   */
  inheritedFrom?: (row: AccessRowType) => string
}

export function AccessTable({ rows, inheritedFrom }: AccessTableProps) {
  const [filter, setFilter] = useState("")
  const [source, setSource] = useState<SourceFilterValue>("all")

  const counts = useMemo(
    () => ({
      direct: rows.filter((r) => r.source === "direct").length,
      group: rows.filter((r) => r.source === "group").length,
      inherited: rows.filter((r) => r.source === "cascade").length,
    }),
    [rows],
  )

  const grouped = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    const filtered = rows.filter((r) => {
      if (source !== "all" && r.source !== FILTER_SOURCE[source]) return false
      if (!needle) return true
      return (
        r.email.toLowerCase().includes(needle) ||
        r.role.toLowerCase().includes(needle) ||
        humanizeRole(r.role).toLowerCase().includes(needle)
      )
    })
    return groupByEmail(filtered)
  }, [rows, filter, source])

  const narrowed = filter.trim() !== "" || source !== "all"

  return (
    <div className="space-y-3" data-testid="access-table">
      <div className="flex flex-wrap items-center gap-2">
        <SourceFilter
          value={source}
          onChange={setSource}
          counts={counts}
          testId="access-source-filter"
        />
        <Input
          type="search"
          placeholder="Filter by email or role…"
          aria-label="Filter by email or role"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="max-w-xs"
          data-testid="access-filter"
        />
      </div>
      {grouped.length === 0 ? (
        <EmptyState
          icon={Users}
          title={
            narrowed
              ? "No access grants match this filter"
              : "No one has access yet"
          }
          description={
            narrowed
              ? "Try a different source, email or role."
              : "People given a role — directly, through a group, or inherited — will appear here."
          }
        />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Member</TableHead>
              <TableHead>Role</TableHead>
              <TableHead>Source</TableHead>
              <TableHead>Granted</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {grouped.map((group) => (
              <Fragment key={group.email}>
                {group.rows.map((row, idx) => {
                  const inherited = row.source === "cascade"
                  return (
                    <TableRow
                      key={`${row.email}-${row.source}-${row.role}-${row.group_id ?? "none"}-${row.granted_at}`}
                      data-testid="access-row"
                      data-source={row.source}
                    >
                      <TableCell
                        className={cn(
                          "font-medium",
                          inherited ? "text-fg-secondary" : "text-foreground",
                        )}
                      >
                        {idx === 0 ? group.email : ""}
                      </TableCell>
                      <TableCell
                        className={cn(inherited && "text-fg-secondary")}
                      >
                        {humanizeRole(row.role)}
                      </TableCell>
                      <TableCell>
                        <SourceBadge row={row} inheritedFrom={inheritedFrom} />
                      </TableCell>
                      <TableCell
                        className="text-fg-secondary"
                        title={new Date(row.granted_at).toLocaleString()}
                      >
                        {formatDistanceToNow(row.granted_at)}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </Fragment>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  )
}

function SourceBadge({
  row,
  inheritedFrom,
}: {
  row: AccessRowType
  inheritedFrom?: (row: AccessRowType) => string
}) {
  if (row.source === "direct") {
    return (
      <Badge variant="secondary" data-testid="source-direct">
        Direct
      </Badge>
    )
  }
  if (row.source === "group") {
    return (
      <Badge variant="outline" data-testid="source-group">
        <Users aria-hidden />
        {row.group_id != null ? (
          <Link
            href={`/tenant/groups/${row.group_id}`}
            className="underline-offset-2 hover:underline"
          >
            {row.group_name ?? "Group"}
          </Link>
        ) : (
          (row.group_name ?? "Group")
        )}
      </Badge>
    )
  }
  const from = inheritedFrom?.(row)
  return (
    <span className="flex flex-col gap-0.5" data-testid="source-cascade">
      <Badge variant="ghost" className="px-0">
        Inherited
      </Badge>
      {from && <span className="text-meta text-fg-tertiary">from {from}</span>}
    </span>
  )
}
