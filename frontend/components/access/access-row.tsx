"use client"

/**
 * Single row of the "Who can access this?" panel.
 *
 * Renders one `AccessRow` from the effective-access endpoints.
 * The `source` badge tells the operator *why* this grant exists:
 *   - `direct`  → a member grant on this scope            → <Badge default>
 *   - `group`   → resolved through a group membership      → <Badge outline> + link
 *   - `cascade` → inherited from the parent (tenant/ws)    → <Badge ghost>
 *
 * `group_id` / `group_name` are nullable (the resolver only populates them
 * for `group` rows, and even then defensively) — guard `group_id != null`
 * before rendering the cross-scope link to `/tenant/groups/{id}`.
 *
 * When several grants share an email the table renders them as consecutive
 * rows; only the first row in a group prints the email cell (`isFirst`) so
 * the provenance reads as one logical operator with multiple sources.
 */

import Link from "next/link"

import { Badge } from "@/components/ui/badge"
import { TableCell, TableRow } from "@/components/ui/table"
import { formatDistanceToNow } from "@/lib/utils"
import type { AccessRow as AccessRowType } from "@/lib/types"

export function AccessRow({
  row,
  isFirst,
  email,
}: {
  row: AccessRowType
  isFirst: boolean
  email: string
}) {
  return (
    <TableRow data-testid="access-row">
      <TableCell className="font-medium">{isFirst ? email : ""}</TableCell>
      <TableCell>{row.role}</TableCell>
      <TableCell>
        {row.source === "direct" && (
          <Badge variant="default" data-testid="source-direct">
            direct
          </Badge>
        )}
        {row.source === "group" &&
          (row.group_id != null ? (
            <Badge variant="outline" data-testid="source-group">
              via Group{" "}
              <Link
                href={`/tenant/groups/${row.group_id}`}
                className="underline underline-offset-2 hover:text-foreground"
              >
                {row.group_name ?? row.group_id}
              </Link>
            </Badge>
          ) : (
            <Badge variant="outline" data-testid="source-group">
              via Group
            </Badge>
          ))}
        {row.source === "cascade" && (
          <Badge variant="ghost" data-testid="source-cascade">
            cascade
          </Badge>
        )}
      </TableCell>
      <TableCell className="text-muted-foreground">
        {formatDistanceToNow(row.granted_at)}
      </TableCell>
    </TableRow>
  )
}
