"use client"

/**
 * Active break-glass grants widget.
 *
 * Mounts on `/tenant` (above the tier/quota placeholder). Self-hides
 * when there are no active grants — empty state is the no-op. Polls
 * every 60s. Backend gates `GET /tenant/break-glass/active` on
 * `Action::TenantRead` so no extra `<ActionGate>` wrapper is needed.
 *
 * Null-safety:
 *   - `workspace_name === null` (workspace hard-deleted but grant not
 *     yet swept) → render "(deleted workspace)" and skip the link.
 *   - `expires_at === null` → render "—" instead of crashing
 *     `new Date(null)`.
 *
 * The list response intentionally omits `reason`; the widget footer
 * points operators to `/tenant/audit` for the full grant context.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { KeyIcon } from "lucide-react"

import { api } from "@/lib/api"

export function BreakGlassActiveWidget() {
  const { data } = useQuery({
    queryKey: ["tenant", "break-glass-active"],
    queryFn: () => api.tenant.breakGlassActive(),
    refetchInterval: 60_000,
  })

  if (!data?.active_grants?.length) return null

  return (
    <div
      className="mt-6 border rounded p-4 bg-amber-50 dark:bg-amber-950/30"
      data-testid="break-glass-active-widget"
    >
      <h3 className="font-medium mb-2 flex items-center">
        <KeyIcon className="h-4 w-4 mr-2" />
        Active break-glass grants ({data.active_grants.length})
      </h3>
      <table className="w-full text-sm" data-testid="break-glass-active-table">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th className="font-medium py-1">Operator</th>
            <th className="font-medium py-1">Workspace</th>
            <th className="font-medium py-1">Granted</th>
            <th className="font-medium py-1">Expires</th>
          </tr>
        </thead>
        <tbody>
          {data.active_grants.map((g) => (
            <tr
              key={g.grant_id}
              data-testid={`break-glass-row-${g.grant_id}`}
              className="border-t"
            >
              <td className="py-1">{g.operator_email}</td>
              <td className="py-1">
                {g.workspace_name ? (
                  <Link
                    href={`/workspaces/${g.workspace_id}`}
                    className="underline"
                  >
                    {g.workspace_name}
                  </Link>
                ) : (
                  <span className="text-muted-foreground italic">
                    (deleted workspace)
                  </span>
                )}
              </td>
              <td className="py-1">
                {new Date(g.granted_at).toLocaleString()}
              </td>
              <td className="py-1">
                {g.expires_at ? new Date(g.expires_at).toLocaleString() : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="text-xs text-muted-foreground mt-2">
        Reasons are recorded in the audit log per grant — see{" "}
        <Link href="/tenant/audit" className="underline">
          /tenant/audit
        </Link>
        .
      </div>
    </div>
  )
}
