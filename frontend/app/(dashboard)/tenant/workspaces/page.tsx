"use client"

/**
 * Workspaces admin list.
 *
 * The admin view shows ONLY name / owner / project_count / member_count /
 * created_at / status. Description and "Enter workspace" affordances are
 * deliberately absent.
 *
 * `created_by_email` is optional on `WorkspaceAdminWire` (the admin path
 * omits it); the `?? "—"` fallback prevents blank cells.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"

import { api } from "@/lib/api"
import { WorkspaceStatusBadge } from "@/components/workspace-status-badge"
import { WorkspaceRowActions } from "@/components/workspace-row-actions"

export default function TenantWorkspacesPage() {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""

  const { data, isLoading, error } = useQuery({
    queryKey: ["workspaces", "list", "all"],
    queryFn: () => api.workspaces.list({ include: "all" }),
    staleTime: 30_000,
  })

  const workspaces = data?.workspaces ?? []

  return (
    <div>
      <header className="flex items-center justify-between mb-4">
        <div>
          <h1 className="text-2xl font-semibold">Workspaces</h1>
          <p className="text-sm text-muted-foreground mt-1">
            Tenant-wide admin view of all workspaces.
          </p>
        </div>
        <Link
          href="/workspaces/new"
          className="inline-flex items-center px-3 py-1.5 rounded bg-primary text-primary-foreground text-sm hover:bg-primary/90"
          data-testid="tenant-new-workspace"
        >
          + New workspace
        </Link>
      </header>

      {error ? (
        <div className="rounded border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive mb-4">
          Failed to load workspaces: {error instanceof Error ? error.message : "unknown error"}
        </div>
      ) : null}

      <div className="rounded border border-border overflow-hidden">
        <table className="w-full text-sm" data-testid="tenant-workspaces-table">
          <thead className="bg-muted/40 text-xs uppercase text-muted-foreground">
            <tr>
              <th className="text-left px-3 py-2">Name</th>
              <th className="text-left px-3 py-2">Owner</th>
              <th className="text-right px-3 py-2">Projects</th>
              <th className="text-right px-3 py-2">Members</th>
              <th className="text-left px-3 py-2">Created</th>
              <th className="text-left px-3 py-2">Status</th>
              <th className="text-right px-3 py-2">Actions</th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={7} className="px-3 py-6 text-center text-muted-foreground">
                  Loading…
                </td>
              </tr>
            ) : workspaces.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-6 text-center text-muted-foreground">
                  No workspaces in this tenant.
                </td>
              </tr>
            ) : (
              workspaces.map((ws) => (
                <tr
                  key={ws.workspace_id}
                  className="border-t border-border"
                  data-testid={`tenant-workspace-row-${ws.slug}`}
                >
                  <td className="px-3 py-2 font-medium">{ws.name}</td>
                  <td className="px-3 py-2 text-muted-foreground">
                    {ws.created_by_email ?? "—"}
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums">
                    {ws.project_count}
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums">
                    {ws.member_count}
                  </td>
                  <td className="px-3 py-2 text-muted-foreground">
                    {new Date(ws.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-3 py-2">
                    <WorkspaceStatusBadge status={ws.status} />
                  </td>
                  <td className="px-3 py-2 text-right">
                    <div className="inline-flex justify-end">
                      <WorkspaceRowActions ws={ws} tenantId={tenantId} />
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
