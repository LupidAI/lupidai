"use client"

/**
 * Workspace context provider.
 *
 * Loaded server-side in `app/(dashboard)/workspaces/[ws]/layout.tsx` so the
 * full `Workspace` record (including `my_role`, `cascade_tenant_admins`,
 * counts) is available to every nested module without a refetch.
 *
 * Hook shape is a contract downstream consumers rely on:
 *   - the members page (`[ws]/members/page.tsx`) reads `workspace.workspace_id`,
 *     `workspace.slug`, `workspace.my_role`.
 *   - the tenant-section nav explicitly does NOT consume this; it
 *     mounts under `/tenant/*` which never enters this provider.
 */

import { createContext, useContext } from "react"
import type { Workspace } from "@/lib/types"

interface WorkspaceContextValue {
  workspace: Workspace
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null)

export function WorkspaceContextProvider({
  workspace,
  children,
}: {
  workspace: Workspace
  children: React.ReactNode
}) {
  return (
    <WorkspaceContext.Provider value={{ workspace }}>
      {children}
    </WorkspaceContext.Provider>
  )
}

/**
 * Read the current workspace. Throws if called outside a
 * `WorkspaceContextProvider` — that's a routing bug, not user error.
 */
export function useWorkspaceContext(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext)
  if (!ctx) {
    throw new Error(
      "useWorkspaceContext() called outside <WorkspaceContextProvider>. " +
        "This hook is only valid inside /workspaces/[ws]/* routes.",
    )
  }
  return ctx
}
