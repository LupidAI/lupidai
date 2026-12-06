"use client"

/**
 * Redirect helper for legacy add-on URLs. Pushes the operator to the
 * Add-ons page of the right scope:
 *   - project   → `/workspaces/{ws}/projects/{p}/integrations`
 *   - workspace → `/workspaces/{ws}/addons`
 *   - tenant    → `/workspaces` (there is no tenant-wide Add-ons page;
 *                 tenant defaults are changed per workspace)
 *
 * The old target (`/integrations?scope=…`) was deleted when add-ons became
 * project/workspace pages, so the previous behaviour landed on a 404.
 */

import { useEffect } from "react"
import { useRouter } from "next/navigation"

import type { ScopeKind } from "@/lib/actions"

/** Where a legacy add-on URL for `scope` should land. */
export function marketplaceHref(
  scope: ScopeKind,
  id?: string,
  workspaceId?: string,
): string {
  switch (scope) {
    case "project":
      return workspaceId && id
        ? `/workspaces/${workspaceId}/projects/${id}/integrations`
        : workspaceId
          ? `/workspaces/${workspaceId}/addons`
          : "/workspaces"
    case "workspace":
      return id ? `/workspaces/${id}/addons` : "/workspaces"
    case "tenant":
      return "/workspaces"
  }
}

export function RedirectToMarketplace({
  scope,
  id,
  workspaceId,
}: {
  scope: ScopeKind
  /** The project id (project scope) or workspace id (workspace scope). */
  id?: string
  /** Required for project scope: the project's workspace. */
  workspaceId?: string
}) {
  const router = useRouter()
  useEffect(() => {
    router.replace(marketplaceHref(scope, id, workspaceId))
  }, [scope, id, workspaceId, router])

  return (
    <div
      className="flex items-center justify-center p-8 text-body text-fg-secondary"
      data-testid="redirect-to-marketplace"
      role="status"
    >
      Opening Add-ons…
    </div>
  )
}
