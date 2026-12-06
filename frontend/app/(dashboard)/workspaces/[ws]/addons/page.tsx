"use client"

/**
 * Workspace Add-ons page (UX-51).
 *
 * Backend routes: `GET /workspaces/:ws/addons`, `PATCH/DELETE
 * /workspaces/:ws/addons/:id` (`crates/agentum-api/src/routes/addons.rs`),
 * via `api.addons.{getWorkspace,patchWorkspace}`.
 *
 * Workspace overrides sit BELOW project and ABOVE tenant in the inheritance
 * chain (project > workspace > tenant > catalog). The card's state pill says
 * where an "On" add-on comes from ("From tenant default", "On by default");
 * turning one on here pins a workspace-level override that every project in
 * the workspace inherits unless it overrides it.
 *
 * Renders the shared `<AddonsMarketplaceView>` with
 * `scope={{ kind: "workspace" }}`; the card dispatches to
 * `api.addons.patchWorkspace` and gates on the workspace-plane actions
 * (`WorkspaceAddonEnable|Disable|Configure`). The card reads the full
 * effective map back from the `["addons","effective","workspace",wsId]`
 * query cache, so we populate exactly that key here.
 */

import { useQuery, useQueryClient } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { AddonCatalogResponse, EffectiveAddonsResponse } from "@/lib/types"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { AddonsMarketplaceView } from "@/components/integrations/marketplace"

export default function WorkspaceAddonsPage() {
  const { workspace } = useWorkspaceContext()
  const wsId = workspace.workspace_id
  const queryClient = useQueryClient()

  // Catalog is static — 1h staleTime. No `?kind=` filter at workspace scope
  // (kind is a project-level concept); show the full catalog.
  const catalogQuery = useQuery<AddonCatalogResponse>({
    queryKey: ["addons", "catalog", "any"],
    queryFn: () => api.addons.getCatalog(),
    staleTime: 60 * 60 * 1000,
  })

  // Workspace-effective state. The `source` field distinguishes a
  // workspace-pinned override from a value inherited off the tenant default.
  const effectiveQuery = useQuery<EffectiveAddonsResponse>({
    queryKey: ["addons", "effective", "workspace", wsId],
    queryFn: () => api.addons.getWorkspace(wsId),
    enabled: !!wsId,
  })

  const onMutated = () => {
    void queryClient.invalidateQueries({
      queryKey: ["addons", "effective", "workspace", wsId],
    })
  }

  const error = (catalogQuery.error ?? effectiveQuery.error) as Error | null

  return (
    <AddonsMarketplaceView
      scope={{ kind: "workspace", id: wsId }}
      catalog={catalogQuery.data?.addons ?? []}
      effective={effectiveQuery.data?.addons}
      loading={catalogQuery.isLoading || effectiveQuery.isLoading}
      error={error}
      onRetry={() => {
        void catalogQuery.refetch()
        void effectiveQuery.refetch()
      }}
      onMutated={onMutated}
      description={
        <>
          Features for every project in{" "}
          <span className="font-medium text-foreground">{workspace.name}</span>.
          A project can override them.
        </>
      }
      rootTestId="workspace-addons-page"
      testIdPrefix="workspace-addons"
    />
  )
}
