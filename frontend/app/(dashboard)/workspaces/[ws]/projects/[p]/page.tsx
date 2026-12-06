"use client"

/**
 * Project home with kind-fork between SDK and endpoint planes.
 *
 * Forks at the top of the render:
 *   - `project.kind === "endpoint"` → `<EndpointProjectHome />`.
 *   - `project.kind === "infra"` → `<InfraProjectHome />` (W3-S5 stub; infra
 *     ≈ agent behaviour for now).
 *   - otherwise → `<AgentProjectHome />` (the SDK home, in
 *     `components/project/AgentProjectHome.tsx`).
 *
 * Backward-compat: `project.kind` is typed optional on the TS side because
 * older test fixtures and stale cached responses may omit it. Migration
 * 133 stamps every backend row, so this fallback should never fire in
 * steady state — `kind ?? "agent"` is purely defensive.
 */

import { AgentProjectHome } from "@/components/project/AgentProjectHome"
import { EndpointProjectHome } from "@/components/endpoint/EndpointProjectHome"
import { InfraProjectHome } from "@/components/infra/InfraProjectHome"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import type { ProjectKind } from "@/lib/types"

export default function ProjectHomePage() {
  const { project, effectiveAddons } = useProjectContext()
  const { workspace } = useWorkspaceContext()
  const kind: ProjectKind = project.kind ?? "agent"

  const home =
    kind === "endpoint" ? (
      <EndpointProjectHome
        project={project}
        workspaceId={workspace.workspace_id}
        effectiveAddons={effectiveAddons}
      />
    ) : kind === "infra" ? (
      <InfraProjectHome
        project={project}
        workspaceId={workspace.workspace_id}
      />
    ) : (
      <AgentProjectHome
        project={project}
        workspaceId={workspace.workspace_id}
        effectiveAddons={effectiveAddons}
      />
    )

  // X-2: match the gutter every other project-scoped page uses (e.g.
  // Policies' `p-4`) — this page previously rendered flush to the left edge.
  return <div>{home}</div>
}
