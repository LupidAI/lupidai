"use client"

/**
 * GOV-4 (Wave-2.5, READ-ONLY) — workspace cross-agent drift-review route.
 *
 * A thin mount for `<DriftReviewBoard>`, which fans out over the workspace's
 * agents (via `api.projects.list`) and rolls up each agent's observed-but-
 * undeclared tools + observed-but-ungranted MCP into a single board. Read-only:
 * bulk promote is deferred to Wave 3 (per-agent RBAC + Revisions orchestrator).
 *
 * `workspace_id` comes from `useWorkspaceContext()` (populated by the workspace
 * layout), matching the sibling Posture route. Gated on `WorkspaceAuditRead` —
 * the nearest workspace-level audit-read action (the per-agent drift endpoints
 * this board fans out to are Cedar-gated `ProjectAuditRead`; reading drift is
 * an audit read). The board is wrapped in the same `<ActionGate>` the "Drift"
 * tab gates on, so an operator never lands on a page whose fetches 403.
 */

import { ActionGate } from "@/components/action-gate"
import { DriftReviewBoard } from "@/components/workspace/drift-review-board"
import { useWorkspaceContext } from "@/contexts/workspace-context"

export default function WorkspaceDriftReviewPage() {
  const { workspace } = useWorkspaceContext()
  const wsId = workspace.workspace_id

  return (
    <div data-testid="drift-review-page">
      <header className="mb-6">
        <h1 className="text-2xl font-semibold">Drift review</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Observed-but-undeclared tools and ungranted MCP across this
          workspace&apos;s agents. Review drift at a glance, then drill into an
          agent to promote or grant.
        </p>
      </header>

      <ActionGate
        action="WorkspaceAuditRead"
        scope={{ kind: "workspace", id: wsId }}
        fallback="show-readonly"
      >
        <DriftReviewBoard wsId={wsId} />
      </ActionGate>
    </div>
  )
}
