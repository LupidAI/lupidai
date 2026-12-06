/**
 * Workspace audit page (R12c, issue #4) — mounts the shared <EventExplorer>
 * in workspace scope, addressed by the workspace UUID (the events route
 * takes `Path<Uuid>`, so the slug would 400).
 */
import { render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Workspace } from "@/lib/types"

const explorerSpy = vi.fn()
vi.mock("@/components/events/event-explorer", () => ({
  EventExplorer: (props: { scope: { kind: string; workspaceId?: string } }) => {
    explorerSpy(props)
    return <div data-testid="workspace-audit-mounted">{`${props.scope.kind}:${props.scope.workspaceId ?? ""}`}</div>
  },
}))

const workspace: Workspace = {
  workspace_id: "ws-1",
  name: "Alpha",
  slug: "alpha",
  cascade_tenant_admins: false,
  project_count: 1,
  member_count: 1,
  created_at: "2026-05-01T00:00:00.000Z",
}
vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({ workspace }),
}))

import WorkspaceAuditPage from "@/app/(dashboard)/workspaces/[ws]/audit/page"

beforeEach(() => {
  explorerSpy.mockReset()
})

describe("WorkspaceAuditPage", () => {
  it("mounts the event explorer in workspace scope by UUID", async () => {
    render(<WorkspaceAuditPage />)
    expect(await screen.findByTestId("workspace-audit-mounted")).toHaveTextContent("workspace:ws-1")
    expect(explorerSpy).toHaveBeenCalledWith(
      expect.objectContaining({ scope: { kind: "workspace", workspaceId: "ws-1" } }),
    )
  })
})
