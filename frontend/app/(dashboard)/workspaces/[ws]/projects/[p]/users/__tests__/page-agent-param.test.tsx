/**
 * The project Users page honours `?agent=<id>` so the agent page's
 * Users deep link (and its legacy `?tab=users` redirect) keeps showing
 * the opened agent's own end users — e.g. a device agent — instead of falling
 * back to the project's declared agent.
 */
import { render } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const panelProps = vi.fn()
let search = new URLSearchParams()

vi.mock("next/navigation", () => ({
  useSearchParams: () => search,
}))

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { workspace_id: "ws-1", project_id: "p-1", agent_id: "declared-agent" },
  }),
}))

vi.mock("@/components/users/users-panel", () => ({
  UsersPanel: (props: Record<string, unknown>) => {
    panelProps(props)
    return null
  },
}))

import UsersPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/users/page"

describe("UsersPage ?agent= scoping", () => {
  beforeEach(() => {
    panelProps.mockClear()
  })

  it("passes ?agent= through to the panel as agentId", () => {
    search = new URLSearchParams("agent=device-agent-7")
    render(<UsersPage />)
    expect(panelProps).toHaveBeenLastCalledWith(
      expect.objectContaining({ ws: "ws-1", p: "p-1", agentId: "device-agent-7" }),
    )
  })

  it("leaves agentId undefined without ?agent= so the panel uses the project agent", () => {
    search = new URLSearchParams()
    render(<UsersPage />)
    expect(panelProps).toHaveBeenLastCalledWith(
      expect.objectContaining({ agentId: undefined }),
    )
  })

  it("treats an empty ?agent= as absent", () => {
    search = new URLSearchParams("agent=")
    render(<UsersPage />)
    expect(panelProps).toHaveBeenLastCalledWith(
      expect.objectContaining({ agentId: undefined }),
    )
  })
})
