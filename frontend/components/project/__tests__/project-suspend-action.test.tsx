/**
 * W3-T3 — `useProjectSuspendAction` feeds the project header's ⋯ menu:
 * Suspend (destructive, confirmed through ConfirmActionDialog, W1-T8
 * mutation) or Resume while suspended, and nothing where it would have no
 * effect or can't be offered yet.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { PageHeader } from "@/components/page-header"
import type { Agent, Project } from "@/lib/types"

const suspendMutateAsync = vi.fn()
const activateMutate = vi.fn()
let allowed: Set<string> | undefined = new Set(["ProjectSettingsWrite"])

vi.mock("@/hooks/use-agent-actions", () => ({
  useAgentActions: () => ({
    suspend: { mutateAsync: suspendMutateAsync, isPending: false },
    activate: { mutate: activateMutate, isPending: false },
  }),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: allowed }),
}))

import { useProjectSuspendAction } from "../project-suspend-action"

const PROJECT: Project = {
  project_id: "p1",
  workspace_id: "w1",
  tenant_id: "t1",
  name: "Support bot",
  slug: "support-bot",
  archetype: "general" as Project["archetype"],
  agent_id: "a1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
}

function agent(overrides: Partial<Agent> = {}): Agent {
  return {
    agent_id: "a1",
    name: "support-agent",
    owner_email: "o@example.com",
    status: "active",
    trust_level: "medium",
    framework: "langchain",
    purpose: "",
    declared_tools: [],
    data_classes: [],
    version: 1,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  } as Agent
}

function Harness({ project, agent }: { project: Project; agent: Agent | undefined }) {
  const action = useProjectSuspendAction({ workspaceId: "w1", project, agent })
  return (
    <>
      <PageHeader testId="ph" title={project.name} overflowActions={action.overflowActions} />
      {action.dialog}
      <output data-testid="halted">{action.haltedStatus ?? "none"}</output>
    </>
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  allowed = new Set(["ProjectSettingsWrite"])
  suspendMutateAsync.mockResolvedValue({})
})

describe("useProjectSuspendAction", () => {
  it("puts Suspend in the overflow menu and only mutates after confirmation", async () => {
    render(<Harness project={PROJECT} agent={agent()} />)
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
    fireEvent.click(screen.getByTestId("ph-overflow"))
    const item = await screen.findByTestId("project-header-suspend")
    expect(item).toHaveAttribute("data-variant", "destructive")
    fireEvent.click(item)
    expect(suspendMutateAsync).not.toHaveBeenCalled()

    const dialog = await screen.findByTestId("project-suspend-dialog")
    expect(dialog).toHaveTextContent("Suspend support-agent?")
    expect(dialog).toHaveTextContent(
      "Its tokens are revoked and every action is denied until you resume it.",
    )
    expect(dialog).not.toHaveTextContent("Enrolled devices")
    fireEvent.click(screen.getByTestId("project-suspend-dialog-cancel"))
    await waitFor(() => expect(screen.queryByTestId("project-suspend-dialog")).toBeNull())
    expect(suspendMutateAsync).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId("ph-overflow"))
    fireEvent.click(await screen.findByTestId("project-header-suspend"))
    fireEvent.click(await screen.findByTestId("project-suspend-dialog-confirm"))
    await waitFor(() => expect(suspendMutateAsync).toHaveBeenCalledTimes(1))
  })

  it("offers Resume (activate) while the agent is suspended", async () => {
    render(<Harness project={PROJECT} agent={agent({ status: "suspended" })} />)
    expect(screen.getByTestId("halted")).toHaveTextContent("suspended")
    fireEvent.click(screen.getByTestId("ph-overflow"))
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
    fireEvent.click(await screen.findByTestId("project-header-resume"))
    expect(activateMutate).toHaveBeenCalledTimes(1)
  })

  it("offers nothing until the agent status is known, or without ProjectSettingsWrite", () => {
    const { rerender } = render(<Harness project={PROJECT} agent={undefined} />)
    expect(screen.queryByTestId("ph-overflow")).toBeNull()
    allowed = new Set()
    rerender(<Harness project={PROJECT} agent={agent()} />)
    expect(screen.queryByTestId("ph-overflow")).toBeNull()
  })

  it.each(["quarantined", "decommissioned"] as const)("offers nothing for a %s agent", (status) => {
    render(<Harness project={PROJECT} agent={agent({ status })} />)
    expect(screen.queryByTestId("ph-overflow")).toBeNull()
  })

  it("offers nothing without an agent, or for an endpoint device agent", () => {
    const { rerender } = render(<Harness project={{ ...PROJECT, agent_id: null }} agent={undefined} />)
    expect(screen.queryByTestId("ph-overflow")).toBeNull()
    rerender(<Harness project={{ ...PROJECT, kind: "endpoint" }} agent={agent({ framework: "device" })} />)
    expect(screen.queryByTestId("ph-overflow")).toBeNull()
  })

  it("offers Suspend for an endpoint project's declared agent and says devices are unaffected", async () => {
    render(<Harness project={{ ...PROJECT, kind: "endpoint" }} agent={agent()} />)
    fireEvent.click(screen.getByTestId("ph-overflow"))
    fireEvent.click(await screen.findByTestId("project-header-suspend"))
    const dialog = await screen.findByTestId("project-suspend-dialog")
    expect(dialog).toHaveTextContent("Enrolled devices are not affected")
  })
})
