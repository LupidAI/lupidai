/**
 * UX-18 — the project header Suspend button performs a real mutation behind a
 * confirmation, offers Resume while suspended, and is hidden where it would
 * have no effect (endpoint device / declared principals).
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Agent, Project } from "@/lib/types"

const suspendMock = vi.fn()
const activateMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      suspend: (...a: unknown[]) => suspendMock(...a),
      activate: (...a: unknown[]) => activateMock(...a),
      kill: vi.fn(),
      rotate: vi.fn(),
      quarantine: vi.fn(),
    },
  },
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

import { ProjectSuspendControl } from "../project-suspend-control"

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
  }
}

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  vi.clearAllMocks()
  suspendMock.mockResolvedValue(agent({ status: "suspended" }))
  activateMock.mockResolvedValue(agent())
})

describe("ProjectSuspendControl", () => {
  it("suspends only after the confirmation names the agent and its effect", async () => {
    wrap(<ProjectSuspendControl workspaceId="w1" project={PROJECT} agent={agent()} />)
    fireEvent.click(screen.getByTestId("project-header-suspend"))
    expect(suspendMock).not.toHaveBeenCalled()

    const dialog = await screen.findByTestId("project-suspend-dialog")
    expect(dialog).toHaveTextContent("Suspend support-agent?")
    expect(dialog).toHaveTextContent(
      "Its tokens are revoked and every action is denied until you resume it.",
    )

    fireEvent.click(screen.getByTestId("project-suspend-confirm"))
    await waitFor(() => expect(suspendMock).toHaveBeenCalledWith("w1", "p1", "a1"))
  })

  it("offers Resume (activate) while the agent is suspended", async () => {
    wrap(
      <ProjectSuspendControl
        workspaceId="w1"
        project={PROJECT}
        agent={agent({ status: "suspended" })}
      />,
    )
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
    fireEvent.click(screen.getByTestId("project-header-resume"))
    await waitFor(() => expect(activateMock).toHaveBeenCalledWith("w1", "p1", "a1"))
  })

  it("renders nothing on an endpoint project (device / declared principal)", () => {
    // No QueryClientProvider: the hidden path must not mount any hooks.
    const { container } = render(
      <ProjectSuspendControl
        workspaceId="w1"
        project={{ ...PROJECT, kind: "endpoint" }}
        agent={agent({ framework: "device" })}
      />,
    )
    expect(container).toBeEmptyDOMElement()
    const declared = render(
      <ProjectSuspendControl
        workspaceId="w1"
        project={{ ...PROJECT, kind: "endpoint" }}
        agent={undefined}
      />,
    )
    expect(declared.container).toBeEmptyDOMElement()
  })

  it("renders nothing until the agent status is known", () => {
    // W1P-T2: the agent query is still loading — showing Suspend here would
    // be wrong for an agent that is actually suspended or quarantined.
    // No QueryClientProvider: the loading path must not mount any hooks.
    const { container } = render(
      <ProjectSuspendControl workspaceId="w1" project={PROJECT} agent={undefined} />,
    )
    expect(container).toBeEmptyDOMElement()
  })

  it.each(["quarantined", "decommissioned"] as const)(
    "renders nothing for a %s agent",
    (status) => {
      const { container } = render(
        <ProjectSuspendControl workspaceId="w1" project={PROJECT} agent={agent({ status })} />,
      )
      expect(container).toBeEmptyDOMElement()
    },
  )

  it("shows the right action once the agent loads", () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const { rerender } = render(
      <QueryClientProvider client={qc}>
        <ProjectSuspendControl workspaceId="w1" project={PROJECT} agent={undefined} />
      </QueryClientProvider>,
    )
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
    expect(screen.queryByTestId("project-header-resume")).toBeNull()
    rerender(
      <QueryClientProvider client={qc}>
        <ProjectSuspendControl
          workspaceId="w1"
          project={PROJECT}
          agent={agent({ status: "suspended" })}
        />
      </QueryClientProvider>,
    )
    expect(screen.getByTestId("project-header-resume")).toBeInTheDocument()
    expect(screen.queryByTestId("project-header-suspend")).toBeNull()
  })

  it("renders nothing without an agent", () => {
    const { container } = render(
      <ProjectSuspendControl
        workspaceId="w1"
        project={{ ...PROJECT, agent_id: null }}
        agent={undefined}
      />,
    )
    expect(container).toBeEmptyDOMElement()
  })
})
