/**
 * W3-T2 (UX-29) — workspace Agents inventory page (replaces the W2-T7
 * interim per-project link cards). Rows come from a fan-out over the
 * workspace's projects; filters are synced to the URL.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"

vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({ workspace: { workspace_id: WS, name: "Acme" } }),
}))

const projectsListMock = vi.fn()
const agentsListMock = vi.fn()
const devicesListMock = vi.fn()
const effectiveActionsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    me: { effectiveActions: (...a: unknown[]) => effectiveActionsMock(...a) },
    projects: { list: (...a: unknown[]) => projectsListMock(...a) },
    agents: { list: (...a: unknown[]) => agentsListMock(...a) },
    devices: { list: (...a: unknown[]) => devicesListMock(...a) },
  },
}))

const replaceMock = vi.fn()
let searchParams = new URLSearchParams()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock, push: vi.fn(), prefetch: vi.fn() }),
  useSearchParams: () => searchParams,
  usePathname: () => `/workspaces/${WS}/agents`,
}))

import WorkspaceAgentsPage from "../page"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

function project(id: string, name: string, kind?: "agent" | "endpoint" | "infra") {
  return { project_id: id, workspace_id: WS, name, slug: id, kind }
}

function grants(actions: string[]) {
  return { tenant_id: "t-1", actions, role: null, expires_at: null, computed_at: RECENT }
}

const RECENT = new Date(Date.now() - 60_000).toISOString()

// Braces matter: a function returned from beforeEach is run as teardown.
beforeEach(() => {
  vi.clearAllMocks()
  searchParams = new URLSearchParams()
  effectiveActionsMock.mockResolvedValue(grants(["WorkspaceRead", "WorkspaceProjectCreate"]))
  projectsListMock.mockResolvedValue({
    projects: [project("p-agent", "Support bot", "agent"), project("p-ep", "Laptops", "endpoint")],
  })
  agentsListMock.mockImplementation((_ws: string, pId: string) =>
    Promise.resolve({
      agents:
        pId === "p-agent"
          ? [{ agent_id: "a-1", name: "support-agent", status: "active", framework: "openai" }]
          : [{ agent_id: "a-dev", name: "device:quiet-box", status: "active", framework: "device" }],
      total: 1,
      offset: 0,
      limit: 200,
    }),
  )
  devicesListMock.mockResolvedValue({
    devices: [
      {
        device_id: "d-ok",
        machine_hostname: "busy-box",
        platform: "linux",
        installed_agents: [],
        status: "active",
        enrolled_at: RECENT,
        last_heartbeat_at: RECENT,
        policy_version: "v1",
      },
      {
        device_id: "d-silent",
        machine_hostname: "quiet-box",
        platform: "linux",
        installed_agents: [],
        status: "active",
        enrolled_at: RECENT,
        last_heartbeat_at: null,
        policy_version: "v1",
      },
    ],
    total: 2,
  })
})

describe("WorkspaceAgentsPage", () => {
  it("lists the agents and devices of every project", async () => {
    render(wrap(<WorkspaceAgentsPage />))

    expect(screen.getByRole("heading", { level: 1, name: "Agents" })).toBeInTheDocument()
    const agent = await screen.findByTestId("agent-inventory-name-a-1")
    expect(within(agent).getByTestId("entity-link-label")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/p-agent/agent?agent=a-1`,
    )
    const silent = await screen.findByTestId("agent-inventory-name-d-silent")
    expect(within(silent).getByTestId("entity-link-label")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/p-ep/devices/d-silent`,
    )
    expect(screen.getByTestId("agent-inventory-name-d-ok")).toBeInTheDocument()
    // The device agent is the device, not an extra row.
    expect(screen.queryByTestId("agent-inventory-name-a-dev")).toBeNull()

    expect(projectsListMock).toHaveBeenCalledWith(WS)
    expect(agentsListMock).toHaveBeenCalledWith(WS, "p-agent", { limit: 200 })
    expect(devicesListMock).toHaveBeenCalledWith({ workspace_id: WS, project_id: "p-ep" })
    // Agent projects don't fetch devices.
    expect(devicesListMock).toHaveBeenCalledTimes(1)
  })

  it("?status=silent filters to silent devices", async () => {
    searchParams = new URLSearchParams("status=silent")
    render(wrap(<WorkspaceAgentsPage />))

    expect(await screen.findByTestId("agent-inventory-name-d-silent")).toBeInTheDocument()
    expect(screen.queryByTestId("agent-inventory-name-d-ok")).toBeNull()
    expect(screen.queryByTestId("agent-inventory-name-a-1")).toBeNull()
    expect(screen.getByTestId("agent-inventory-status-d-silent")).toHaveTextContent("Silent")
  })

  it("keeps the other projects' rows when one project's list fails", async () => {
    devicesListMock.mockRejectedValue(new Error("boom"))
    render(wrap(<WorkspaceAgentsPage />))

    expect(await screen.findByTestId("agent-inventory-name-a-1")).toBeInTheDocument()
    expect(await screen.findByTestId("workspace-agents-partial")).toHaveTextContent("Laptops")
  })

  it("offers Create project and Enroll device when the projects have no agents", async () => {
    agentsListMock.mockResolvedValue({ agents: [], total: 0, offset: 0, limit: 200 })
    devicesListMock.mockResolvedValue({ devices: [], total: 0 })
    render(wrap(<WorkspaceAgentsPage />))

    expect(await screen.findByTestId("workspace-agents-empty")).toBeInTheDocument()
    expect(await screen.findByTestId("workspace-agents-create-project")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/new`,
    )
    expect(effectiveActionsMock).toHaveBeenCalledWith(
      { kind: "workspace", id: WS },
      expect.anything(),
    )
    expect(screen.getByTestId("workspace-agents-enroll-device")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/p-ep/devices`,
    )
  })

  it("shows an empty state with a create-project action when there are no projects", async () => {
    projectsListMock.mockResolvedValue({ projects: [] })
    render(wrap(<WorkspaceAgentsPage />))
    expect(await screen.findByTestId("workspace-agents-empty")).toBeInTheDocument()
    expect(await screen.findByTestId("workspace-agents-create-project")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/new`,
    )
  })

  describe("without WorkspaceProjectCreate (FR-T2)", () => {
    it("hides Create project from a workspace Viewer when there are no projects", async () => {
      effectiveActionsMock.mockResolvedValue(grants(["WorkspaceRead"]))
      projectsListMock.mockResolvedValue({ projects: [] })
      render(wrap(<WorkspaceAgentsPage />))
      const empty = await screen.findByTestId("workspace-agents-empty")
      await waitFor(() => expect(empty).toHaveTextContent(/Ask a workspace owner or admin/))
      expect(screen.queryByTestId("workspace-agents-create-project")).toBeNull()
      expect(within(empty).queryByRole("link")).toBeNull()
    })

    it("keeps Enroll device (existing endpoint project) but drops Create project", async () => {
      effectiveActionsMock.mockResolvedValue(grants(["WorkspaceRead"]))
      agentsListMock.mockResolvedValue({ agents: [], total: 0, offset: 0, limit: 200 })
      devicesListMock.mockResolvedValue({ devices: [], total: 0 })
      render(wrap(<WorkspaceAgentsPage />))
      expect(await screen.findByTestId("workspace-agents-enroll-device")).toHaveAttribute(
        "href",
        `/workspaces/${WS}/projects/p-ep/devices`,
      )
      expect(screen.queryByTestId("workspace-agents-create-project")).toBeNull()
    })

    it("does not fall back to /projects/new for Enroll device when there is no endpoint project", async () => {
      effectiveActionsMock.mockResolvedValue(grants(["WorkspaceRead"]))
      projectsListMock.mockResolvedValue({ projects: [project("p-agent", "Support bot", "agent")] })
      agentsListMock.mockResolvedValue({ agents: [], total: 0, offset: 0, limit: 200 })
      render(wrap(<WorkspaceAgentsPage />))
      const empty = await screen.findByTestId("workspace-agents-empty")
      await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalled())
      // Let the effective-actions query settle before asserting absence.
      await new Promise((r) => setTimeout(r, 0))
      expect(within(empty).queryByRole("link")).toBeNull()
      expect(screen.queryByTestId("workspace-agents-enroll-device")).toBeNull()
      expect(screen.queryByTestId("workspace-agents-create-project")).toBeNull()
    })

    it("hides the CTAs while the effective actions are still loading", async () => {
      effectiveActionsMock.mockReturnValue(new Promise(() => {}))
      projectsListMock.mockResolvedValue({ projects: [] })
      render(wrap(<WorkspaceAgentsPage />))
      expect(await screen.findByTestId("workspace-agents-empty")).toBeInTheDocument()
      expect(screen.queryByTestId("workspace-agents-create-project")).toBeNull()
    })

    it("hides the CTAs when the effective actions fail to load (fail closed)", async () => {
      effectiveActionsMock.mockRejectedValue(new Error("500 Internal Server Error"))
      projectsListMock.mockResolvedValue({ projects: [] })
      render(wrap(<WorkspaceAgentsPage />))
      expect(await screen.findByTestId("workspace-agents-empty")).toBeInTheDocument()
      await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalled())
      await new Promise((r) => setTimeout(r, 0))
      expect(screen.queryByTestId("workspace-agents-create-project")).toBeNull()
    })
  })

  it("shows an error state when the projects fail to load", async () => {
    projectsListMock.mockRejectedValue(new Error("boom"))
    render(wrap(<WorkspaceAgentsPage />))
    expect(await screen.findByTestId("workspace-agents-error")).toBeInTheDocument()
  })
})
