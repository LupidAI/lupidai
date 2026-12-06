/**
 * Workspace picker (`/workspaces`).
 *
 * N-2 — a superadmin (or any tenant admin+) with no direct per-workspace
 * membership row has `my_role: undefined`; the card fell back to the literal
 * placeholder "member", directly contradicting its own cascade tooltip
 * ("Tenant admins inherit Workspace Admin"). Show the effective cascaded
 * role instead.
 *
 * W3-T2 — roles are humanised ("WorkspaceViewer" → "Viewer"), the slug is no
 * longer printed on the card, cards carry a status row, and an operator with
 * exactly one workspace is forwarded into it unless `?pick=1`.
 *
 * W3P-T2 — the card's agent / device counts are the workspace Agents page's
 * numbers: an endpoint project's declared agent and device agents are not
 * agents, and devices are enrolled devices.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { Workspace } from "@/lib/types"

const listMock = vi.fn()
const agentsListMock = vi.fn()
const hitlListMock = vi.fn()
const projectsListMock = vi.fn()
const projectAgentsListMock = vi.fn()
const devicesListMock = vi.fn()
const effectiveActionsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    me: {
      effectiveActions: (...a: unknown[]) => effectiveActionsMock(...a),
      home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }),
    },
    workspaces: {
      list: (...a: unknown[]) => listMock(...a),
      agents: { list: (...a: unknown[]) => agentsListMock(...a) },
      hitl: { list: (...a: unknown[]) => hitlListMock(...a) },
    },
    projects: { list: (...a: unknown[]) => projectsListMock(...a) },
    agents: { list: (...a: unknown[]) => projectAgentsListMock(...a) },
    devices: { list: (...a: unknown[]) => devicesListMock(...a) },
  },
}))

const authMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => authMock() }))

const replaceMock = vi.fn()
let searchParams = new URLSearchParams()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock, push: vi.fn(), prefetch: vi.fn() }),
  useSearchParams: () => searchParams,
  usePathname: () => "/workspaces",
}))

import WorkspacesSelectorPage from "@/app/(dashboard)/workspaces/page"
import { AccessDeniedBoundary } from "@/components/access-denied-boundary"
import { AccessDeniedError } from "@/lib/errors"

// Real workspace ids are UUIDs; the RBAC gate (useScopeActions) ignores anything else.
const WS1 = "11111111-1111-4111-8111-111111111111"

function grant(actions: string[]) {
  effectiveActionsMock.mockResolvedValue({
    tenant_id: "00000000-0000-0000-0000-000000000001",
    actions,
    role: null,
    expires_at: null,
    computed_at: "2026-11-26T00:00:00Z",
  })
}

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

function ws(overrides: Partial<Workspace>): Workspace {
  return {
    workspace_id: WS1,
    name: "Default Workspace",
    slug: "default",
    cascade_tenant_admins: true,
    project_count: 1,
    member_count: 1,
    created_at: "2026-01-01T00:00:00Z",
    ...overrides,
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  // The role tests are about the card, so show the picker even for one workspace.
  searchParams = new URLSearchParams("pick=1")
  agentsListMock.mockResolvedValue({ agents: [], total: 0, offset: 0, limit: 200 })
  hitlListMock.mockResolvedValue({ requests: [] })
  projectsListMock.mockResolvedValue({ projects: [] })
  projectAgentsListMock.mockResolvedValue({ agents: [], total: 0, offset: 0, limit: 200 })
  devicesListMock.mockResolvedValue({ devices: [], total: 0 })
  grant(["WorkspaceHitlView"])
})

describe("WorkspacesSelectorPage — role chip (N-2)", () => {
  it("shows the effective cascaded role for a tenant admin with no direct membership row", async () => {
    authMock.mockReturnValue({ isAdmin: true, isSuperAdmin: true, role: "superadmin" })
    listMock.mockResolvedValue({
      workspaces: [ws({ my_role: undefined })],
      total: 1,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByText(/admin \(via tenant\)/i)).toBeInTheDocument()
    expect(screen.queryByText(/^member$/i)).not.toBeInTheDocument()
  })

  it("humanises a directly-granted role", async () => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
    listMock.mockResolvedValue({
      workspaces: [ws({ my_role: "WorkspaceViewer", cascade_tenant_admins: true })],
      total: 1,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspace-card-role")).toHaveTextContent(/^Viewer$/)
    expect(screen.queryByText("WorkspaceViewer")).not.toBeInTheDocument()
  })
})

describe("WorkspacesSelectorPage — cards (W3-T2)", () => {
  it("does not print the slug on the card and shows the status row", async () => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
    listMock.mockResolvedValue({
      workspaces: [ws({ my_role: "WorkspaceOwner", slug: "acme-prod", project_count: 2 })],
      total: 1,
    })
    projectsListMock.mockResolvedValue({
      projects: [
        { project_id: "p-agent", workspace_id: WS1, name: "Bot", kind: "agent" },
        { project_id: "p-ep", workspace_id: WS1, name: "Laptops", kind: "endpoint" },
      ],
    })
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: "a", name: "bot", framework: "langchain" },
        { agent_id: "b", name: "device:host-1", framework: "device" },
      ],
      total: 2,
      offset: 0,
      limit: 200,
    })
    devicesListMock.mockResolvedValue({ devices: [{ device_id: "d1" }], total: 1 })
    hitlListMock.mockResolvedValue({
      requests: [
        { request_id: "r1", status: "pending", created_at: "2026-11-13T00:00:00Z" },
        { request_id: "r2", status: "approved", created_at: "2026-11-13T00:00:00Z" },
      ],
    })
    wrap(<WorkspacesSelectorPage />)

    const card = await screen.findByTestId("workspace-card-acme-prod")
    expect(card).toHaveTextContent("Owner")
    expect(card).toHaveTextContent("2 projects")
    expect(card).not.toHaveTextContent("acme-prod")
    expect(await screen.findByTestId("workspace-card-agents")).toHaveTextContent("1 agent")
    expect(screen.getByTestId("workspace-card-devices")).toHaveTextContent("1 device")
    expect(await screen.findByTestId("workspace-card-approvals")).toHaveTextContent("1 pending approval")
  })

  it("does not ask for approvals without WorkspaceHitlView at that workspace", async () => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
    listMock.mockResolvedValue({ workspaces: [ws({ my_role: "WorkspaceViewer" })], total: 1 })
    grant([])
    wrap(<WorkspacesSelectorPage />)

    await screen.findByTestId("workspace-card-default")
    await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalled())
    expect(hitlListMock).not.toHaveBeenCalled()
    expect(screen.queryByTestId("workspace-card-approvals")).toBeNull()
  })

  it("hides the approvals count when the read still fails (403)", async () => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
    listMock.mockResolvedValue({ workspaces: [ws({ my_role: "WorkspaceViewer" })], total: 1 })
    hitlListMock.mockRejectedValue(new Error("Request failed (403)"))
    wrap(<WorkspacesSelectorPage />)

    await screen.findByTestId("workspace-card-default")
    await waitFor(() => expect(hitlListMock).toHaveBeenCalled())
    expect(screen.queryByTestId("workspace-card-approvals")).toBeNull()
  })

  // Regression (upstream-sync console smoke, 26 Nov 2026): a workspace the
  // operator can list but not read made a card's count query 403, and the
  // global access-denied boundary replaced the whole picker.
  it("a card's 403 never replaces the picker with the access-denied panel", async () => {
    authMock.mockReturnValue({ isAdmin: true, isSuperAdmin: false, role: "admin" })
    listMock.mockResolvedValue({ workspaces: [ws({ my_role: undefined })], total: 1 })
    hitlListMock.mockRejectedValue(new AccessDeniedError("permission denied"))
    projectsListMock.mockRejectedValue(new AccessDeniedError("permission denied"))
    agentsListMock.mockRejectedValue(new AccessDeniedError("permission denied"))
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    render(
      <QueryClientProvider client={qc}>
        <AccessDeniedBoundary>
          <WorkspacesSelectorPage />
        </AccessDeniedBoundary>
      </QueryClientProvider>,
    )

    await screen.findByTestId("workspace-card-default")
    await waitFor(() => expect(hitlListMock).toHaveBeenCalled())
    await waitFor(() => expect(projectsListMock).toHaveBeenCalled())
    expect(screen.queryByText(/access denied/i)).toBeNull()
    expect(screen.getByTestId("workspace-card-default")).toBeInTheDocument()
    expect(screen.queryByTestId("workspace-card-approvals")).toBeNull()
  })
})

describe("WorkspacesSelectorPage — single-workspace forward (W3-T2)", () => {
  beforeEach(() => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
  })

  it("forwards into the only workspace", async () => {
    searchParams = new URLSearchParams()
    listMock.mockResolvedValue({ workspaces: [ws({ workspace_id: "ws-only" })], total: 1 })
    wrap(<WorkspacesSelectorPage />)

    await waitFor(() => expect(replaceMock).toHaveBeenCalledWith("/workspaces/ws-only"))
    expect(screen.queryByTestId("workspaces-grid")).toBeNull()
  })

  it("?pick=1 shows the picker instead", async () => {
    searchParams = new URLSearchParams("pick=1")
    listMock.mockResolvedValue({ workspaces: [ws({ workspace_id: "ws-only" })], total: 1 })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspaces-grid")).toBeInTheDocument()
    expect(replaceMock).not.toHaveBeenCalled()
  })

  it("does not forward with several workspaces", async () => {
    searchParams = new URLSearchParams()
    listMock.mockResolvedValue({
      workspaces: [ws({ workspace_id: "a", slug: "a" }), ws({ workspace_id: "b", slug: "b" })],
      total: 2,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspaces-grid")).toBeInTheDocument()
    expect(replaceMock).not.toHaveBeenCalled()
  })

  it("does not forward when there are no workspaces", async () => {
    searchParams = new URLSearchParams()
    listMock.mockResolvedValue({ workspaces: [], total: 0 })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByText("No workspaces yet")).toBeInTheDocument()
    expect(replaceMock).not.toHaveBeenCalled()
  })
})

describe("WorkspacesSelectorPage — honest agent / device counts (W3P-T2)", () => {
  beforeEach(() => {
    authMock.mockReturnValue({ isAdmin: false, isSuperAdmin: false, role: "operator" })
    listMock.mockResolvedValue({ workspaces: [ws({ slug: "r06" })], total: 1 })
  })

  it("an endpoint-only workspace: its declared agent is not an agent; devices are enrolled devices", async () => {
    projectsListMock.mockResolvedValue({
      projects: [{ project_id: "p-ep", workspace_id: WS1, name: "Laptops", kind: "endpoint" }],
    })
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: "declared", name: "r06-agent", framework: "" },
        { agent_id: "dev", name: "device:r06-host", framework: "device" },
      ],
      total: 2,
      offset: 0,
      limit: 200,
    })
    devicesListMock.mockResolvedValue({ devices: [{ device_id: "d1" }], total: 1 })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspace-card-agents")).toHaveTextContent(/^0 agents$/)
    expect(await screen.findByTestId("workspace-card-devices")).toHaveTextContent(/^1 device$/)
    expect(devicesListMock).toHaveBeenCalledWith({ workspace_id: WS1, project_id: "p-ep" })
    // Nothing to tell apart: no per-project agent fetch.
    expect(projectAgentsListMock).not.toHaveBeenCalled()
  })

  it("a mixed workspace subtracts the endpoint project's own agents", async () => {
    projectsListMock.mockResolvedValue({
      projects: [
        { project_id: "p-a", workspace_id: WS1, name: "Bot A", kind: "agent" },
        { project_id: "p-i", workspace_id: WS1, name: "Infra", kind: "infra" },
        { project_id: "p-ep", workspace_id: WS1, name: "Laptops", kind: "endpoint" },
      ],
    })
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: "a", name: "bot-a", framework: "langchain" },
        { agent_id: "i", name: "infra-bot", framework: "k8s" },
        { agent_id: "declared", name: "laptops-agent", framework: "" },
        { agent_id: "dev1", name: "device:h1", framework: "device" },
        { agent_id: "dev2", name: "device:h2", framework: "device" },
      ],
      total: 5,
      offset: 0,
      limit: 200,
    })
    projectAgentsListMock.mockImplementation((_ws: string, p: string) =>
      Promise.resolve(
        p === "p-ep"
          ? {
              agents: [
                { agent_id: "declared", name: "laptops-agent", framework: "" },
                { agent_id: "dev1", name: "device:h1", framework: "device" },
                { agent_id: "dev2", name: "device:h2", framework: "device" },
              ],
              total: 3,
              offset: 0,
              limit: 200,
            }
          : { agents: [], total: 0, offset: 0, limit: 200 },
      ),
    )
    // Three enrolled devices even though only two device agents exist.
    devicesListMock.mockResolvedValue({
      devices: [{ device_id: "d1" }, { device_id: "d2" }, { device_id: "d3" }],
      total: 3,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspace-card-agents")).toHaveTextContent(/^2 agents$/)
    expect(await screen.findByTestId("workspace-card-devices")).toHaveTextContent(/^3 devices$/)
    // Only the endpoint project is fanned out.
    expect(projectAgentsListMock).toHaveBeenCalledTimes(1)
    expect(projectAgentsListMock).toHaveBeenCalledWith(WS1, "p-ep", { limit: 200 })
  })

  it("an agent-only workspace keeps the index count and shows no devices", async () => {
    projectsListMock.mockResolvedValue({
      projects: [{ project_id: "p-a", workspace_id: WS1, name: "Bot", kind: "agent" }],
    })
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: "a", name: "bot", framework: "langchain" },
        { agent_id: "b", name: "bot-2", framework: "" },
      ],
      total: 2,
      offset: 0,
      limit: 200,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspace-card-agents")).toHaveTextContent(/^2 agents$/)
    expect(screen.queryByTestId("workspace-card-devices")).toBeNull()
    expect(projectAgentsListMock).not.toHaveBeenCalled()
    expect(devicesListMock).not.toHaveBeenCalled()
  })

  it("hides both counts when the project list can't be read (never guesses)", async () => {
    projectsListMock.mockRejectedValue(new Error("Request failed (403)"))
    agentsListMock.mockResolvedValue({
      agents: [{ agent_id: "a", name: "bot", framework: "langchain" }],
      total: 1,
      offset: 0,
      limit: 200,
    })
    wrap(<WorkspacesSelectorPage />)

    await screen.findByTestId("workspace-card-r06")
    await waitFor(() => expect(projectsListMock).toHaveBeenCalled())
    await waitFor(() => expect(agentsListMock).toHaveBeenCalled())
    expect(screen.queryByTestId("workspace-card-agents")).toBeNull()
    expect(screen.queryByTestId("workspace-card-devices")).toBeNull()
  })

  it("marks the agents count '+' when the index is truncated", async () => {
    projectsListMock.mockResolvedValue({
      projects: [{ project_id: "p-a", workspace_id: WS1, name: "Bot", kind: "agent" }],
    })
    agentsListMock.mockResolvedValue({
      agents: [{ agent_id: "a", name: "bot", framework: "langchain" }],
      total: 250,
      offset: 0,
      limit: 200,
    })
    wrap(<WorkspacesSelectorPage />)

    expect(await screen.findByTestId("workspace-card-agents")).toHaveTextContent(/^1\+ agents$/)
  })
})
