/**
 * Endpoint projects keep their live Cedar policy on the per-device agent
 * (the shield-proxy Gate-2 principal), not on the project agent. The
 * Policies page must let an operator open and edit that policy.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

// ── Mocks ────────────────────────────────────────────────────────────────────

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "endpoint",
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT }),
}))

vi.mock("@/lib/project-path", () => ({
  useProjectBasePath: () => "/workspaces/ws-1/projects/proj-1",
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, isAdmin: true, role: "admin", isLoading: false }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}))

const simulateMock = vi.fn()
const agentsListMock = vi.fn()
const policiesListMock = vi.fn()
const getForAgentMock = vi.fn()
const reloadMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      simulate: (...a: unknown[]) => simulateMock(...a),
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
    },
    workspaces: {
      agents: { list: (...a: unknown[]) => agentsListMock(...a) },
    },
    tenant: {
      policies: { reload: (...a: unknown[]) => reloadMock(...a) },
    },
  },
}))

import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

// ── Helpers ──────────────────────────────────────────────────────────────────

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const DEVICE_AGENT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
  agentsListMock.mockResolvedValue({
    agents: [
      { agent_id: PROJECT.agent_id, name: "sre-agent", declared_tools: [] },
      { agent_id: DEVICE_AGENT, name: "device:ip-172-31-11-49", declared_tools: [] },
    ],
    total: 2,
    offset: 0,
    limit: 200,
  })
  policiesListMock.mockResolvedValue({
    policies: [{ name: `${DEVICE_AGENT}.cedar`, size_bytes: 120, author_mode: "manual" }],
    total: 1,
  })
  getForAgentMock.mockImplementation((id: string) =>
    Promise.resolve(
      id === DEVICE_AGENT
        ? { agent_id: id, policy: "// device policy\npermit(principal, action, resource);" }
        : { agent_id: id, policy: null },
    ),
  )
})

function editorHas(text: string): boolean {
  return Array.from(document.querySelectorAll("textarea")).some((t) => t.value.includes(text))
}

describe("endpoint project — the Policies page opens the DEVICE agent (J-5)", () => {
  it("defaults to the device agent the engine enforces, not the project agent", async () => {
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(DEVICE_AGENT))
    await waitFor(() => expect(editorHas("permit(principal, action, resource)")).toBe(true))
    expect(getForAgentMock).not.toHaveBeenCalledWith(PROJECT.agent_id)
    // The default needs no deep link.
    expect(window.location.search).toBe("?view=cedar")
  })

  it("keeps a selector to switch to the project agent and back", async () => {
    render(wrap(<PoliciesPage />))
    // W4-T1: the picker is a ui/select with two-line items (name + whether
    // the device enforces that agent's policy).
    const trigger = await screen.findByTestId("policy-agent-select")
    await waitFor(() => expect(trigger).toHaveTextContent("ip-172-31-11-49"))
    // Issue #27: names, not IDs: the `device:` namespace prefix never shows.
    expect(trigger).not.toHaveTextContent("device:")
    expect(screen.getByTestId("policy-agent-enforcement")).toHaveTextContent("Enforced on device")
    fireEvent.click(trigger)
    const projectOpt = await screen.findByTestId(`policy-agent-option-${PROJECT.agent_id}`)
    expect(projectOpt).toHaveTextContent("Not enforced (placeholder)")
    const deviceOpt = screen.getByTestId(`policy-agent-option-${DEVICE_AGENT}`)
    expect(deviceOpt).toHaveTextContent("Enforced on device")
    expect(deviceOpt).toHaveTextContent("ip-172-31-11-49")
    expect(deviceOpt).not.toHaveTextContent("device:")
    expect(projectOpt).toHaveTextContent("sre-agent")
    fireEvent.keyDown(projectOpt, { key: "Enter" })
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(PROJECT.agent_id))
    expect(window.location.search).toBe(`?view=cedar&agent=${PROJECT.agent_id}`)
    expect(await screen.findByTestId("policy-placeholder-note")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("policy-agent-select"))
    fireEvent.keyDown(await screen.findByTestId(`policy-agent-option-${DEVICE_AGENT}`), { key: "Enter" })
    await waitFor(() => expect(screen.getByTestId("policy-agent-select")).toHaveTextContent("ip-172-31-11-49"))
    expect(window.location.search).toBe("?view=cedar")
    expect(screen.queryByTestId("policy-placeholder-note")).not.toBeInTheDocument()
  })

  it("issue #27: the Files rail names the device agent by hostname, not `device:<host>`", async () => {
    render(wrap(<PoliciesPage />))
    const list = await screen.findByTestId("policies-tab-list")
    const files = await waitFor(() => {
      const t = Array.from(list.querySelectorAll<HTMLElement>('[data-slot="tabs-trigger"]')).find((el) =>
        (el.textContent ?? "").startsWith("Files"),
      )
      expect(t).toBeDefined()
      return t as HTMLElement
    })
    fireEvent.click(files)
    const row = await screen.findByTestId(`policy-file-row-${DEVICE_AGENT}.cedar`)
    await waitFor(() => expect(row).toHaveTextContent("ip-172-31-11-49"))
    expect(row).not.toHaveTextContent("device:ip-172-31-11-49")
  })

  it("honours a ?agent= deep link to the project agent", async () => {
    window.history.replaceState(null, "", `/x?agent=${PROJECT.agent_id}`)
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(PROJECT.agent_id))
    expect(getForAgentMock).not.toHaveBeenCalledWith(DEVICE_AGENT)
  })

  it("ignores a ?agent= deep link to an agent outside this project (falls back to the device agent)", async () => {
    const outsider = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    window.history.replaceState(null, "", `/x?agent=${outsider}`)
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(DEVICE_AGENT))
    expect(getForAgentMock).not.toHaveBeenCalledWith(outsider)
  })

  it("falls back to the project agent when the endpoint project has no device-agent policy yet", async () => {
    policiesListMock.mockResolvedValue({ policies: [], total: 0 })
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(PROJECT.agent_id))
  })

  it("X-3: the icon-only Export button has an accessible name", async () => {
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(editorHas("permit(principal, action, resource)")).toBe(true))
    expect(await screen.findByRole("button", { name: /export/i })).toBeInTheDocument()
  })

  it("P-6: widens the split to the xl breakpoint so Shell commands isn't cramped at 1024px", async () => {
    render(wrap(<PoliciesPage />))
    const editor = await screen.findByTestId("policy-editor-card")
    expect(editor.className).toMatch(/xl:col-span-8/)
    expect(editor.className).not.toMatch(/lg:col-span-8/)
  })

  it("a non-endpoint project still opens the project agent", async () => {
    PROJECT.kind = "agent"
    try {
      render(wrap(<PoliciesPage />))
      await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(PROJECT.agent_id))
      // The device-agent banner link is still offered.
      const btn = await screen.findByTestId(`open-agent-policy-${DEVICE_AGENT}`)
      fireEvent.click(btn)
      await waitFor(() => expect(getForAgentMock).toHaveBeenCalledWith(DEVICE_AGENT))
      expect(window.location.search).toBe(`?view=cedar&agent=${DEVICE_AGENT}`)
    } finally {
      PROJECT.kind = "endpoint"
    }
  })
})
