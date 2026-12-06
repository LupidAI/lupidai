/**
 * GOV-7 — Policy simulator matrix mode RTL test.
 *
 * Enables matrix mode, fills a 2×2 (actions × resources) grid, mocks
 * `api.policies.simulate` to alternate Allow/Deny, and asserts:
 *   1. the grid renders exactly N = actions × resources cells with the right
 *      testids,
 *   2. each cell reflects the alternating outcome (Allow/Deny) via its
 *      `data-outcome` attribute and label,
 *   3. principal dimensions (customer_id / user_tier / capabilities) are
 *      threaded into the simulate request `context`.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { PolicySimResult, PolicySimulateRequest, Project } from "@/lib/types"

// ── Mocks ────────────────────────────────────────────────────────────────────

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: "agent-uuid-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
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

beforeEach(() => {
  vi.clearAllMocks()
  agentsListMock.mockResolvedValue({
    agents: [{ agent_id: PROJECT.agent_id, name: "acme-copilot", declared_tools: [] }],
    total: 1,
    offset: 0,
    limit: 200,
  })
  policiesListMock.mockResolvedValue({ policies: [], total: 0 })
  getForAgentMock.mockResolvedValue({ policy: "permit(principal, action, resource);" })
  // Alternate Allow / Deny by call order so the grid shows a mixed surface.
  let calls = 0
  simulateMock.mockImplementation((): Promise<PolicySimResult> => {
    const allow = calls % 2 === 0
    calls++
    return Promise.resolve(
      allow
        ? { outcome: "Allow" as const }
        : { outcome: "Deny" as const, rule_id: "forbid-0", reason: "denied by policy" },
    )
  })
})

describe("GOV-7 policy simulator matrix mode", () => {
  it("renders an N-cell allow/deny grid with alternating outcomes", async () => {
    render(wrap(<PoliciesPage />))

    // Wait for the editor to hydrate so the simulator tab is live.
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalled())

    // Fill principal dimensions.
    fireEvent.change(screen.getByTestId("sim-principal-customer-id"), {
      target: { value: "acme.com" },
    })
    fireEvent.change(screen.getByTestId("sim-principal-user-tier"), {
      target: { value: "enterprise" },
    })
    fireEvent.change(screen.getByTestId("sim-principal-capabilities"), {
      target: { value: "cap.http, cap.mcp" },
    })

    // Enable matrix mode.
    fireEvent.click(screen.getByTestId("sim-matrix-toggle"))

    // A 2×2 grid → 4 simulate calls / 4 cells.
    fireEvent.change(screen.getByTestId("sim-matrix-actions"), {
      target: { value: "http.get, http.post" },
    })
    fireEvent.change(screen.getByTestId("sim-matrix-resources"), {
      target: { value: "api.stripe.com, github" },
    })

    const runBtn = screen.getByRole("button", { name: /run matrix/i })
    fireEvent.click(runBtn)

    // Grid renders with exactly 4 cells.
    await waitFor(() => expect(simulateMock).toHaveBeenCalledTimes(4))
    await screen.findByTestId("sim-matrix-grid")

    const cells = [
      "sim-matrix-cell-http.get-api.stripe.com",
      "sim-matrix-cell-http.get-github",
      "sim-matrix-cell-http.post-api.stripe.com",
      "sim-matrix-cell-http.post-github",
    ]
    for (const id of cells) {
      expect(screen.getByTestId(id)).toBeInTheDocument()
    }

    // Cells resolve to an Allow/Deny outcome (alternating), never left pending.
    await waitFor(() => {
      const outcomes = cells.map(
        (id) => screen.getByTestId(id).getAttribute("data-outcome"),
      )
      expect(outcomes.every((o) => o === "Allow" || o === "Deny")).toBe(true)
      expect(outcomes).toContain("Allow")
      expect(outcomes).toContain("Deny")
    })

    // Principal dimensions were threaded into the request context.
    const body = simulateMock.mock.calls[0][2] as PolicySimulateRequest
    expect(body.context).toEqual({
      customer_id: "acme.com",
      user_tier: "enterprise",
      capabilities: ["cap.http", "cap.mcp"],
    })
  })

  it("caps the grid at 6×6 and warns on truncation", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {})
    render(wrap(<PoliciesPage />))
    await waitFor(() => expect(getForAgentMock).toHaveBeenCalled())

    fireEvent.click(screen.getByTestId("sim-matrix-toggle"))
    // 7 actions × 7 resources = 49 requested; must cap to 6×6 = 36 calls.
    fireEvent.change(screen.getByTestId("sim-matrix-actions"), {
      target: { value: "a1 a2 a3 a4 a5 a6 a7" },
    })
    fireEvent.change(screen.getByTestId("sim-matrix-resources"), {
      target: { value: "r1 r2 r3 r4 r5 r6 r7" },
    })

    fireEvent.click(screen.getByRole("button", { name: /run matrix/i }))

    await waitFor(() => expect(simulateMock).toHaveBeenCalledTimes(36))
    expect(warnSpy).toHaveBeenCalled()
    warnSpy.mockRestore()
  })
})
