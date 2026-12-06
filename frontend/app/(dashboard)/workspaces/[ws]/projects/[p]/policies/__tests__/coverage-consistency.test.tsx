/**
 * W5-T10 (UX-23 contradiction class): the Coverage tab's headline ratio,
 * progress bar, summary line and "All agents have a policy file" banner must
 * agree. On an endpoint project the project agent is a placeholder (not
 * enforced anywhere) — it is excluded from the "without policy" list, so it
 * must also be excluded from the denominator and shown as "not counted".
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
const OTHER_AGENT = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

const PROJECT_AGENT_ROW = { agent_id: PROJECT.agent_id, name: "r06-agent-250", declared_tools: [] }
const DEVICE_AGENT_ROW = { agent_id: DEVICE_AGENT, name: "device:ip-172-31-11-49", declared_tools: [] }

function agentsResponse(agents: Array<Record<string, unknown>>) {
  return { agents, total: agents.length, offset: 0, limit: 200 }
}

beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
  agentsListMock.mockResolvedValue(agentsResponse([PROJECT_AGENT_ROW, DEVICE_AGENT_ROW]))
  policiesListMock.mockResolvedValue({
    policies: [{ name: `${DEVICE_AGENT}.cedar`, size_bytes: 120, author_mode: "manual" }],
    total: 1,
  })
  getForAgentMock.mockResolvedValue({
    agent_id: DEVICE_AGENT,
    policy: "// device policy\npermit(principal, action, resource);",
  })
})

async function openCoverage(): Promise<void> {
  render(wrap(<PoliciesPage />))
  const trigger = await screen.findByTestId("policies-tab-coverage")
  fireEvent.click(trigger)
  await screen.findByTestId("coverage-ratio")
}

function barWidth(): string {
  return (screen.getByTestId("coverage-bar") as HTMLElement).style.width
}

describe("W5-T10 — Coverage numbers and banner agree", () => {
  it("excludes the placeholder from the denominator, so 1 / 1 · 100% matches the all-covered banner", async () => {
    await openCoverage()
    await waitFor(() => expect(screen.getByTestId("coverage-ratio")).toHaveTextContent("1 / 1"))
    expect(barWidth()).toBe("100%")

    const summary = screen.getByTestId("coverage-summary")
    expect(summary).toHaveTextContent("100% of registered agents have a policy file")
    expect(summary).toHaveTextContent("not counted: 1 placeholder")

    // The placeholder is still shown — just not counted.
    expect(screen.getByTestId(`agent-placeholder-${PROJECT.agent_id}`)).toHaveTextContent(
      "Not enforced (placeholder)",
    )
    expect(screen.queryByTestId(`agent-without-policy-${PROJECT.agent_id}`)).not.toBeInTheDocument()

    expect(screen.getByTestId("coverage-all-covered")).toHaveTextContent(
      "All counted agents have a policy file",
    )
  })

  it("never shows the all-covered banner while the ratio is below 100%", async () => {
    agentsListMock.mockResolvedValue(
      agentsResponse([
        PROJECT_AGENT_ROW,
        DEVICE_AGENT_ROW,
        { agent_id: OTHER_AGENT, name: "billing-bot", declared_tools: [] },
      ]),
    )
    await openCoverage()
    await waitFor(() => expect(screen.getByTestId("coverage-ratio")).toHaveTextContent("1 / 2"))
    expect(barWidth()).toBe("50%")
    expect(screen.getByTestId("coverage-summary")).toHaveTextContent("50% of registered agents")
    expect(screen.getByTestId(`agent-without-policy-${OTHER_AGENT}`)).toBeInTheDocument()
    expect(screen.queryByTestId("coverage-all-covered")).not.toBeInTheDocument()
  })

  it("a non-endpoint project has no placeholder: every agent counts and the banner says plain 'All agents'", async () => {
    PROJECT.kind = "agent"
    try {
      policiesListMock.mockResolvedValue({
        policies: [
          { name: `${PROJECT.agent_id}.cedar`, size_bytes: 80, author_mode: "manual" },
          { name: `${DEVICE_AGENT}.cedar`, size_bytes: 120, author_mode: "manual" },
        ],
        total: 2,
      })
      await openCoverage()
      await waitFor(() => expect(screen.getByTestId("coverage-ratio")).toHaveTextContent("2 / 2"))
      expect(barWidth()).toBe("100%")
      expect(screen.getByTestId("coverage-summary")).not.toHaveTextContent("not counted")
      expect(screen.queryByTestId("coverage-placeholder-agents")).not.toBeInTheDocument()
      expect(screen.getByTestId("coverage-all-covered")).toHaveTextContent("All agents have a policy file")
    } finally {
      PROJECT.kind = "endpoint"
    }
  })
})
