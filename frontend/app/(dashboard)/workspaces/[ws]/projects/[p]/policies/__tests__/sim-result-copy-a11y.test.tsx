/**
 * X-3 — the "Copy JSON" icon-only button in the single-run simulation result
 * panel has no accessible name (axe `button-name`, critical). It's wrapped
 * in a `Tooltip`, but base-ui's `TooltipTrigger`/`TooltipContent` wiring
 * only produces `aria-describedby`, not an accessible *name* — the visible
 * tooltip text is never exposed as the button's name.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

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
      policies: { reload: vi.fn() },
    },
  },
}))

import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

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
  simulateMock.mockResolvedValue({ outcome: "Allow" })
})

describe("policy simulator — single-run result panel", () => {
  it("gives the Copy JSON icon button an accessible name (X-3)", async () => {
    render(wrap(<PoliciesPage />))

    await waitFor(() => expect(getForAgentMock).toHaveBeenCalled())

    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "http.get" } })
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "api.stripe.com" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))

    await screen.findByText("Request permitted")

    expect(screen.getByRole("button", { name: /copy result as json/i })).toBeInTheDocument()
  })
})
