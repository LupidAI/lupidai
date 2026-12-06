/**
 * UX-47 (W4-T6) — Capabilities page: kind guard, plain subtitle and the
 * example-row empty state.
 *
 *   * endpoint projects render the locked "Capabilities apply to SDK agents"
 *     EmptyState instead of the manager (same `allowedKinds` as the nav);
 *   * agent projects show the plain-language subtitle and, with an empty
 *     registry, the example row + "Use in a policy rule" link to the builder.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project, ProjectKind } from "@/lib/types"

const state: { kind: ProjectKind } = { kind: "agent" }

function project(): Project {
  return {
    project_id: "proj-1",
    workspace_id: "ws-1",
    tenant_id: "11111111-1111-1111-1111-111111111111",
    name: "Acme Copilot",
    slug: "acme",
    archetype: "general" as Project["archetype"],
    agent_id: "agent-uuid-1",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind: state.kind,
  }
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: project(), effectiveAddons: { addons: {} } }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, role: "operator", isLoading: false }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const listDefaultsMock = vi.fn()
const agentGetMock = vi.fn()
const schemaMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: {
      listForScope: vi.fn(),
      listDefaults: (...a: unknown[]) => listDefaultsMock(...a),
      toggle: vi.fn(),
      resetOverride: vi.fn(),
      history: vi.fn(),
    },
    agents: {
      get: (...a: unknown[]) => agentGetMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
      scopes: vi.fn().mockResolvedValue({ entries: [] }),
    },
    revisions: {
      currentManifest: vi.fn().mockRejectedValue(new Error("no manifest")),
    },
  },
}))

import CapabilitiesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/capabilities/page"
import { PROJECT_NAV } from "@/lib/nav/config"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  state.kind = "agent"
  agentGetMock.mockResolvedValue({ name: "acme-copilot", agent_id: "agent-uuid-1" })
  schemaMock.mockResolvedValue({ scoping_dimension: "account_id" })
  listDefaultsMock.mockResolvedValue({
    tenant_id: "11111111-1111-1111-1111-111111111111",
    agent_name: "acme-copilot",
    capabilities: [],
  })
})

describe("CapabilitiesPage — kind guard (W4-T6)", () => {
  it("the nav config hides Capabilities on endpoint projects (shared allowedKinds)", () => {
    const item = PROJECT_NAV.flatMap((s) => s.items)
      .flatMap((i) => [i, ...(i.children ?? [])])
      .find((i) => i.id === "capabilities")
    expect(item?.allowedKinds).toBeDefined()
    expect(item?.allowedKinds).not.toContain("endpoint")
  })

  it("renders the locked EmptyState on an endpoint project and never mounts the manager", () => {
    state.kind = "endpoint"
    render(wrap(<CapabilitiesPage />))
    const guard = screen.getByTestId("capabilities-kind-guard")
    expect(guard).toHaveAttribute("data-tone", "locked")
    expect(guard).toHaveTextContent("Capabilities apply to SDK agents")
    expect(screen.getByTestId("capabilities-kind-guard-devices")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/proj-1/devices",
    )
    expect(screen.queryByTestId("capability-manager")).not.toBeInTheDocument()
    expect(listDefaultsMock).not.toHaveBeenCalled()
    // Page wrapper test-id is kept either way.
    expect(screen.getByTestId("capabilities-page")).toBeInTheDocument()
  })

  it("shows the plain subtitle and the example-row empty state on an agent project", async () => {
    render(wrap(<CapabilitiesPage />))
    expect(screen.getByTestId("capability-manager")).toBeInTheDocument()
    expect(screen.getByTestId("capabilities-subtitle")).toHaveTextContent(
      "Feature switches you can turn on or off per customer, such as cap.refunds.",
    )
    expect(screen.queryByText(/Spec-3/)).not.toBeInTheDocument()

    const empty = await screen.findByTestId("capabilities-empty")
    expect(empty).toHaveTextContent("No capabilities yet")
    const example = screen.getByTestId("capabilities-empty-example")
    expect(example).toHaveTextContent("Refunds")
    expect(example).toHaveTextContent("cap.refunds")
    expect(example.querySelector('[role="switch"]')).not.toBeNull()
    expect(screen.getByTestId("capabilities-empty-policy-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/proj-1/policies/builder",
    )
    // Operator CTA keeps its test-id.
    expect(screen.getByTestId("add-capability-empty-btn")).toBeInTheDocument()
  })
})
