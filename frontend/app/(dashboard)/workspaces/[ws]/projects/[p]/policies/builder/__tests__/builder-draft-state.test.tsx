/**
 * UX-19 — the builder must never label a draft as applied.
 *
 * Hydrate with the agent's bound policy (→ "Applied", rail shows the bound
 * text) → add a template → the rail shows the draft source, the "Applied"
 * chip is gone and the amber "Draft · not applied" chip is shown. A
 * successful Apply flips it back to "Applied".
 *
 * The xyflow canvas is mocked to render its toolbar, the Cedar it would put
 * in the rail (`appliedCedar ?? draft`) and a button that drops a template.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { DeclarativeRule, Project } from "@/lib/types"

const AGENT = "fff46fd5-0000-4000-8000-000000000001"
const BOUND = 'permit(principal, action == Action::"http.get", resource);'

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: AGENT,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
}

const TEMPLATE_RULE = {
  effect: "forbid",
  action: "http.delete",
} as unknown as DeclarativeRule

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: { addons: {} } }),
}))

vi.mock("@/components/permission-gate", () => ({
  PermissionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

vi.mock("@/components/policy-canvas", () => ({
  PolicyCanvas: ({
    toolbar,
    appliedCedar,
    rules,
    rawBlocks,
    onTemplate,
  }: {
    toolbar: ReactNode
    appliedCedar: string | null
    rules: unknown[]
    rawBlocks: { id: string; source: string }[]
    onTemplate: (extra: DeclarativeRule[]) => void
  }) => (
    <div>
      {toolbar}
      <pre data-testid="mock-rail">
        {appliedCedar !== null
          ? `APPLIED:${appliedCedar}`
          : `DRAFT:${rules.length} rules + ${rawBlocks.map((b) => b.id).join(",")}`}
      </pre>
      <button type="button" onClick={() => onTemplate([TEMPLATE_RULE])}>
        drop template
      </button>
    </div>
  ),
  DEFAULT_TEMPLATES: [],
}))

const handleProposalOutcome = vi.fn()
vi.mock("@/hooks/use-proposal-outcome-toast", () => ({
  handleProposalOutcome: (...a: unknown[]) => handleProposalOutcome(...a),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const getForAgentMock = vi.fn()
const updateForProjectMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: { listDefaults: vi.fn().mockResolvedValue({ capabilities: [] }) },
    agents: { get: vi.fn().mockResolvedValue({ name: "acme-agent" }) },
    workspaces: { agents: { list: vi.fn().mockResolvedValue({ agents: [] }) } },
    mcp: { servers: { list: vi.fn().mockResolvedValue({ servers: [] }) } },
    policies: {
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
      updateForProject: (...a: unknown[]) => updateForProjectMock(...a),
      applyDeclarative: vi.fn(),
      list: vi.fn().mockResolvedValue({ policies: [] }),
    },
  },
}))

vi.mock("@/lib/policy-dsl", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/policy-dsl")>()
  return {
    ...actual,
    // The template rule above is a stand-in; compile it to fixed Cedar so the
    // test doesn't depend on the DSL's exact rule shape.
    compileClientSide: (spec: { rules: unknown[] }) => ({
      ok: true,
      issues: [],
      cedar: spec.rules.length
        ? 'forbid(principal, action == Action::"http.delete", resource);'
        : "",
    }),
  }
})

import PolicyBuilderPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/builder/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  getForAgentMock.mockResolvedValue({ agent_id: AGENT, policy: BOUND })
  updateForProjectMock.mockResolvedValue({ outcome: "applied_live" })
  handleProposalOutcome.mockImplementation(
    (_raw: unknown, opts: { onApplied?: () => void }) => opts.onApplied?.(),
  )
})

describe("UX-19 builder draft vs applied", () => {
  it("hydrate → add a template → rail shows the draft and the applied chip is gone", async () => {
    render(wrap(<PolicyBuilderPage />))

    // Hydrated: the bound policy is what's applied.
    await waitFor(() =>
      expect(screen.getByTestId("mock-rail")).toHaveTextContent(`APPLIED:${BOUND}`),
    )
    expect(screen.getByTestId("builder-applied-chip")).toHaveTextContent("Applied")
    expect(screen.queryByTestId("builder-draft-chip")).toBeNull()

    fireEvent.click(screen.getByRole("button", { name: "drop template" }))

    await waitFor(() =>
      expect(screen.getByTestId("mock-rail")).toHaveTextContent(
        "DRAFT:1 rules + existing-policy",
      ),
    )
    expect(screen.queryByTestId("builder-applied-chip")).toBeNull()
    expect(screen.getByTestId("builder-draft-chip")).toHaveTextContent(
      "Draft · not applied",
    )
  })

  it("W6P-T7: the Currently bound chip uses the ok status tokens (AA in dark), not a fixed hex", async () => {
    render(wrap(<PolicyBuilderPage />))
    const chip = await screen.findByTestId("builder-currently-bound")
    expect(chip).toHaveTextContent("Currently bound")
    expect(chip.className).toContain("--status-ok-fg")
    expect(chip.className).toContain("--status-ok-bg")
    expect(chip.getAttribute("style") ?? "").not.toMatch(/3a7045|58,\s*112,\s*69/i)
    // Colour is paired with an icon (plan §2 principle 3).
    expect(chip.querySelector("svg")).not.toBeNull()
  })

  it("a successful Apply turns the draft back into Applied", async () => {
    render(wrap(<PolicyBuilderPage />))
    await waitFor(() => expect(screen.getByTestId("builder-applied-chip")).toBeInTheDocument())

    fireEvent.click(screen.getByRole("button", { name: "drop template" }))
    await waitFor(() => expect(screen.getByTestId("builder-draft-chip")).toBeInTheDocument())

    fireEvent.click(screen.getByRole("button", { name: /apply policy/i }))

    await waitFor(() => expect(updateForProjectMock).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByTestId("builder-applied-chip")).toBeInTheDocument())
    expect(screen.queryByTestId("builder-draft-chip")).toBeNull()
    expect(screen.getByTestId("mock-rail")).toHaveTextContent(
      'APPLIED:forbid(principal, action == Action::"http.delete", resource);',
    )
  })
})
