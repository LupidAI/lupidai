/**
 * POLR-7 — the policy builder's capability gate is a registry-backed Select,
 * NOT freeform text (the typo footgun the assessment flagged), and the builder
 * surfaces a template-first authoring step + a demoted raw-Cedar escape-hatch
 * toggle.
 *
 * The heavy xyflow canvas is mocked to render only its `toolbar` prop so we can
 * open the rule editor and assert the capability control without booting React
 * Flow.
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { CapabilityListResponse, Project } from "@/lib/types"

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
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: { addons: {} } }),
}))

vi.mock("@/components/permission-gate", () => ({
  PermissionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

// Render only the toolbar slot — that's where the "Add rule" menu lives — so
// the rule editor is reachable without React Flow.
vi.mock("@/components/policy-canvas", () => ({
  PolicyCanvas: ({ toolbar }: { toolbar: ReactNode }) => <div>{toolbar}</div>,
  DEFAULT_TEMPLATES: [],
}))

vi.mock("@/hooks/use-proposal-outcome-toast", () => ({
  handleProposalOutcome: vi.fn(),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const listDefaultsMock = vi.fn()
const agentGetMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: { listDefaults: (...a: unknown[]) => listDefaultsMock(...a) },
    agents: { get: (...a: unknown[]) => agentGetMock(...a) },
    workspaces: { agents: { list: vi.fn().mockResolvedValue({ agents: [] }) } },
    mcp: { servers: { list: vi.fn().mockResolvedValue({ servers: [] }) } },
    policies: {
      getForAgent: vi.fn().mockResolvedValue({ agent_id: "agent-uuid-1", policy: "" }),
    },
  },
}))

import PolicyBuilderPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/builder/page"

const CATALOG: CapabilityListResponse = {
  tenant_id: PROJECT.tenant_id,
  agent_name: "acme-copilot",
  capabilities: [
    {
      id: "cap.tools.web_search",
      parent_id: null,
      display: "Web search",
      description: "Browsing",
      risk: "low",
      customer_visible: true,
      default: "enabled",
      effective: true,
      override_value: null,
    },
    {
      id: "cap.tools.send_email",
      parent_id: null,
      display: "Send email",
      description: "Email",
      risk: "high",
      customer_visible: true,
      default: "enabled",
      effective: true,
      override_value: null,
    },
  ],
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  agentGetMock.mockResolvedValue({ name: "acme-copilot", agent_id: PROJECT.agent_id })
  listDefaultsMock.mockResolvedValue(CATALOG)
})

describe("PolicyBuilderPage — POLR-7 authoring surface", () => {
  it("loads the capability catalog from the registry hook (agent name, not UUID)", async () => {
    render(wrap(<PolicyBuilderPage />))
    await waitFor(() => expect(listDefaultsMock).toHaveBeenCalled())
    expect(listDefaultsMock).toHaveBeenCalledWith(PROJECT.tenant_id, "acme-copilot")
  })

  it("surfaces the Templates gallery button and the demoted raw-Cedar toggle", async () => {
    render(wrap(<PolicyBuilderPage />))
    expect(await screen.findByTestId("policy-template-select")).toBeInTheDocument()
    expect(screen.getByTestId("policy-raw-cedar-toggle")).toBeInTheDocument()
    // Raw editor is demoted — its link is hidden until the toggle is flipped.
    expect(screen.queryByTestId("policy-raw-cedar-link")).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId("policy-raw-cedar-toggle"))
    expect(await screen.findByTestId("policy-raw-cedar-link")).toBeInTheDocument()
  })

  it("renders the capability gate as a registry Select, not a freeform text input", async () => {
    render(wrap(<PolicyBuilderPage />))
    // Open the rule editor via the toolbar's "Add rule ▾ → Add via form".
    fireEvent.click(await screen.findByTestId("builder-add-rule-menu"))
    fireEvent.click(await screen.findByRole("menuitem", { name: /add via form/i }))

    // The capability gate is now a Select (combobox) with the registry testid…
    const capSelect = await screen.findByTestId("policy-capability-select")
    expect(capSelect).toBeInTheDocument()

    // …and the old freeform text input is gone.
    expect(screen.queryByTestId("capability-required-input")).not.toBeInTheDocument()
  })
})
