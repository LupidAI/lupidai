/**
 * R95-7 / R95-8 — builder `like` validation + enforced target agent.
 * Harness copied from builder-capability-select.test.tsx (POLR-7):
 *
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

import type { Project } from "@/lib/types"

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: "fff46fd5-0000-4000-8000-000000000001",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "endpoint",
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
const getForAgentMock = vi.fn()
const agentsListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: { listDefaults: (...a: unknown[]) => listDefaultsMock(...a) },
    agents: { get: (...a: unknown[]) => agentGetMock(...a) },
    workspaces: { agents: { list: (...a: unknown[]) => agentsListMock(...a) } },
    mcp: { servers: { list: vi.fn().mockResolvedValue({ servers: [] }) } },
    policies: {
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
      list: vi.fn().mockResolvedValue({
        policies: [
          { name: "fff46fd5-0000-4000-8000-000000000001.cedar" },
          { name: "698d7f42-0000-4000-8000-000000000002.cedar" },
        ],
      }),
    },
  },
}))

import PolicyBuilderPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/builder/page"
import { cedarLikeError } from "@/lib/cedar-like"

const DEVICE = "698d7f42-0000-4000-8000-000000000002"
const DECLARED = "fff46fd5-0000-4000-8000-000000000001"
const DEVICE_NAME = "device:r06-host-25095fa5"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  agentGetMock.mockResolvedValue({ name: "device:lupid-local-agent", agent_id: DEVICE })
  listDefaultsMock.mockResolvedValue({ tenant_id: PROJECT.tenant_id, agent_name: "x", capabilities: [] })
  getForAgentMock.mockResolvedValue({ agent_id: DEVICE, policy: "" })
  agentsListMock.mockResolvedValue({
    agents: [
      { agent_id: DEVICE, name: DEVICE_NAME },
      { agent_id: DECLARED, name: "sre-agent" },
    ],
  })
})

describe("R95-7 cedarLikeError", () => {
  it("rejects regex metacharacters and stray backslashes", () => {
    expect(cedarLikeError("/repos/(.*)/[a-z]+$")).toMatch(/only \* — not regex/)
    for (const bad of ["a|b", "^/x", "/x$", "a+", "a?", "{1}", "\\d"]) {
      expect(cedarLikeError(bad)).not.toBeNull()
    }
  })
  it("accepts * globs and the \\* escape", () => {
    expect(cedarLikeError("/repos/*/pulls")).toBeNull()
    expect(cedarLikeError("*@example.com")).toBeNull()
    expect(cedarLikeError("/literal\\*star")).toBeNull()
    expect(cedarLikeError("")).toBeNull()
  })
})

describe("R95-7 rule editor blocks regex in like fields", () => {
  it("shows an inline error and disables Add rule for a regex path glob", async () => {
    render(wrap(<PolicyBuilderPage />))
    // UX-42 — "Add via form" lives under the "Add rule" menu.
    fireEvent.click(await screen.findByTestId("builder-add-rule-menu"))
    fireEvent.click(await screen.findByRole("menuitem", { name: /add via form/i }))
    fireEvent.change(await screen.findByTestId("builder-host-input"), { target: { value: "api.github.com" } })
    const path = screen.getByTestId("builder-path-input")
    fireEvent.change(path, { target: { value: "/repos/(.*)/[a-z]+$" } })
    expect(screen.getByTestId("builder-path-error")).toHaveTextContent("not regex")
    expect(screen.getByRole("button", { name: "Add rule" })).toBeDisabled()
    fireEvent.change(path, { target: { value: "/repos/*/pulls" } })
    expect(screen.queryByTestId("builder-path-error")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Add rule" })).toBeEnabled()
  })
})

describe("R95-8 builder targets the enforcing agent", () => {
  it("defaults to the device agent on an endpoint project and warns on a non-enforcing pick", async () => {
    render(wrap(<PolicyBuilderPage />))
    const trigger = await screen.findByTestId("builder-target-agent")
    await waitFor(() => expect(trigger).toHaveTextContent(DEVICE_NAME))
    expect(getForAgentMock).toHaveBeenCalledWith(DEVICE)
    expect(getForAgentMock).not.toHaveBeenCalledWith(DECLARED)
    expect(screen.queryByTestId("builder-non-enforcing-warning")).not.toBeInTheDocument()
    expect(screen.getByTestId("builder-shell-hint")).toBeInTheDocument()

    // Base UI commits a selection on keyboard activation (a bare synthetic
    // click inside jsdom carries no pointer type and is ignored).
    fireEvent.click(trigger)
    const declared = await screen.findByTestId(`builder-target-agent-option-${DECLARED}`)
    declared.focus()
    fireEvent.keyDown(declared, { key: "Enter" })
    expect(await screen.findByTestId("builder-non-enforcing-warning")).toBeInTheDocument()
    await waitFor(() => expect(trigger).toHaveTextContent("sre-agent"))
    expect(getForAgentMock).toHaveBeenCalledWith(DECLARED)
  })
})

describe("W5P-T6 target-agent picker", () => {
  it("shows the full agent name with its role as separate secondary text", async () => {
    render(wrap(<PolicyBuilderPage />))
    const trigger = await screen.findByTestId("builder-target-agent")
    await waitFor(() => expect(trigger).toHaveTextContent(DEVICE_NAME))
    // The name is its own element (full value on hover), not "<name> (device agent — …".
    const name = screen.getAllByTitle(DEVICE_NAME)[0]
    expect(name).toHaveTextContent(new RegExp(`^${DEVICE_NAME}$`))
    expect(trigger).toHaveTextContent("Device agent · enforced")
    expect(trigger).not.toHaveTextContent("(device agent")
    // It is the design-system Select (combobox), labelled by "Target agent".
    expect(trigger).toHaveAttribute("role", "combobox")
    expect(screen.getByRole("combobox", { name: "Target agent" })).toBe(trigger)

    fireEvent.click(trigger)
    const options = await screen.findAllByRole("option")
    const texts = options.map((o) => o.textContent ?? "")
    expect(texts.some((t) => t.includes(DEVICE_NAME) && t.includes("Device agent · enforced"))).toBe(true)
    expect(texts.some((t) => t.includes("sre-agent") && t.includes("Project agent"))).toBe(true)
  })
})
