/**
 * W4-T2 (UX-42 / UX-31) — builder deep links and the Templates gallery.
 *
 *   ?requireApproval=1  → hint banner; the next rule from "Add via form"
 *                         opens as a block rule with "Require approval" on.
 *   ?template=<canvas>  → the one-click template lands on the canvas.
 *   ?template=<guided>  → the gallery opens on that template's form.
 *
 * The xyflow canvas is mocked to render its toolbar plus the rule count.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

const AGENT = "fff46fd5-0000-4000-8000-000000000001"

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

// vi.mock factories are hoisted, so shared fixtures go through vi.hoisted.
const { searchParams, ADMIN_RULES } = vi.hoisted(() => ({
  searchParams: new URLSearchParams(),
  ADMIN_RULES: [
    { kind: "http", permit: false, method: "*", host: "*", path_like: "/admin/*", when_user: null },
    { kind: "http", permit: false, method: "*", host: "*", path_like: "/manage/*", when_user: null },
  ],
}))

vi.mock("next/navigation", () => ({
  useSearchParams: () => searchParams,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/",
}))

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: { addons: {} } }),
}))

vi.mock("@/components/permission-gate", () => ({
  PermissionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

vi.mock("@/components/policy-canvas", () => ({
  PolicyCanvas: ({
    toolbar,
    rules,
    rawBlocks,
    onOpenTemplates,
  }: {
    toolbar: ReactNode
    rules: unknown[]
    rawBlocks: { id: string }[]
    onOpenTemplates?: () => void
  }) => (
    <div>
      {toolbar}
      <div data-testid="mock-canvas">
        {rules.length} rules + {rawBlocks.length} raw
      </div>
      <button type="button" onClick={onOpenTemplates}>browse templates</button>
    </div>
  ),
  CATEGORY_COLOR: { starter: "#000", endpoint: "#000" },
  CATEGORY_LABEL: { starter: "Starter", endpoint: "Endpoint" },
  DEFAULT_TEMPLATES: [
    { id: "block-admin", name: "Block /admin paths", description: "Blocks admin paths.", category: "starter", rules: ADMIN_RULES },
    { id: "endpoint-raw", name: "Raw lockdown", description: "A raw block.", category: "endpoint", cedarSource: 'forbid(principal == Agentum::Agent::"{{AGENT_ID}}", action, resource);' },
  ],
}))

vi.mock("@/hooks/use-proposal-outcome-toast", () => ({ handleProposalOutcome: vi.fn() }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: { listDefaults: vi.fn().mockResolvedValue({ capabilities: [] }) },
    agents: { get: vi.fn().mockResolvedValue({ name: "acme-agent" }) },
    workspaces: { agents: { list: vi.fn().mockResolvedValue({ agents: [] }) } },
    mcp: { servers: { list: vi.fn().mockResolvedValue({ servers: [] }) } },
    policies: {
      getForAgent: vi.fn().mockResolvedValue({ agent_id: "fff46fd5-0000-4000-8000-000000000001", policy: "" }),
      list: vi.fn().mockResolvedValue({ policies: [] }),
    },
  },
}))

import PolicyBuilderPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/builder/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  for (const k of [...searchParams.keys()]) searchParams.delete(k)
})

async function openAddViaForm() {
  fireEvent.click(await screen.findByTestId("builder-add-rule-menu"))
  fireEvent.click(await screen.findByRole("menuitem", { name: /add via form/i }))
}

describe("W4-T2 builder deep links", () => {
  it("?requireApproval=1 shows the hint and pre-checks Require approval on a block rule", async () => {
    searchParams.set("requireApproval", "1")
    render(wrap(<PolicyBuilderPage />))

    expect(await screen.findByTestId("builder-require-approval-hint")).toBeInTheDocument()

    await openAddViaForm()
    const toggle = await screen.findByTestId("hitl-require-approval-switch")
    expect(toggle).toHaveAttribute("aria-checked", "true")
    expect(toggle).not.toHaveAttribute("aria-disabled", "true")
    // The approvals sub-fields only render on an armed forbid rule.
    expect(screen.getByTestId("hitl-approvals-input")).toBeInTheDocument()

    // Saving the rule disarms the hint.
    fireEvent.change(screen.getByTestId("builder-host-input"), { target: { value: "api.example.com" } })
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }))
    await waitFor(() => expect(screen.getByTestId("mock-canvas")).toHaveTextContent("1 rules"))
    expect(screen.queryByTestId("builder-require-approval-hint")).toBeNull()
  })

  it("without the param the editor opens as an allow rule with approval off", async () => {
    render(wrap(<PolicyBuilderPage />))
    expect(screen.queryByTestId("builder-require-approval-hint")).toBeNull()
    await openAddViaForm()
    const toggle = await screen.findByTestId("hitl-require-approval-switch")
    expect(toggle).toHaveAttribute("aria-checked", "false")
    expect(toggle).toHaveAttribute("aria-disabled", "true")
  })

  it("the hint can be dismissed", async () => {
    searchParams.set("requireApproval", "1")
    render(wrap(<PolicyBuilderPage />))
    fireEvent.click(await screen.findByTestId("builder-require-approval-dismiss"))
    expect(screen.queryByTestId("builder-require-approval-hint")).toBeNull()
  })

  it("?template=<one-click id> adds its rules to the canvas once", async () => {
    searchParams.set("template", "block-admin")
    render(wrap(<PolicyBuilderPage />))
    await waitFor(() => expect(screen.getByTestId("mock-canvas")).toHaveTextContent("2 rules + 0 raw"))
    expect(screen.getByTestId("builder-draft-chip")).toBeInTheDocument()
    expect(screen.queryByTestId("policy-template-gallery")).toBeNull()
  })

  it("?template=<raw id> adds a raw Cedar block with the agent substituted", async () => {
    searchParams.set("template", "endpoint-raw")
    render(wrap(<PolicyBuilderPage />))
    await waitFor(() => expect(screen.getByTestId("mock-canvas")).toHaveTextContent("0 rules + 1 raw"))
  })

  it("?template=<guided id> opens the gallery on that template's form", async () => {
    searchParams.set("template", "require-hitl-tool")
    render(wrap(<PolicyBuilderPage />))
    expect(await screen.findByTestId("policy-template-gallery")).toBeInTheDocument()
    expect(screen.getByTestId("policy-template-param-tool")).toBeInTheDocument()
    expect(screen.getByTestId("policy-template-apply")).toBeDisabled()

    fireEvent.change(screen.getByTestId("policy-template-param-tool"), { target: { value: "send_email" } })
    expect(screen.getByTestId("policy-template-apply")).toBeEnabled()
    fireEvent.click(screen.getByTestId("policy-template-apply"))
    await waitFor(() => expect(screen.getByTestId("mock-canvas")).toHaveTextContent("1 rules"))
  })
})

describe("W4-T2 Templates gallery", () => {
  it("lists guided and one-click templates in one place and adds on click", async () => {
    render(wrap(<PolicyBuilderPage />))
    fireEvent.click(await screen.findByTestId("policy-template-select"))
    const gallery = await screen.findByTestId("policy-template-gallery")
    expect(gallery).toBeInTheDocument()
    // Guided (from lib/policy-templates) and one-click (canvas) cards side by side.
    expect(screen.getByTestId("policy-template-card-require-hitl-tool")).toBeInTheDocument()
    expect(screen.getByTestId("policy-template-card-block-admin")).toBeInTheDocument()

    fireEvent.click(screen.getByTestId("policy-template-card-block-admin"))
    await waitFor(() => expect(screen.getByTestId("mock-canvas")).toHaveTextContent("2 rules + 0 raw"))
    await waitFor(() => expect(screen.queryByTestId("policy-template-gallery")).toBeNull())
  })

  it("the canvas toolbox can open the same gallery", async () => {
    render(wrap(<PolicyBuilderPage />))
    fireEvent.click(await screen.findByRole("button", { name: "browse templates" }))
    expect(await screen.findByTestId("policy-template-gallery")).toBeInTheDocument()
  })

  it("Import from Swagger sits under the Add rule menu", async () => {
    render(wrap(<PolicyBuilderPage />))
    fireEvent.click(await screen.findByTestId("builder-add-rule-menu"))
    expect(await screen.findByRole("menuitem", { name: /import from swagger/i })).toBeInTheDocument()
  })
})
