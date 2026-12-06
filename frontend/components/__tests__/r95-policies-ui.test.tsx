/**
 * R95-10 / R95-11 — offline policy guide and PermissionGate loading
 * placeholder (policies toolbar no longer pops in late).
 *
 * W4-T1 — the Policies page: Summary is the default view, the Cedar view
 * keeps the editor test-ids, one primary action, Force reload only in the
 * overflow, the "Also enforced" strip hides a chip whose query is denied,
 * the leading notes block folds, and the default-posture wildcard renders
 * as an amber notice.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

const authState = { role: null as string | null, isLoading: true, isAdmin: false, isOperator: false }
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => authState }))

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
const DEVICE_AGENT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: PROJECT,
    effectiveAddons: {
      addons: {
        "addon.policy.pii-advanced": { enabled: true, source: "tenant", config: { action: "block" } },
      },
    },
  }),
}))
vi.mock("@/lib/project-path", () => ({ useProjectBasePath: () => "/workspaces/ws-1/projects/proj-1" }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }))

const agentsListMock = vi.fn()
const policiesListMock = vi.fn()
const getForAgentMock = vi.fn()
const updateForProjectMock = vi.fn()
const reloadMock = vi.fn()
const tenantSettingsGetMock = vi.fn()
const blocklistListMock = vi.fn()
const catalogListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      simulate: vi.fn(),
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
      updateForProject: (...a: unknown[]) => updateForProjectMock(...a),
    },
    revisions: { get: vi.fn() },
    shellCatalog: { list: (...a: unknown[]) => catalogListMock(...a) },
    endpointCommands: {
      observed: vi.fn(async () => ({ catalog_version: "v", from: "a", to: "b", truncated: false, actions: [], unanalyzable: [] })),
      simulate: vi.fn(),
    },
    workspaces: { agents: { list: (...a: unknown[]) => agentsListMock(...a) } },
    tenant: { policies: { reload: (...a: unknown[]) => reloadMock(...a) } },
    tenantSettings: { get: (...a: unknown[]) => tenantSettingsGetMock(...a) },
    promptBlocklist: { list: (...a: unknown[]) => blocklistListMock(...a) },
  },
}))

import { ApiStatusError } from "@/lib/errors"
import { PermissionGate } from "@/components/permission-gate"
import { PolicyGuideButton, PolicyGuideDialog } from "@/components/policies/policy-guide-dialog"
import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

const DEFAULT_POLICY = `// endpoint default — installed at project create.
//
// Permits LLM-layer actions only.

permit (
    principal == Agentum::Agent::"${DEVICE_AGENT}",
    action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"],
    resource
);

permit (
    principal == Agentum::Agent::"${DEVICE_AGENT}",
    action in [
        Agentum::Action::"tool:bash:*",
        Agentum::Action::"tool:Bash:*",
        Agentum::Action::"tool:shell:*",
        Agentum::Action::"tool:exec_command:*",
        Agentum::Action::"tool:run_shell_command:*"
    ],
    resource
);
`

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

describe("R95-10 policy guide is served in-app", () => {
  it("opens a built-in guide covering the key rules, with no external link", async () => {
    const { container } = render(<PolicyGuideButton />)
    expect(container.querySelector("a[href*='github.com']")).toBeNull()
    fireEvent.click(screen.getByTestId("policy-guide-button"))
    const guide = await screen.findByTestId("policy-guide-content")
    expect(guide).toHaveTextContent("Default deny")
    expect(guide).toHaveTextContent("Forbid always wins")
    expect(guide).toHaveTextContent("exact action IDs")
    expect(guide).toHaveTextContent(/like supports only \*/)
    expect(document.querySelector("a[href*='github.com']")).toBeNull()
  })

  it("W4-T1 (UX-44): step 6 is honest — the simulator tests the saved policy only", async () => {
    render(<PolicyGuideDialog open onOpenChange={() => {}} />)
    const guide = await screen.findByTestId("policy-guide-content")
    expect(guide).toHaveTextContent(/tests the saved policy only/i)
    expect(guide).not.toHaveTextContent(/your unsaved changes/i)
  })
})

describe("R95-11 PermissionGate loadingFallback", () => {
  it("renders the placeholder while the role loads, then the children", () => {
    authState.isLoading = true
    const { rerender } = render(
      <PermissionGate minRole="admin" loadingFallback={<span data-testid="ph" />}>
        <button>Visual builder</button>
      </PermissionGate>,
    )
    expect(screen.getByTestId("ph")).toBeInTheDocument()
    authState.isLoading = false
    authState.role = "admin"
    rerender(
      <PermissionGate minRole="admin" loadingFallback={<span data-testid="ph" />}>
        <button>Visual builder</button>
      </PermissionGate>,
    )
    expect(screen.queryByTestId("ph")).toBeNull()
    expect(screen.getByRole("button", { name: "Visual builder" })).toBeInTheDocument()
  })
})

describe("W4-T1 Policies page", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authState.isLoading = false
    authState.role = "admin"
    authState.isAdmin = true
    authState.isOperator = true
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies")
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: PROJECT.agent_id, name: "acme-copilot", declared_tools: [] },
        { agent_id: DEVICE_AGENT, name: "device:laptop-7", declared_tools: [] },
      ],
      total: 2, offset: 0, limit: 200,
    })
    policiesListMock.mockResolvedValue({ policies: [{ name: `${DEVICE_AGENT}.cedar`, size_bytes: 400 }], total: 1 })
    getForAgentMock.mockResolvedValue({ agent_id: DEVICE_AGENT, policy: DEFAULT_POLICY })
    catalogListMock.mockResolvedValue({ catalog_version: "v1", tool: "bash", tools: ["bash"], bins: [], entries: [] })
    tenantSettingsGetMock.mockResolvedValue({ require_two_person: true, effective_mcp_fence_enabled: false })
    blocklistListMock.mockResolvedValue({ entries: [{ hash: "a" }, { hash: "b" }] })
  })

  it("defaults to the Summary view: plain-language access without the editor", async () => {
    render(wrap(<PoliciesPage />))
    const card = await screen.findByTestId("effective-access-card")
    await waitFor(() => expect(card).toHaveTextContent("Send prompts to the model"))
    expect(screen.getByTestId("effective-access-allowed")).toHaveTextContent("Any command (via bash)")
    expect(screen.getByTestId("effective-access-rule-count")).toHaveTextContent("2 rules")
    // W6P-T6: the per-group counts name their unit (actions), so "2 rules"
    // next to "Allowed 8" no longer reads as a contradiction.
    expect(screen.getByTestId("effective-access-allowed-count")).toHaveTextContent("8 actions")
    expect(screen.getByTestId("effective-access-blocked-count")).toHaveTextContent("0 actions")
    expect(screen.queryByTestId("policy-cedar-editor")).not.toBeInTheDocument()
    expect(screen.getByTestId("policies-view-summary")).toHaveAttribute("aria-pressed", "true")
  })

  it("has one primary action (New rule) as the only builder entry in the header, and Force reload only in the overflow", async () => {
    render(wrap(<PoliciesPage />))
    await screen.findByTestId("effective-access-card")
    expect(screen.getByTestId("policies-page-header-actions")).toBeInTheDocument()
    expect(screen.getByTestId("policies-new-rule-link")).toHaveAttribute("href", "/workspaces/ws-1/projects/proj-1/policies/builder")
    // W6P-T6: the builder is the "Guided builder" sub-tab; the header keeps
    // one builder CTA (New rule), not a second "Guided builder" button.
    expect(screen.queryByTestId("policies-guided-builder-link")).not.toBeInTheDocument()
    expect(screen.getByTestId("policies-page-header")).not.toHaveTextContent(/Guided builder/)
    expect(screen.getAllByRole("link", { name: /new rule/i })).toHaveLength(1)
    expect(screen.queryByText(/hot-reload/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/force reload/i)).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId("policies-page-header-overflow"))
    const reloadItem = await screen.findByTestId("policies-overflow-reload")
    expect(reloadItem).toHaveTextContent("Force reload policies")
    expect(screen.getByTestId("policies-overflow-import")).toHaveTextContent("Bulk import")
    expect(screen.getByTestId("policies-overflow-guide")).toHaveTextContent("Policy guide")
  })

  it("shows the Also-enforced strip from live queries and hides a chip the operator can't read", async () => {
    tenantSettingsGetMock.mockRejectedValue(new ApiStatusError("forbidden", 403, { error: "forbidden" }))
    render(wrap(<PoliciesPage />))
    const strip = await screen.findByTestId("also-enforced-strip")
    await waitFor(() => expect(screen.getByTestId("also-enforced-prompt-blocklist")).toHaveTextContent("2 entries"))
    expect(screen.getByTestId("also-enforced-dlp")).toHaveTextContent("Block")
    expect(strip.querySelector('[data-testid="also-enforced-two-person"]')).toBeNull()
    expect(strip.querySelector('[data-testid="also-enforced-mcp-fence"]')).toBeNull()
  })

  it("endpoint subtitle uses product language, not internal component names", async () => {
    render(wrap(<PoliciesPage />))
    const header = await screen.findByTestId("policies-page-header")
    expect(header).toHaveTextContent("Saved policies are enforced on the device.")
    expect(header).not.toHaveTextContent(/shield-proxy|Agentum engine|PDP/i)
  })

  it("renders the default-posture wildcard as an amber notice with a way to restrict, never as a red error", async () => {
    render(wrap(<PoliciesPage />))
    const notice = await screen.findByTestId("policy-shell-notice")
    expect(notice).toHaveTextContent(/All shell commands are allowed/)
    expect(screen.queryByTestId("policy-shell-warning")).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId("policy-shell-notice-cta"))
    await waitFor(() => expect(screen.getByTestId("policies-tab-shell")).toHaveAttribute("data-active"))
  })

  it("?view=cedar keeps the editor test-ids, folds the leading notes and renames Analytics to Coverage", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = (await screen.findByTestId("policy-cedar-editor")) as HTMLTextAreaElement
    await waitFor(() => expect(editor.value).toContain("permit ("))
    expect(editor.getAttribute("wrap")).toBe("off")
    expect(editor.value.startsWith("permit (")).toBe(true)
    const toggle = screen.getByTestId("policy-notes-toggle")
    expect(toggle).toHaveTextContent("Show 4 lines of header notes")
    // The fixture has no comments below the header, so nothing to qualify.
    expect(screen.queryByTestId("policy-notes-inline-count")).not.toBeInTheDocument()
    fireEvent.click(toggle)
    await waitFor(() => expect((screen.getByTestId("policy-cedar-editor") as HTMLTextAreaElement).value.startsWith("// endpoint default")).toBe(true))
    expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Saved")
    expect(screen.getByTestId("policies-tab-coverage")).toHaveTextContent("Coverage")
    expect(screen.queryByText("Analytics")).not.toBeInTheDocument()
    expect(screen.queryByText(/policies\/reload/)).not.toBeInTheDocument()
  })

  it("switches the primary action to Save & submit for review once the draft is dirty", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = (await screen.findByTestId("policy-cedar-editor")) as HTMLTextAreaElement
    await waitFor(() => expect(editor.value).toContain("permit ("))
    fireEvent.change(editor, { target: { value: "forbid(principal, action, resource);" } })
    expect(await screen.findByTestId("policy-save-button")).toHaveTextContent("Save & submit for review")
    expect(screen.queryByTestId("policies-new-rule-link")).not.toBeInTheDocument()
    expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Unsaved changes")
  })

  it("shows a rejected save in the Summary view too (Save is reachable from there)", async () => {
    updateForProjectMock.mockRejectedValue(new Error("validation failed at line 3: unexpected token"))
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = (await screen.findByTestId("policy-cedar-editor")) as HTMLTextAreaElement
    await waitFor(() => expect(editor.value).toContain("permit ("))
    fireEvent.change(editor, { target: { value: "forbid(principal, action, resource);" } })
    fireEvent.click(screen.getByTestId("policies-view-summary"))
    await screen.findByTestId("policy-summary-view")
    fireEvent.click(screen.getByTestId("policy-save-button"))
    const err = await screen.findByTestId("policy-save-error")
    expect(err).toHaveTextContent(/Not saved/)
    expect(err).toHaveTextContent(/line 3/)
    expect(screen.getByTestId("policy-summary-view")).toContainElement(err)
    expect(screen.queryByTestId("policy-cedar-editor")).not.toBeInTheDocument()
  })

  it("Coverage lists the placeholder project agent as not enforced instead of 'without policy'", async () => {
    render(wrap(<PoliciesPage />))
    await screen.findByTestId("effective-access-card")
    fireEvent.click(screen.getByTestId("policies-tab-coverage"))
    expect(await screen.findByTestId(`agent-placeholder-${PROJECT.agent_id}`)).toHaveTextContent("Not enforced (placeholder)")
    expect(screen.queryByTestId(`agent-without-policy-${PROJECT.agent_id}`)).not.toBeInTheDocument()
  })
})
