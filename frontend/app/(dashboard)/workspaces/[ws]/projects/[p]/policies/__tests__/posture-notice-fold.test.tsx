/**
 * W5P-T7 — Policies Cedar view: the notes fold says what it folds (only the
 * leading header block), the default-posture notice sits at the top of the
 * editor card (visible without scrolling), and the editor has an id/name.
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

import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

const DEFAULT_POLICY = `// endpoint default — installed at project create.
//
// Permits LLM-layer actions only.

permit (
    principal == Agentum::Agent::"${DEVICE_AGENT}",
    action in [Agentum::Action::"prompt", Agentum::Action::"tool", Agentum::Action::"mcp"],
    resource
);

// Shell tools: every command is allowed until you restrict them.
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


describe("W5P-T7 Policies Cedar view", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    authState.isLoading = false
    authState.role = "admin"
    authState.isAdmin = true
    authState.isOperator = true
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
    blocklistListMock.mockResolvedValue({ entries: [] })
  })

  it("labels the fold honestly: only the header notes fold, later comments stay inline", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = (await screen.findByTestId("policy-cedar-editor")) as HTMLTextAreaElement
    await waitFor(() => expect(editor.value).toContain("permit ("))
    const toggle = screen.getByTestId("policy-notes-toggle")
    expect(toggle).toHaveTextContent("Show 4 lines of header notes")
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    // The header block is hidden, the mid-file comment is not — which is
    // exactly what "header notes" promises.
    expect(editor.value).not.toContain("// endpoint default")
    expect(editor.value).toContain("// Shell tools: every command is allowed")
    // W6P-T6: the fold also says how many comment lines it does NOT hide.
    expect(screen.getByTestId("policy-notes-inline-count")).toHaveTextContent("1 comment line further down stays visible")
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.getByTestId("policy-notes-toggle")).toHaveTextContent("Hide header notes"))
    expect((screen.getByTestId("policy-cedar-editor") as HTMLTextAreaElement).value).toBe(DEFAULT_POLICY)
  })

  it("puts the default-posture notice at the top of the editor card, above the editor", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = await screen.findByTestId("policy-cedar-editor")
    const notice = await screen.findByTestId("policy-shell-notice")
    expect(notice).toHaveTextContent(/All shell commands are allowed/)
    expect(screen.getByTestId("policy-shell-notice-cta")).toHaveTextContent("Restrict to approved commands")
    // DOCUMENT_POSITION_FOLLOWING: the editor comes after the notice.
    expect(notice.compareDocumentPosition(editor) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(notice.compareDocumentPosition(screen.getByTestId("policy-notes-toggle")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getAllByTestId("policy-shell-notice")).toHaveLength(1)
  })

  it("puts the default-posture notice first in the Summary view too", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies")
    render(wrap(<PoliciesPage />))
    const card = await screen.findByTestId("effective-access-card")
    const notice = await screen.findByTestId("policy-shell-notice")
    expect(notice.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getAllByTestId("policy-shell-notice")).toHaveLength(1)
  })

  it("gives the Cedar editor an id and a name", async () => {
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    render(wrap(<PoliciesPage />))
    const editor = await screen.findByTestId("policy-cedar-editor")
    expect(editor).toHaveAttribute("id", "policy-cedar-editor")
    expect(editor).toHaveAttribute("name", "policy-cedar-editor")
    expect(editor).toHaveAccessibleName("Cedar policy")
  })
})
