/**
 * FR-T7 — the folded header-notes boundary is frozen while the operator
 * edits. Before the fix the fold was re-derived from the live text on every
 * keystroke, so a blank line or a `//` line typed at the top of the visible
 * text moved into the hidden fold: the keystroke looked swallowed, the caret
 * jumped and the gutter numbers shifted.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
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
  agent_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "endpoint",
}
const DEVICE_AGENT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, isAdmin: true, role: "admin", isLoading: false }),
}))
vi.mock("@/contexts/project-context", () => ({ useProjectContext: () => ({ project: PROJECT }) }))
vi.mock("@/lib/project-path", () => ({ useProjectBasePath: () => "/workspaces/ws-1/projects/proj-1" }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }))

const agentsListMock = vi.fn()
const policiesListMock = vi.fn()
const getForAgentMock = vi.fn()
const catalogListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      simulate: vi.fn(),
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
      updateForProject: vi.fn(),
    },
    revisions: { get: vi.fn() },
    shellCatalog: { list: (...a: unknown[]) => catalogListMock(...a) },
    endpointCommands: {
      observed: vi.fn(async () => ({ catalog_version: "v", from: "a", to: "b", truncated: false, actions: [], unanalyzable: [] })),
      simulate: vi.fn(),
    },
    workspaces: { agents: { list: (...a: unknown[]) => agentsListMock(...a) } },
    tenant: { policies: { reload: vi.fn() } },
    tenantSettings: { get: vi.fn(async () => ({ require_two_person: false, effective_mcp_fence_enabled: false })) },
    promptBlocklist: { list: vi.fn(async () => ({ entries: [] })) },
  },
}))

import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

const RULE = "permit(principal, action, resource);"
const POLICY = `// header\n${RULE}`

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function editor(): HTMLTextAreaElement {
  return screen.getByTestId("policy-cedar-editor") as HTMLTextAreaElement
}

async function renderFolded(): Promise<void> {
  render(wrap(<PoliciesPage />))
  await screen.findByTestId("policy-cedar-editor")
  await waitFor(() => expect(editor().value).toBe(RULE))
  expect(screen.getByTestId("policy-notes-toggle")).toHaveTextContent("Show 1 line of header notes")
}

describe("FR-T7 — folded header notes keep a fixed boundary while editing", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
    agentsListMock.mockResolvedValue({
      agents: [
        { agent_id: PROJECT.agent_id, name: "acme-copilot", declared_tools: [] },
        { agent_id: DEVICE_AGENT, name: "device:laptop-7", declared_tools: [] },
      ],
      total: 2, offset: 0, limit: 200,
    })
    policiesListMock.mockResolvedValue({ policies: [{ name: `${DEVICE_AGENT}.cedar`, size_bytes: 60 }], total: 1 })
    getForAgentMock.mockResolvedValue({ agent_id: DEVICE_AGENT, policy: POLICY })
    catalogListMock.mockResolvedValue({ catalog_version: "v1", tool: "bash", tools: ["bash"], bins: [], entries: [] })
  })

  it("keeps a blank line typed at the start of the visible text visible", async () => {
    await renderFolded()
    // Caret at the visible start, press Enter.
    fireEvent.change(editor(), { target: { value: `\n${RULE}` } })
    expect(editor().value).toBe(`\n${RULE}`)
    // The fold did not grow, so the gutter offset (lineOffset = folded
    // lines) did not shift under the caret either.
    expect(screen.getByTestId("policy-notes-toggle")).toHaveTextContent("Show 1 line of header notes")
    // The saved text carries the hidden header plus the new blank line.
    fireEvent.click(screen.getByTestId("policy-notes-toggle"))
    await waitFor(() => expect(editor().value).toBe(`// header\n\n${RULE}`))
  })

  it("keeps a rule the operator comments out in the editor", async () => {
    await renderFolded()
    fireEvent.change(editor(), { target: { value: `// ${RULE}` } })
    expect(editor().value).toBe(`// ${RULE}`)
    expect(screen.getByTestId("policy-notes-toggle")).toHaveTextContent("Show 1 line of header notes")
  })

  it("does not empty the editor when the visible text is replaced with a comment", async () => {
    await renderFolded()
    fireEvent.change(editor(), { target: { value: "// nothing here yet" } })
    expect(editor().value).toBe("// nothing here yet")
  })

  it("re-derives the fold from the current text when the notes are toggled", async () => {
    await renderFolded()
    fireEvent.change(editor(), { target: { value: `\n${RULE}` } })
    const toggle = screen.getByTestId("policy-notes-toggle")
    fireEvent.click(toggle) // open
    await waitFor(() => expect(toggle).toHaveTextContent("Hide header notes"))
    fireEvent.click(toggle) // fold again: the blank line now belongs to the header block
    await waitFor(() => expect(toggle).toHaveTextContent("Show 2 lines of header notes"))
    expect(editor().value).toBe(RULE)
  })
})
