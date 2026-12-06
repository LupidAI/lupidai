/**
 * Task H — Policies page editor hygiene: no Cedar auto-save, the
 * "Unsaved changes" badge clears after a successful (queued or applied)
 * save, server validation errors render inline, and the Shell commands tab
 * is the default for endpoint projects.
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

let currentProject: Project = PROJECT
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: currentProject }),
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
const updateForProjectMock = vi.fn()
const revisionGetMock = vi.fn()
const catalogListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      simulate: (...a: unknown[]) => simulateMock(...a),
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
      updateForProject: (...a: unknown[]) => updateForProjectMock(...a),
    },
    revisions: { get: (...a: unknown[]) => revisionGetMock(...a) },
    shellCatalog: { list: (...a: unknown[]) => catalogListMock(...a) },
    endpointCommands: {
      observed: vi.fn(async () => ({ catalog_version: "v", from: "a", to: "b", truncated: false, actions: [], unanalyzable: [] })),
      simulate: vi.fn(),
    },
    workspaces: {
      agents: { list: (...a: unknown[]) => agentsListMock(...a) },
    },
    tenant: {
      policies: { reload: (...a: unknown[]) => reloadMock(...a) },
    },
  },
}))

import { ApiStatusError } from "@/lib/errors"
import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  currentProject = PROJECT
  revisionGetMock.mockResolvedValue({ revision_id: "rev-1", state: "awaiting_approval" })
  catalogListMock.mockResolvedValue({
    catalog_version: "2026-10-07.4", tool: "bash", tools: ["bash"], bins: [],
    entries: [{ action: "tool:bash:curl", bin: "curl", verb: null, tier: "high", catalog_tier: "high", tier_source: "catalog",
      hard_floor: true, catalogued: true, rationale: "net", example_command: null, denied_flags: [], required_flags: [], refuses_arguments: false }],
  })
  window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies?view=cedar")
  agentsListMock.mockResolvedValue({ agents: [{ agent_id: PROJECT.agent_id, name: "sre-agent", declared_tools: [] }], total: 1, offset: 0, limit: 200 })
  policiesListMock.mockResolvedValue({ policies: [{ name: `${PROJECT.agent_id}.cedar`, size_bytes: 10 }], total: 1 })
  getForAgentMock.mockResolvedValue({ agent_id: PROJECT.agent_id, policy: "permit(principal, action, resource);" })
})

async function editor(): Promise<HTMLTextAreaElement> {
  await waitFor(() => {
    const t = document.querySelector("textarea")
    expect(t?.value).toContain("permit(")
  })
  return document.querySelector("textarea") as HTMLTextAreaElement
}

describe("policy editor hygiene", () => {
  it("has no auto-save toggle", async () => {
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.queryByText("Auto-save")).not.toBeInTheDocument()
  })

  it("clears Unsaved changes after a queued save and shows Pending approval", async () => {
    updateForProjectMock.mockResolvedValue({ outcome: "queued_awaiting_approval", revision_id: "rev-1" })
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "forbid(principal, action, resource);" } })
    expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Unsaved changes")
    fireEvent.click(screen.getByText("Save & submit for review"))
    await waitFor(() => expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Pending approval"))
    expect(screen.getByTestId("policy-queued-banner")).toBeInTheDocument()
    expect((document.querySelector("textarea") as HTMLTextAreaElement).value).toContain("forbid(")
  })

  it("clears Unsaved changes after an applied save", async () => {
    updateForProjectMock.mockResolvedValue({ outcome: "applied_live", revision_id: "rev-2" })
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "forbid(principal, action, resource);" } })
    fireEvent.click(screen.getByText("Save & submit for review"))
    await waitFor(() => expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Saved"))
  })

  it("renders server validation errors inline and keeps the edit dirty", async () => {
    updateForProjectMock.mockRejectedValue(new Error("policy parse error: unexpected token `permitt`"))
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "permit(principal, action, resource) when { x };" } })
    fireEvent.click(screen.getByText("Save & submit for review"))
    expect(await screen.findByTestId("policy-save-error")).toHaveTextContent("unexpected token")
    expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Unsaved changes")
  })

  it("defaults to the Shell commands tab for endpoint projects", async () => {
    render(wrap(<PoliciesPage />))
    await editor()
    expect(await screen.findByTestId("shell-commands-tab")).toBeInTheDocument()
  })

  it("m-4: no Shell commands tab for non-endpoint projects", async () => {
    currentProject = { ...PROJECT, kind: "agent" }
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.queryByTestId("policies-tab-shell")).not.toBeInTheDocument()
    expect(screen.queryByTestId("shell-commands-tab")).not.toBeInTheDocument()
  })

  it("P-2: endpoint-project subtitle says the device, not SDK/gateway (W6P-T6: no internal names)", async () => {
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.getByText(/Saved policies are enforced on the device\./i)).toBeInTheDocument()
    expect(screen.queryByText(/Lupid SDK and at the gateway/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/shield-proxy|Agentum engine/i)).not.toBeInTheDocument()
  })

  it("P-2: non-endpoint project keeps the SDK/gateway subtitle", async () => {
    currentProject = { ...PROJECT, kind: "agent" }
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.getByText(/enforced by the Lupid SDK and at the gateway/i)).toBeInTheDocument()
  })

  it("P-4: hides the generic Simulator tab for endpoint projects", async () => {
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.queryByText("Simulator")).not.toBeInTheDocument()
  })

  it("P-4: keeps the Simulator tab for non-endpoint projects", async () => {
    currentProject = { ...PROJECT, kind: "agent" }
    render(wrap(<PoliciesPage />))
    await editor()
    expect(screen.getByText("Simulator")).toBeInTheDocument()
  })

  it("m-1: the pending banner clears once the revision is no longer in flight", async () => {
    updateForProjectMock.mockResolvedValue({ outcome: "queued_awaiting_approval", revision_id: "rev-1" })
    revisionGetMock.mockResolvedValue({ revision_id: "rev-1", state: "rejected" })
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "forbid(principal, action, resource);" } })
    fireEvent.click(screen.getByText("Save & submit for review"))
    await waitFor(() => expect(revisionGetMock).toHaveBeenCalled())
    await waitFor(() => expect(screen.queryByTestId("policy-queued-banner")).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByTestId("policy-save-state")).toHaveTextContent("Saved"))
  })

  it("m-10: warns (non-blocking) on never-allowed commands and wildcards in the draft", async () => {
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, {
      target: { value: 'permit(principal, action in [Agentum::Action::"tool:bash:curl", Agentum::Action::"tool:bash:*"], resource);' },
    })
    const w = screen.getByTestId("policy-shell-warning")
    expect(w).toHaveTextContent("tool:bash:curl")
    expect(w).toHaveTextContent("tool:bash:*")
    expect(screen.getByText("Save & submit for review")).toBeEnabled()
  })

  it("H3: raw save sends the CAS base of the loaded live policy", async () => {
    updateForProjectMock.mockResolvedValue({ outcome: "applied_live", revision_id: "rev-2" })
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "forbid(principal, action, resource);" } })
    fireEvent.click(screen.getByText("Save & submit for review"))
    await waitFor(() => expect(updateForProjectMock).toHaveBeenCalled())
    const base = updateForProjectMock.mock.calls[0][4] as string
    // sha256("permit(principal, action, resource);")
    expect(base).toMatch(/^[0-9a-f]{64}$/)
  })

  it("H3: a stale save (409) never overwrites — reload keeps the operator's edit alongside", async () => {
    updateForProjectMock.mockRejectedValue(new ApiStatusError("stale_base", 409, { error: "stale_base", current_base_sha256: "x" }))
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: "forbid(principal, action, resource); // mine" } })
    fireEvent.click(screen.getByText("Save & submit for review"))
    expect(await screen.findByTestId("policy-save-conflict")).toHaveTextContent("The live policy changed — reload and re-apply your edit")
    expect((document.querySelector("textarea") as HTMLTextAreaElement).value).toContain("// mine")
    getForAgentMock.mockResolvedValue({ agent_id: PROJECT.agent_id, policy: "permit(principal, action, resource); // theirs" })
    fireEvent.click(screen.getByTestId("policy-conflict-reload"))
    const mine = await screen.findByTestId("policy-conflict-your-edit")
    expect((mine as HTMLTextAreaElement).value).toContain("// mine")
    await waitFor(() => expect((document.querySelector("textarea") as HTMLTextAreaElement).value).toContain("// theirs"))
  })

  it("H3: warns when the catalog can't be loaded instead of passing the draft", async () => {
    catalogListMock.mockRejectedValue(new Error("down"))
    render(wrap(<PoliciesPage />))
    const ta = await editor()
    fireEvent.change(ta, { target: { value: 'permit(principal, action == Agentum::Action::"tool:bash:journalctl", resource);' } })
    expect(await screen.findByTestId("policy-shell-warning-catalog-unavailable")).toBeInTheDocument()
  })
})
