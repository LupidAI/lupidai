/**
 * U2 (R-5 / R-6 / X-4) — revisions list: agent names + columns aligned with
 * their headers, an agent filter, a summary line for Cedar changes, and
 * times in the chosen zone (W4-T4: relative in the cell, both zones in the
 * tooltip).
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
vi.mock("@/hooks/use-tz", () => ({ useTz: () => ({ mode: "local", toggle: vi.fn() }) }))
vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))
vi.mock("@/components/revisions/propose-revision-dialog", () => ({ ProposeRevisionDialog: () => null }))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { email: "admin@example.com", tenant_id: "t" },
    role: "admin",
    isAdmin: true,
    isLoading: false,
  }),
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p1", workspace_id: "w1", name: "SRE", agent_id: "decl", kind: "endpoint" },
  }),
}))

const { DEV, DEV2, rev } = vi.hoisted(() => {
const DEV = "21a252e1-0000-0000-0000-000000000000"
const DEV2 = "77777777-0000-0000-0000-000000000000"
function rev(id: string, agent: string, seq: number, extra: Record<string, unknown> = {}) {
  return {
    revision_id: id, parent_revision_id: null, tenant_id: "t", agent_id: agent, state: "live",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "orchestrator",
    submitted_by: "8e478c00-0000-0000-0000-000000000000", submitted_at: "2026-10-09T17:00:00Z",
    state_changed_at: "2026-10-09T17:00:00Z", is_live: true, governing_revision_id: null,
    source_system: null, source_commit_sha: null, proposed_via: "console", seq, title: `Revision ${id}`,
    quorum: { have: 0, need: 0, met: true }, approvers: [], changes: { widened: 1, narrowed: 0, neutral: 0 },
    access_change: "widens", posture_change: null, ...extra,
  }
}
return { DEV, DEV2, rev }
})

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      list: vi.fn().mockResolvedValue({
        agents: [
          { agent_id: DEV, name: "device:lupid-local-agent", framework: "device" },
          { agent_id: DEV2, name: "device:other", framework: "device" },
        ],
        total: 2,
      }),
    },
    revisions: {
      list: vi.fn((_w: string, _p: string, q: { agent_id: string }) =>
        Promise.resolve(q.agent_id === DEV ? [rev("e9ad58f6", DEV, 5)] : [rev("aa11bb22", DEV2, 2)]),
      ),
      pushPrincipals: { list: vi.fn().mockResolvedValue({ principals: [] }) },
    },
    tenantSettings: { get: vi.fn().mockResolvedValue({ require_two_person: true }) },
  },
}))

import RevisionsListPage from "../page"

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

describe("revisions list readability", () => {
  it("aligns the Agent column with its header and shows names, summary and local time", async () => {
    wrap(<RevisionsListPage />)
    await waitFor(() => expect(screen.getByTestId("revision-row-e9ad58f6")).toBeInTheDocument())
    const headers = within(screen.getByTestId("revisions-table"))
      .getAllByRole("columnheader")
      .map((h) => h.textContent?.trim())
    const row = screen.getByTestId("revision-row-e9ad58f6")
    const cells = within(row).getAllByRole("cell")
    const agentIdx = headers.indexOf("Agent")
    expect(agentIdx).toBeGreaterThan(-1)
    expect(cells[agentIdx]).toHaveTextContent("device:lupid-local-agent")
    expect(screen.getByTestId("revision-row-summary-e9ad58f6")).toHaveTextContent("Policy change · widens access")
    // W4-T4: sentence-case headers, relative time in the cell, both zones in the tooltip.
    expect(headers).toContain("Created")
    expect(headers).not.toContain("Created (local time)")
    expect(within(row).getByTestId("revision-row-created")).toHaveAttribute("title", expect.stringContaining("UTC"))
    expect(screen.getByTestId("revisions-agent-filter")).toBeInTheDocument()
  })
})
