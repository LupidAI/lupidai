/**
 * UX-45 / UX-13 (W4-T6) — bulk policy import safety.
 *
 *   1. Rows may name an agent by **name or UUID**; names resolve against the
 *      agents list, unknown names are flagged and excluded from Apply.
 *   2. A row whose agent already has a policy shows "Replaces existing (N
 *      lines)" and expands to a before/after.
 *   3. Apply never writes directly: it opens ConfirmActionDialog listing the
 *      agents being overwritten, and only Confirm fires the per-row PUTs.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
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
  kind: "agent",
}

const BILLING_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
const SUPPORT_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: { addons: {} } }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, isAdmin: true, role: "admin", isLoading: false }),
}))

const { toastSuccess, toastInfo, toastError } = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastInfo: vi.fn(),
  toastError: vi.fn(),
}))
vi.mock("sonner", () => ({
  toast: { success: toastSuccess, info: toastInfo, error: toastError },
}))

const { listAgentsMock, getPolicyMock, updateMock } = vi.hoisted(() => ({
  listAgentsMock: vi.fn(),
  getPolicyMock: vi.fn(),
  updateMock: vi.fn(),
}))
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { agents: { list: (...a: unknown[]) => listAgentsMock(...a) } },
    policies: {
      getForAgent: (...a: unknown[]) => getPolicyMock(...a),
      updateForProject: (...a: unknown[]) => updateMock(...a),
    },
  },
}))

import PoliciesImportPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/import/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const CEDAR_A = 'permit(\n  principal,\n  action == Agentum::Action::"http.get",\n  resource\n);'
const CEDAR_B = 'forbid(\n  principal,\n  action,\n  resource\n);'

async function uploadJson(rows: unknown) {
  const input = await screen.findByTestId("policies-import-file-input")
  const file = new File([JSON.stringify(rows)], "policies.json", { type: "application/json" })
  fireEvent.change(input, { target: { files: [file] } })
  await screen.findByTestId("policies-import-preview")
}

beforeEach(() => {
  vi.clearAllMocks()
  listAgentsMock.mockResolvedValue({
    agents: [
      { agent_id: BILLING_ID, name: "billing-bot" },
      { agent_id: SUPPORT_ID, name: "support-bot" },
    ],
    total: 2,
  })
  getPolicyMock.mockImplementation((id: string) =>
    Promise.resolve({
      agent_id: id,
      // billing-bot already has a 3-line policy; support-bot has none.
      policy: id === BILLING_ID ? "permit(\n  principal, action, resource\n);" : null,
    }),
  )
  updateMock.mockResolvedValue({ outcome: "applied_live", revision_id: "rev-1" })
})

describe("PoliciesImportPage (W4-T6)", () => {
  it("resolves agent names and UUIDs, and flags unknown names", async () => {
    render(wrap(<PoliciesImportPage />))
    // Wait for the agents list so names can resolve.
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())

    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent_id: SUPPORT_ID, cedar: CEDAR_B },
      { agent: "nobody-bot", cedar: CEDAR_B },
    ])

    const summary = screen.getByTestId("policies-import-summary")
    expect(summary).toHaveTextContent("2 ready")
    expect(summary).toHaveTextContent("1 with problems")

    // Name row resolved to the billing agent (short id shown under the name).
    const row0 = screen.getByTestId("policies-import-row-0")
    expect(row0).toHaveTextContent("billing-bot")
    expect(row0).toHaveTextContent(BILLING_ID.slice(0, 8))
    // UUID row resolved to its name.
    expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("support-bot")
    // Unknown name is flagged.
    expect(screen.getByTestId("policies-import-row-2")).toHaveTextContent('Unknown agent "nobody-bot"')

    // Apply counts only the two valid rows.
    expect(screen.getByTestId("policies-import-apply")).toHaveTextContent("Apply 2 policies")
  })

  it("marks rows that replace an existing policy and expands a before/after", async () => {
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent: "support-bot", cedar: CEDAR_B },
    ])

    // billing-bot has a 3-line policy → "Replaces existing (3 lines)".
    const badge = await screen.findByTestId("policies-import-row-0-replaces")
    expect(badge).toHaveTextContent("Replaces existing (3 lines)")
    expect(screen.getByTestId("policies-import-row-0")).toHaveAttribute("data-replaces", "true")
    // support-bot has none → New policy.
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("New policy"),
    )
    expect(screen.getByTestId("policies-import-row-1")).toHaveAttribute("data-replaces", "false")

    // Expand the first row → before + after panes.
    fireEvent.click(screen.getByTestId("policies-import-row-0-toggle"))
    const diff = await screen.findByTestId("policies-import-row-0-diff")
    expect(diff).toHaveTextContent("Before (3 lines)")
    expect(diff).toHaveTextContent("After (5 lines)")
    expect(diff).toHaveTextContent('action == Agentum::Action::"http.get"')
  })

  it("Apply requires confirmation, lists the overwritten agents, and only then writes", async () => {
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent: "support-bot", cedar: CEDAR_B },
    ])
    await screen.findByTestId("policies-import-row-0-replaces")

    fireEvent.click(screen.getByTestId("policies-import-apply"))

    // Nothing written yet — the dialog is the gate.
    expect(updateMock).not.toHaveBeenCalled()
    const dialog = await screen.findByTestId("policies-import-confirm")
    expect(dialog).toHaveAttribute("data-tone", "danger")
    expect(dialog).toHaveTextContent("Replace 1 existing policy?")
    const overwrites = screen.getByTestId("policies-import-confirm-overwrites")
    expect(overwrites).toHaveTextContent("billing-bot")
    expect(overwrites).not.toHaveTextContent("support-bot")

    // Cancel → still nothing written.
    fireEvent.click(screen.getByTestId("policies-import-confirm-cancel"))
    await waitFor(() =>
      expect(screen.queryByTestId("policies-import-confirm")).not.toBeInTheDocument(),
    )
    expect(updateMock).not.toHaveBeenCalled()

    // Confirm → one project-scoped PUT per valid row.
    fireEvent.click(screen.getByTestId("policies-import-apply"))
    fireEvent.click(await screen.findByTestId("policies-import-confirm-confirm"))
    await waitFor(() => expect(updateMock).toHaveBeenCalledTimes(2))
    expect(updateMock).toHaveBeenCalledWith("ws-1", "proj-1", BILLING_ID, CEDAR_A)
    expect(updateMock).toHaveBeenCalledWith("ws-1", "proj-1", SUPPORT_ID, CEDAR_B)
    await waitFor(() => expect(toastSuccess).toHaveBeenCalledWith("2 applied"))
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("Applied"),
    )
  })

  // ── Review fixes: name-resolution race + fail-closed overwrite detection ──

  it("re-resolves rows once the agents list arrives (file chosen before agents loaded)", async () => {
    let releaseAgents: (() => void) | undefined
    listAgentsMock.mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseAgents = () =>
            resolve({
              agents: [
                { agent_id: BILLING_ID, name: "billing-bot" },
                { agent_id: SUPPORT_ID, name: "support-bot" },
              ],
              total: 2,
            })
        }),
    )
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())

    // Upload while the agents query is still pending.
    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent: "nobody-here", cedar: CEDAR_B },
    ])

    // Nothing is "ready" yet; rows say Resolving… and Apply is disabled.
    const summary = screen.getByTestId("policies-import-summary")
    expect(summary).toHaveTextContent("Resolving 2 agents")
    expect(summary).toHaveTextContent("0 ready")
    expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent("Resolving…")
    expect(screen.getByTestId("policies-import-row-1")).not.toHaveTextContent("Ready")
    expect(screen.getByTestId("policies-import-apply")).toBeDisabled()
    expect(getPolicyMock).not.toHaveBeenCalled()

    // Agents arrive → rows re-resolve without re-uploading.
    releaseAgents?.()
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent(
        'Unknown agent "nobody-here"',
      ),
    )
    expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent(BILLING_ID.slice(0, 8))
    expect(summary).toHaveTextContent("1 ready · 1 with problems")
    await screen.findByTestId("policies-import-row-0-replaces")
    await waitFor(() => expect(screen.getByTestId("policies-import-apply")).toBeEnabled())
    expect(screen.getByTestId("policies-import-apply")).toHaveTextContent("Apply 1 policy")

    // Only the resolved row is written, with its real id — never "".
    fireEvent.click(screen.getByTestId("policies-import-apply"))
    fireEvent.click(await screen.findByTestId("policies-import-confirm-confirm"))
    await waitFor(() => expect(updateMock).toHaveBeenCalledTimes(1))
    expect(updateMock).toHaveBeenCalledWith("ws-1", "proj-1", BILLING_ID, CEDAR_A)
  })

  it("flags name rows as unresolvable when the agents list fails to load", async () => {
    listAgentsMock.mockRejectedValue(new Error("boom"))
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent_id: SUPPORT_ID, cedar: CEDAR_B },
    ])

    // Name row cannot be resolved; the UUID row passes through to the server.
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent(
        "Couldn't load the agent list",
      ),
    )
    expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent(SUPPORT_ID.slice(0, 8))
    expect(screen.getByTestId("policies-import-summary")).toHaveTextContent("1 ready · 1 with problems")
    await waitFor(() => expect(screen.getByTestId("policies-import-apply")).toBeEnabled())
    expect(screen.getByTestId("policies-import-apply")).toHaveTextContent("Apply 1 policy")
  })

  it("offers a Retry that refetches the agents list and re-resolves name rows (W4P-T6)", async () => {
    listAgentsMock.mockRejectedValueOnce(new Error("boom"))
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalledTimes(1))
    await uploadJson([{ agent: "billing-bot", cedar: CEDAR_A }])

    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent(
        "Couldn't load the agent list",
      ),
    )
    expect(screen.getByTestId("policies-import-summary")).toHaveTextContent("0 ready · 1 with problems")

    // Next call (the default implementation from beforeEach) succeeds.
    fireEvent.click(screen.getByTestId("policies-import-agents-retry"))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalledTimes(2))

    await waitFor(() =>
      expect(screen.getByTestId("policies-import-summary")).toHaveTextContent("1 ready · 0 with problems"),
    )
    expect(screen.getByTestId("policies-import-row-0")).not.toHaveTextContent("Couldn't load the agent list")
    expect(screen.queryByTestId("policies-import-agents-retry")).not.toBeInTheDocument()
  })

  it("does not show the agents Retry when the agents list loads", async () => {
    render(wrap(<PoliciesImportPage />))
    await uploadJson([{ agent: "billing-bot", cedar: CEDAR_A }])
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-summary")).toHaveTextContent("1 ready"),
    )
    expect(screen.queryByTestId("policies-import-agents-retry")).not.toBeInTheDocument()
  })

  it("treats a failed current-policy lookup as possibly replaced, not as new", async () => {
    getPolicyMock.mockImplementation((id: string) =>
      id === BILLING_ID
        ? Promise.reject(new Error("503"))
        : Promise.resolve({ agent_id: id, policy: null }),
    )
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([
      { agent: "billing-bot", cedar: CEDAR_A },
      { agent: "support-bot", cedar: CEDAR_B },
    ])

    const badge = await screen.findByTestId("policies-import-row-0-unchecked")
    expect(badge).toHaveTextContent("Couldn't check current policy")
    expect(screen.getByTestId("policies-import-row-0")).not.toHaveTextContent("New policy")
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("New policy"),
    )
    expect(screen.getByTestId("policies-import-summary")).toHaveTextContent("1 couldn't be checked")

    await waitFor(() => expect(screen.getByTestId("policies-import-apply")).toBeEnabled())
    fireEvent.click(screen.getByTestId("policies-import-apply"))
    const dialog = await screen.findByTestId("policies-import-confirm")
    expect(dialog).toHaveAttribute("data-tone", "danger")
    expect(dialog).toHaveTextContent("Replace up to 1 existing policy?")
    expect(screen.getByTestId("policies-import-confirm-unchecked")).toHaveTextContent("billing-bot")
    expect(dialog).toHaveTextContent("possibly replaced")
    expect(dialog).toHaveTextContent("1 agent gets a policy for the first time")
  })

  it("keeps Apply disabled until every current-policy check has settled", async () => {
    let releasePolicy: (() => void) | undefined
    getPolicyMock.mockImplementation(
      (id: string) =>
        new Promise((resolve) => {
          releasePolicy = () => resolve({ agent_id: id, policy: "permit(principal, action, resource);" })
        }),
    )
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([{ agent: "billing-bot", cedar: CEDAR_A }])

    await waitFor(() => expect(getPolicyMock).toHaveBeenCalled())
    expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent("Checking…")
    expect(screen.getByTestId("policies-import-apply")).toBeDisabled()
    expect(screen.getByTestId("policies-import-apply")).toHaveAttribute("data-settling", "true")

    releasePolicy?.()
    await screen.findByTestId("policies-import-row-0-replaces")
    await waitFor(() => expect(screen.getByTestId("policies-import-apply")).toBeEnabled())
    fireEvent.click(screen.getByTestId("policies-import-apply"))
    const dialog = await screen.findByTestId("policies-import-confirm")
    expect(dialog).toHaveTextContent("Replace 1 existing policy?")
  })

  it("tracks per-row status by row index when two rows target the same agent", async () => {
    updateMock
      .mockResolvedValueOnce({ outcome: "applied_live", revision_id: "rev-1" })
      .mockRejectedValueOnce(new Error("rejected by server"))
    render(wrap(<PoliciesImportPage />))
    await waitFor(() => expect(listAgentsMock).toHaveBeenCalled())
    await uploadJson([
      { agent: "support-bot", cedar: CEDAR_A },
      { agent_id: SUPPORT_ID, cedar: CEDAR_B },
    ])
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("New policy"),
    )
    await waitFor(() => expect(screen.getByTestId("policies-import-apply")).toBeEnabled())
    fireEvent.click(screen.getByTestId("policies-import-apply"))
    fireEvent.click(await screen.findByTestId("policies-import-confirm-confirm"))
    await waitFor(() => expect(updateMock).toHaveBeenCalledTimes(2))
    await waitFor(() =>
      expect(screen.getByTestId("policies-import-row-1")).toHaveTextContent("rejected by server"),
    )
    expect(screen.getByTestId("policies-import-row-0")).toHaveTextContent("Applied")
    expect(screen.getByTestId("policies-import-row-0")).not.toHaveTextContent("rejected by server")
  })
})
