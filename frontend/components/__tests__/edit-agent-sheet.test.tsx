/**
 * DATA-2 — EditAgentSheet RHF-migration regression guard.
 *
 * The drawer was migrated from 8 raw `useState` fields to React-Hook-Form +
 * a zod resolver. This suite is the parity lock: it asserts the submit path
 * still produces the IDENTICAL wire behavior it did before the refactor —
 *
 *   1. `api.agents.update` is called with the EXACT same PUT body shape
 *      (owner_email, purpose, framework, trust_level, declared_tools,
 *      data_classes, capabilities — and NOT mcp_servers, which the PUT
 *      endpoint can't accept).
 *   2. `api.agents.sdkRegister` is NOT called when the MCP inventory is
 *      unchanged.
 *   3. On an `applied_live` outcome the success toast fires.
 *   4. Both query invalidations fire: `["agent", id]` and `["agents"]`.
 *
 * If any of these drift, the refactor stopped being behavior-preserving.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Agent } from "@/lib/types"

// ── Mocks (registered before the component import) ──────────────────────────

const { updateMock, sdkRegisterMock } = vi.hoisted(() => ({
  updateMock: vi.fn(),
  sdkRegisterMock: vi.fn(),
}))
vi.mock("@/lib/api", async (importOriginal) => {
  // Keep the real zod schema / AgentUpdateForm exports; only the network
  // methods are stubbed.
  const actual = await importOriginal<typeof import("@/lib/api")>()
  return {
    ...actual,
    api: {
      agents: {
        update: (...a: unknown[]) => updateMock(...a),
        sdkRegister: (...a: unknown[]) => sdkRegisterMock(...a),
      },
    },
  }
})

const { toastSuccess, toastInfo, toastError } = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastInfo: vi.fn(),
  toastError: vi.fn(),
}))
vi.mock("sonner", () => ({
  toast: { success: toastSuccess, info: toastInfo, error: toastError },
}))

// BrandIcon pulls in @lobehub/icons — heavy and irrelevant to the submit path.
vi.mock("@/components/brand/brand-icon", () => ({
  BrandIcon: () => null,
}))

import { EditAgentSheet } from "@/components/edit-agent-sheet"

function makeAgent(over: Partial<Agent> = {}): Agent {
  return {
    agent_id: "agent-1",
    name: "billing-bot",
    owner_email: "owner@example.com",
    status: "active",
    trust_level: "medium",
    framework: "openai",
    purpose: "Handles billing questions.",
    declared_tools: ["search"],
    data_classes: ["internal"],
    version: 3,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-02T00:00:00Z",
    capabilities: { web_search: true },
    mcp_servers: [],
    ...over,
  } as Agent
}

function wrap(node: ReactNode): { node: ReactNode; qc: QueryClient } {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  })
  return {
    qc,
    node: <QueryClientProvider client={qc}>{node}</QueryClientProvider>,
  }
}

beforeEach(() => {
  updateMock.mockReset()
  sdkRegisterMock.mockReset()
  toastSuccess.mockReset()
  toastInfo.mockReset()
  toastError.mockReset()
})

describe("EditAgentSheet — submit-path parity", () => {
  it("submits the IDENTICAL PUT body, fires the success toast, and invalidates both queries", async () => {
    const agent = makeAgent()
    updateMock.mockResolvedValue({
      outcome: "applied_live",
      revision_id: "rev-abcdef12345",
    })

    const { node, qc } = wrap(
      <EditAgentSheet agent={agent} wsId="ws-1" pId="p-1" />,
    )
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")
    render(node)

    // Open the drawer.
    fireEvent.click(screen.getByText("Edit Agent"))

    // Change one field so the form is dirty (Save is disabled otherwise —
    // same gate as before the migration).
    const emailInput = await screen.findByLabelText("Owner Email")
    fireEvent.change(emailInput, { target: { value: "new@example.com" } })

    const saveBtn = screen.getByTestId("edit-agent-save")
    await waitFor(() => expect(saveBtn).not.toBeDisabled())
    fireEvent.click(saveBtn)

    await waitFor(() => expect(updateMock).toHaveBeenCalledTimes(1))

    // Exact positional args + exact body shape — the parity assertion.
    expect(updateMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", {
      owner_email: "new@example.com",
      purpose: "Handles billing questions.",
      framework: "openai",
      trust_level: "medium",
      declared_tools: ["search"],
      data_classes: ["internal"],
      capabilities: { web_search: true },
    })

    // MCP inventory unchanged → sdkRegister must NOT fire.
    expect(sdkRegisterMock).not.toHaveBeenCalled()

    // applied_live → success toast.
    await waitFor(() => expect(toastSuccess).toHaveBeenCalledTimes(1))
    expect(toastInfo).not.toHaveBeenCalled()

    // Both invalidations fire, exactly as before.
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["agent", "agent-1"] })
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["agents"] })
  })

  // UX-47 (W4-T6): the coarse on/off flags are labelled "Basic flags (legacy)"
  // and cross-link to the per-customer Capabilities page for this project.
  it("labels the coarse flags 'Basic flags (legacy)' and links to Capabilities", async () => {
    const agent = makeAgent()
    render(wrap(<EditAgentSheet agent={agent} wsId="ws-1" pId="p-1" />).node)

    fireEvent.click(screen.getByText("Edit Agent"))

    const section = await screen.findByTestId("basic-flags-section")
    expect(section).toHaveTextContent("Basic flags (legacy)")
    expect(section).not.toHaveTextContent("Legacy capability flags")
    const link = screen.getByTestId("basic-flags-capabilities-link")
    expect(link).toHaveAttribute("href", "/workspaces/ws-1/projects/p-1/capabilities")
  })

  it("does not call update when nothing changed (Save disabled until dirty)", async () => {
    const agent = makeAgent()
    render(wrap(<EditAgentSheet agent={agent} wsId="ws-1" pId="p-1" />).node)

    fireEvent.click(screen.getByText("Edit Agent"))

    const saveBtn = await screen.findByTestId("edit-agent-save")
    expect(saveBtn).toBeDisabled()
    fireEvent.click(saveBtn)
    expect(updateMock).not.toHaveBeenCalled()
  })
})
