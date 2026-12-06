/**
 * H-5 / W3-T3 — the endpoint commands-section agent selector is the
 * design-system Select: device agents show their hostname with a state dot,
 * the project's declared (non-enforcing) agent is listed and labelled
 * "Declared agent (not enforced)", and the resolved agent id is lifted to
 * the parent via `onAgentChange`.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi, beforeEach } from "vitest"

const observedMock = vi.fn()
const policiesListMock = vi.fn()
const agentsListMock = vi.fn()
const discoveredAgentsMock = vi.fn()
const devicesListMock = vi.fn()
const getByIdMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    endpointCommands: { observed: (...a: unknown[]) => observedMock(...a) },
    policies: { list: (...a: unknown[]) => policiesListMock(...a) },
    workspaces: { agents: { list: (...a: unknown[]) => agentsListMock(...a) } },
    projects: { discoveredAgents: (...a: unknown[]) => discoveredAgentsMock(...a) },
    devices: { list: (...a: unknown[]) => devicesListMock(...a) },
    agents: { getById: (...a: unknown[]) => getByIdMock(...a) },
  },
}))

vi.mock("../endpoint-posture-card", () => ({ EndpointPostureCard: () => null }))
vi.mock("../observed-commands-panel", () => ({ ObservedCommandsPanel: () => null }))

import { EndpointCommandsSection } from "../endpoint-commands-section"

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const DEVICE_AGENT_ID = "aaaaaaaa-0000-4000-8000-000000000001"
const DECLARED_AGENT_ID = "dafa8942-0000-4000-8000-000000000002"
const DEVICE_ID = "dddddddd-0000-4000-8000-000000000003"

beforeEach(() => {
  observedMock.mockReset().mockResolvedValue({
    actions: [{ agent_id: DEVICE_AGENT_ID, tier: "low", status: "allowed", count: 5 }],
    unanalyzable: [],
    truncated: false,
  })
  policiesListMock.mockReset().mockResolvedValue({ policies: [] })
  agentsListMock.mockReset().mockResolvedValue({
    agents: [
      { agent_id: DEVICE_AGENT_ID, name: "device:lupid-local-agent" },
      { agent_id: DECLARED_AGENT_ID, name: "sre-agent" },
    ],
  })
  discoveredAgentsMock.mockReset().mockResolvedValue({
    agents: [
      { agent_id: DEVICE_AGENT_ID, name: "device:lupid-local-agent", device_id: DEVICE_ID, exec_path: null, exec_hash: null, status: "active", source: "primary" },
    ],
  })
  devicesListMock.mockReset().mockResolvedValue({
    devices: [
      {
        device_id: DEVICE_ID,
        machine_hostname: "lupid-local-agent",
        platform: "linux",
        installed_agents: [],
        status: "active",
        enrolled_at: "2026-01-01T00:00:00Z",
        last_heartbeat_at: new Date().toISOString(),
        policy_version: "9",
      },
    ],
    total: 1,
  })
  getByIdMock.mockReset().mockResolvedValue({ governance_posture: "enforce" })
})

describe("EndpointCommandsSection — agent selector (H-5, W3-T3)", () => {
  it("shows the hostname + state for the device agent and labels the declared agent as not enforced", async () => {
    const onAgentChange = vi.fn()
    wrap(
      <EndpointCommandsSection
        wsId="ws-1"
        pId="p-1"
        projectAgentId={DECLARED_AGENT_ID}
        onAgentChange={onAgentChange}
      />,
    )

    const trigger = await screen.findByTestId("endpoint-commands-agent-select")
    // Default = the device agent with the most observed commands, by hostname.
    await waitFor(() => expect(trigger).toHaveTextContent("lupid-local-agent"))
    await waitFor(() => expect(trigger).toHaveTextContent(/online/i))
    expect(trigger).not.toHaveTextContent("device:")
    expect(onAgentChange).toHaveBeenLastCalledWith(DEVICE_AGENT_ID)

    fireEvent.click(trigger)
    const options = await screen.findAllByRole("option")
    expect(options).toHaveLength(2)
    const texts = options.map((o) => o.textContent ?? "")
    expect(texts.some((t) => t.includes("lupid-local-agent") && /online/i.test(t))).toBe(true)
    expect(texts.some((t) => t.includes("sre-agent") && /declared agent \(not enforced\)/i.test(t))).toBe(true)

    // Base UI commits a selection on keyboard activation (a bare synthetic
    // click inside jsdom carries no pointer type and is ignored).
    const declared = screen.getByTestId(`endpoint-commands-agent-option-${DECLARED_AGENT_ID}`)
    declared.focus()
    fireEvent.keyDown(declared, { key: "Enter" })
    await waitFor(() => expect(onAgentChange).toHaveBeenLastCalledWith(DECLARED_AGENT_ID))
    await waitFor(() => expect(trigger).toHaveTextContent("sre-agent"))
  })
})
