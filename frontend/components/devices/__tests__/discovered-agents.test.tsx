/**
 * D-4 — Discovered agents: the shield daemon itself is not a "discovered
 * agent", and an agent on an offline device reads as offline (greyed), not
 * `active`.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device, DiscoveredAgentsResponse } from "@/lib/types"

const discoveredMock = vi.fn<() => Promise<DiscoveredAgentsResponse>>()
vi.mock("@/lib/api", () => ({
  api: { projects: { discoveredAgents: () => discoveredMock() } },
}))

import { DiscoveredAgents } from "@/components/devices/discovered-agents"

const NOW = Date.parse("2026-10-09T17:00:00Z")

function device(over: Partial<Device>): Device {
  return {
    device_id: "dev-live",
    machine_hostname: "lupid-local-agent",
    platform: "linux",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-10-01T00:00:00Z",
    last_heartbeat_at: new Date(NOW - 60_000).toISOString(),
    policy_version: "v0",
    ...over,
  }
}

const DEVICES: Device[] = [
  device({}),
  device({
    device_id: "dev-dead",
    machine_hostname: "ip-172-31-11-49",
    status: "disconnected",
    last_heartbeat_at: "2026-10-06T10:00:00Z",
  }),
]

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] })
  vi.setSystemTime(NOW)
  discoveredMock.mockReset().mockResolvedValue({
    agents: [
      { agent_id: "a-claw", name: "ep:claude@dev-live", device_id: "dev-live", exec_path: "/usr/bin/claude", exec_hash: "h", status: "active", source: "endpoint_discovered" },
      { agent_id: "a-shield", name: "ep:agentum-shield@dev-live", device_id: "dev-live", exec_path: "/usr/local/bin/agentum-shield", exec_hash: "h2", status: "active", source: "endpoint_discovered" },
      { agent_id: "a-dead", name: "device:ip-172-31-11-49", device_id: "dev-dead", exec_path: null, exec_hash: null, status: "active", source: "primary" },
    ],
  })
})

describe("DiscoveredAgents (D-4)", () => {
  it("filters out the shield daemon's own binary", async () => {
    render(wrap(<DiscoveredAgents workspaceId="ws" projectId="p" devices={DEVICES} />))
    const table = await screen.findByTestId("discovered-agents-table")
    const ids = within(table).getAllByTestId("discovered-agent-row").map((r) => r.getAttribute("data-agent-id"))
    expect(ids).toEqual(["a-claw", "a-dead"])
  })

  it("shows the device hostname and marks an agent on an offline device as offline", async () => {
    render(wrap(<DiscoveredAgents workspaceId="ws" projectId="p" devices={DEVICES} />))
    const table = await screen.findByTestId("discovered-agents-table")
    const dead = within(table).getAllByTestId("discovered-agent-row").find((r) => r.getAttribute("data-agent-id") === "a-dead")
    expect(dead).toBeDefined()
    expect(dead).toHaveAttribute("data-device-offline", "true")
    expect(within(dead as HTMLElement).getByTestId("discovered-agent-status")).toHaveTextContent("Device offline")
    expect(dead).toHaveTextContent("ip-172-31-11-49")
    const live = within(table).getAllByTestId("discovered-agent-row").find((r) => r.getAttribute("data-agent-id") === "a-claw")
    expect(within(live as HTMLElement).getByTestId("discovered-agent-status")).toHaveTextContent("active")
  })
})
