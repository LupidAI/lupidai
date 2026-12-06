/**
 * W5-T2 — the agent's geolocation surface is titled "Locations" (glossary:
 * never "Reach"), with test-ids kept and the single uppercase-free card chrome.
 */
import { render, screen } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { InterceptionHealth } from "@/lib/types"

const healthMock = vi.fn<() => Promise<InterceptionHealth>>()
vi.mock("@/lib/api", () => ({
  api: { agents: { interceptionHealth: () => healthMock() } },
}))
// The WebGL globe is irrelevant here; render nothing in its place.
vi.mock("next/dynamic", () => ({ default: () => () => null }))

import { AgentReachPanel } from "@/components/agent-reach-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const COLD: InterceptionHealth = {
  agent_id: "agent-1",
  status: "never_seen",
  last_seen_at: null,
  last_seen_ago_seconds: null,
  traffic_mode: "sdk",
  last_seen_ip: "",
  request_count_24h: 0,
  request_count_total: 0,
  diagnostics: [],
} as unknown as InterceptionHealth

afterEach(() => healthMock.mockReset())

describe("AgentReachPanel (Locations)", () => {
  it("is titled Locations and never says Reach", async () => {
    healthMock.mockResolvedValue(COLD)
    render(wrap(<AgentReachPanel wsId="ws1" pId="p1" agentId="agent-1" />))

    const panel = await screen.findByTestId("agent-reach-panel")
    expect(screen.getByRole("heading", { name: "Locations" })).toBeInTheDocument()
    expect(panel.textContent).not.toMatch(/\breach\b/i)
    expect(panel.textContent).not.toMatch(/\baudit\b/i)
    expect(screen.getByTestId("agent-reach-cold-state").textContent).toBe("No traffic in the last 24 hours")
    expect(screen.getByTestId("agent-reach-kpi-strip")).toBeInTheDocument()
    expect(screen.getByTestId("agent-reach-hot-ips")).toBeInTheDocument()
    expect(screen.getByTestId("agent-reach-regions")).toBeInTheDocument()
    expect(screen.getByTestId("agent-reach-illustrative-caption")).toBeInTheDocument()
    // Principle 2: no uppercase sub-labels inside the card.
    expect(panel.querySelectorAll(".uppercase")).toHaveLength(0)
  })

  it("keeps the Locations title on error", async () => {
    healthMock.mockRejectedValue(new Error("boom"))
    render(wrap(<AgentReachPanel wsId="ws1" pId="p1" agentId="agent-1" />))

    const err = await screen.findByTestId("agent-reach-error")
    expect(err.textContent).toContain("boom")
    expect(screen.getByRole("heading", { name: "Locations" })).toBeInTheDocument()
  })
})
