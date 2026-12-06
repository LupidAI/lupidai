/**
 * ENG-5 — EngineHealthPanel. Asserts the sync-state chip, the drifted/stale
 * fail-closed banner, and the unavailable state (no heartbeat yet).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const engineHealthMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { agents: { engineHealth: (...a: unknown[]) => engineHealthMock(...a) } },
}))

import { EngineHealthPanel } from "@/components/engine-health-panel"

function wrap(node: ReactNode): ReactNode {
  // No gcTime:0 — GC'ing the query mid-rejection surfaces an unhandled
  // rejection in the error-path test.
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

beforeEach(() => engineHealthMock.mockReset())

describe("EngineHealthPanel", () => {
  it("shows in_sync with no fail-closed banner", async () => {
    engineHealthMock.mockResolvedValue({
      agent_id: "a1", sync_state: "in_sync",
      applied_bundle_hash: "abcdef123456", desired_bundle_hash: "abcdef123456",
      heartbeat_at: "2026-07-10T00:00:00Z", protocol_version: 1,
    })
    render(wrap(<EngineHealthPanel agentId="a1" />))
    const chip = await screen.findByTestId("engine-health-chip")
    expect(chip).toHaveTextContent(/In sync/i)
    expect(screen.queryByTestId("engine-health-banner")).not.toBeInTheDocument()
  })

  it("raises a fail-closed banner when drifted", async () => {
    engineHealthMock.mockResolvedValue({
      agent_id: "a1", sync_state: "drifted",
      applied_bundle_hash: "aaaa1111", desired_bundle_hash: "bbbb2222",
      heartbeat_at: "2026-07-10T00:00:00Z", protocol_version: 1,
    })
    render(wrap(<EngineHealthPanel agentId="a1" />))
    expect(await screen.findByTestId("engine-health-banner")).toBeInTheDocument()
    const panel = screen.getByTestId("engine-health-panel")
    expect(panel).toHaveAttribute("data-sync-state", "drifted")
  })

  it("shows unavailable for an unrecognized/absent sync state", async () => {
    // An unknown sync_state (or a missing one) has no STATE_CFG entry → the
    // panel must degrade to the unavailable state, never crash.
    engineHealthMock.mockResolvedValue({ agent_id: "a1", sync_state: "bogus" })
    render(wrap(<EngineHealthPanel agentId="a1" />))
    expect(await screen.findByTestId("engine-health-unavailable")).toBeInTheDocument()
  })
})
