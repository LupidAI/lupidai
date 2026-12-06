/**
 * H-2 — conversation rows showed the raw device UUID repeated on every row,
 * were not clickable, and gave no hint of what was said. Show the device
 * hostname + first prompt snippet, and link each row to the filtered
 * project audit (`?q=<device_id>`), which already server-side searches
 * every stored event field (AUD-2).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi, beforeEach } from "vitest"
import type { EndpointDurableEvent } from "@/lib/types"

const useProjectEndpointEventsMock = vi.fn()
vi.mock("@/lib/hooks/use-project-endpoint-events", () => ({
  useProjectEndpointEvents: (...a: unknown[]) => useProjectEndpointEventsMock(...a),
}))

const devicesListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { devices: { list: (...a: unknown[]) => devicesListMock(...a) } },
}))

import { EndpointConversationsTimeline } from "@/components/endpoint-conversations-timeline"

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const DEVICE_ID = "c26c0b80-0000-4000-8000-000000000001"

function promptEvent(overrides: Partial<EndpointDurableEvent> = {}): EndpointDurableEvent {
  return {
    tenant_id: "t-1",
    device_id: DEVICE_ID,
    agent_id: "a-1",
    event_id: "e-1",
    occurred_at: new Date().toISOString(),
    kind: "prompt_captured",
    severity: "info",
    pii_kinds: [],
    segment_id: "seg-1",
    payload: {
      type: "prompt_captured",
      model: "deepseek-chat",
      retention: "redacted",
      messages: [
        { role: "user", message_index: 0, content: "how do I restart the nginx service", original_size_bytes: 40, truncated: false, pii_kinds: [] },
      ],
    },
    ...overrides,
  }
}

beforeEach(() => {
  devicesListMock.mockReset().mockResolvedValue({
    devices: [
      { device_id: DEVICE_ID, machine_hostname: "lupid-local-agent", platform: "linux", installed_agents: [], status: "active", enrolled_at: "2026-01-01T00:00:00Z", last_heartbeat_at: new Date().toISOString(), policy_version: "9" },
    ],
    total: 1,
  })
})

describe("EndpointConversationsTimeline (H-2)", () => {
  it("shows the device hostname instead of the raw UUID, and a prompt snippet", async () => {
    useProjectEndpointEventsMock.mockReturnValue({
      data: [promptEvent()],
      isLoading: false,
      isError: false,
      error: null,
    })
    wrap(<EndpointConversationsTimeline workspaceId="ws-1" projectId="p-1" />)

    const row = await screen.findByTestId(`endpoint-conversation-row-${DEVICE_ID}::e-1`)
    await waitFor(() => expect(row).toHaveTextContent("lupid-local-agent"))
    expect(row).not.toHaveTextContent(DEVICE_ID)
    expect(row).toHaveTextContent(/restart the nginx service/i)
  })

  it("links the row to the project audit page filtered by device", async () => {
    useProjectEndpointEventsMock.mockReturnValue({
      data: [promptEvent()],
      isLoading: false,
      isError: false,
      error: null,
    })
    wrap(<EndpointConversationsTimeline workspaceId="ws-1" projectId="p-1" />)

    const link = await screen.findByTestId(`endpoint-conversation-row-${DEVICE_ID}::e-1`)
    expect(link.tagName).toBe("A")
    expect(link.getAttribute("href")).toBe(
      `/workspaces/ws-1/projects/p-1/audit?q=${encodeURIComponent(DEVICE_ID)}`,
    )
  })
})
