/**
 * Issue #27 — project home card polish:
 *  - "Endpoint interception · 24h" must not be squeezed by its flex column
 *    (it has `overflow-hidden`, so its min-height resolved to 0 and the
 *    Intercepted / Passthrough / Gap tiles were clipped). The panel accepts
 *    a `className` so the home can mark it `shrink-0`, on every state.
 *  - Card titles are sentence case: no uppercase eyebrow on the
 *    interception card or Recent conversations, and no second uppercase row
 *    for the tile labels (§2 P2: uppercase at most once per card).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { EndpointDurableEvent } from "@/lib/types"

const hookState = vi.hoisted(() => ({
  data: [] as EndpointDurableEvent[],
  isLoading: false,
  isError: false,
}))
vi.mock("@/lib/hooks/use-project-endpoint-events", () => ({
  useProjectEndpointEvents: () => ({
    data: hookState.data,
    isLoading: hookState.isLoading,
    isError: hookState.isError,
    error: hookState.isError ? new Error("boom") : null,
  }),
}))
vi.mock("@/lib/api", () => ({
  api: { devices: { list: () => Promise.resolve({ devices: [], total: 0 }) } },
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

import { EndpointCoveragePanel } from "@/components/endpoint-coverage-panel"
import { EndpointConversationsTimeline } from "@/components/endpoint-conversations-timeline"

function ev(kind: string, payload: Record<string, unknown> = { type: kind }): EndpointDurableEvent {
  return {
    tenant_id: "t1",
    device_id: "d1",
    agent_id: "a1",
    event_id: `e-${kind}-${Math.random()}`,
    occurred_at: new Date().toISOString(),
    kind,
    severity: "info",
    pii_kinds: [],
    segment_id: "s1",
    payload: payload as EndpointDurableEvent["payload"],
  }
}

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  hookState.data = [ev("prompt_captured"), ev("tls_passthrough_allowed")]
  hookState.isLoading = false
  hookState.isError = false
})

describe("EndpointCoveragePanel — layout + casing (#27)", () => {
  it("applies the caller's className to the card root so the home can stop it shrinking", () => {
    render(<EndpointCoveragePanel workspaceId="w1" projectId="p1" mode="card" className="shrink-0" />)
    expect(screen.getByTestId("endpoint-coverage-panel")).toHaveClass("shrink-0")
  })

  it.each([
    ["loading", "endpoint-coverage-loading"],
    ["error", "endpoint-coverage-error"],
    ["empty", "endpoint-coverage-empty"],
  ] as const)("applies className in the %s state too", (state, testId) => {
    hookState.isLoading = state === "loading"
    hookState.isError = state === "error"
    if (state === "empty") hookState.data = []
    render(<EndpointCoveragePanel workspaceId="w1" projectId="p1" mode="card" className="shrink-0" />)
    expect(screen.getByTestId(testId)).toHaveClass("shrink-0")
  })

  it("titles the card in sentence case and keeps the tile labels out of uppercase", () => {
    render(<EndpointCoveragePanel workspaceId="w1" projectId="p1" mode="card" />)
    const panel = screen.getByTestId("endpoint-coverage-panel")
    expect(screen.getByTestId("endpoint-coverage-title")).toHaveTextContent(
      "Endpoint interception · 24h",
    )
    expect(panel.querySelector(".uppercase")).toBeNull()
    for (const label of ["Intercepted", "Passthrough", "Gap"]) {
      expect(screen.getByText(label, { exact: true })).toBeInTheDocument()
    }
  })
})

describe("EndpointConversationsTimeline — casing + window (#27)", () => {
  it("titles the card in sentence case and names its 24h window", async () => {
    hookState.data = [
      ev("prompt_captured", { type: "prompt_captured", model: null, retention: "redacted", messages: [] }),
      ev("decision_emitted", { type: "decision_emitted", decision: "deny", matched_policy_ids: [] }),
    ]
    wrap(<EndpointConversationsTimeline workspaceId="w1" projectId="p1" limit={10} />)
    const title = await screen.findByTestId("endpoint-conversations-title")
    expect(title).toHaveTextContent("Recent conversations · 24h")
    expect(screen.getByTestId("endpoint-conversations-timeline").querySelector(".uppercase")).toBeNull()
  })
})
