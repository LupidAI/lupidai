/**
 * H-7 — Passthrough/Gap counts of zero must not read as a warning/incident
 * (amber/red) — only once there's something to actually look at.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import type { EndpointDurableEvent } from "@/lib/types"

let events: EndpointDurableEvent[] = []
vi.mock("@/lib/hooks/use-project-endpoint-events", () => ({
  useProjectEndpointEvents: () => ({ data: events, isLoading: false, isError: false, error: null }),
}))

import { EndpointCoveragePanel } from "../endpoint-coverage-panel"

function event(over: Partial<EndpointDurableEvent> = {}): EndpointDurableEvent {
  return {
    event_id: "e1",
    occurred_at: new Date().toISOString(),
    kind: "llm_call_intercepted",
    ...over,
  } as EndpointDurableEvent
}

describe("EndpointCoveragePanel — zero-value tinting (H-7)", () => {
  it("renders Passthrough/Gap in a neutral tone when both are zero", () => {
    events = [event({ kind: "prompt_captured" })]
    render(<EndpointCoveragePanel workspaceId="w1" projectId="p1" mode="card" />)
    const passthrough = screen.getByTestId("endpoint-coverage-passthrough")
    const gap = screen.getByTestId("endpoint-coverage-gap")
    expect(passthrough).toHaveTextContent("0")
    expect(gap).toHaveTextContent("0")
    expect(passthrough.className).not.toMatch(/amber/)
    expect(gap.className).not.toMatch(/rose/)
    expect(passthrough.className).toMatch(/text-muted-foreground/)
    expect(gap.className).toMatch(/text-muted-foreground/)
  })

  it("still tints amber/rose once there is a non-zero passthrough or gap count", () => {
    events = [event({ kind: "tls_passthrough_allowed" }), event({ kind: "audit_gap" })]
    render(<EndpointCoveragePanel workspaceId="w1" projectId="p1" mode="card" />)
    expect(screen.getByTestId("endpoint-coverage-passthrough").className).toMatch(/amber/)
    expect(screen.getByTestId("endpoint-coverage-gap").className).toMatch(/rose/)
  })
})
