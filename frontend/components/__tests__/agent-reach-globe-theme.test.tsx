/**
 * W5P-T1 — the Locations globe stays visible in light theme.
 *
 * cobe's light palette draws a near-white sphere, which vanished on the
 * white card whenever an ocean faced the viewer. In light theme the panel
 * puts a muted disc under the sphere and multiplies the canvas over it; dark
 * theme is unchanged (no backdrop, no blend).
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
// The WebGL globe itself is irrelevant; render a placeholder canvas.
vi.mock("next/dynamic", () => ({
  default: () => function GlobeStub(props: { theme?: string }) {
    return <canvas data-testid="globe-stub" data-theme={props.theme} />
  },
}))

let resolvedTheme: string | undefined = "light"
vi.mock("next-themes", () => ({
  useTheme: () => ({ resolvedTheme }),
}))

import { AgentReachPanel } from "@/components/agent-reach-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const COLD = {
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

afterEach(() => {
  healthMock.mockReset()
  resolvedTheme = "light"
})

describe("AgentReachPanel globe theming", () => {
  it("adds a muted backdrop and multiplies the canvas in light theme", async () => {
    resolvedTheme = "light"
    healthMock.mockResolvedValue(COLD)
    render(wrap(<AgentReachPanel wsId="ws1" pId="p1" agentId="agent-1" />))

    const globe = await screen.findByTestId("agent-reach-globe")
    expect(globe).toHaveAttribute("data-globe-theme", "light")
    expect(globe.className).toContain("[&_canvas]:mix-blend-multiply")
    expect(globe.className).toContain("isolate")
    expect(screen.getByTestId("agent-reach-globe-backdrop")).toBeInTheDocument()
    expect(screen.getByTestId("globe-stub")).toHaveAttribute("data-theme", "light")
  })

  it("keeps the dark globe unchanged (no backdrop, no blend)", async () => {
    resolvedTheme = "dark"
    healthMock.mockResolvedValue(COLD)
    render(wrap(<AgentReachPanel wsId="ws1" pId="p1" agentId="agent-1" />))

    const globe = await screen.findByTestId("agent-reach-globe")
    expect(globe).toHaveAttribute("data-globe-theme", "dark")
    expect(globe.className).not.toContain("mix-blend")
    expect(screen.queryByTestId("agent-reach-globe-backdrop")).toBeNull()
    expect(screen.getByTestId("globe-stub")).toHaveAttribute("data-theme", "dark")
  })
})
