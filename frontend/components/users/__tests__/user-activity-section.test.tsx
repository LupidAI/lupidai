/**
 * UserActivitySection — US-6 per-user Activity block.
 *
 * Covers:
 *   1. Renders the per-tool table with allowed = event_count − denied_count,
 *      the denied column, and flags deny rows (data-denied="true").
 *   2. Renders the 24h peak-usage histogram from `hourly[]` (sr-table mirror).
 *   3. Shows the "prompts/responses hidden — behavior analytics off" hint when
 *      behavior_analytics is false.
 *
 * `api.users.toolUsage` is mocked directly (per the engine-health-panel
 * pattern) rather than nock — the component only touches that one method.
 * `useOutcomeColors` reads CSS vars in an effect (null on first render), so it
 * is mocked to resolve synchronously and draw the histogram branch.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { UserToolUsageResponse } from "@/lib/types"

const toolUsageMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { users: { toolUsage: (...a: unknown[]) => toolUsageMock(...a) } },
}))

vi.mock("@/hooks/use-outcome-colors", () => ({
  useOutcomeColors: () => ({ allow: "#3A7045", deny: "#A83828", flag: "#9A7020" }),
}))

import { UserActivitySection } from "@/components/users/user-activity-section"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

function makeResponse(overrides: Partial<UserToolUsageResponse> = {}): UserToolUsageResponse {
  const hourly = Array.from({ length: 24 }, () => 0)
  hourly[9] = 12
  hourly[14] = 4
  return {
    tools: [
      { tool: "search.web", event_count: 20, denied_count: 5, distinct_sessions: 3, last_seen_at: "2026-07-10T09:00:00Z" },
      { tool: "fs.read", event_count: 8, denied_count: 0, distinct_sessions: 2, last_seen_at: "2026-07-11T14:00:00Z" },
    ],
    hourly,
    behavior_analytics: true,
    ...overrides,
  }
}

beforeEach(() => toolUsageMock.mockReset())

describe("UserActivitySection — US-6", () => {
  it("renders tools with allowed = event_count − denied_count and flags deny rows", async () => {
    toolUsageMock.mockResolvedValue(makeResponse())
    render(wrap(<UserActivitySection wsId="w1" pId="p1" agentUserId="u1" />))

    const table = await screen.findByTestId("user-activity-tools-table")
    const rows = within(table).getAllByTestId("user-activity-tool-row")
    expect(rows).toHaveLength(2)

    // search.web: allowed = 20 − 5 = 15, denied = 5 → flagged.
    const deniedRow = rows.find((r) => r.textContent?.includes("search.web"))!
    expect(deniedRow).toHaveAttribute("data-denied", "true")
    expect(deniedRow).toHaveTextContent("15") // allowed
    expect(deniedRow).toHaveTextContent("5") // denied

    // fs.read: no denials → not flagged.
    const cleanRow = rows.find((r) => r.textContent?.includes("fs.read"))!
    expect(cleanRow).toHaveAttribute("data-denied", "false")
  })

  it("renders the 24h peak-usage histogram from hourly[]", async () => {
    toolUsageMock.mockResolvedValue(makeResponse())
    render(wrap(<UserActivitySection wsId="w1" pId="p1" agentUserId="u1" />))

    const hist = await screen.findByTestId("user-activity-histogram")
    // Peak hour (09) surfaced in the accessible label.
    expect(hist).toHaveAttribute("aria-label", expect.stringContaining("09:00"))

    // sr-table mirrors all 24 hourly buckets.
    const srTable = screen.getByTestId("user-activity-histogram-sr-table")
    expect(srTable.querySelectorAll("tbody tr")).toHaveLength(24)
    expect(srTable).toHaveTextContent("09:00")
  })

  it("shows the behavior-analytics-off hint when behavior_analytics is false", async () => {
    toolUsageMock.mockResolvedValue(makeResponse({ behavior_analytics: false }))
    render(wrap(<UserActivitySection wsId="w1" pId="p1" agentUserId="u1" />))

    const hint = await screen.findByTestId("user-activity-analytics-off")
    expect(hint).toHaveTextContent(/prompts\/responses hidden/i)
    expect(hint).toHaveTextContent(/behavior analytics off/i)
  })

  it("hides the hint when behavior_analytics is true", async () => {
    toolUsageMock.mockResolvedValue(makeResponse({ behavior_analytics: true }))
    render(wrap(<UserActivitySection wsId="w1" pId="p1" agentUserId="u1" />))

    await screen.findByTestId("user-activity-tools-table")
    expect(screen.queryByTestId("user-activity-analytics-off")).not.toBeInTheDocument()
  })
})
