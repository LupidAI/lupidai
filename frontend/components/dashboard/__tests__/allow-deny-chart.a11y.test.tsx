/**
 * AllowDenyChart — ENT-3 screen-reader affordance backfill.
 *
 * The pure `buildBuckets` logic is covered in allow-deny-chart.test.ts. This
 * companion suite renders the component and asserts the a11y contract the
 * ENT-3 wave standardised across all charts: an sr-only table mirroring the
 * allow/deny series and no axe violations.
 *
 * `api.audit.list` is mocked to return a small deny-heavy window; the runtime
 * outcome-color hook is mocked to resolve immediately (it reads CSS vars in an
 * effect and returns null on the first render otherwise).
 */
import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import { axe } from "vitest-axe"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import { AllowDenyChart } from "@/components/dashboard/allow-deny-chart"
import type { AuditResponse } from "@/lib/types"

const listMock = vi.fn<(...args: unknown[]) => Promise<AuditResponse>>()

vi.mock("@/lib/api", () => ({
  api: {
    audit: {
      list: (...args: unknown[]) => listMock(...args),
    },
  },
}))

vi.mock("@/hooks/use-outcome-colors", () => ({
  useOutcomeColors: () => ({ allow: "#3A7045", deny: "#A83828", flag: "#9A7020" }),
}))

function wrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const Wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  Wrapper.displayName = "TestQueryWrapper"
  return Wrapper
}

describe("AllowDenyChart — ENT-3 screen-reader affordances", () => {
  it("renders an sr-only table and has no axe violations", async () => {
    const now = Date.now()
    // Deny-heavy window: three deny events so the chart has decisions to draw.
    listMock.mockImplementation((_ws, _p, opts: unknown) => {
      const o = opts as { event_type?: string }
      if (o.event_type === "policy_deny") {
        return Promise.resolve({
          events: [
            { ts: new Date(now - 60_000).toISOString(), outcome: "deny" },
            { ts: new Date(now - 120_000).toISOString(), outcome: "deny" },
            { ts: new Date(now - 180_000).toISOString(), outcome: "deny" },
          ],
          total: 3,
          offset: 0,
        } as unknown as AuditResponse)
      }
      return Promise.resolve({ events: [], total: 0, offset: 0 } as unknown as AuditResponse)
    })

    const { container } = render(
      <AllowDenyChart wsId="ws" projectId="p" agentId="a" />,
      { wrapper: wrapper() },
    )

    const table = await screen.findByTestId("allow-deny-chart-sr-table")
    expect(table).toBeInTheDocument()
    // The deny mass is reflected in the mirrored table.
    await waitFor(() => {
      const denyTotal = Array.from(table.querySelectorAll("tbody tr")).reduce(
        (sum, row) => sum + Number(row.children[2]?.textContent ?? 0),
        0,
      )
      expect(denyTotal).toBe(3)
    })

    expect(await axe(container)).toHaveNoViolations()
  })
})
