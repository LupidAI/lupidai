/**
 * #27 — the tenant posture trend hands the chart the API's bucket width and
 * the full horizon window, so the 7d axis is a proportional time scale with
 * dated ticks (not a category axis of bare times).
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { describe, expect, it, vi } from "vitest"

import type { PostureSeries } from "@/lib/types"

const tenantSeries = vi.fn<(since: string) => Promise<PostureSeries>>()
const chartProps = vi.hoisted(() => ({ last: null as null | Record<string, unknown> }))

vi.mock("@/lib/api", () => ({
  api: { posture: { tenantSeries: (since: string) => tenantSeries(since) } },
}))
vi.mock("@/components/observability/page/trend-chart", () => ({
  TrendChart: (props: Record<string, unknown>) => {
    chartProps.last = props
    return <div data-testid="trend-chart-stub" />
  },
}))

import { horizonWindow, TenantTrendCard } from "@/components/tenant/tenant-trend-card"

const DAY = 86_400_000

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <TenantTrendCard />
    </QueryClientProvider>,
  )
}

describe("TenantTrendCard (#27)", () => {
  it("computes the horizon window ending at fetch time", () => {
    expect(horizonWindow("24h", 10 * DAY)).toEqual([9 * DAY, 10 * DAY])
    expect(horizonWindow("7d", 10 * DAY)).toEqual([3 * DAY, 10 * DAY])
    expect(horizonWindow("30d", 40 * DAY)).toEqual([10 * DAY, 40 * DAY])
  })

  it("passes bucket width and the 7d window to the time-axis chart", async () => {
    tenantSeries.mockResolvedValue({
      bucket_seconds: 3600,
      buckets: [{ ts: "2026-11-18T10:00:00Z", deny: 14, masked: 0, anom: 0, hitl: 0, ok: 0 }],
    })
    renderCard()
    await waitFor(() => expect(screen.getByTestId("trend-chart-stub")).toBeInTheDocument())
    expect(tenantSeries).toHaveBeenCalledWith("7d")
    const props = chartProps.last!
    expect(props.bucketSeconds).toBe(3600)
    const domain = props.domain as [number, number]
    expect(domain[1] - domain[0]).toBe(7 * DAY)
  })

  it("counts a masked-only window as activity", async () => {
    tenantSeries.mockResolvedValue({
      bucket_seconds: 3600,
      buckets: [{ ts: "2026-11-18T10:00:00Z", deny: 0, masked: 3, anom: 0, hitl: 0, ok: 0 }],
    })
    renderCard()
    await waitFor(() => expect(screen.getByTestId("trend-chart-stub")).toBeInTheDocument())
  })
})
