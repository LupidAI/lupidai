/**
 * MISSING-8 — TenantQuotaCard rendering.
 *
 * Guarantees:
 *   1. Each numeric dimension renders as used / limit from the fetched
 *      `GET /api/v1/tenant/quota` shape, with the tier shown.
 *   2. An unlimited (null) cap renders "Unlimited" with no bar (UX-60: no
 *      fake partial bar), not a crash.
 *   3. An over-cap dimension surfaces the advisory chip.
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { TenantQuota } from "@/lib/types"

const getMock = vi.fn<() => Promise<TenantQuota>>()
vi.mock("@/lib/api", () => ({
  api: {
    tenantQuota: {
      get: () => getMock(),
    },
  },
}))

import { TenantQuotaCard } from "@/components/tenant/tenant-quota-card"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const QUOTA: TenantQuota = {
  tenant_id: "tenant-abc",
  tier: "pro",
  effective_limits: {
    max_agents: 100,
    max_operators: null, // unlimited
    max_api_keys: 5,
    max_mcp_servers: 10,
  },
  usage: {
    agents: 42,
    operators: 3,
    api_keys: 5, // at cap
    mcp_servers: 1,
  },
}

describe("TenantQuotaCard", () => {
  afterEach(() => getMock.mockReset())

  it("renders each dimension used / limit and the tier", async () => {
    getMock.mockResolvedValue(QUOTA)
    render(wrap(<TenantQuotaCard />))

    await waitFor(() =>
      expect(screen.getByTestId("tenant-quota-tier").textContent).toContain("Pro"),
    )

    expect(screen.getByTestId("tenant-quota-dim-agents")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-quota-dim-agents").textContent).toContain("42")
    expect(screen.getByTestId("tenant-quota-dim-agents").textContent).toContain("100")
  })

  it("renders an unlimited cap as Unlimited, with no bar", async () => {
    getMock.mockResolvedValue(QUOTA)
    render(wrap(<TenantQuotaCard />))

    const operators = await screen.findByTestId("tenant-quota-dim-operators")
    expect(operators.textContent).toContain("Unlimited")
    expect(operators.textContent).not.toContain("∞")
    expect(within(operators).queryByTestId("tenant-quota-bar")).toBeNull()
    // A real limit still draws its bar.
    const agents = screen.getByTestId("tenant-quota-dim-agents")
    expect(within(agents).getByTestId("tenant-quota-bar")).toBeInTheDocument()
  })

  it("surfaces the advisory over-cap chip when used >= limit", async () => {
    getMock.mockResolvedValue(QUOTA)
    render(wrap(<TenantQuotaCard />))

    // api_keys is 5/5 → over cap.
    expect(await screen.findByTestId("tenant-quota-over-cap")).toBeInTheDocument()
  })
})
