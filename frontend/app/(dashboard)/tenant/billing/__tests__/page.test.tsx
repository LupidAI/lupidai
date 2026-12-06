import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { TenantUsageResponse } from "@/lib/types"

const usage = vi.fn()

// Mock the API client (mirrors the sibling tenant page.test.tsx pattern).
// The page renders a real usage summary built on `api.tenant.usage()`.
vi.mock("@/lib/api", () => ({
  api: {
    tenant: {
      usage: (...args: unknown[]) => usage(...args),
    },
  },
}))

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return import("@/app/(dashboard)/tenant/billing/page").then(({ default: Page }) =>
    render(
      <QueryClientProvider client={qc}>
        <Page />
      </QueryClientProvider>,
    ),
  )
}

describe("TenantBillingPage", () => {
  beforeEach(() => {
    usage.mockReset()
  })

  it("renders the real usage rollup and does NOT show the coming-soon stub", async () => {
    const response: TenantUsageResponse = {
      from: "2026-05-28T00:00:00.000Z",
      to: "2026-06-27T00:00:00.000Z",
      group_by: "addon",
      rollup: [
        {
          key: "behavior_analytics",
          events: 1234,
          first_seen: "2026-05-29T10:00:00.000Z",
          last_seen: "2026-06-26T18:00:00.000Z",
        },
        {
          key: "pii_masking",
          events: 56,
          first_seen: "2026-06-01T09:00:00.000Z",
          last_seen: "2026-06-20T12:00:00.000Z",
        },
      ],
    }
    usage.mockResolvedValue(response)

    await renderPage()

    // The old placeholder testid must be gone.
    expect(screen.queryByTestId("billing-501-placeholder")).toBeNull()

    // Real rows render with the real counts.
    await waitFor(() =>
      expect(
        screen.getByTestId("tenant-billing-usage-row-behavior_analytics"),
      ).toBeInTheDocument(),
    )
    expect(
      screen.getByTestId("tenant-billing-usage-row-pii_masking"),
    ).toBeInTheDocument()
    expect(screen.getByText("1,234")).toBeInTheDocument()
    // Total = 1234 + 56 = 1290.
    expect(screen.getByTestId("tenant-billing-total-events")).toHaveTextContent(
      "1,290",
    )

    // Spend/invoicing is honestly labelled as the v1.5 follow-up.
    expect(
      screen.getByTestId("tenant-billing-invoicing-badge"),
    ).toHaveTextContent("v1.5")
  })

  it("labels metered events in plain words under an 'Event type' column (UX-60)", async () => {
    usage.mockResolvedValue({
      from: "x",
      to: "y",
      group_by: "addon",
      rollup: [
        { key: "audit.event", events: 34, first_seen: null, last_seen: null },
        { key: "project.created", events: 1, first_seen: null, last_seen: null },
      ],
    } satisfies TenantUsageResponse)

    await renderPage()

    const row = await screen.findByTestId("tenant-billing-usage-row-audit.event")
    expect(row).toHaveTextContent("Audit events")
    expect(row).not.toHaveTextContent("audit.event")
    expect(screen.getByTestId("tenant-billing-usage-row-project.created")).toHaveTextContent(
      "Projects created",
    )
    expect(screen.getByText("Event type")).toBeInTheDocument()
    expect(screen.queryByText("Add-on")).toBeNull()
    expect(screen.getByText("Metered events (30 days)")).toBeInTheDocument()
    // Cross-link to Plan & usage.
    expect(screen.getByTestId("tenant-billing-plan-link")).toHaveAttribute(
      "href",
      "/tenant/settings/plan",
    )
  })

  it("always sends from/to (F-61: the endpoint 400s without them)", async () => {
    usage.mockResolvedValue({
      from: "x",
      to: "y",
      group_by: "addon",
      rollup: [],
    } satisfies TenantUsageResponse)

    await renderPage()

    await waitFor(() => expect(usage).toHaveBeenCalled())
    const arg = usage.mock.calls[0]?.[0] as
      | { from?: string; to?: string }
      | undefined
    expect(typeof arg?.from).toBe("string")
    expect(typeof arg?.to).toBe("string")
    expect(arg?.from).toBeTruthy()
    expect(arg?.to).toBeTruthy()
  })

  it("shows an empty notice (not the stub) when there is no metered usage", async () => {
    usage.mockResolvedValue({
      from: "x",
      to: "y",
      group_by: "addon",
      rollup: [],
    } satisfies TenantUsageResponse)

    await renderPage()

    await waitFor(() =>
      expect(screen.getByTestId("tenant-billing-usage-empty")).toBeInTheDocument(),
    )
    expect(screen.queryByTestId("billing-501-placeholder")).toBeNull()
  })
})
