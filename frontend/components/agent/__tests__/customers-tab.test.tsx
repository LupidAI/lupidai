/**
 * S1-FE-CUSTOMERS-TAB — unit tests for the Customers tab content.
 *
 * Verifies the four guarantees the parent page-spec calls out:
 *   1. Table renders one row per ScopeEntry, with display_name when set.
 *   2. Search debounces by 300ms (we use vi.useFakeTimers).
 *   3. Pagination paginates client-side at PAGE_SIZE=9.
 *   4. Empty state shows when the backend returns an empty list.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { AgentScopesResponse, ScopeEntry } from "@/lib/types"

// ────────── lib/api ──────────
const scopesMock: ReturnType<
  typeof vi.fn<
    (
      id: string,
      dim: string,
      opts?: { limit?: number; search?: string },
    ) => Promise<AgentScopesResponse>
  >
> = vi.fn()
const archiveMock = vi.fn<
  (tenantId: string, dim: string, value: string) => Promise<void>
>()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      scopes: (
        id: string,
        dim: string,
        opts?: { limit?: number; search?: string },
      ) => scopesMock(id, dim, opts),
    },
    customers: {
      archive: (tenantId: string, dim: string, value: string) =>
        archiveMock(tenantId, dim, value),
      // `classify` is exercised in the CustomerClassifyControl suite, not
      // here — the tab only renders the control, which is mocked below.
      classify: vi.fn(),
    },
  },
}))

// useAuth — default to a non-operator (viewer). The operator-only
// actions column / archive button are opt-in per test via this mock.
const useAuthMock = vi.fn(() => ({ isOperator: false }))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => useAuthMock(),
}))

// The classify control is its own component with its own suite; stub it
// to a marker so the tab tests don't pull in the Base UI popover portal.
vi.mock("@/components/agent/customer-classify-control", () => ({
  CustomerClassifyControl: ({ entry }: { entry: { value: string } }) => (
    <span data-testid={`classify-stub-${entry.value}`} />
  ),
}))

// ────────── next/link — render as plain anchor for assertions ──────────
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

import { CustomersTab, inlineDimensionLabel } from "@/components/agent/customers-tab"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function makeEntry(value: string, opts: Partial<ScopeEntry> = {}): ScopeEntry {
  return {
    value,
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-06-01T00:00:00Z",
    event_count: 42,
    metadata: {},
    archived_at: null,
    ...opts,
  }
}

beforeEach(() => {
  scopesMock.mockReset()
  archiveMock.mockReset()
  archiveMock.mockResolvedValue(undefined)
  useAuthMock.mockReset()
  useAuthMock.mockReturnValue({ isOperator: false })
})

describe("CustomersTab", () => {
  it("renders one row per scope entry with display_name when present", async () => {
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("acme_corp", {
          metadata: {
            display_name: "Acme Corporation",
            owner_email: "ops@acme.example",
          },
        }),
        makeEntry("beta_inc"),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByText("Acme Corporation")).toBeInTheDocument()
    })
    // The raw scope_value is rendered as a sub-line when a display_name
    // overrides it; expect both.
    expect(screen.getByText("acme_corp")).toBeInTheDocument()
    // Owner email surfaces too.
    expect(screen.getByText("ops@acme.example")).toBeInTheDocument()
    // Falls back to raw scope_value when no display_name.
    expect(screen.getByText("beta_inc")).toBeInTheDocument()

    // First arg is the agentId; second is the scoping dimension.
    expect(scopesMock).toHaveBeenCalledWith(
      "agent-1",
      "account_id",
      expect.objectContaining({ limit: 500 }),
    )
  })

  it("links each row to the per-customer drilldown URL", async () => {
    scopesMock.mockResolvedValue({
      entries: [makeEntry("with spaces/and\\slashes")],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(
        screen.getByTestId("customers-tab-link-with spaces/and\\slashes"),
      ).toBeInTheDocument()
    })
    const link = screen.getByTestId(
      "customers-tab-link-with spaces/and\\slashes",
    )
    // encodeURIComponent("with spaces/and\\slashes")
    expect(link).toHaveAttribute(
      "href",
      `/workspaces/ws-1/projects/p-1/agent/customers/${encodeURIComponent("with spaces/and\\slashes")}`,
    )
  })

  it("renders a class chip and abuse badge from the server-emitted fields", async () => {
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("acme_corp", {
          metadata: { display_name: "Acme Corp" },
          class: "customer",
          abuse_by_volume: false,
        }),
        makeEntry("trial_pilot", {
          metadata: { display_name: "Trial Pilot" },
          class: "free",
          abuse_by_volume: true,
        }),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-class-acme_corp")).toHaveTextContent(
        "Customer",
      )
    })
    // Free-tier scope gets the Free chip + Abuse badge since the
    // server flagged it (`abuse_by_volume: true`).
    expect(screen.getByTestId("customers-tab-class-trial_pilot")).toHaveTextContent(
      "Free",
    )
    expect(screen.getByTestId("customers-tab-abuse-trial_pilot")).toBeInTheDocument()
    // Customer-class scopes never get the abuse badge.
    expect(
      screen.queryByTestId("customers-tab-abuse-acme_corp"),
    ).not.toBeInTheDocument()
  })

  it("renders the governed customer_tier badge instead of the class chip", async () => {
    // LOG-FE2 — a scope entry whose audit-plane tier resolved to "pro"
    // surfaces the concrete tier badge rather than a coarse class chip.
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("paying_co", {
          metadata: { display_name: "Paying Co", customer_tier: "pro" },
          class: "customer",
        }),
        // No governed tier → still falls back to the class chip.
        makeEntry("ghost", { class: "unattributed" }),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(
        screen.getByTestId("customers-tab-tier-paying_co"),
      ).toHaveTextContent("Pro")
    })
    // The tier badge replaces the coarse class chip for that row.
    expect(
      screen.queryByTestId("customers-tab-class-paying_co"),
    ).not.toBeInTheDocument()
    // The tier-less row keeps its class chip ("Unattributed").
    expect(screen.getByTestId("customers-tab-class-ghost")).toHaveTextContent(
      "Unattributed",
    )
  })

  it("filters the table client-side by class", async () => {
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("acme_corp", {
          metadata: { display_name: "Acme Corp" },
          class: "customer",
        }),
        makeEntry("trial_pilot", {
          metadata: { display_name: "Trial Pilot" },
          class: "free",
        }),
        makeEntry("ghost", { class: "unattributed" }),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-total")).toHaveTextContent("3")
    })

    // Narrow to "free" — only the trial pilot row should remain.
    const filter = screen.getByTestId("customers-tab-class-filter")
    fireEvent.change(filter, { target: { value: "free" } })

    await waitFor(() => {
      expect(
        screen.queryByTestId("customers-tab-row-acme_corp"),
      ).not.toBeInTheDocument()
    })
    expect(
      screen.getByTestId("customers-tab-row-trial_pilot"),
    ).toBeInTheDocument()
    expect(
      screen.queryByTestId("customers-tab-row-ghost"),
    ).not.toBeInTheDocument()
  })

  it("shows the empty-state when the backend returns no entries", async () => {
    scopesMock.mockResolvedValue({ entries: [] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-empty")).toBeInTheDocument()
    })
  })

  it("debounces the search input so a burst of keystrokes collapses to one fetch", async () => {
    scopesMock.mockResolvedValue({ entries: [] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    // First fetch on mount: empty search.
    await waitFor(() => {
      expect(scopesMock).toHaveBeenCalledTimes(1)
    })
    expect(scopesMock).toHaveBeenLastCalledWith(
      "agent-1",
      "account_id",
      expect.objectContaining({ search: undefined }),
    )

    const input = screen.getByTestId("customers-tab-search-input")
    // Burst of four keystrokes — under 300ms, debounce should collapse
    // them into one final fetch with the last value.
    fireEvent.change(input, { target: { value: "a" } })
    fireEvent.change(input, { target: { value: "ac" } })
    fireEvent.change(input, { target: { value: "acm" } })
    fireEvent.change(input, { target: { value: "acme" } })

    // No fetch has fired yet (debounce window still open).
    expect(scopesMock).toHaveBeenCalledTimes(1)

    // Wait past the debounce window.
    await waitFor(
      () => {
        expect(scopesMock).toHaveBeenCalledTimes(2)
      },
      { timeout: 1500 },
    )
    expect(scopesMock).toHaveBeenLastCalledWith(
      "agent-1",
      "account_id",
      expect.objectContaining({ search: "acme" }),
    )
  })

  it("paginates client-side at 9 per page", async () => {
    // 14 entries → 2 pages (9 + 5)
    scopesMock.mockResolvedValue({
      entries: Array.from({ length: 14 }).map((_, i) =>
        makeEntry(`cust-${i.toString().padStart(2, "0")}`),
      ),
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-page-indicator")).toHaveTextContent("1 / 2")
    })
    // First page shows rows 0..8 (9 of them).
    expect(screen.getByTestId("customers-tab-row-cust-00")).toBeInTheDocument()
    expect(screen.getByTestId("customers-tab-row-cust-08")).toBeInTheDocument()
    expect(
      screen.queryByTestId("customers-tab-row-cust-09"),
    ).not.toBeInTheDocument()

    // Click "Next".
    fireEvent.click(screen.getByTestId("customers-tab-next"))

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-page-indicator")).toHaveTextContent("2 / 2")
    })
    expect(screen.getByTestId("customers-tab-row-cust-09")).toBeInTheDocument()
    expect(screen.getByTestId("customers-tab-row-cust-13")).toBeInTheDocument()
    expect(
      screen.queryByTestId("customers-tab-row-cust-00"),
    ).not.toBeInTheDocument()
  })

  // ── LOG-R3d: customer-dimension selector ───────────────────────────────

  it("renders no dimension selector for a single-element customerDimensions", async () => {
    scopesMock.mockResolvedValue({ entries: [makeEntry("acme_corp")] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-row-acme_corp")).toBeInTheDocument()
    })
    expect(
      screen.queryByTestId("customers-tab-dimension"),
    ).not.toBeInTheDocument()
  })

  it("keeps acronyms in the inline 'by …' dimension label", async () => {
    scopesMock.mockResolvedValue({ entries: [makeEntry("acme_corp")] })

    const { unmount } = render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="customer_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )
    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-dimension-label")).toHaveTextContent("by customer ID")
    })
    unmount()

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )
    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-dimension-label")).toHaveTextContent("by account ID")
    })
  })

  it("inlineDimensionLabel lowercases only the first letter", () => {
    expect(inlineDimensionLabel("customer_id")).toBe("customer ID")
    expect(inlineDimensionLabel("account_id")).toBe("account ID")
    expect(inlineDimensionLabel("derived_customer")).toBe("derived (email domain)")
    expect(inlineDimensionLabel("ip_address")).toBe("IP address")
  })

  it("renders a selector and re-queries when switching to derived_customer", async () => {
    scopesMock.mockImplementation((_id, dim) =>
      Promise.resolve({
        entries: [
          makeEntry(dim === "derived_customer" ? "acme.com" : "acme_corp", {
            metadata: {
              display_name: dim === "derived_customer" ? "acme.com" : "Acme",
              customer_tier: "enterprise",
            },
            class: "customer",
          }),
        ],
      }),
    )

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="customer_id"
          customerDimensions={["customer_id", "derived_customer"]}
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    // Both options present; initial fetch uses the scoping dimension.
    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-dimension")).toBeInTheDocument()
    })
    const selector = screen.getByTestId("customers-tab-dimension")
    expect(selector).toHaveTextContent("Customer ID")
    expect(selector).toHaveTextContent("Derived (email domain)")
    expect(scopesMock).toHaveBeenLastCalledWith(
      "agent-1",
      "customer_id",
      expect.objectContaining({ limit: 500 }),
    )

    // Switch to derived_customer → re-query with the new dimension.
    fireEvent.change(selector, { target: { value: "derived_customer" } })

    await waitFor(() => {
      expect(scopesMock).toHaveBeenLastCalledWith(
        "agent-1",
        "derived_customer",
        expect.objectContaining({ limit: 500 }),
      )
    })
    // The tier badge still renders against the new dimension's rows.
    await waitFor(() => {
      expect(
        screen.getByTestId("customers-tab-tier-acme.com"),
      ).toHaveTextContent("Enterprise")
    })
  })

  // ── M3/G14: dynamic customer-dimension label ───────────────────────────

  it("renders the tenant identity-model plural label in the heading and column header", async () => {
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("acme_corp", {
          metadata: { display_name: "Acme Corp" },
          class: "customer",
        }),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
          label="Merchant"
          labelPlural="Merchants"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-row-acme_corp")).toBeInTheDocument()
    })
    // Heading + column header both take the plural label.
    expect(screen.getAllByText("Merchants").length).toBeGreaterThanOrEqual(1)
    // The customer-class chip takes the singular label instead of "Customer".
    expect(
      screen.getByTestId("customers-tab-class-acme_corp"),
    ).toHaveTextContent("Merchant")
    // The static default is no longer present.
    expect(screen.queryByText("Customers")).not.toBeInTheDocument()
  })

  it("falls back to the default 'Customers' label when the props are blank strings", async () => {
    // The server returns a blank identity-model row (never 404); the empty
    // string must not leak into the UI.
    scopesMock.mockResolvedValue({ entries: [makeEntry("acme_corp")] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
          label="   "
          labelPlural=""
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-row-acme_corp")).toBeInTheDocument()
    })
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(
      "Customers",
    )
  })

  // ── B2B2B-TIER-FIRSTCLASS P3: badge / dropdown label / count all read the
  //    SAME server-emitted `class` — no client-side re-derivation ────────────

  it("badge, dropdown label, and dropdown count all agree on the server class", async () => {
    // The backend now emits `anonymous`/`unclassified` directly (there is no
    // client split of `unattributed`). Every consumer reads `entry.class`.
    scopesMock.mockResolvedValue({
      entries: [
        makeEntry("ghost_a", { class: "anonymous" }),
        makeEntry("ghost_b", { class: "anonymous" }),
        makeEntry("known_ghost", { class: "unattributed" }),
        makeEntry("newco", { class: "unclassified" }),
      ],
    })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-total")).toHaveTextContent("4")
    })

    // Per-row badges read the server class verbatim.
    expect(screen.getByTestId("customers-tab-class-ghost_a")).toHaveTextContent(
      "Anonymous",
    )
    expect(
      screen.getByTestId("customers-tab-class-known_ghost"),
    ).toHaveTextContent("Unattributed")
    expect(screen.getByTestId("customers-tab-class-newco")).toHaveTextContent(
      "Unclassified",
    )

    // The dropdown labels + counts match the badges exactly: two Anonymous,
    // one Unattributed, one Unclassified — the reconciliation guarantee.
    const filter = screen.getByTestId("customers-tab-class-filter")
    expect(filter).toHaveTextContent("Anonymous (2)")
    expect(filter).toHaveTextContent("Unattributed (1)")
    expect(filter).toHaveTextContent("Unclassified (1)")

    // Narrowing to Anonymous shows only the two anonymous rows.
    fireEvent.change(filter, { target: { value: "anonymous" } })
    await waitFor(() => {
      expect(
        screen.queryByTestId("customers-tab-row-known_ghost"),
      ).not.toBeInTheDocument()
    })
    expect(screen.getByTestId("customers-tab-row-ghost_a")).toBeInTheDocument()
    expect(screen.getByTestId("customers-tab-row-ghost_b")).toBeInTheDocument()

    // Narrowing to Unclassified shows only the newco row.
    fireEvent.change(filter, { target: { value: "unclassified" } })
    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-row-newco")).toBeInTheDocument()
    })
    expect(
      screen.queryByTestId("customers-tab-row-ghost_a"),
    ).not.toBeInTheDocument()
  })

  // ── R36: operator-only write affordances ──────────────────────────────

  it("hides the actions column for non-operators", async () => {
    scopesMock.mockResolvedValue({ entries: [makeEntry("acme_corp")] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-row-acme_corp")).toBeInTheDocument()
    })
    expect(
      screen.queryByTestId("customers-tab-actions-col"),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByTestId("customers-tab-archive-acme_corp"),
    ).not.toBeInTheDocument()
  })

  it("operators see the actions column and archiving fires the archive route", async () => {
    useAuthMock.mockReturnValue({ isOperator: true })
    scopesMock.mockResolvedValue({ entries: [makeEntry("acme_corp")] })

    render(
      wrap(
        <CustomersTab
          agentId="agent-1"
          scopingDimension="account_id"
          workspaceId="ws-1"
          projectId="p-1"
          tenantId="tenant-1"
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("customers-tab-actions-col")).toBeInTheDocument()
    })
    // Classify control is stubbed; archive button is real.
    expect(screen.getByTestId("classify-stub-acme_corp")).toBeInTheDocument()

    fireEvent.click(screen.getByTestId("customers-tab-archive-acme_corp"))

    await waitFor(() => {
      expect(archiveMock).toHaveBeenCalledWith(
        "tenant-1",
        "account_id",
        "acme_corp",
      )
    })
  })
})
