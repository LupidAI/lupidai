/**
 * W2P-T6 / W6-T1 — tenant overview Team card when the identity provider is
 * unreachable (`/api/auth/users` → 502).
 *
 *   1. The card shows "Can't reach the identity provider" + Retry, never the
 *      misleading "No one on the team / 0".
 *   2. The failing directory call is NOT auto-retried (it was firing 4x per
 *      load under the app-wide default of 3 retries).
 *   3. Retry refetches.
 *   4. With the directory down, Lupid's operator records are shown, labelled.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { describe, expect, it, vi } from "vitest"

const operatorsList = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: { list: vi.fn().mockResolvedValue({ workspaces: [] }) },
    tenant: {
      get: vi.fn().mockResolvedValue({ tenant_id: "t1", name: "Acme", tier: "team", created_at: "", updated_at: "" }),
      operators: { list: (...a: unknown[]) => operatorsList(...a) },
    },
    observability: { risk: { tenant: vi.fn().mockRejectedValue(new Error("n/a")) } },
    agents: { engineFleetHealth: vi.fn().mockRejectedValue(new Error("n/a")) },
  },
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "t1" } }, status: "authenticated" }),
}))

const apiFetchMock = vi.fn()
vi.mock("@/lib/utils", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/utils")>()
  return { ...actual, apiFetch: (...a: unknown[]) => apiFetchMock(...a) }
})

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

vi.mock("@/components/break-glass-active-widget", () => ({ BreakGlassActiveWidget: () => null }))
vi.mock("@/components/tenant/tenant-freeze-control", () => ({ TenantFreezeControl: () => null }))
vi.mock("@/components/tenant/workspaces-grid-card", () => ({ WorkspacesGridCard: () => null }))
vi.mock("@/components/tenant/tenant-stat-strip", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/tenant/tenant-stat-strip")>()
  return { ...actual, TenantStatStrip: () => null }
})
vi.mock("@/components/tenant/tenant-trend-card", () => ({ TenantTrendCard: () => null }))
vi.mock("@/components/engine-fleet-rollup", () => ({ EngineFleetRollup: () => null }))

async function renderPage() {
  const Page = (await import("@/app/(dashboard)/tenant/page")).default
  // Mirror the app default (3 retries) so the test proves the per-query cap.
  const qc = new QueryClient({ defaultOptions: { queries: { retry: 3, retryDelay: 0 } } })
  render(
    <QueryClientProvider client={qc}>
      <Page />
    </QueryClientProvider>,
  )
}

const OPERATOR = {
  operator_id: "op-1",
  tenant_id: "t1",
  email: "owner@example.com",
  full_name: "Owner Example",
  role: "admin",
  is_active: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
}

describe("Tenant overview — Team card with the IdP down", () => {
  it("shows an explicit error state, does not auto-retry, and Retry refetches", async () => {
    operatorsList.mockReset().mockResolvedValue({ operators: [] })
    apiFetchMock.mockReset().mockRejectedValue(new Error("Can't reach the identity provider"))

    await renderPage()

    const err = await screen.findByTestId("operators-table-error")
    expect(err).toHaveTextContent("Can't reach the identity provider")
    expect(err).toHaveTextContent("People can still sign in.")
    expect(screen.queryByTestId("operators-table-empty")).toBeNull()
    expect(screen.getByTestId("error-state-details")).toHaveTextContent(
      "Can't reach the identity provider",
    )
    expect(apiFetchMock).toHaveBeenCalledTimes(1)
    expect(apiFetchMock).toHaveBeenCalledWith("/api/auth/users")

    fireEvent.click(screen.getByTestId("error-state-retry"))
    await waitFor(() => expect(apiFetchMock).toHaveBeenCalledTimes(2))
    expect(operatorsList.mock.calls.length).toBeGreaterThanOrEqual(2)
  })

  it("lists Lupid's operator records, labelled, when only the IdP directory failed", async () => {
    operatorsList.mockReset().mockResolvedValue({ operators: [OPERATOR] })
    apiFetchMock.mockReset().mockRejectedValue(new Error("Can't reach the identity provider"))

    await renderPage()

    expect(await screen.findByTestId("operator-row")).toBeInTheDocument()
    expect(screen.queryByTestId("operators-table-error")).toBeNull()
    expect(screen.getByTestId("operators-table-partial")).toBeInTheDocument()
  })

  it("lists the directory (with grants joined) when the IdP answers", async () => {
    operatorsList.mockReset().mockResolvedValue({
      operators: [{ ...OPERATOR, grants: [{ role: "TenantOwner", scope_kind: "tenant", scope_id: null }] }],
    })
    apiFetchMock.mockReset().mockResolvedValue({
      users: [
        { user_id: "u1", email: "owner@example.com", full_name: "Owner Example", role: "admin", is_active: true },
        { user_id: "u2", email: "idp-only@example.com", full_name: "IdP Only", role: "viewer", is_active: true },
      ],
    })

    await renderPage()

    await waitFor(() => expect(screen.getAllByTestId("operator-row")).toHaveLength(2))
    expect(screen.getByText("2 people can sign in")).toBeInTheDocument()
    expect(screen.getAllByTestId("operator-grant-chip")).toHaveLength(1)
  })

  it("says access grants couldn't be loaded when only the operator records failed", async () => {
    operatorsList.mockReset().mockRejectedValue(new Error("operators down"))
    apiFetchMock.mockReset().mockResolvedValue({
      users: [{ user_id: "u1", email: "owner@example.com", full_name: "Owner Example", role: "admin", is_active: true }],
    })

    await renderPage()

    expect(await screen.findByTestId("operators-table-grants-error")).toHaveTextContent(
      "Access grants couldn't be loaded.",
    )
    expect(screen.getByTestId("operator-row")).toBeInTheDocument()
    expect(screen.queryByTestId("operator-grants-empty")).toBeNull()

    const calls = operatorsList.mock.calls.length
    operatorsList.mockResolvedValue({
      operators: [{ ...OPERATOR, grants: [{ role: "TenantOwner", scope_kind: "tenant", scope_id: null }] }],
    })
    fireEvent.click(screen.getByTestId("operators-table-grants-retry"))
    await waitFor(() => expect(operatorsList.mock.calls.length).toBeGreaterThan(calls))
    expect(await screen.findByTestId("operator-grant-chip")).toBeInTheDocument()
    expect(screen.queryByTestId("operators-table-grants-error")).toBeNull()
  })

  it("shows the empty state when both sources answered and there is nobody", async () => {
    operatorsList.mockReset().mockResolvedValue({ operators: [] })
    apiFetchMock.mockReset().mockResolvedValue({ users: [] })

    await renderPage()

    expect(await screen.findByTestId("operators-table-empty")).toHaveTextContent("No one on the team yet.")
    expect(screen.queryByTestId("operators-table-error")).toBeNull()
  })
})
