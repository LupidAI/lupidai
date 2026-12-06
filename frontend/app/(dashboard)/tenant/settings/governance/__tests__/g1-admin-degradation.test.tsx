/**
 * G-1 — Tenant settings → Governance must render for Admins, with the
 * Owner-only catalog-overrides panel degrading per panel instead of taking
 * the whole page down.
 *
 * Before the fix: `CatalogOverridesPanel` let its Owner-only 403 reach the
 * query's error state. The dashboard's global `<AccessDeniedBoundary>`
 * (mounted around every page) listens to the shared QueryCache for ANY
 * `AccessDeniedError`, so that 403 took over the ENTIRE page — including the
 * SoD / MCP-fence / self-approval switches above the panel — and showed the
 * raw backend reason code.
 *
 * After the fix: the panel reads a non-throwing `listOverridesSafe()` and
 * never lets the 403 reach query-error state, so the boundary never fires.
 * This test renders the real page inside the real `<AccessDeniedBoundary>`
 * (same nesting as the dashboard layout) to prove the whole-page takeover is
 * gone, the switches keep working, and no raw error code leaks.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const getMock = vi.fn()
const upsertGovernedMock = vi.fn()
const listOverridesSafeMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    tenantSettings: {
      get: (...a: unknown[]) => getMock(...a),
      upsertGoverned: (...a: unknown[]) => upsertGovernedMock(...a),
    },
    shellCatalog: {
      listOverridesSafe: (...a: unknown[]) => listOverridesSafeMock(...a),
    },
    me: {
      home: vi.fn(async () => ({ landing: { path: "/workspaces" } })),
    },
  },
}))

const useAuthMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({ useAuth: () => useAuthMock() }))

import GovernanceControlsPage from "../page"
import { AccessDeniedBoundary } from "@/components/access-denied-boundary"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return (
    <QueryClientProvider client={qc}>
      <AccessDeniedBoundary>{node}</AccessDeniedBoundary>
    </QueryClientProvider>
  )
}

beforeEach(() => {
  getMock.mockReset()
  upsertGovernedMock.mockReset()
  listOverridesSafeMock.mockReset()
  useAuthMock.mockReset()
  // sre-approver: tenant Admin, NOT Owner/SuperAdmin.
  useAuthMock.mockReturnValue({ user: { tenant_id: "t1" }, isAdmin: true })
  getMock.mockResolvedValue({
    require_two_person: false,
    effective_mcp_fence_enabled: true,
  })
  // The overrides endpoint is Owner/SuperAdmin-only — an Admin is restricted.
  listOverridesSafeMock.mockResolvedValue({
    catalog_version: "",
    overrides: [],
    restricted: true,
  })
})

describe("Governance page — Admin + Owner-only overrides panel (G-1)", () => {
  it("renders the whole page for an Admin: switches work, overrides panel degrades in place, no takeover", async () => {
    render(wrap(<GovernanceControlsPage />))

    // The page itself rendered (not replaced).
    expect(await screen.findByTestId("governance-controls")).toBeInTheDocument()

    // The master switches are visible and reflect server state — an Admin is
    // NOT locked out of SoD / MCP-fence / self-approval visibility.
    const sod = await screen.findByTestId("governance-switch-require_two_person-control")
    const mcp = screen.getByTestId("governance-switch-mcp_fence_enabled-control")
    expect(sod).toHaveAttribute("aria-checked", "false")
    expect(mcp).toHaveAttribute("aria-checked", "true")

    // The Owner-only overrides panel degrades in place...
    const denied = await screen.findByTestId("catalog-overrides-denied")
    expect(denied).toHaveTextContent("Only a tenant Owner can view and change catalog overrides.")

    // ...with NO raw backend error code or reason string anywhere on the page.
    expect(document.body.textContent).not.toMatch(/approver_not_tenant_owner_or_superadmin/)
    expect(document.body.textContent).not.toMatch(/permission denied/i)

    // Critically: the global access-denied takeover never fired. The switches
    // above the panel are still present in the SAME render (not replaced).
    expect(screen.queryByTestId("access-denied-panel")).not.toBeInTheDocument()
    expect(screen.getByTestId("governance-switch-require_two_person-control")).toBeInTheDocument()
  })
})
