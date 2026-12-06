/**
 * W2-T8 — tenant settings index.
 *
 * Guarantees:
 *   1. Cards are grouped per SETTINGS_NAV and role-filtered: an admin sees
 *      no Platform cards; a super-admin does.
 *   2. Live status chips come from existing queries (governance flags,
 *      approval key, API keys, prompt blocklist) with the right intent.
 *   3. Every legacy `tenant-settings-link-*` test-id survives.
 *   4. The flight recorder gates on isSuperAdmin before mounting anything.
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { DashboardRole } from "@/lib/types"

vi.mock("next/navigation", () => ({
  usePathname: () => "/tenant/settings",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn(), prefetch: vi.fn() }),
}))

vi.mock("@/hooks/use-tenant-tier", () => ({ useTenantTier: () => "pro" }))

const authState: { role: DashboardRole | null; isLoading: boolean } = {
  role: "admin",
  isLoading: false,
}
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: authState.role,
    isLoading: authState.isLoading,
    isSuperAdmin: authState.role === "superadmin",
    isAdmin: authState.role === "admin" || authState.role === "owner" || authState.role === "superadmin",
    user: authState.role ? { user_id: "u1", email: "a@acme.io", full_name: "A", role: authState.role, tenant_id: "tenant-1" } : null,
  }),
}))

const settingsGet = vi.fn()
const approvalCurrent = vi.fn()
const approvalList = vi.fn()
const adminKeysList = vi.fn()
const blocklistList = vi.fn()
const snapshot = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    tenantSettings: { get: (id: string) => settingsGet(id) },
    approvalKeys: {
      current: (id: string) => approvalCurrent(id),
      list: (id: string) => approvalList(id),
    },
    adminKeys: { list: () => adminKeysList() },
    promptBlocklist: { list: () => blocklistList() },
    flightRecorder: { snapshot: () => snapshot(), flush: vi.fn(), retryDlq: vi.fn() },
  },
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

import TenantSettingsIndexPage, { SETTINGS_DESCRIPTIONS } from "@/app/(dashboard)/tenant/settings/page"
import FlightRecorderPage from "@/app/(dashboard)/tenant/flight-recorder/page"
import { SETTINGS_NAV } from "@/lib/nav/config"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function happyData() {
  settingsGet.mockResolvedValue({ tenant_id: "tenant-1", require_two_person: false })
  // W2P-T6 — the chip reads the always-200 list; "no key" = no active row.
  approvalList.mockResolvedValue({ keys: [], total: 0 })
  adminKeysList.mockResolvedValue({
    keys: [
      { id: "k1", revoked_at: null },
      { id: "k2", revoked_at: null },
      { id: "k3", revoked_at: "2026-01-01T00:00:00Z" },
    ],
    total: 3,
  })
  blocklistList.mockResolvedValue({ entries: [{ hash: "a" }, { hash: "b" }, { hash: "c" }] })
}

afterEach(() => {
  authState.role = "admin"
  authState.isLoading = false
  for (const m of [settingsGet, approvalCurrent, approvalList, adminKeysList, blocklistList, snapshot]) m.mockReset()
})

const LEGACY_LINK_IDS = [
  "governance", "prompt-blocklist", "user-tiers", "classifications", "retention",
  "api-keys", "audit-keys", "security-keys", "compliance", "plan",
]

describe("TenantSettingsIndexPage", () => {
  it("groups cards per SETTINGS_NAV and hides Platform cards from an admin", async () => {
    happyData()
    render(wrap(<TenantSettingsIndexPage />))
    expect(screen.getByTestId("tenant-settings-index")).toBeInTheDocument()
    expect(screen.getByTestId("tenant-settings-tier")).toHaveTextContent("Pro")

    for (const g of ["guardrails", "security", "plan"]) {
      expect(screen.getByTestId(`tenant-settings-group-${g}`)).toBeInTheDocument()
    }
    expect(screen.queryByTestId("tenant-settings-group-platform")).toBeNull()
    expect(screen.queryByTestId("tenant-settings-link-identity-provider")).toBeNull()
    expect(screen.queryByTestId("tenant-settings-link-siem")).toBeNull()
    expect(screen.queryByTestId("tenant-settings-link-tenants")).toBeNull()

    for (const id of LEGACY_LINK_IDS) {
      expect(screen.getByTestId(`tenant-settings-link-${id}`)).toBeInTheDocument()
    }
    // Outcome-language description on every card.
    const governance = screen.getByTestId("tenant-settings-link-governance")
    expect(governance).toHaveTextContent(SETTINGS_DESCRIPTIONS.governance)

    // Live chips.
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-governance")).toBeInTheDocument())
    expect(screen.getByTestId("tenant-settings-status-governance")).toHaveTextContent("Two-person approval: Off")
    expect(screen.getByTestId("tenant-settings-status-governance")).toHaveAttribute("data-intent", "warn")
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-audit-keys")).toHaveTextContent("Approval key missing"))
    expect(screen.getByTestId("tenant-settings-status-audit-keys")).toHaveAttribute("data-intent", "danger")
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-api-keys")).toHaveTextContent("2 active keys"))
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-prompt-blocklist")).toHaveTextContent("3 entries"))
    expect(settingsGet).toHaveBeenCalledWith("tenant-1")
    // W2P-T6 — never hit `/approval-keys/current` here: its "no key" answer
    // is a 404, which the browser logs as a console error on every visit.
    expect(approvalList).toHaveBeenCalledWith("tenant-1")
    expect(approvalCurrent).not.toHaveBeenCalled()
  })

  it("treats only rotated/revoked approval keys as missing", async () => {
    happyData()
    approvalList.mockResolvedValue({
      keys: [
        { key_id: "k1", status: "rotated" },
        { key_id: "k2", status: "revoked" },
      ],
      total: 2,
    })
    render(wrap(<TenantSettingsIndexPage />))
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-audit-keys")).toHaveTextContent("Approval key missing"))
  })

  it("shows no approval-key chip (not 'missing') when the key list fails to load", async () => {
    happyData()
    approvalList.mockRejectedValue(new Error("Request failed (500)"))
    render(wrap(<TenantSettingsIndexPage />))
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-api-keys")).toHaveTextContent("2 active keys"))
    await waitFor(() => expect(approvalList).toHaveBeenCalled())
    expect(screen.queryByText("Approval key missing")).toBeNull()
  })

  it("counts only truly active keys in the API keys chip (not expired, grace or revoked)", async () => {
    happyData()
    adminKeysList.mockResolvedValue({
      keys: [
        { id: "k1", revoked_at: null },
        { id: "k2", revoked_at: null, expires_at: "2000-01-01T00:00:00Z" },
        { id: "k3", revoked_at: null, grace_until: "2999-01-01T00:00:00Z" },
        { id: "k4", revoked_at: "2026-01-01T00:00:00Z" },
      ],
      total: 4,
    })
    render(wrap(<TenantSettingsIndexPage />))
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-api-keys")).toHaveTextContent("1 active key"))
  })

  it("shows healthy chips when two-person approval is on and a key is active", async () => {
    happyData()
    settingsGet.mockResolvedValue({ tenant_id: "tenant-1", require_two_person: true })
    approvalList.mockResolvedValue({ keys: [{ key_id: "k", status: "active" }], total: 1 })
    render(wrap(<TenantSettingsIndexPage />))
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-governance")).toHaveTextContent("Two-person approval: On"))
    expect(screen.getByTestId("tenant-settings-status-governance")).toHaveAttribute("data-intent", "ok")
    await waitFor(() => expect(screen.getByTestId("tenant-settings-status-audit-keys")).toHaveTextContent("Approval key active"))
  })

  it("shows Platform cards to a super-admin", async () => {
    authState.role = "superadmin"
    happyData()
    render(wrap(<TenantSettingsIndexPage />))
    const platform = screen.getByTestId("tenant-settings-group-platform")
    expect(within(platform).getByTestId("tenant-settings-link-identity-provider")).toHaveAttribute("href", "/tenant/platform/identity-provider")
    expect(within(platform).getByTestId("tenant-settings-link-siem")).toHaveAttribute("href", "/tenant/platform/siem")
    expect(within(platform).getByTestId("tenant-settings-link-tenants")).toHaveAttribute("href", "/tenant/platform/tenants")
  })

  it("runs no admin queries and shows only Security keys to an operator", () => {
    authState.role = "operator"
    render(wrap(<TenantSettingsIndexPage />))
    expect(screen.getByTestId("tenant-settings-link-security-keys")).toBeInTheDocument()
    expect(screen.queryByTestId("tenant-settings-link-governance")).toBeNull()
    expect(screen.queryByTestId("tenant-settings-group-guardrails")).toBeNull()
    expect(settingsGet).not.toHaveBeenCalled()
    expect(adminKeysList).not.toHaveBeenCalled()
    expect(approvalList).not.toHaveBeenCalled()
  })

  it("keeps a skeleton (not an empty index) while auth loads", () => {
    authState.isLoading = true
    authState.role = null
    render(wrap(<TenantSettingsIndexPage />))
    expect(screen.getByTestId("tenant-settings-index-loading")).toBeInTheDocument()
    expect(settingsGet).not.toHaveBeenCalled()
  })

  it("has a description for every SETTINGS_NAV item", () => {
    for (const section of SETTINGS_NAV) {
      for (const item of section.items) {
        expect(SETTINGS_DESCRIPTIONS[item.id], item.id).toBeTruthy()
      }
    }
  })
})

describe("FlightRecorderPage gate", () => {
  it("renders ForbiddenPage for an admin without mounting the snapshot query", () => {
    render(wrap(<FlightRecorderPage />))
    const forbidden = screen.getByTestId("forbidden-page")
    expect(forbidden).toHaveTextContent("This page is for platform operators")
    expect(screen.queryByTestId("action-flush")).toBeNull()
    expect(screen.queryByTestId("action-retry-dlq")).toBeNull()
    expect(snapshot).not.toHaveBeenCalled()
  })

  it("shows the skeleton while auth loads and nothing else", () => {
    authState.isLoading = true
    authState.role = null
    render(wrap(<FlightRecorderPage />))
    expect(screen.getByTestId("flight-recorder-skeleton")).toBeInTheDocument()
    expect(screen.queryByTestId("forbidden-page")).toBeNull()
    expect(snapshot).not.toHaveBeenCalled()
  })

  it("mounts the page, its actions and the snapshot query for a super-admin", async () => {
    authState.role = "superadmin"
    snapshot.mockReturnValue(new Promise(() => {}))
    render(wrap(<FlightRecorderPage />))
    expect(screen.getByTestId("flight-recorder-page")).toBeInTheDocument()
    expect(screen.getByTestId("action-flush")).toBeInTheDocument()
    expect(screen.getByTestId("action-retry-dlq")).toBeInTheDocument()
    await waitFor(() => expect(snapshot).toHaveBeenCalled())
  })
})
