/**
 * W2-T8 — tenant settings layout.
 *
 * Guarantees:
 *   1. The left sub-nav is built from SETTINGS_NAV groups and role-filtered:
 *      an admin never sees the Platform group, a super-admin does.
 *   2. The current page carries aria-current="page"; the index link is the
 *      way back.
 *   3. While auth resolves the frame keeps its chrome and shows a skeleton.
 *   4. The platform layout renders an in-place ForbiddenPage (chrome intact)
 *      for non-super-admins instead of redirecting.
 */
import { render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { DashboardRole } from "@/lib/types"

const navState = { pathname: "/tenant/settings/governance" }
const replace = vi.fn()
const push = vi.fn()
vi.mock("next/navigation", () => ({
  usePathname: () => navState.pathname,
  useRouter: () => ({ replace, push, prefetch: vi.fn() }),
}))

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
    user: null,
  }),
}))

import TenantSettingsLayout from "@/app/(dashboard)/tenant/settings/layout"
import PlatformLayout from "@/app/(dashboard)/tenant/platform/layout"

afterEach(() => {
  navState.pathname = "/tenant/settings/governance"
  authState.role = "admin"
  authState.isLoading = false
  replace.mockReset()
  push.mockReset()
})

describe("TenantSettingsLayout", () => {
  it("renders the grouped sub-nav for an admin without the Platform group", () => {
    render(
      <TenantSettingsLayout>
        <div data-testid="child">content</div>
      </TenantSettingsLayout>,
    )
    expect(screen.getByTestId("tenant-settings-layout")).toBeInTheDocument()
    expect(screen.getByTestId("child")).toBeInTheDocument()

    const nav = screen.getByTestId("tenant-settings-subnav")
    expect(within(nav).getByTestId("tenant-settings-nav-group-guardrails")).toBeInTheDocument()
    expect(within(nav).getByTestId("tenant-settings-nav-group-security")).toBeInTheDocument()
    expect(within(nav).getByTestId("tenant-settings-nav-group-plan")).toBeInTheDocument()
    expect(within(nav).queryByTestId("tenant-settings-nav-group-platform")).toBeNull()
    expect(within(nav).queryByTestId("tenant-settings-nav-siem")).toBeNull()

    // Every §3d entry is present for an admin.
    for (const id of [
      "governance", "prompt-blocklist", "classifications", "compliance-profile", "user-tiers",
      "api-keys", "audit-keys", "security-keys", "retention", "plan",
    ]) {
      expect(within(nav).getByTestId(`tenant-settings-nav-${id}`)).toBeInTheDocument()
    }
  })

  it("marks the current page with aria-current and links back to the index", () => {
    navState.pathname = "/tenant/settings/audit-keys"
    render(<TenantSettingsLayout><div /></TenantSettingsLayout>)
    const nav = screen.getByTestId("tenant-settings-subnav")
    expect(within(nav).getByTestId("tenant-settings-nav-audit-keys")).toHaveAttribute("aria-current", "page")
    expect(within(nav).getByTestId("tenant-settings-nav-governance")).not.toHaveAttribute("aria-current")
    const index = within(nav).getByTestId("tenant-settings-nav-index")
    expect(index).toHaveAttribute("href", "/tenant/settings")
    expect(index).not.toHaveAttribute("aria-current")
  })

  it("marks the index link current on /tenant/settings", () => {
    navState.pathname = "/tenant/settings"
    render(<TenantSettingsLayout><div /></TenantSettingsLayout>)
    expect(screen.getByTestId("tenant-settings-nav-index")).toHaveAttribute("aria-current", "page")
  })

  it("shows the Platform group to a super-admin and highlights platform pages", () => {
    authState.role = "superadmin"
    navState.pathname = "/tenant/platform/siem"
    render(<TenantSettingsLayout><div /></TenantSettingsLayout>)
    const nav = screen.getByTestId("tenant-settings-subnav")
    expect(within(nav).getByTestId("tenant-settings-nav-group-platform")).toBeInTheDocument()
    expect(within(nav).getByTestId("tenant-settings-nav-siem")).toHaveAttribute("aria-current", "page")
    expect(within(nav).getByTestId("tenant-settings-nav-identity-provider")).toBeInTheDocument()
    expect(within(nav).getByTestId("tenant-settings-nav-tenants")).toBeInTheDocument()
  })

  it("hides admin-only groups from an operator but keeps Security keys", () => {
    authState.role = "operator"
    navState.pathname = "/tenant/settings/security-keys"
    render(<TenantSettingsLayout><div /></TenantSettingsLayout>)
    const nav = screen.getByTestId("tenant-settings-subnav")
    expect(within(nav).queryByTestId("tenant-settings-nav-group-guardrails")).toBeNull()
    expect(within(nav).queryByTestId("tenant-settings-nav-governance")).toBeNull()
    expect(within(nav).getByTestId("tenant-settings-nav-security-keys")).toHaveAttribute("aria-current", "page")
  })

  it("keeps the frame and shows a sub-nav skeleton while auth resolves", () => {
    authState.isLoading = true
    authState.role = null
    render(<TenantSettingsLayout><div data-testid="child" /></TenantSettingsLayout>)
    expect(screen.getByTestId("tenant-settings-subnav-loading")).toBeInTheDocument()
    expect(screen.getByTestId("child")).toBeInTheDocument()
  })

  it("offers a mobile picker with the same entries", () => {
    render(<TenantSettingsLayout><div /></TenantSettingsLayout>)
    expect(screen.getByTestId("tenant-settings-subnav-select")).toBeInTheDocument()
  })
})

describe("PlatformLayout", () => {
  it("renders an in-place ForbiddenPage for an admin, with the settings chrome intact", () => {
    navState.pathname = "/tenant/platform/siem"
    render(<PlatformLayout><div data-testid="platform-child" /></PlatformLayout>)
    expect(screen.queryByTestId("platform-child")).toBeNull()
    const forbidden = screen.getByTestId("forbidden-page")
    expect(forbidden).toHaveTextContent("This page is for platform operators")
    expect(forbidden).toHaveTextContent("Ask a platform super-admin for access.")
    expect(forbidden).toHaveTextContent("Platform super-admin")
    expect(forbidden).toHaveTextContent("signed in as Admin")
    expect(screen.getByTestId("forbidden-back-link")).toHaveAttribute("href", "/tenant")
    // Tenant routes never offer "Switch workspace".
    expect(screen.queryByTestId("forbidden-switch-workspace")).toBeNull()
    // Chrome intact: the settings sub-nav is still there and nothing redirected.
    expect(screen.getByTestId("tenant-settings-subnav")).toBeInTheDocument()
    expect(replace).not.toHaveBeenCalled()
  })

  it("renders children for a super-admin", () => {
    authState.role = "superadmin"
    navState.pathname = "/tenant/platform/tenants"
    render(<PlatformLayout><div data-testid="platform-child" /></PlatformLayout>)
    expect(screen.getByTestId("platform-child")).toBeInTheDocument()
    expect(screen.queryByTestId("forbidden-page")).toBeNull()
  })

  it("shows a skeleton, not the forbidden page, while auth loads", () => {
    authState.isLoading = true
    authState.role = null
    render(<PlatformLayout><div data-testid="platform-child" /></PlatformLayout>)
    expect(screen.getByTestId("platform-layout-loading")).toBeInTheDocument()
    expect(screen.queryByTestId("forbidden-page")).toBeNull()
    expect(screen.queryByTestId("platform-child")).toBeNull()
  })
})
