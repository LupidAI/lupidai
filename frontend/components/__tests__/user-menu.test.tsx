/**
 * L-2 — Sign out must be reachable from a visible, non-`aria-hidden` top-bar
 * user menu at any viewport/nav-mode, not only inside the nav rail's hover
 * flyout (which is `aria-hidden` until the rail is hovered/docked).
 *
 * UX-33 (W2-T3): the menu is the single account surface in the unified top
 * bar — humanised role, theme + comfort mode, security keys, keyboard
 * shortcuts and sign out all live here.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const push = vi.fn()
let mockPathname = "/workspaces"
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push, refresh: vi.fn() }),
  usePathname: () => mockPathname,
}))

const authMock = vi.fn()
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => authMock(),
}))

const invalidateQueries = vi.fn()
vi.mock("@tanstack/react-query", () => ({
  useQueryClient: () => ({ invalidateQueries }),
}))

const setTheme = vi.fn()
vi.mock("next-themes", () => ({
  useTheme: () => ({ theme: "dark", resolvedTheme: "dark", setTheme }),
}))

const toggleComfort = vi.fn()
vi.mock("@/hooks/use-comfort-mode", () => ({
  useComfortMode: () => ({ enabled: false, toggle: toggleComfort }),
}))

const fetchMock = vi.fn().mockResolvedValue({ ok: true })
vi.stubGlobal("fetch", fetchMock)

import { UserMenu } from "../user-menu"

beforeEach(() => {
  push.mockReset()
  invalidateQueries.mockReset()
  fetchMock.mockClear()
  setTheme.mockReset()
  toggleComfort.mockReset()
  mockPathname = "/workspaces"
  authMock.mockReturnValue({
    user: { user_id: "u1", email: "admin@agentum.local", full_name: "Agentum Admin", role: "superadmin", tenant_id: "t1" },
    isAuthenticated: true,
  })
})

describe("UserMenu (L-2)", () => {
  it("renders the trigger with no aria-hidden ancestor", () => {
    render(<UserMenu />)
    const trigger = screen.getByTestId("user-menu-trigger")
    expect(trigger.getAttribute("aria-hidden")).not.toBe("true")
    expect(trigger.closest('[aria-hidden="true"]')).toBeNull()
  })

  it("opens to show the user's name, email, humanised role, and a reachable Sign out action", () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByText("Agentum Admin")).toBeInTheDocument()
    expect(screen.getByText("admin@agentum.local")).toBeInTheDocument()
    // Role goes through humanizeRole — never the raw enum.
    expect(screen.getByTestId("user-menu-role")).toHaveTextContent("Platform super-admin")
    expect(screen.queryByText("superadmin")).not.toBeInTheDocument()
    const signOut = screen.getByRole("button", { name: /sign out/i })
    expect(signOut.closest('[aria-hidden="true"]')).toBeNull()
  })

  it("is not fixed-positioned — it lives inline in the top bar", () => {
    render(<UserMenu />)
    expect(screen.getByTestId("user-menu-trigger").className).not.toMatch(/\bfixed\b/)
  })

  it("offers light / dark / system theme and marks the active one", () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    const dark = screen.getByTestId("user-menu-theme-dark")
    expect(dark).toHaveAttribute("aria-checked", "true")
    expect(screen.getByTestId("user-menu-theme-light")).toHaveAttribute("aria-checked", "false")
    fireEvent.click(screen.getByTestId("user-menu-theme-system"))
    expect(setTheme).toHaveBeenCalledWith("system")
  })

  it("toggles comfort mode via use-comfort-mode", () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    fireEvent.click(screen.getByTestId("user-menu-comfort-toggle"))
    expect(toggleComfort).toHaveBeenCalledTimes(1)
  })

  it("links to security keys and opens the keyboard-shortcut legend", () => {
    const listener = vi.fn()
    window.addEventListener("open-shortcut-legend", listener)
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByTestId("user-menu-security-keys")).toHaveAttribute(
      "href",
      "/tenant/settings/security-keys",
    )
    fireEvent.click(screen.getByTestId("user-menu-shortcuts"))
    expect(listener).toHaveBeenCalledTimes(1)
    window.removeEventListener("open-shortcut-legend", listener)
  })

  it("closes the menu when the Security keys row is clicked (menu lives in the persistent layout)", async () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByTestId("user-menu-dropdown")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("user-menu-security-keys"))
    await waitFor(() => expect(screen.queryByTestId("user-menu-dropdown")).not.toBeInTheDocument())
  })

  it("closes the menu before opening the keyboard-shortcut legend so Esc dismisses the legend", async () => {
    const listener = vi.fn()
    window.addEventListener("open-shortcut-legend", listener)
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    fireEvent.click(screen.getByTestId("user-menu-shortcuts"))
    await waitFor(() => expect(screen.queryByTestId("user-menu-dropdown")).not.toBeInTheDocument())
    expect(listener).toHaveBeenCalledTimes(1)
    window.removeEventListener("open-shortcut-legend", listener)
  })

  it("closes the menu when the route changes", async () => {
    const { rerender } = render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByTestId("user-menu-dropdown")).toBeInTheDocument()
    mockPathname = "/tenant/settings/security-keys"
    rerender(<UserMenu />)
    await waitFor(() => expect(screen.queryByTestId("user-menu-dropdown")).not.toBeInTheDocument())
  })

  it("stays closed after navigating A→B→A (does not reopen on back-navigation)", async () => {
    mockPathname = "/workspaces"
    const { rerender } = render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByTestId("user-menu-dropdown")).toBeInTheDocument()
    mockPathname = "/tenant/settings/security-keys"
    rerender(<UserMenu />)
    await waitFor(() => expect(screen.queryByTestId("user-menu-dropdown")).not.toBeInTheDocument())
    mockPathname = "/workspaces"
    rerender(<UserMenu />)
    await act(async () => {})
    expect(screen.queryByTestId("user-menu-dropdown")).not.toBeInTheDocument()
    expect(screen.getByTestId("user-menu-trigger")).toHaveAttribute("aria-expanded", "false")
    // …and it still opens normally afterwards.
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    expect(screen.getByTestId("user-menu-dropdown")).toBeInTheDocument()
  })

  it("names the comfort-mode switch once, via its label text (no doubled aria-label)", () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    const toggle = screen.getByTestId("user-menu-comfort-toggle")
    expect(toggle).not.toHaveAttribute("aria-label")
    expect(screen.getByRole("switch", { name: "Comfort mode" })).toBe(toggle)
  })

  it("signs out via POST /api/auth/logout and redirects to /login", async () => {
    render(<UserMenu />)
    fireEvent.click(screen.getByTestId("user-menu-trigger"))
    fireEvent.click(screen.getByRole("button", { name: /sign out/i }))
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/auth/logout", { method: "POST" }))
    await vi.waitFor(() => expect(push).toHaveBeenCalledWith("/login"))
  })

  it("renders nothing when there is no authenticated user", () => {
    authMock.mockReturnValue({ user: null, isAuthenticated: false })
    render(<UserMenu />)
    expect(screen.queryByTestId("user-menu-trigger")).not.toBeInTheDocument()
  })
})
