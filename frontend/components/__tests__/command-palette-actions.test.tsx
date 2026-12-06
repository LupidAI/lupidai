/**
 * CommandPalette — NAV-7 action items (regrouped by W2-T6).
 *
 * ACTION rows (copy tenant ID / refresh data in "Actions"; theme / keyboard
 * shortcuts / sign out in "Preferences") run in place instead of navigating;
 * destructive-nav shortcuts (freeze / rotate, "Danger zone") stay
 * navigate-only. This suite asserts:
 *
 *   - An action entry invokes its `action()` and does NOT call router.push.
 *   - The theme action flips the theme via next-themes setTheme.
 *   - The keyboard-shortcuts preference opens the shortcut legend.
 *   - A plain nav entry still navigates (router.push) and fires no action.
 *   - The destructive "Freeze tenant…" shortcut ROUTES (navigate-only) — it
 *     never fires a mutation inline.
 */
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

// ── Mocks ───────────────────────────────────────────────────────────────────
const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
  usePathname: () => "",
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    isAdmin: true,
    isSuperAdmin: true,
    user: { tenant_id: "tenant-abc-123" },
  }),
}))

// Scope-less page (`/workspaces`): no workspace/project nav queries fire.
vi.mock("@/hooks/use-active-scope", () => ({
  useActiveScope: () => ({ workspaceId: null }),
}))

const setThemeMock = vi.fn()
let currentTheme = "dark"
vi.mock("next-themes", () => ({
  useTheme: () => ({ resolvedTheme: currentTheme, setTheme: setThemeMock }),
}))

const signOutMock = vi.fn()
vi.mock("next-auth/react", () => ({
  signOut: (...a: unknown[]) => signOutMock(...a),
}))

const searchMock = vi.fn(async () => ({ query: "", total: 0, results: {} }))
vi.mock("@/lib/api", () => ({
  api: {
    search: { query: () => searchMock() },
    workspaces: { list: async () => ({ workspaces: [] }) },
  },
}))

const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock("sonner", () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

import { CommandPalette } from "@/components/command-palette"

// ── Helpers ─────────────────────────────────────────────────────────────────
function wrap(children: ReactNode): ReactNode {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

function openPalette() {
  act(() => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true }),
    )
  })
}

// ── Tests ───────────────────────────────────────────────────────────────────
describe("CommandPalette — NAV-7 action items", () => {
  beforeEach(() => {
    pushMock.mockReset()
    setThemeMock.mockReset()
    signOutMock.mockReset()
    toastSuccess.mockReset()
    toastError.mockReset()
    currentTheme = "dark"
  })

  it("renders the safe action set across Actions and Preferences", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    await waitFor(() => {
      expect(screen.getByText("Actions")).toBeInTheDocument()
    })
    expect(screen.getByText("Preferences")).toBeInTheDocument()
    const actions = within(screen.getByTestId("palette-group-actions"))
    expect(actions.getByTestId("palette-action-copy-current-tenant-id")).toBeInTheDocument()
    expect(actions.getByTestId("palette-action-refresh-data")).toBeInTheDocument()
    const prefs = within(screen.getByTestId("palette-group-preferences"))
    expect(prefs.getByTestId("palette-action-toggle-theme-light")).toBeInTheDocument()
    expect(prefs.getByTestId("palette-action-keyboard-shortcuts")).toBeInTheDocument()
    expect(prefs.getByTestId("palette-action-sign-out")).toBeInTheDocument()
    expect(prefs.getByTestId("palette-pref-security-keys")).toBeInTheDocument()
  })

  it("theme action flips the theme and does NOT navigate", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const row = await screen.findByTestId("palette-action-toggle-theme-light")
    await act(async () => {
      fireEvent.click(row)
    })

    // Action fired (dark → light); no navigation.
    expect(setThemeMock).toHaveBeenCalledWith("light")
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("sign-out action invokes signOut and does NOT navigate via router", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const row = await screen.findByTestId("palette-action-sign-out")
    await act(async () => {
      fireEvent.click(row)
    })

    expect(signOutMock).toHaveBeenCalledWith({ callbackUrl: "/login" })
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("copy-tenant-id action writes to the clipboard and toasts", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    })

    render(wrap(<CommandPalette />))
    openPalette()

    const row = await screen.findByTestId("palette-action-copy-current-tenant-id")
    await act(async () => {
      fireEvent.click(row)
    })

    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith("tenant-abc-123")
    })
    expect(toastSuccess).toHaveBeenCalled()
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("keyboard-shortcuts preference opens the legend and does NOT navigate", async () => {
    const onLegend = vi.fn()
    window.addEventListener("open-shortcut-legend", onLegend)
    render(wrap(<CommandPalette />))
    openPalette()

    const row = await screen.findByTestId("palette-action-keyboard-shortcuts")
    await act(async () => {
      fireEvent.click(row)
    })

    await waitFor(() => expect(onLegend).toHaveBeenCalled())
    expect(pushMock).not.toHaveBeenCalled()
    window.removeEventListener("open-shortcut-legend", onLegend)
  })

  it("a plain nav entry still navigates and fires no action", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    // Scope-less page: "Go to" offers the Workspaces picker (once — the old
    // duplicate Home/Workspaces rows are gone).
    const row = await screen.findByTestId("palette-nav-workspaces")
    expect(screen.getAllByText("Workspaces")).toHaveLength(1)
    await act(async () => {
      fireEvent.click(row)
    })

    expect(pushMock).toHaveBeenCalledWith("/workspaces?pick=1")
    expect(setThemeMock).not.toHaveBeenCalled()
    expect(signOutMock).not.toHaveBeenCalled()
  })

  it("Enter on the highlighted row activates it (first row of Go to)", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const input = await screen.findByPlaceholderText(/search pages, settings/i)
    await act(async () => {
      fireEvent.keyDown(input, { key: "Enter" })
    })
    expect(pushMock).toHaveBeenCalledWith("/workspaces?pick=1")
  })

  it("tenant admin rows are listed for admins (Team, not the old 'Operators')", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const tenant = within(await screen.findByTestId("palette-group-tenant"))
    expect(tenant.getByTestId("palette-tenant-team")).toHaveTextContent("Team")
    expect(screen.queryByText("Operators")).not.toBeInTheDocument()
    // Superadmin-only destinations are listed for this superadmin.
    expect(tenant.getByTestId("palette-tenant-flight-recorder")).toBeInTheDocument()
  })

  it("a page listed by two groups appears once (Security keys)", async () => {
    render(wrap(<CommandPalette />))
    openPalette()
    const input = await screen.findByPlaceholderText(/search pages, settings/i)
    await act(async () => {
      fireEvent.change(input, { target: { value: "security keys" } })
    })
    expect(screen.getAllByText("Security keys")).toHaveLength(1)
  })

  it("destructive 'Freeze tenant…' is navigate-only (routes, no inline mutation)", async () => {
    render(wrap(<CommandPalette />))
    openPalette()

    const row = await screen.findByTestId("palette-danger-freeze-tenant")
    expect(row).toHaveTextContent("Freeze tenant…")
    await act(async () => {
      fireEvent.click(row)
    })

    // Routes to the guarded control; never fires a mutation from the palette.
    expect(pushMock).toHaveBeenCalledWith("/tenant")
  })
})
