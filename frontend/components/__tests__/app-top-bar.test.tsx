/**
 * W2-T3 (UX-24 / UX-31 / UX-33) — the ONE sticky top bar on every dashboard
 * route. It owns the crumbs, Search (⌘K), the amber approvals pill, the bell
 * and the account menu in a single flex row, so nothing can sit underneath
 * the corner controls any more (the old `fixed right-4 top-3` icons overlapped
 * page headers and the tenant tab strip).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const WS_ID = "11111111-1111-4111-8111-111111111111"

let mockPathname = `/workspaces/${WS_ID}`
vi.mock("next/navigation", () => ({
  usePathname: () => mockPathname,
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
}))

const hitlListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    // The approvals pill only asks where the operator holds WorkspaceHitlView.
    me: {
      effectiveActions: vi.fn().mockResolvedValue({
        tenant_id: "t1",
        actions: ["WorkspaceHitlView"],
        role: null,
        expires_at: null,
        computed_at: "2026-11-26T00:00:00Z",
      }),
    },
    workspaces: {
      hitl: { list: (...a: unknown[]) => hitlListMock(...a) },
      alerts: { list: vi.fn().mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 }) },
      agents: { list: vi.fn().mockResolvedValue({ agents: [], total: 0 }) },
    },
  },
}))

vi.mock("@/hooks/use-alerts-stream", () => ({ useAlertsStream: () => undefined }))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { user_id: "u1", email: "a@b.c", full_name: "Ada", role: "admin", tenant_id: "t1" },
    isAuthenticated: true,
  }),
}))
vi.mock("next-themes", () => ({
  useTheme: () => ({ theme: "dark", resolvedTheme: "dark", setTheme: vi.fn() }),
}))
vi.mock("@/hooks/use-comfort-mode", () => ({
  useComfortMode: () => ({ enabled: false, toggle: vi.fn() }),
}))
// The crumb chain is owned by W2-T4; the bar only has to mount it.
vi.mock("@/components/workspace-switcher", () => ({
  WorkspaceSwitcher: () => <nav data-testid="workspace-switcher-stub">crumbs</nav>,
}))

const setMobileOpen = vi.fn()
vi.mock("@/components/lupi-shell-context", () => ({
  useLupiShell: () => ({
    mode: "docked",
    setMode: vi.fn(),
    toggleMode: vi.fn(),
    mobileOpen: false,
    setMobileOpen,
  }),
}))

import { AppTopBar } from "../app-top-bar"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

function pending(id: string, createdAt = "2026-01-01T00:00:00Z") {
  return {
    request_id: id,
    agent_id: "ag-1",
    tenant_id: "t1",
    workspace_id: WS_ID,
    project_id: "p1",
    action: "tool:shell",
    resource: "res",
    context: {},
    created_at: createdAt,
    status: "pending" as const,
  }
}

beforeEach(() => {
  hitlListMock.mockReset()
  hitlListMock.mockResolvedValue({ requests: [] })
  setMobileOpen.mockReset()
  mockPathname = `/workspaces/${WS_ID}`
})

describe("AppTopBar", () => {
  it("renders one sticky header owning crumbs, search, bell and account menu", async () => {
    render(wrap(<AppTopBar />))
    const bar = screen.getByTestId("app-top-bar")
    expect(bar.tagName).toBe("HEADER")
    expect(bar.className).toMatch(/\bsticky\b/)
    expect(bar.className).toMatch(/\bh-12\b/)
    expect(screen.getByTestId("workspace-switcher-stub")).toBeInTheDocument()
    expect(screen.getByTestId("app-top-bar-search")).toBeInTheDocument()
    // The bell and account menu are children of the bar, not floating siblings.
    const bell = await screen.findByTestId("notification-bell")
    const user = screen.getByTestId("user-menu-trigger")
    expect(bar.contains(bell)).toBe(true)
    expect(bar.contains(user)).toBe(true)
    expect(bell.className).not.toMatch(/\bfixed\b/)
    expect(user.className).not.toMatch(/\bfixed\b/)
  })

  it("Search dispatches the palette's ⌘K keydown", () => {
    const seen: KeyboardEvent[] = []
    const listener = (e: Event) => { seen.push(e as KeyboardEvent) }
    window.addEventListener("keydown", listener)
    render(wrap(<AppTopBar />))
    fireEvent.click(screen.getByTestId("app-top-bar-search"))
    window.removeEventListener("keydown", listener)
    expect(seen.some((e) => e.key === "k" && e.metaKey)).toBe(true)
  })

  it("shows the amber approvals pill with the pending count, linking to the Approvals page", async () => {
    hitlListMock.mockResolvedValue({
      requests: [
        pending("r1"),
        pending("r2"),
        pending("r3"),
        { ...pending("r0"), status: "denied" as const },
      ],
    })
    render(wrap(<AppTopBar />))
    const pill = await screen.findByTestId("app-top-bar-approvals")
    expect(pill).toHaveTextContent("3 approvals")
    expect(pill).toHaveAttribute("href", `/workspaces/${WS_ID}/approvals`)
    expect(pill.className).toMatch(/status-warn/)
    // Same query the Approvals page runs: api.workspaces.hitl.list(ws).
    expect(hitlListMock).toHaveBeenCalledWith(WS_ID)
  })

  it("uses the singular label for one approval", async () => {
    hitlListMock.mockResolvedValue({ requests: [pending("r1")] })
    render(wrap(<AppTopBar />))
    expect(await screen.findByTestId("app-top-bar-approvals")).toHaveTextContent("1 approval")
  })

  it("hides the approvals pill at zero", async () => {
    render(wrap(<AppTopBar />))
    await waitFor(() => expect(hitlListMock).toHaveBeenCalledWith(WS_ID))
    expect(screen.queryByTestId("app-top-bar-approvals")).not.toBeInTheDocument()
  })

  it("hides the approvals pill and skips the query at tenant scope", async () => {
    mockPathname = "/tenant/settings"
    render(wrap(<AppTopBar />))
    await screen.findByTestId("notification-bell")
    expect(hitlListMock).not.toHaveBeenCalled()
    expect(screen.queryByTestId("app-top-bar-approvals")).not.toBeInTheDocument()
  })

  it("hamburger (mobile only) opens the sidebar drawer via the shell context", () => {
    render(wrap(<AppTopBar />))
    const btn = screen.getByTestId("app-top-bar-menu")
    expect(btn.className).toMatch(/\bmd:hidden\b/)
    expect(btn).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(btn)
    expect(setMobileOpen).toHaveBeenCalledWith(true)
  })
})
