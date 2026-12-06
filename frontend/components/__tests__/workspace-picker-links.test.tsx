/**
 * W3P-T2 — every "Workspaces" entry point opens the picker.
 *
 * The bare `/workspaces` forwards an operator with exactly one workspace
 * straight back into it (W3-T2), so the links that mean "show me the list"
 * carry `?pick=1`: SHELL_NAV's Workspaces row (sidebar + palette), the
 * switcher's "Browse all workspaces", and the 403 pages' "Switch workspace".
 * The sidebar still highlights Workspaces on `/workspaces`.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const nav = vi.hoisted(() => ({ pathname: "/workspaces/ws-1" }))
const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock, replace: vi.fn() }),
  usePathname: () => nav.pathname,
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { tenant_id: "t1" }, role: "operator", isLoading: false }),
}))

vi.mock("@/lib/api", () => ({
  api: {
    me: { home: vi.fn().mockResolvedValue({ landing: { path: "/workspaces" } }) },
    workspaces: {
      list: vi.fn().mockResolvedValue({
        workspaces: [{ workspace_id: "ws-1", slug: "acme", name: "WS One" }],
      }),
    },
    projects: { list: vi.fn().mockResolvedValue({ projects: [] }) },
    tenant: { get: vi.fn().mockResolvedValue({ tenant_id: "t1", name: "Acme" }) },
  },
}))

import { AccessDeniedPanel } from "@/components/access-denied-panel"
import { ForbiddenPage } from "@/components/forbidden-page"
import { WorkspaceSwitcher } from "@/components/workspace-switcher"
import { SHELL_NAV, WORKSPACE_PICKER_HREF } from "@/lib/nav/config"
import { activeItem, resolveNav } from "@/lib/nav/resolve"

beforeEach(() => {
  nav.pathname = "/workspaces/ws-1"
  pushMock.mockReset()
})

describe("WORKSPACE_PICKER_HREF", () => {
  it("is the picker with the forward suppressed", () => {
    expect(WORKSPACE_PICKER_HREF).toBe("/workspaces?pick=1")
  })
})

describe("SHELL_NAV Workspaces", () => {
  const item = SHELL_NAV[0]?.items.find((i) => i.id === "workspaces")

  it("links to the picker, not the forwarding bare path", () => {
    expect(item?.href({ ws: "", p: "" })).toBe(WORKSPACE_PICKER_HREF)
  })

  it("still highlights on /workspaces (with or without ?pick=1) and /workspaces/new", () => {
    const sections = resolveNav("shell", { actions: undefined, role: "operator" })
    expect(activeItem("/workspaces", sections)?.item.id).toBe("workspaces")
    expect(activeItem("/workspaces?pick=1", sections)?.item.id).toBe("workspaces")
    expect(activeItem("/workspaces/new", sections)?.item.id).toBe("workspaces")
    // Inside a workspace the shell row is not the active destination.
    expect(activeItem("/workspaces/ws-1/agents", sections)).toBeNull()
  })
})

describe("ForbiddenPage", () => {
  it("'Switch workspace' opens the picker", () => {
    render(<ForbiddenPage requiredRole="admin" />)
    expect(screen.getByTestId("forbidden-switch-workspace")).toHaveAttribute(
      "href",
      WORKSPACE_PICKER_HREF,
    )
  })
})

describe("AccessDeniedPanel", () => {
  it("'Switch workspace' opens the picker", () => {
    render(<AccessDeniedPanel reason="permission denied" />)
    fireEvent.click(screen.getByTestId("access-denied-switch-workspace"))
    expect(pushMock).toHaveBeenCalledWith(WORKSPACE_PICKER_HREF)
  })
})

describe("WorkspaceSwitcher", () => {
  it("'Browse all workspaces' opens the picker", async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    render(
      <QueryClientProvider client={qc}>
        <WorkspaceSwitcher />
      </QueryClientProvider>,
    )
    fireEvent.click(await screen.findByTestId("workspace-switcher-trigger"))
    fireEvent.click(await screen.findByTestId("workspace-switcher-browse-all"))
    expect(pushMock).toHaveBeenCalledWith(WORKSPACE_PICKER_HREF)
  })
})
