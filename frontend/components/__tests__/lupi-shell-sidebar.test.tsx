/**
 * W2-T2 — the always-visible, scope-aware sidebar.
 *
 * Renders the real `<LupiShell>` inside `<LupiShellProvider>` with the data
 * hooks mocked, and asserts the plan's acceptance criteria:
 *   - a labelled sidebar on every scope (project, workspace, tenant, global);
 *   - ⌘B collapses it to icons and never hides it;
 *   - project scope shows ≤ 11 items, kind-gated (endpoint hides Agent /
 *     Credentials) and no tenant links;
 *   - legacy `project-tab-*` / `workspace-tab-*` test-ids resolve;
 *   - add-on-off items render disabled with a lock and link to Add-ons;
 *   - stored `docked` / `floating` migrate to expanded / collapsed.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const WS = "11111111-1111-1111-1111-111111111111"
const P = "22222222-2222-2222-2222-222222222222"

let pathname = `/workspaces/${WS}/projects/${P}`
vi.mock("next/navigation", () => ({
  usePathname: () => pathname,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
}))

let role: "admin" | "operator" | "superadmin" = "admin"
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { user_id: "u1", email: "op@example.com", full_name: "Op", role, tenant_id: "t1" },
    role,
    isAdmin: role === "admin" || role === "superadmin",
    isSuperAdmin: role === "superadmin",
    isPlatformRole: role === "superadmin",
    isLoading: false,
    isAuthenticated: true,
  }),
}))

vi.mock("@/hooks/use-session-idle", () => ({ useSessionIdle: () => {} }))

// Every action granted → RBAC never hides an item in these tests. (An
// unresolved `undefined` set now fails closed in the nav resolver — FR-T1 —
// so "all granted" is an explicit allow-everything set.)
class AllowAll extends Set<string> {
  override has(): boolean {
    return true
  }
}
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: new AllowAll(), isLoading: false, isError: false, role: null }),
}))

// The hooks pre-compute count + tone per nav badgeKey (`byKey`); the shell
// renders exactly what they say (W2P-T2: no renderer-side tone map).
let projectBadges: unknown = {
  approvalsPending: 3,
  approvalsOverdue: true,
  alertsUnacked: 2,
  silentDevices: 0,
  revisionsPending: 0,
  byKey: {
    approvals: { count: 3, tone: "danger" },
    alerts: { count: 2, tone: "danger" },
  },
}
const workspaceBadges: unknown = {
  approvalsPending: 5,
  approvalsOverdue: false,
  alertsUnacked: 0,
  drift: 1,
  silentDevices: 0,
  byKey: {
    approvals: { count: 5, tone: "warn" },
    drift: { count: 1, tone: "warn" },
  },
}
vi.mock("@/hooks/use-project-badges-query", () => ({
  useProjectBadgesQuery: () => ({ data: projectBadges }),
}))
// Keep the real `navBadgeFor` (the shell reads badges through it); only the
// fetching hook is stubbed.
vi.mock("@/hooks/use-workspace-badges-query", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/use-workspace-badges-query")>()),
  useWorkspaceBadgesQuery: () => ({ data: workspaceBadges }),
}))

let lastWorkspace: string | null = null
vi.mock("@/lib/nav/last-workspace", () => ({
  readLastWorkspaceClient: () => lastWorkspace,
}))

let projectKind: "agent" | "endpoint" = "endpoint"
let addonsEnabled: Record<string, boolean> = {
  "addon.audit.core": true,
  "addon.detection.alerts": true,
  "addon.policy.hitl": true,
}
const WS2 = "33333333-3333-3333-3333-333333333333"
const workspaceList = [
  { workspace_id: WS, name: "Acme", slug: "acme", cascade_tenant_admins: false, project_count: 1, member_count: 4 },
  { workspace_id: WS2, name: "Globex", slug: "globex", cascade_tenant_admins: false, project_count: 0, member_count: 1 },
]
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      get: async () => ({ workspace_id: WS, name: "Acme", slug: "acme", project_count: 1, member_count: 4 }),
      list: async () => ({ workspaces: workspaceList, total: workspaceList.length }),
    },
    projects: {
      get: async () => ({ project_id: P, workspace_id: WS, name: "Laptops", slug: "laptops", kind: projectKind, agent_id: null }),
      list: async () => ({
        projects: [{ project_id: P, workspace_id: WS, name: "Laptops", slug: "laptops", kind: projectKind, agent_id: null }],
        total: 1,
      }),
    },
    addons: {
      getEffective: async () => ({
        addons: Object.fromEntries(Object.entries(addonsEnabled).map(([k, enabled]) => [k, { enabled }])),
      }),
    },
    tenant: { platform: { tenants: async () => ({ tenants: [] }) } },
  },
}))

import { LupiShell } from "@/components/lupi-shell"
import { LupiShellProvider, SIDEBAR_MODE_STORAGE_KEY } from "@/components/lupi-shell-context"

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(
    <QueryClientProvider client={qc}>
      <LupiShellProvider>
        <LupiShell>
          <div data-testid="page-body">body</div>
        </LupiShell>
      </LupiShellProvider>
    </QueryClientProvider>,
  )
}

function sidebar() {
  return screen.getByTestId("app-sidebar")
}

function topLevelHrefs(root: HTMLElement): string[] {
  return Array.from(root.querySelectorAll<HTMLAnchorElement>("a[data-nav-id]")).map(a => a.getAttribute("href") ?? "")
}

beforeEach(() => {
  pathname = `/workspaces/${WS}/projects/${P}`
  role = "admin"
  projectKind = "endpoint"
  addonsEnabled = { "addon.audit.core": true, "addon.detection.alerts": true, "addon.policy.hitl": true }
  lastWorkspace = null
  localStorage.clear()
  Object.defineProperty(window, "innerWidth", { configurable: true, value: 1440 })
})

describe("LupiShell sidebar — project scope", () => {
  it("renders a labelled, expanded sidebar with ≤ 11 kind-gated items and no tenant links", async () => {
    mount()
    const aside = sidebar()
    expect(aside).toHaveAttribute("data-mode", "expanded")
    expect(screen.getByTestId("lupi-shell")).toHaveAttribute("data-mode", "expanded")

    // Scoped nav resolves once the project (kind) has loaded.
    const devices = await within(aside).findByTestId("project-tab-devices")
    expect(devices).toHaveTextContent("Devices")
    expect(devices).toHaveAttribute("data-nav-id", "devices")

    const scoped = within(aside).getByRole("navigation", { name: "Project" })
    const items = scoped.querySelectorAll("a[data-nav-id]")
    expect(items.length).toBeLessThanOrEqual(11)
    expect(items.length).toBeGreaterThan(0)

    // Endpoint projects: no Agent, no Credentials.
    expect(within(aside).queryByTestId("project-tab-agent")).not.toBeInTheDocument()
    expect(within(aside).queryByTestId("project-tab-vault")).not.toBeInTheDocument()

    // Tenant destinations never leak into the project sections.
    for (const href of topLevelHrefs(scoped)) {
      expect(href.startsWith("/tenant")).toBe(false)
    }

    // Overview is the active item: aria-current + the copper bar.
    const overview = within(aside).getByTestId("project-tab-overview")
    expect(overview).toHaveAttribute("aria-current", "page")
    expect(within(overview).getByTestId("nav-active-bar")).toBeInTheDocument()

    // The scope header shows workspace then project.
    expect(await within(aside).findByTestId("sidebar-scope-workspace")).toHaveTextContent("Acme")
    expect(await within(aside).findByTestId("sidebar-scope-project")).toHaveTextContent("Laptops")

    // Fixed bottom group: Workspaces + Tenant admin (admin+). The Workspaces
    // link carries `?pick=1` so a single-workspace operator still sees the
    // picker instead of being forwarded (W3-T2).
    const bottom = within(aside).getByTestId("sidebar-bottom-group")
    expect(within(bottom).getByTestId("nav-item-workspaces")).toHaveAttribute("href", "/workspaces?pick=1")
    expect(within(bottom).getByTestId("nav-item-tenant-admin")).toHaveAttribute("href", "/tenant")
  })

  it("shows Agent and Credentials on an agent project and badges from the project badge hook", async () => {
    projectKind = "agent"
    mount()
    const aside = sidebar()
    expect(await within(aside).findByTestId("project-tab-agent")).toBeInTheDocument()
    expect(within(aside).getByTestId("project-tab-vault")).toBeInTheDocument()
    expect(within(aside).queryByTestId("project-tab-devices")).not.toBeInTheDocument()

    // Badges render the hook's `byKey` entries: count AND tone.
    const approvals = within(aside).getByTestId("project-tab-hitl")
    const approvalsBadge = within(approvals).getByTestId("nav-badge")
    expect(approvalsBadge).toHaveTextContent("3")
    // The hook said the oldest approval is overdue → danger, not the old "warn" constant.
    expect(approvalsBadge).toHaveAttribute("data-tone", "danger")
    expect(approvalsBadge.className).toContain("bg-status-danger-bg")
    const alerts = within(aside).getByTestId("project-tab-alerts")
    expect(within(alerts).getByTestId("nav-badge")).toHaveTextContent("2")
    expect(within(alerts).getByTestId("nav-badge")).toHaveAttribute("data-tone", "danger")
    // The legacy approvals wrapper test-id survives.
    expect(within(aside).getByTestId("sidebar-approvals-link")).toContainElement(approvals)
  })

  it("badge tone follows the hook per key (warn approvals, warn silent devices) and 0 / missing keys show nothing", async () => {
    projectKind = "endpoint"
    projectBadges = {
      byKey: {
        approvals: { count: 1, tone: "warn" },
        silentDevices: { count: 4, tone: "warn" },
        alerts: { count: 0, tone: "danger" },
        revisionsPending: undefined,
      },
    }
    mount()
    const aside = sidebar()
    await within(aside).findByTestId("project-tab-devices")
    const approvalsBadge = within(within(aside).getByTestId("project-tab-hitl")).getByTestId("nav-badge")
    expect(approvalsBadge).toHaveAttribute("data-tone", "warn")
    expect(approvalsBadge.className).toContain("bg-status-warn-bg")
    const devicesBadge = within(within(aside).getByTestId("project-tab-devices")).getByTestId("nav-badge")
    expect(devicesBadge).toHaveTextContent("4")
    expect(devicesBadge).toHaveAttribute("data-tone", "warn")
    expect(within(within(aside).getByTestId("project-tab-alerts")).queryByTestId("nav-badge")).not.toBeInTheDocument()
  })

  it("renders no badges at all when the hook result has no byKey (pre-W2-T6 shape)", async () => {
    projectBadges = { alertsUnacked: 2, hitlPending: 3 }
    mount()
    const aside = sidebar()
    await within(aside).findByTestId("project-tab-devices")
    expect(within(aside).queryAllByTestId("nav-badge")).toHaveLength(0)
  })

  it("gives every nav landmark a unique name", async () => {
    mount()
    const aside = sidebar()
    await within(aside).findByTestId("project-tab-devices")
    const names = within(aside).getAllByRole("navigation").map(n => n.getAttribute("aria-label"))
    expect(names).toEqual(["Project", "Global"])
    expect(new Set(names).size).toBe(names.length)
    expect(names).not.toContain("Section")
  })

  it("renders an add-on-off item disabled with a lock, linking to Add-ons", async () => {
    addonsEnabled = { ...addonsEnabled, "addon.audit.core": false }
    mount()
    const aside = sidebar()
    // Add-ons are "on" until the query resolves (no flash of disabled), so
    // wait; the row remounts inside a Tooltip when it flips, so re-query.
    await waitFor(() =>
      expect(within(aside).getByTestId("project-tab-audit")).toHaveAttribute("aria-disabled", "true"),
    )
    const activity = within(aside).getByTestId("project-tab-audit")
    expect(activity).toHaveAttribute("data-state", "disabled")
    expect(activity).toHaveAttribute("href", `/workspaces/${WS}/projects/${P}/integrations`)
    expect(activity.querySelector("svg.lucide-lock")).not.toBeNull()
    expect(within(activity).queryByTestId("nav-lock-overlay")).not.toBeInTheDocument()
  })

  it("a disabled row tells assistive tech why it is locked and that it opens Add-ons (FR-T8)", async () => {
    addonsEnabled = { ...addonsEnabled, "addon.audit.core": false }
    mount()
    const aside = sidebar()
    await waitFor(() =>
      expect(within(aside).getByTestId("project-tab-audit")).toHaveAttribute("aria-disabled", "true"),
    )
    // Base UI tooltips set no aria-describedby, so the reason must be part of
    // the link's own accessible name — not only in the tooltip.
    const link = within(aside).getByRole("link", { name: /^Activity\s*— Turn on the .+ add-on\. Opens Add-ons\.$/ })
    expect(link).toBe(within(aside).getByTestId("project-tab-audit"))
    expect(link).not.toHaveAttribute("aria-label")
    expect(within(link).getByTestId("nav-disabled-reason")).toHaveClass("sr-only")
    // An enabled row carries no reason text.
    expect(within(within(aside).getByTestId("project-tab-devices")).queryByTestId("nav-disabled-reason")).not.toBeInTheDocument()
    expect(within(aside).getByRole("link", { name: "Devices" })).toBe(within(aside).getByTestId("project-tab-devices"))
  })

  it("collapsed mode: a disabled row keeps a lock as an overlay on its icon", async () => {
    addonsEnabled = { ...addonsEnabled, "addon.audit.core": false }
    localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, "collapsed")
    mount()
    const aside = sidebar()
    expect(aside).toHaveAttribute("data-mode", "collapsed")
    await waitFor(() =>
      expect(within(aside).getByTestId("project-tab-audit")).toHaveAttribute("aria-disabled", "true"),
    )
    const activity = within(aside).getByTestId("project-tab-audit")
    expect(activity).not.toHaveTextContent("Activity")
    const overlay = within(activity).getByTestId("nav-lock-overlay")
    expect(overlay.querySelector("svg.lucide-lock")).not.toBeNull()
    // An enabled row has no overlay.
    expect(within(within(aside).getByTestId("project-tab-devices")).queryByTestId("nav-lock-overlay")).not.toBeInTheDocument()
  })

  it("collapsed mode: a disabled row's aria-label keeps the reason instead of overriding it (FR-T8)", async () => {
    addonsEnabled = { ...addonsEnabled, "addon.audit.core": false }
    localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, "collapsed")
    mount()
    const aside = sidebar()
    await waitFor(() =>
      expect(within(aside).getByTestId("project-tab-audit")).toHaveAttribute("aria-disabled", "true"),
    )
    const activity = within(aside).getByTestId("project-tab-audit")
    expect(activity.getAttribute("aria-label")).toMatch(/^Activity — Turn on the .+ add-on\. Opens Add-ons\.$/)
    expect(within(aside).getByRole("link", { name: activity.getAttribute("aria-label") ?? "" })).toBe(activity)
    // An enabled collapsed row is still named by its label alone.
    expect(within(aside).getByTestId("project-tab-devices")).toHaveAttribute("aria-label", "Devices")
  })

  it("hides the Tenant admin bottom item for a non-admin", () => {
    role = "operator"
    mount()
    const bottom = within(sidebar()).getByTestId("sidebar-bottom-group")
    expect(within(bottom).getByTestId("nav-item-workspaces")).toBeInTheDocument()
    expect(within(bottom).queryByTestId("nav-item-tenant-admin")).not.toBeInTheDocument()
  })
})

describe("LupiShell sidebar — workspace, tenant and global scope", () => {
  it("workspace scope: legacy workspace-tab-* ids, the projects list and New project", async () => {
    pathname = `/workspaces/${WS}/audit`
    mount()
    const aside = sidebar()
    expect(await within(aside).findByTestId("workspace-tab-overview")).toHaveAttribute("href", `/workspaces/${WS}`)
    expect(within(aside).getByTestId("workspace-tab-audit")).toHaveAttribute("aria-current", "page")
    expect(within(aside).getByTestId("workspace-tab-approvals")).toBeInTheDocument()
    expect(within(aside).getByTestId("workspace-tab-members")).toBeInTheDocument()
    expect(within(aside).getByTestId("workspace-tab-settings")).toBeInTheDocument()

    expect(await within(aside).findByTestId(`nav-project-${P}`)).toHaveTextContent("Laptops")
    expect(within(aside).getByTestId("nav-item-new-project")).toHaveAttribute("href", `/workspaces/${WS}/projects/new`)

    // Approvals badge from the workspace badge hook's byKey (5, warn).
    const approvalsBadge = within(within(aside).getByTestId("workspace-tab-approvals")).getByTestId("nav-badge")
    expect(approvalsBadge).toHaveTextContent("5")
    expect(approvalsBadge).toHaveAttribute("data-tone", "warn")

    // Landmarks: Workspace (scoped) + Global (bottom group), nothing else.
    const names = within(aside).getAllByRole("navigation").map(n => n.getAttribute("aria-label"))
    expect(names).toEqual(["Workspace", "Global"])
    expect(within(aside).getByTestId("sidebar-bottom-group")).toBeInTheDocument()
  })

  it("new-project route (/workspaces/<ws>/projects/new): workspace nav, one Global landmark, no recent list", async () => {
    pathname = `/workspaces/${WS}/projects/new`
    lastWorkspace = WS2
    mount()
    const aside = sidebar()

    // Scope "project" with no project id → the WORKSPACE nav is the body
    // (its "New project" row is the current page), with the workspace header.
    expect(await within(aside).findByTestId("workspace-tab-overview")).toHaveAttribute("href", `/workspaces/${WS}`)
    expect(within(aside).getByTestId("nav-item-new-project")).toHaveAttribute("aria-current", "page")
    expect(within(aside).getByTestId("sidebar-scope-workspace")).toBeInTheDocument()
    expect(within(aside).queryByTestId("sidebar-scope-project")).not.toBeInTheDocument()

    // The Global rows render exactly once (bottom group), never in the body too.
    expect(within(aside).getAllByTestId("nav-item-workspaces")).toHaveLength(1)
    expect(within(aside).getByTestId("sidebar-bottom-group")).toBeInTheDocument()
    expect(within(aside).queryByTestId("nav-recent-workspaces")).not.toBeInTheDocument()

    const names = within(aside).getAllByRole("navigation").map(n => n.getAttribute("aria-label"))
    expect(names).toEqual(["Workspace", "Global"])
    expect(new Set(names).size).toBe(names.length)
  })

  it("tenant scope: TENANT_NAV with tenant-tab-* ids and the bottom group", () => {
    pathname = "/tenant/groups"
    mount()
    const aside = sidebar()
    expect(within(aside).getByTestId("sidebar-scope-tenant")).toHaveTextContent("Tenant admin")
    expect(within(aside).getByTestId("tenant-tab-overview")).toHaveAttribute("href", "/tenant")
    expect(within(aside).getByTestId("tenant-tab-groups")).toHaveAttribute("aria-current", "page")
    expect(within(aside).getByTestId("nav-item-settings")).toHaveAttribute("href", "/tenant/settings")
    // superadmin-only rows are hidden for an admin
    expect(within(aside).queryByTestId("tenant-tab-flight-recorder")).not.toBeInTheDocument()
    expect(within(aside).getByTestId("nav-item-workspaces")).toBeInTheDocument()
    const names = within(aside).getAllByRole("navigation").map(n => n.getAttribute("aria-label"))
    expect(names).toEqual(["Tenant admin", "Global"])
  })

  it("global scope (/workspaces): shell destinations + recent workspaces in the body, no empty column", async () => {
    pathname = "/workspaces"
    lastWorkspace = WS2
    mount()
    const aside = sidebar()
    expect(aside).toBeInTheDocument()
    expect(within(aside).queryByTestId("sidebar-scope")).not.toBeInTheDocument()
    expect(within(aside).queryByTestId("workspace-tab-overview")).not.toBeInTheDocument()

    // The shell rows live in the body (once), not pinned to an otherwise-empty column.
    const workspaces = within(aside).getAllByTestId("nav-item-workspaces")
    expect(workspaces).toHaveLength(1)
    expect(workspaces[0]).toHaveAttribute("aria-current", "page")
    expect(within(aside).getByTestId("nav-item-tenant-admin")).toHaveAttribute("href", "/tenant")
    expect(within(aside).queryByTestId("sidebar-bottom-group")).not.toBeInTheDocument()

    // Recent workspaces from the (shared) workspace list query, last-visited first.
    const recent = await within(aside).findByTestId("nav-recent-workspaces")
    expect(recent).toHaveAttribute("aria-label", "Recent workspaces")
    expect(recent).toHaveTextContent("Recent workspaces")
    const rows = within(recent).getAllByRole("link")
    expect(rows.map(r => r.getAttribute("href"))).toEqual([`/workspaces/${WS2}`, `/workspaces/${WS}`])
    expect(within(recent).getByTestId(`nav-recent-workspace-${WS2}`)).toHaveTextContent("Globex")

    const names = within(aside).getAllByRole("navigation").map(n => n.getAttribute("aria-label"))
    expect(names).toEqual(["Global", "Recent workspaces"])
  })

  it("global scope hides Tenant admin for a non-admin and still lists recent workspaces", async () => {
    pathname = "/workspaces/new"
    role = "operator"
    mount()
    const aside = sidebar()
    expect(within(aside).getByTestId("nav-item-workspaces")).toHaveAttribute("aria-current", "page")
    expect(within(aside).queryByTestId("nav-item-tenant-admin")).not.toBeInTheDocument()
    expect(await within(aside).findByTestId(`nav-recent-workspace-${WS}`)).toHaveTextContent("Acme")
  })
})

describe("LupiShell sidebar — modes", () => {
  it("⌘B collapses to an icon rail (labels gone, items kept) and never hides the sidebar", async () => {
    mount()
    const aside = sidebar()
    await within(aside).findByTestId("project-tab-devices")
    fireEvent.keyDown(window, { key: "b", metaKey: true })
    expect(aside).toHaveAttribute("data-mode", "collapsed")
    expect(screen.getByTestId("lupi-shell")).toHaveAttribute("data-mode", "collapsed")
    expect(aside.style.width).toBe("56px")
    const devices = within(aside).getByTestId("project-tab-devices")
    expect(devices).toHaveAttribute("aria-label", "Devices")
    expect(devices).not.toHaveTextContent("Devices")
    expect(localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY)).toBe("collapsed")

    fireEvent.keyDown(window, { key: "b", ctrlKey: true })
    expect(aside).toHaveAttribute("data-mode", "expanded")
    expect(aside.style.width).toBe("240px")
  })

  it("the header toggle button collapses and expands", () => {
    mount()
    fireEvent.click(screen.getByTestId("sidebar-toggle"))
    expect(sidebar()).toHaveAttribute("data-mode", "collapsed")
    fireEvent.click(screen.getByTestId("sidebar-toggle"))
    expect(sidebar()).toHaveAttribute("data-mode", "expanded")
  })

  it("migrates a stored legacy 'floating' value to collapsed and 'docked' to expanded", () => {
    localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, "floating")
    const { unmount } = mount()
    expect(sidebar()).toHaveAttribute("data-mode", "collapsed")
    expect(localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY)).toBe("collapsed")
    unmount()

    localStorage.setItem(SIDEBAR_MODE_STORAGE_KEY, "docked")
    mount()
    expect(sidebar()).toHaveAttribute("data-mode", "expanded")
    expect(localStorage.getItem(SIDEBAR_MODE_STORAGE_KEY)).toBe("expanded")
  })

  it("defaults to collapsed below 1280px when nothing is stored", () => {
    Object.defineProperty(window, "innerWidth", { configurable: true, value: 1024 })
    mount()
    expect(sidebar()).toHaveAttribute("data-mode", "collapsed")
  })

  it("renders the main content column with the skip-link target", () => {
    mount()
    const main = document.getElementById("main-content")
    expect(main).not.toBeNull()
    expect(within(main as HTMLElement).getByTestId("page-body")).toBeInTheDocument()
  })
})
