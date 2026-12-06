/**
 * WorkspaceSwitcher crumb chain (N-4, R95-11, W2-T4).
 *
 * - N-4: the project segment shows a skeleton, never the raw UUID, while
 *   the project list is still loading.
 * - R95-11: the tenant segment shows a skeleton until the tenant name
 *   resolves.
 * - W2-T4: `Tenant / Workspace ▾ / Project ▾ / Section / Entity`; section
 *   labels come from the nav config, entity crumbs resolve names from the
 *   query cache (device hostname) and never render a UUID; crumbs also
 *   render on `/tenant/*`; the project segment is a popover switcher.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const P = "11111111-1111-1111-1111-111111111111"
const DEV = "1a3032ba-85c1-4e17-b7e1-f076e82ce1b5"

let pathname = `/workspaces/${WS}/projects/${P}`
const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  usePathname: () => pathname,
  useRouter: () => ({ push: pushMock }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { tenant_id: "t1" }, role: "superadmin", isLoading: false }),
}))

const listMock = vi.fn()
const projectsListMock = vi.fn()
const tenantGetMock = vi.fn()
const effectiveActionsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    me: { effectiveActions: (...a: unknown[]) => effectiveActionsMock(...a) },
    workspaces: { list: (...a: unknown[]) => listMock(...a) },
    projects: { list: (...a: unknown[]) => projectsListMock(...a) },
    tenant: { get: (...a: unknown[]) => tenantGetMock(...a) },
  },
}))

import { WorkspaceSwitcher } from "@/components/workspace-switcher"

const PROJECTS = {
  projects: [
    { project_id: P, slug: "sre-agent", name: "SRE", kind: "agent" },
    { project_id: "22222222-2222-2222-2222-222222222222", slug: "laptops", name: "Field laptops", kind: "endpoint" },
  ],
}

function wrap(qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })) {
  return {
    qc,
    ...render(
      <QueryClientProvider client={qc}>
        <WorkspaceSwitcher />
      </QueryClientProvider>,
    ),
  }
}

const labels = () =>
  screen.queryAllByTestId(/^workspace-switcher-crumb-sub-\d+$/).map((el) => el.textContent)

beforeEach(() => {
  pathname = `/workspaces/${WS}/projects/${P}`
  pushMock.mockReset()
  listMock.mockReset().mockResolvedValue({ workspaces: [{ workspace_id: WS, slug: "acme", name: "WS One" }] })
  projectsListMock.mockReset().mockResolvedValue(PROJECTS)
  tenantGetMock.mockReset().mockResolvedValue({ tenant_id: "t1", name: "Acme" })
  effectiveActionsMock.mockReset().mockResolvedValue(grants(["WorkspaceRead", "WorkspaceProjectCreate"]))
})

function grants(actions: string[]) {
  return { tenant_id: "t1", actions, role: null, expires_at: null, computed_at: "2026-01-01T00:00:00Z" }
}

describe("WorkspaceSwitcher — project crumb (N-4)", () => {
  it("shows a skeleton instead of the raw UUID while the project list is still loading", async () => {
    let resolve: (v: unknown) => void = () => {}
    projectsListMock.mockReturnValue(new Promise((r) => { resolve = r }))
    wrap()
    await screen.findByTestId("workspace-switcher-crumb-project-skeleton")
    expect(screen.queryByText(P)).not.toBeInTheDocument()
    resolve(PROJECTS)
    // W2-T4: the project crumb shows the project's name, not its slug.
    expect(await screen.findByTestId("workspace-switcher-crumb-project")).toHaveTextContent("SRE")
  })

  it("renders a slug-shaped project segment immediately (no flash, no skeleton)", async () => {
    pathname = `/workspaces/${WS}/projects/sre-agent`
    projectsListMock.mockResolvedValue({ projects: [] })
    wrap()
    expect(await screen.findByTestId("workspace-switcher-crumb-project")).toHaveTextContent("sre-agent")
    expect(screen.queryByTestId("workspace-switcher-crumb-project-skeleton")).not.toBeInTheDocument()
  })
})

describe("WorkspaceSwitcher — tenant crumb (R95-11)", () => {
  it("shows a skeleton, not the generic 'Tenant', until the tenant name resolves", async () => {
    let resolve: (v: unknown) => void = () => {}
    tenantGetMock.mockReturnValue(new Promise((r) => { resolve = r }))
    projectsListMock.mockResolvedValue({ projects: [] })
    wrap()
    await screen.findByTestId("workspace-switcher-tenant-skeleton")
    expect(screen.getByTestId("workspace-switcher-tenant-link")).not.toHaveTextContent("Tenant")
    resolve({ tenant_id: "t1", name: "system" })
    expect(await screen.findByText("system")).toBeInTheDocument()
  })
})

describe("WorkspaceSwitcher — section + entity crumbs (W2-T4)", () => {
  it("renders section crumbs with the nav-config labels", async () => {
    pathname = `/workspaces/${WS}/projects/${P}/policies/builder`
    wrap()
    await screen.findByTestId("workspace-switcher-crumb-project")
    expect(labels()).toEqual(["Policies", "Guided builder"])
    // Parent links, current segment is plain text.
    expect(screen.getByTestId("workspace-switcher-crumb-sub-0")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/${P}/policies`,
    )
    expect(screen.getByTestId("workspace-switcher-crumb-sub-1").tagName).toBe("SPAN")
  })

  it("shows the device hostname when the detail query is cached, never the UUID", async () => {
    pathname = `/workspaces/${WS}/projects/${P}/devices/${DEV}`
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    qc.setQueryData(["device", WS, P, DEV], { device_id: DEV, machine_hostname: "laptop-01" })
    wrap(qc)
    await screen.findByTestId("workspace-switcher-crumb-project")
    expect(labels()).toEqual(["Devices", "laptop-01"])
    expect(screen.getByTestId("workspace-switcher").textContent).not.toContain(DEV)
  })

  it("falls back to a generic label (short id in a tooltip) when nothing is cached", async () => {
    pathname = `/workspaces/${WS}/projects/${P}/devices/${DEV}`
    wrap()
    await screen.findByTestId("workspace-switcher-crumb-project")
    expect(labels()).toEqual(["Devices", "Device"])
    expect(screen.getByTestId("workspace-switcher").textContent).not.toContain(DEV)
    // The id hint must be reachable without a mouse: focusable + in the name.
    const last = screen.getByTestId("workspace-switcher-crumb-sub-1")
    expect(last).toHaveAttribute("tabindex", "0")
    expect(last).toHaveAttribute("aria-label", `Device ${DEV.slice(0, 8)}…`)
  })

  it("picks up the name once the detail page's query lands in the cache", async () => {
    pathname = `/workspaces/${WS}/projects/${P}/devices/${DEV}`
    const { qc } = wrap()
    await screen.findByTestId("workspace-switcher-crumb-project")
    expect(labels()).toEqual(["Devices", "Device"])
    qc.setQueryData(["device", WS, P, DEV], { device_id: DEV, machine_hostname: "laptop-02" })
    expect(await screen.findByText("laptop-02")).toBeInTheDocument()
  })

  it("renders crumbs at tenant scope (Tenant / Settings / Governance)", async () => {
    pathname = "/tenant/settings/governance"
    wrap()
    expect(await screen.findByText("Acme")).toBeInTheDocument()
    const switcher = screen.getByTestId("workspace-switcher")
    expect(switcher).toHaveAttribute("data-scope", "tenant")
    expect(screen.queryByTestId("workspace-switcher-trigger")).not.toBeInTheDocument()
    expect(labels()).toEqual(["Settings", "Governance"])
    expect(within(switcher).getByTestId("workspace-switcher-crumb-sub-0")).toHaveAttribute("href", "/tenant/settings")
  })

  it("renders nothing past the tenant name at /tenant", async () => {
    pathname = "/tenant"
    wrap()
    await screen.findByText("Acme")
    expect(labels()).toEqual([])
  })
})

describe("WorkspaceSwitcher — project switcher (W2-T4)", () => {
  it("opens a project picker with plane icons and a New project row", async () => {
    wrap()
    const trigger = await screen.findByTestId("workspace-switcher-project-trigger")
    // WCAG 2.5.3 — the visible project name stays in the accessible name.
    expect(trigger).toHaveAttribute("aria-label", "Switch project, current: SRE")
    fireEvent.click(trigger)
    await screen.findByTestId("workspace-switcher-project-search")
    expect(screen.getByTestId("workspace-switcher-project-item-sre-agent")).toHaveTextContent("SRE")
    expect(screen.getByTestId("workspace-switcher-project-item-laptops")).toHaveTextContent("Field laptops")
    expect(screen.getByTestId("workspace-switcher-project-item-laptops").querySelector("svg")).not.toBeNull()
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-create"))
    expect(pushMock).toHaveBeenCalledWith(`/workspaces/${WS}/projects/new`)
    expect(effectiveActionsMock).toHaveBeenCalledWith({ kind: "workspace", id: WS }, expect.anything())
  })

  it("hides the New project row without WorkspaceProjectCreate (workspace Viewer) — FR-T2", async () => {
    effectiveActionsMock.mockResolvedValue(grants(["WorkspaceRead"]))
    wrap()
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-trigger"))
    await screen.findByTestId("workspace-switcher-project-item-sre-agent")
    await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalled())
    await new Promise((r) => setTimeout(r, 0))
    expect(screen.queryByTestId("workspace-switcher-project-create")).toBeNull()
    expect(screen.queryByText("New project")).toBeNull()
  })

  it("hides the New project row while the effective actions load, and on error", async () => {
    effectiveActionsMock.mockReturnValue(new Promise(() => {}))
    const first = wrap()
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-trigger"))
    await screen.findByTestId("workspace-switcher-project-item-sre-agent")
    expect(screen.queryByTestId("workspace-switcher-project-create")).toBeNull()
    first.unmount()

    effectiveActionsMock.mockRejectedValue(new Error("500 Internal Server Error"))
    wrap()
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-trigger"))
    await screen.findByTestId("workspace-switcher-project-item-sre-agent")
    await waitFor(() => expect(effectiveActionsMock).toHaveBeenCalledTimes(2))
    await new Promise((r) => setTimeout(r, 0))
    expect(screen.queryByTestId("workspace-switcher-project-create")).toBeNull()
  })

  it("navigates to the picked project", async () => {
    wrap()
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-trigger"))
    fireEvent.click(await screen.findByTestId("workspace-switcher-project-item-laptops"))
    expect(pushMock).toHaveBeenCalledWith(`/workspaces/${WS}/projects/22222222-2222-2222-2222-222222222222`)
  })

  it("includes the current workspace name in the workspace trigger's accessible name", async () => {
    wrap()
    const trigger = await screen.findByTestId("workspace-switcher-trigger")
    await screen.findByText("WS One")
    expect(trigger).toHaveAttribute("aria-label", "Switch workspace, current: WS One")
  })

  it("does not treat /projects/new as a project (no project segment, 'New project' crumb)", async () => {
    pathname = `/workspaces/${WS}/projects/new`
    wrap()
    await screen.findByText("WS One")
    expect(screen.queryByTestId("workspace-switcher-project-trigger")).not.toBeInTheDocument()
    expect(screen.queryByTestId("workspace-switcher-crumb-project-skeleton")).not.toBeInTheDocument()
    expect(screen.getByTestId("workspace-switcher").textContent).not.toMatch(/\bnew\b/)
    expect(labels()).toEqual(["New project"])
  })

  it("does not treat /workspaces/new as a workspace ('Pick a workspace' trigger)", async () => {
    pathname = "/workspaces/new"
    wrap()
    const trigger = await screen.findByTestId("workspace-switcher-trigger")
    await screen.findByText("Pick a workspace")
    expect(trigger).toHaveTextContent("Pick a workspace")
    expect(trigger).not.toHaveTextContent(/\bnew\b/)
    expect(labels()).toEqual(["New workspace"])
  })

  it("keeps the workspace picker's inline project rows and footer test-ids", async () => {
    wrap()
    fireEvent.click(await screen.findByTestId("workspace-switcher-trigger"))
    await screen.findByTestId("workspace-switcher-search")
    expect(screen.getByTestId("workspace-switcher-tenant")).toBeInTheDocument()
    expect(screen.getByTestId("workspace-switcher-item-acme")).toBeInTheDocument()
    expect(screen.getByTestId("workspace-switcher-project-sre-agent")).toBeInTheDocument()
    expect(screen.getByTestId("workspace-switcher-create")).toBeInTheDocument()
    expect(screen.getByTestId("workspace-switcher-browse-all")).toBeInTheDocument()
  })
})
