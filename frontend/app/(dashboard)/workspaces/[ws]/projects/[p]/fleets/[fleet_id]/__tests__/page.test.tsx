/**
 * Fleet detail page — Phase 3 Task 3.4, restyled in the UX overhaul (W3-T8).
 *
 * Asserts:
 *   - PageHeader (fleet name as h1), StatTiles and device rows render from
 *     `api.fleets.get`.
 *   - Each device row links to the device detail page.
 *   - "Open activity" link points at the project Overview.
 *   - The rename form is hidden until the pencil is clicked, then submits
 *     the trimmed name, surfaces the 409 inline, invalidates both
 *     `["fleet", …]` and `["fleets", …]`, and closes on success.
 *   - An empty fleet shows an EmptyState with "Enroll device" and does NOT
 *     mount the risk lede / chart (an empty fleet is never green).
 *   - ActionGate hides the inner tree (and prevents the fetch) when the
 *     operator lacks `ProjectDevicesRead`.
 */
import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { FleetDetail, Workspace } from "@/lib/types"

let allowedActions: Set<string> | undefined = new Set([
  "ProjectDevicesRead",
  "ProjectDevicesWrite",
])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: allowedActions,
    isLoading: false,
    isError: false,
    role: null,
  }),
}))

// Task 3.5: wholesale-mock ObservabilityPage so its own queries don't fire
// under jsdom. Pattern lifted from
// `frontend/app/(dashboard)/tenant/__tests__/page.test.tsx`.
const obsSpy = vi.fn()
vi.mock("@/components/observability/page/observability-page", () => ({
  ObservabilityPage: (props: {
    scope: string
    workspaceId?: string
    projectId?: string
    fleetId?: string
  }) => {
    obsSpy(props)
    return (
      <div data-testid="fleet-observability-mounted">
        {`${props.scope}:${props.fleetId ?? ""}`}
      </div>
    )
  },
}))

// The enroll sheet reads the NextAuth session; stub it and record `open`.
const enrollSpy = vi.fn()
vi.mock("@/components/enroll-device-sheet", () => ({
  EnrollDeviceSheet: (props: { open: boolean }) => {
    enrollSpy(props)
    return props.open ? <div data-testid="enroll-sheet-open" /> : null
  },
}))

const getMock = vi.fn()
const renameMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    fleets: {
      get: (...a: unknown[]) => getMock(...a),
      rename: (...a: unknown[]) => renameMock(...a),
    },
  },
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

const workspace: Workspace = {
  workspace_id: "ws-1",
  name: "Workspace One",
  slug: "ws-one",
  cascade_tenant_admins: false,
  project_count: 1,
  member_count: 1,
  created_at: "2026-05-01T00:00:00.000Z",
}
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p-uuid-1", workspace_id: "ws-1", name: "P" },
  }),
}))

vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({ workspace }),
}))

import FleetDetailPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/fleets/[fleet_id]/page"

function makeFleet(over: Partial<FleetDetail> = {}): FleetDetail {
  return {
    id: "fleet-1",
    project_id: "p-1",
    name: "Fleet One",
    created_at: "2026-05-15T00:00:00.000Z",
    device_count: 12,
    degraded_count: 3,
    devices: [
      { device_id: "dev-a", last_heartbeat_at: "2026-06-01T11:59:00.000Z" },
      { device_id: "dev-b", last_heartbeat_at: null },
    ],
    ...over,
  }
}

function makeClient() {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
}

function wrap(children: ReactNode, qc: QueryClient = makeClient()): ReactNode {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function renderPage(qc?: QueryClient) {
  return render(
    wrap(
      <FleetDetailPage
        params={Promise.resolve({
          ws: "ws-1",
          p: "p-1",
          fleet_id: "fleet-1",
        })}
      />,
      qc,
    ),
  )
}

async function openRename() {
  fireEvent.click(await screen.findByTestId("fleet-rename-toggle"))
  return (await screen.findByTestId("fleet-rename-input")) as HTMLInputElement
}

beforeEach(() => {
  getMock.mockReset()
  renameMock.mockReset()
  obsSpy.mockReset()
  enrollSpy.mockReset()
  allowedActions = new Set(["ProjectDevicesRead", "ProjectDevicesWrite"])
})

describe("FleetDetailPage", () => {
  it("renders the fleet name as the page h1, stat tiles, and device rows", async () => {
    getMock.mockResolvedValue(makeFleet())

    renderPage()

    const name = await screen.findByTestId("fleet-detail-name")
    expect(name).toHaveTextContent("Fleet One")
    expect(name.closest("h1")).not.toBeNull()
    // No inline breadcrumb any more — the shell owns the crumbs (UX-33).
    expect(screen.queryByTestId("fleet-detail-breadcrumb-name")).toBeNull()

    expect(screen.getByTestId("fleet-detail-device-count")).toHaveTextContent(
      "12",
    )
    const degraded = screen.getByTestId("fleet-detail-degraded-count")
    expect(degraded).toHaveTextContent("3")
    expect(
      degraded.querySelector('[data-slot="stat-value"]'),
    ).toHaveAttribute("data-intent", "warn")

    const rows = screen.getAllByTestId("fleet-device-row")
    expect(rows).toHaveLength(2)
    expect(rows[0]).toHaveAttribute("data-device-id", "dev-a")
    // Link target uses the workspace slug + project id + device id.
    const devLink = rows[0].querySelector("a")
    expect(devLink?.getAttribute("href")).toBe(
      "/workspaces/ws-one/projects/p-1/devices/dev-a",
    )
    expect(rows[1]).toHaveTextContent(/never/i)
  })

  it("a degraded count of zero is neutral, not amber", async () => {
    getMock.mockResolvedValue(makeFleet({ degraded_count: 0 }))
    renderPage()
    const degraded = await screen.findByTestId("fleet-detail-degraded-count")
    expect(
      degraded.querySelector('[data-slot="stat-value"]'),
    ).toHaveAttribute("data-intent", "neutral")
  })

  it("emits an activity link pointing at the project overview", async () => {
    getMock.mockResolvedValue(makeFleet())

    renderPage()

    const link = await screen.findByTestId("fleet-activity-link")
    expect(link).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1",
    )
  })

  it("hides the rename form until the pencil is clicked, and closes it on cancel", async () => {
    getMock.mockResolvedValue(makeFleet())

    renderPage()

    await screen.findByTestId("fleet-detail-name")
    expect(screen.queryByTestId("fleet-rename-form")).toBeNull()

    const toggle = screen.getByTestId("fleet-rename-toggle")
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(toggle)
    expect(screen.getByTestId("fleet-rename-form")).toBeInTheDocument()
    expect(toggle).toHaveAttribute("aria-expanded", "true")

    fireEvent.click(screen.getByTestId("fleet-rename-cancel"))
    expect(screen.queryByTestId("fleet-rename-form")).toBeNull()
  })

  it("calls the rename mutation with the trimmed name and closes the form", async () => {
    getMock.mockResolvedValue(makeFleet())
    renameMock.mockResolvedValue({
      id: "fleet-1",
      project_id: "p-1",
      name: "New Name",
      created_at: "2026-05-15T00:00:00.000Z",
    })

    renderPage()

    const input = await openRename()
    fireEvent.change(input, { target: { value: "  New Name  " } })
    fireEvent.click(screen.getByTestId("fleet-rename-submit"))

    await waitFor(() => expect(renameMock).toHaveBeenCalledTimes(1))
    expect(renameMock).toHaveBeenCalledWith(
      "ws-1",
      "p-1",
      "fleet-1",
      "New Name",
    )
    await waitFor(() =>
      expect(screen.queryByTestId("fleet-rename-form")).toBeNull(),
    )
  })

  it("surfaces the duplicate-name error inline on 409", async () => {
    getMock.mockResolvedValue(makeFleet())
    renameMock.mockRejectedValue(
      new Error("fleet name already exists in project"),
    )

    renderPage()

    const input = await openRename()
    fireEvent.change(input, { target: { value: "Other Fleet" } })
    fireEvent.click(screen.getByTestId("fleet-rename-submit"))

    const err = await screen.findByTestId("fleet-rename-error")
    expect(err).toHaveTextContent(/already exists/i)
    // The form stays open so the operator can fix the name.
    expect(screen.getByTestId("fleet-rename-form")).toBeInTheDocument()
  })

  it("invalidates both fleet detail and fleet list query keys on success", async () => {
    getMock.mockResolvedValue(makeFleet())
    renameMock.mockResolvedValue({
      id: "fleet-1",
      project_id: "p-1",
      name: "Renamed",
      created_at: "2026-05-15T00:00:00.000Z",
    })

    const qc = makeClient()
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")

    renderPage(qc)

    const input = await openRename()
    fireEvent.change(input, { target: { value: "Renamed" } })
    fireEvent.click(screen.getByTestId("fleet-rename-submit"))

    await waitFor(() => expect(renameMock).toHaveBeenCalled())
    await waitFor(() => {
      const keys = invalidateSpy.mock.calls.map((c) => c[0]?.queryKey)
      expect(keys).toContainEqual(["fleet", "ws-1", "p-1", "fleet-1"])
      expect(keys).toContainEqual(["fleets", "ws-1", "p-1"])
    })
  })

  it("hides the inner shell when the operator lacks ProjectDevicesRead", () => {
    allowedActions = new Set<string>()
    getMock.mockResolvedValue(makeFleet())

    renderPage()

    // ActionGate fallback="hide" → no header, no tiles, no row.
    expect(screen.queryByTestId("fleet-detail-name")).toBeNull()
    expect(screen.queryByTestId("fleet-detail-device-count")).toBeNull()
    expect(getMock).not.toHaveBeenCalled()
  })

  it("disables the rename form when the operator lacks ProjectDevicesWrite", async () => {
    allowedActions = new Set(["ProjectDevicesRead"])
    getMock.mockResolvedValue(makeFleet())

    renderPage()

    const input = await openRename()
    const submit = screen.getByTestId(
      "fleet-rename-submit",
    ) as HTMLButtonElement
    expect(input.disabled).toBe(true)
    expect(submit.disabled).toBe(true)
    expect(screen.getByTestId("fleet-rename-form")).toHaveTextContent(
      /permission/i,
    )
  })

  it("mounts ObservabilityPage with scope=fleet and route params", async () => {
    getMock.mockResolvedValue(makeFleet())

    render(
      wrap(
        <FleetDetailPage
          params={Promise.resolve({
            ws: "ws-1",
            p: "p-1",
            fleet_id: "f-1",
          })}
        />,
      ),
    )

    const mount = await screen.findByTestId("fleet-observability-mounted")
    expect(mount).toHaveTextContent("fleet:f-1")
    expect(obsSpy).toHaveBeenCalledWith({
      scope: "fleet",
      workspaceId: "ws-1",
      projectId: "p-1",
      fleetId: "f-1",
      eventsScope: { kind: "project", workspaceId: "ws-1", projectId: "p-uuid-1" },
    })

    // Preservation: one shipped Task 3.4 testid still renders.
    expect(
      await screen.findByTestId("fleet-detail-device-count"),
    ).toHaveTextContent("12")
  })

  it("an empty fleet shows an EmptyState with Enroll device and no risk lede or chart", async () => {
    getMock.mockResolvedValue(
      makeFleet({ device_count: 0, degraded_count: 0, devices: [] }),
    )

    renderPage()

    const empty = await screen.findByTestId("fleet-detail-empty")
    expect(empty).toHaveTextContent("No devices in this fleet yet")
    // Never green for an empty fleet: the posture lede and chart are withheld.
    expect(screen.queryByTestId("fleet-observability-mounted")).toBeNull()
    expect(obsSpy).not.toHaveBeenCalled()
    expect(screen.queryByTestId("fleet-device-row")).toBeNull()
    // Header + tiles still render (device count 0 is neutral).
    expect(screen.getByTestId("fleet-detail-name")).toHaveTextContent("Fleet One")
    expect(screen.getByTestId("fleet-detail-device-count")).toHaveTextContent("0")

    // "Enroll device" opens the enroll sheet.
    fireEvent.click(within(empty).getByTestId("fleet-empty-enroll"))
    expect(await screen.findByTestId("enroll-sheet-open")).toBeInTheDocument()
  })
})
