/**
 * Device detail page — EV-FE-DEVICE-DETAIL (A.6).
 *
 * Asserts:
 *   - Header + Activity render when ActionGate allows.
 *   - Neither renders when Cedar denies.
 *   - Header data polls at 30s (via `device.list`-style header query).
 *
 * R12c: `<EventExplorer>` forced to the device replaced `<EndpointActivity>`,
 * which (Phase 4 Task 4.5) had replaced `<DeviceTimeline>`
 * scoped to the current device, with the device facet hidden.
 */
import { render, screen, waitFor } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device } from "@/lib/types"

let allowedActions: Set<string> | undefined = new Set(["ProjectDevicesRead"])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: allowedActions,
    isLoading: false,
    isError: false,
    role: null,
  }),
}))

// EV-FE-DEVICE-LATEST-VERSION: the device detail page now reads
// useWorkspaceContext() for the posture drift baseline. Provide it so the
// page mounts outside a real <WorkspaceContextProvider>.
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p-uuid-1", workspace_id: "ws-1", name: "P" },
  }),
}))

vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({
    workspace: {
      workspace_id: "ws-1",
      tenant_id: "t-1",
      name: "WS",
      slug: "ws",
      my_role: "admin",
    },
  }),
}))

const getDeviceMock = vi.fn()
const getPostureMock = vi.fn()
const eventsListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    devices: {
      get: (...a: unknown[]) => getDeviceMock(...a),
      setFleet: vi.fn(),
    },
    fleets: { list: vi.fn().mockResolvedValue([]) },
    // W3-T8: the "Needs attention" callout counts unidentified agent
    // processes through the unified events API (limit=1, read `total`).
    events: {
      list: (...a: unknown[]) => eventsListMock(...a),
    },
    // EV-FE-DEVICE-LATEST-VERSION: DeviceDetailHeader now reads the
    // shared B.2 posture query (`["workspace", wsId, "posture"]`) for
    // the chip's drift baseline. Default to a never-resolving promise
    // so these tests stay agnostic of posture content.
    workspaces: {
      getPosture: (...a: unknown[]) => getPostureMock(...a),
    },
  },
}))

// EventExplorer does its own data fetching; stub it out and capture
// the props it receives.
const endpointActivityMock = vi.fn()
vi.mock("@/components/events/event-explorer", () => ({
  EventExplorer: (props: unknown) => {
    endpointActivityMock(props)
    return <div data-testid="endpoint-activity" />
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

import DeviceDetailPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/devices/[device_id]/page"

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-1",
    machine_hostname: "host-1",
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: "2026-06-01T11:59:00.000Z",
    policy_version: "v17",
    ...over,
  }
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function renderPage() {
  return render(
    wrap(
      <DeviceDetailPage
        params={Promise.resolve({
          // Deliberately differs from the context's slug ("ws") AND its
          // workspace_id ("ws-1") so a link built from either is caught.
          ws: "ws-route",
          p: "p-1",
          device_id: "dev-1",
        })}
      />,
    ),
  )
}

beforeEach(() => {
  getDeviceMock.mockReset()
  endpointActivityMock.mockReset()
  getPostureMock.mockReset()
  getPostureMock.mockReturnValue(new Promise(() => {}))
  eventsListMock.mockReset()
  eventsListMock.mockResolvedValue({ events: [], total: 0, next_cursor: null })
  allowedActions = new Set(["ProjectDevicesRead"])
})

describe("DeviceDetailPage", () => {
  it("renders header and device-scoped Activity when permitted", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())

    renderPage()

    expect(await screen.findByTestId("device-detail-header")).toBeInTheDocument()
    expect(screen.getByTestId("endpoint-activity")).toBeInTheDocument()
    // Activity is scoped to this device and the device facet is hidden
    // (we're already on the device page — that facet would be redundant).
    expect(endpointActivityMock).toHaveBeenCalled()
    // R12c: the shared explorer, scoped by the project UUID (route params
    // may be slugs) and forced to this device.
    const props = endpointActivityMock.mock.calls[0][0] as {
      scope: { kind: string; workspaceId: string; projectId: string }
      forcedFilters: { devices: string[] }
    }
    expect(props.scope).toEqual({ kind: "project", workspaceId: "ws-1", projectId: "p-uuid-1" })
    expect(props.forcedFilters.devices).toEqual(["dev-1"])
  })

  it("D-1: shows the enforced Cedar policy card, not the legacy tool policy", async () => {
    getDeviceMock.mockResolvedValue(
      makeDevice({
        policy_version: "v0",
        enforcement: {
          agent_id: "21a252e1-0000-0000-0000-000000000001",
          agent_name: "device:host-1",
          governance_posture: "enforce",
          has_policy: true,
          policy_hash: "c".repeat(64),
          bundle_fetched_at: "2026-06-01T11:59:00.000Z",
          bundle_policy_hash: "c".repeat(64),
          fetched_current: true,
          live_revision: { revision_id: "rev-9", seq: 9, state_changed_at: "2026-06-01T10:00:00Z" },
        },
      }),
    )

    renderPage()

    const card = await screen.findByTestId("device-policy-card")
    expect(card).toHaveTextContent("#9")
    expect(screen.queryByTestId("device-tool-policy-card")).toBeNull()
    expect(document.body.textContent ?? "").not.toMatch(/Allowed tools|Save policy|vv0/)
  })

  it("hides everything when the operator lacks ProjectDevicesRead", async () => {
    allowedActions = new Set<string>()
    getDeviceMock.mockResolvedValue(makeDevice())

    renderPage()

    // ActionGate `fallback="hide"` renders nothing; getDevice should
    // never be invoked because the inner component doesn't mount.
    expect(screen.queryByTestId("device-detail-header")).toBeNull()
    expect(screen.queryByTestId("endpoint-activity")).toBeNull()
    expect(getDeviceMock).not.toHaveBeenCalled()
    expect(endpointActivityMock).not.toHaveBeenCalled()
  })

  it("UX-23: heartbeat=null + recent fetch shows one reconciled banner and no green 'fetched' line", async () => {
    const fetchedAt = new Date(Date.now() - 39 * 60_000).toISOString()
    getDeviceMock.mockResolvedValue(
      makeDevice({
        last_heartbeat_at: null,
        health: {
          state: "host_offline",
          computed_at: new Date().toISOString(),
          last_heartbeat_at: null,
          last_segment_at: new Date(Date.now() - 4 * 60_000).toISOString(),
          programs_attached: true,
          heartbeat_interval_seconds: 60,
        },
        enforcement: {
          agent_id: "a-1",
          agent_name: "device:host-1",
          governance_posture: "enforce",
          has_policy: true,
          policy_hash: "c".repeat(64),
          bundle_fetched_at: fetchedAt,
          bundle_policy_hash: "c".repeat(64),
          fetched_current: true,
          live_revision: null,
        },
      }),
    )

    renderPage()

    const banner = await screen.findByTestId("device-health-banner-host-offline")
    expect(banner).toHaveTextContent(/No heartbeat received yet\. Policy was fetched 39 min ago and traffic is still arriving/)
    expect(banner).toHaveTextContent(/shield daemon isn't reporting/)
    // Exactly one alert on the page.
    expect(screen.getAllByRole("alert")).toHaveLength(1)
    // The policy card's fetch line is informational — no success colour.
    const fetchLine = screen.getByTestId("device-policy-fetch")
    expect(fetchLine.className).not.toMatch(/emerald|status-ok/)
    expect(fetchLine).toHaveAttribute("data-fetch-state", "current")
    // Re-enroll goes to the project's Devices page, keyed by the route
    // workspace id (W3P-T6: slug URLs render "Access denied").
    expect(screen.getByTestId("device-health-reenroll")).toHaveAttribute(
      "href",
      "/workspaces/ws-route/projects/p-1/devices",
    )
  })

  it("shows a 'Needs attention' callout linking to the unidentified-process events", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())
    eventsListMock.mockResolvedValue({ events: [], total: 3, next_cursor: null })

    renderPage()

    const callout = await screen.findByTestId("device-unidentified-callout")
    // `total` counts events (one `endpoint_identity_unresolved` per source
    // event), so the copy must not call them "3 processes".
    expect(callout).toHaveTextContent(
      "Needs attention: 3 events from unidentified agent processes in the last 7 days.",
    )
    expect(screen.getByTestId("device-unidentified-review")).toHaveAttribute(
      "href",
      "/workspaces/ws-route/projects/p-1/audit?event_type=endpoint_identity_unresolved&device_id=dev-1",
    )
    // The count query is device- and type-scoped.
    const calls = eventsListMock.mock.calls as [unknown, URLSearchParams][]
    const params = calls.map((c) => c[1]).find((p) => p.get("event_type") !== null)
    expect(params).toBeDefined()
    expect(params?.get("event_type")).toBe("endpoint_identity_unresolved")
    expect(params?.get("device_id")).toBe("dev-1")
    expect(params?.get("limit")).toBe("1")
  })

  it("UX-23: last_segment_at=null but the events API has a recent event → banner never says 'no traffic'", async () => {
    const recent = new Date(Date.now() - 3 * 60_000).toISOString()
    getDeviceMock.mockResolvedValue(
      makeDevice({
        last_heartbeat_at: null,
        health: {
          state: "host_offline",
          computed_at: new Date().toISOString(),
          last_heartbeat_at: null,
          last_segment_at: null,
          programs_attached: true,
          heartbeat_interval_seconds: 60,
        },
        enforcement: null,
      }),
    )
    eventsListMock.mockImplementation((_scope: unknown, params: URLSearchParams) =>
      Promise.resolve(
        params.get("event_type") === null
          ? // The newest-event probe: device-scoped, endpoint plane, no type filter.
            {
              events: [
                {
                  id: "evt-1",
                  ts: recent,
                  plane: "endpoint",
                  event_type: "endpoint_identity_unresolved",
                  summary: "unidentified agent process",
                  outcome: "flagged",
                  raw: {},
                  cursor: "c1",
                },
              ],
              total: 21,
              next_cursor: null,
            }
          : { events: [], total: 18, next_cursor: null },
      ),
    )

    renderPage()

    const banner = await screen.findByTestId("device-health-banner-host-offline")
    // Wait for the newest-event probe to land.
    await waitFor(() => expect(banner).toHaveTextContent(/traffic is still arriving/i))
    expect(banner).toHaveTextContent(
      "No heartbeat received yet. Traffic is still arriving, so the host is reachable but the shield daemon isn't reporting.",
    )
    expect(banner).not.toHaveTextContent(/no traffic/)
    // The newest-event probe is device-scoped, endpoint-plane only, a
    // small page (central lifecycle rows are skipped client-side), no
    // type filter.
    const calls = eventsListMock.mock.calls as [unknown, URLSearchParams][]
    const probe = calls.map((c) => c[1]).find((p) => p.get("event_type") === null)
    expect(probe?.get("device_id")).toBe("dev-1")
    expect(probe?.get("plane")).toBe("endpoint")
    expect(probe?.get("limit")).toBe("5")
    // And the callout count is still truthful next to it.
    expect(screen.getByTestId("device-unidentified-callout")).toHaveTextContent(
      "18 events from unidentified agent processes",
    )
  })

  it("W3P-T6: a fresh `device_silent` row is not counted as traffic — the banner times the device's own last event", async () => {
    const silentAt = new Date(Date.now() - 2 * 60_000).toISOString()
    const deviceEventAt = new Date(Date.now() - 5 * 3_600_000).toISOString()
    getDeviceMock.mockResolvedValue(
      makeDevice({
        last_heartbeat_at: null,
        health: {
          state: "host_offline",
          computed_at: new Date().toISOString(),
          last_heartbeat_at: null,
          last_segment_at: null,
          programs_attached: true,
          heartbeat_interval_seconds: 60,
        },
        enforcement: null,
      }),
    )
    const row = (id: string, ts: string, event_type: string) => ({
      id,
      ts,
      plane: "endpoint",
      event_type,
      summary: event_type,
      outcome: "observed",
      raw: {},
      cursor: id,
    })
    eventsListMock.mockImplementation((_scope: unknown, params: URLSearchParams) =>
      Promise.resolve(
        params.get("event_type") === null
          ? {
              // Newest first: central's silence alert, then what the device sent.
              events: [
                row("evt-silent", silentAt, "device_silent"),
                row("evt-dev", deviceEventAt, "endpoint_identity_unresolved"),
              ],
              total: 2,
              next_cursor: null,
            }
          : { events: [], total: 0, next_cursor: null },
      ),
    )

    renderPage()

    const banner = await screen.findByTestId("device-health-banner-host-offline")
    await waitFor(() => expect(banner).toHaveTextContent(/the last event arrived 5 hr ago/i))
    expect(banner).not.toHaveTextContent(/traffic is still arriving/)
    expect(banner).not.toHaveTextContent(/shield daemon isn't reporting/)
  })

  it("renders no callout when there are no unidentified processes", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())
    renderPage()
    await screen.findByTestId("device-detail-header")
    await screen.findByTestId("device-policy-card")
    expect(screen.queryByTestId("device-unidentified-callout")).toBeNull()
  })

  it("gates the Actions menu on ProjectDevicesWrite", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())
    renderPage()
    await screen.findByTestId("device-detail-header")
    expect(screen.queryByTestId("device-detail-header-overflow")).toBeNull()
  })

  it("exposes a 30s header refetch interval", () => {
    return import(
      "@/app/(dashboard)/workspaces/[ws]/projects/[p]/devices/[device_id]/page"
    ).then((mod) => {
      expect(mod.DEVICE_HEADER_REFETCH_MS).toBe(30_000)
    })
  })
})
