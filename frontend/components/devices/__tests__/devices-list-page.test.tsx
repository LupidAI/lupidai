/**
 * DevicesList (page body) — W3-T7 review fixes.
 *
 * Covers the three reviewer findings:
 *   - `?enroll=1` appearing AFTER mount (command palette while already on
 *     /devices) opens the enroll sheet; closing it clears the param.
 *   - The "no devices match this filter" empty state is green only for
 *     the attention states; "no active devices" is neutral (§2 p.3).
 *   - Under a filter, the grouped list receives the unfiltered list so a
 *     populated fleet is not filed as empty.
 *
 * `next/navigation` is mocked with a mutable search-params holder so a test
 * can change the URL and re-render without remounting the component.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device, DevicesResponse, Fleet } from "@/lib/types"

// ─── Mocks ──────────────────────────────────────────────────────────────────

const listDevicesMock = vi.fn<() => Promise<DevicesResponse>>()
const listFleetsMock = vi.fn<() => Promise<Fleet[]>>(() => Promise.resolve([]))

vi.mock("@/lib/api", () => ({
  api: {
    devices: { list: () => listDevicesMock() },
    fleets: { list: () => listFleetsMock() },
  },
}))

// Mutable navigation state. Tests mutate `nav.params` and then force a
// re-render; `useSearchParams` returns a fresh object each render so the
// component sees the change exactly like a client-side URL update.
const nav = {
  params: new URLSearchParams(),
  replace: vi.fn<(href: string, opts?: unknown) => void>(),
  push: vi.fn<(href: string) => void>(),
}
vi.mock("next/navigation", () => ({
  usePathname: () => "/workspaces/ws-1/projects/p-1/devices",
  useRouter: () => ({ replace: nav.replace, push: nav.push }),
  useSearchParams: () => new URLSearchParams(nav.params),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

// Siblings that reach into deeper API surfaces — stubbed. The enroll sheet
// stub exposes its `open` prop and a close button so we can assert on it.
vi.mock("@/components/enroll-device-sheet", () => ({
  EnrollDeviceSheet: ({
    open,
    onOpenChange,
  }: {
    open: boolean
    onOpenChange: (o: boolean) => void
  }) =>
    open ? (
      <div data-testid="mock-enroll-sheet">
        <button
          type="button"
          data-testid="mock-enroll-close"
          onClick={() => onOpenChange(false)}
        >
          close
        </button>
      </div>
    ) : null,
}))
vi.mock("@/components/endpoint-coverage-panel", () => ({
  EndpointCoveragePanel: () => <div data-testid="mock-coverage-panel" />,
}))
vi.mock("@/components/device-coverage-badge", () => ({
  DeviceCoverageBadge: () => <span />,
}))
vi.mock("@/components/devices/engine-policy-card", () => ({
  EngineSettingsSummary: () => <div data-testid="mock-engine-summary" />,
  EnginePolicySheet: () => null,
}))
vi.mock("@/components/devices/discovered-agents", () => ({
  DiscoveredAgents: () => null,
}))
vi.mock("@/lib/hooks/use-project-endpoint-events", () => ({
  useProjectEndpointEvents: () => ({ data: [] }),
}))

import { DevicesList } from "@/components/devices/devices-list"

// ─── Fixtures ───────────────────────────────────────────────────────────────

const NOW = Date.now()
function minutesAgo(n: number): string {
  return new Date(NOW - n * 60_000).toISOString()
}

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-1",
    machine_hostname: "host-1",
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: minutesAgo(1),
    policy_applied_at: minutesAgo(1),
    policy_version: "v17",
    fleet_id: null,
    ...over,
  }
}

function makeFleet(over: Partial<Fleet> = {}): Fleet {
  return {
    id: "fleet-a",
    project_id: "p-1",
    name: "Fleet A",
    created_at: "2026-05-15T00:00:00.000Z",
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
  return render(wrap(<DevicesList workspaceId="ws-1" projectId="p-1" />))
}

beforeEach(() => {
  listDevicesMock.mockReset()
  listFleetsMock.mockReset()
  listFleetsMock.mockResolvedValue([])
  nav.params = new URLSearchParams()
  nav.replace.mockReset()
  nav.push.mockReset()
})

// ─── Tests ──────────────────────────────────────────────────────────────────

describe("DevicesList — ?enroll=1", () => {
  it("opens the sheet when ?enroll=1 appears AFTER mount (no remount)", async () => {
    listDevicesMock.mockResolvedValue({ devices: [makeDevice()], total: 1 })
    const view = renderPage()
    await screen.findByTestId("devices-list")
    expect(screen.queryByTestId("mock-enroll-sheet")).not.toBeInTheDocument()

    // Simulate the command-palette "Enroll device" action: the URL gains
    // ?enroll=1 while the page stays mounted.
    nav.params = new URLSearchParams("enroll=1")
    view.rerender(wrap(<DevicesList workspaceId="ws-1" projectId="p-1" />))

    expect(await screen.findByTestId("mock-enroll-sheet")).toBeInTheDocument()
  })

  it("opens on arrival with ?enroll=1 and clears the param on close", async () => {
    listDevicesMock.mockResolvedValue({ devices: [makeDevice()], total: 1 })
    nav.params = new URLSearchParams("enroll=1")
    renderPage()
    expect(await screen.findByTestId("mock-enroll-sheet")).toBeInTheDocument()

    await act(async () => {
      fireEvent.click(screen.getByTestId("mock-enroll-close"))
    })
    expect(nav.replace).toHaveBeenCalledWith(
      "/workspaces/ws-1/projects/p-1/devices",
      { scroll: false },
    )
  })

  it("the header CTA still opens the sheet without any param", async () => {
    listDevicesMock.mockResolvedValue({ devices: [makeDevice()], total: 1 })
    renderPage()
    await screen.findByTestId("devices-list")
    fireEvent.click(screen.getByTestId("enrol-device-cta"))
    expect(screen.getByTestId("mock-enroll-sheet")).toBeInTheDocument()
  })
})

describe("DevicesList — state filter", () => {
  it("'no active devices' empty state is neutral, not green (§2 p.3)", async () => {
    // Live data shape: 0 Active, 1 Silent.
    listDevicesMock.mockResolvedValue({
      devices: [makeDevice({ last_heartbeat_at: minutesAgo(120) })],
      total: 1,
    })
    nav.params = new URLSearchParams("state=active")
    renderPage()
    const empty = await screen.findByTestId("devices-filter-empty")
    expect(empty).toHaveAttribute("data-tone", "neutral")
    expect(empty).toHaveTextContent(/No active devices/i)
  })

  it("'no silent devices' empty state is green — nothing needs attention", async () => {
    listDevicesMock.mockResolvedValue({ devices: [makeDevice()], total: 1 })
    nav.params = new URLSearchParams("state=silent")
    renderPage()
    const empty = await screen.findByTestId("devices-filter-empty")
    expect(empty).toHaveAttribute("data-tone", "success")
  })

  it("under a filter, a fleet with devices that don't match is not an empty fleet", async () => {
    const canary1 = makeDevice({ device_id: "canary-1", fleet_id: "canary" })
    const canary2 = makeDevice({ device_id: "canary-2", fleet_id: "canary" })
    const silent = makeDevice({
      device_id: "silent-1",
      fleet_id: "fleet-b",
      last_heartbeat_at: minutesAgo(120),
    })
    listDevicesMock.mockResolvedValue({
      devices: [canary1, canary2, silent],
      total: 3,
    })
    listFleetsMock.mockResolvedValue([
      makeFleet({ id: "canary", name: "Canary" }),
      makeFleet({ id: "fleet-b", name: "Fleet B" }),
    ])
    nav.params = new URLSearchParams("state=silent")
    renderPage()

    await waitFor(() => {
      expect(screen.getByTestId("fleet-section-canary-toggle")).toBeInTheDocument()
    })
    expect(screen.getByTestId("fleet-section-canary-counts")).toHaveTextContent("2 devices")
    expect(screen.getByTestId("fleet-section-canary-no-match")).toHaveTextContent(
      "No silent devices in this fleet.",
    )
    expect(screen.queryByTestId("fleet-sections-empty")).not.toBeInTheDocument()
    expect(screen.getByTestId("device-row-silent-1")).toBeInTheDocument()
    expect(screen.queryByTestId("device-row-canary-1")).not.toBeInTheDocument()
  })
})
