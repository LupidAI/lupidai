/**
 * DevicesGroupedList — Phase 3 Task 3.3.
 *
 * Pure-component tests. Covers the spec's five behaviours:
 *   - Zero devices → empty state.
 *   - Single device, no fleet → flat (no "Individual" header).
 *   - All devices in one fleet → one section + correct count.
 *   - Mixed (2 fleets + 2 individuals) → 3 sections + correct grouping.
 *   - Collapse toggle flips `aria-expanded`.
 *   - Fleet name links to the fleet page; Activity → audit?fleet_id=<id>.
 *   - Empty fleets collapse into one "N empty fleets" line.
 *
 * No HTTP mocking is needed: the component is fully prop-driven so we
 * pass synthesised `Device` / `Fleet` / `FleetRollup` fixtures.
 */
import { render, screen, within, fireEvent } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { Device, Fleet, FleetRollup } from "@/lib/types"

// next/link → passthrough so rows + headers render without a router.
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

// The per-row fleet control's mutation callbacks call sonner's toast.
vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

// Device rows render `<DeviceFleetControl>` (uses React Query hooks).
function withQueryClient(ui: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>
}

import {
  DevicesGroupedList,
  groupDevicesByFleet,
} from "@/components/devices/devices-grouped-list"

const NOW = new Date("2026-06-01T12:00:00.000Z")

function minutesAgo(n: number): string {
  return new Date(NOW.getTime() - n * 60_000).toISOString()
}

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-a",
    machine_hostname: "host-a",
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: minutesAgo(1),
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

function makeRollup(over: Partial<FleetRollup>): FleetRollup {
  return {
    fleet_id: "fleet-a",
    project_id: "p-1",
    name: "Fleet A",
    device_count: 0,
    degraded_count: 0,
    ...over,
  }
}

function renderList(props: {
  devices: Device[]
  allDevices?: Device[]
  filterLabel?: string
  fleets: Fleet[]
  rollups?: FleetRollup[]
}) {
  return render(
    withQueryClient(
      <DevicesGroupedList
        workspaceId="ws-1"
        projectId="p-1"
        devices={props.devices}
        allDevices={props.allDevices}
        filterLabel={props.filterLabel}
        fleets={props.fleets}
        rollups={props.rollups}
        now={NOW}
      />,
    ),
  )
}

describe("groupDevicesByFleet", () => {
  it("buckets devices by fleet_id and routes unknowns to individuals", () => {
    const a = makeDevice({ device_id: "in-fleet-a", fleet_id: "fleet-a" })
    const b = makeDevice({ device_id: "in-fleet-b", fleet_id: "fleet-b" })
    const c = makeDevice({ device_id: "individual", fleet_id: null })
    const d = makeDevice({ device_id: "drift", fleet_id: "ghost-fleet" })
    const fleets = [
      makeFleet({ id: "fleet-a" }),
      makeFleet({ id: "fleet-b", name: "Fleet B" }),
    ]
    const groups = groupDevicesByFleet([a, b, c, d], fleets)
    expect(groups.byFleet.get("fleet-a")?.map((x) => x.device_id)).toEqual([
      "in-fleet-a",
    ])
    expect(groups.byFleet.get("fleet-b")?.map((x) => x.device_id)).toEqual([
      "in-fleet-b",
    ])
    // Drift device (fleet_id points at a fleet not in the list) lands in
    // individuals so the row is never silently dropped.
    expect(groups.individuals.map((x) => x.device_id)).toEqual([
      "individual",
      "drift",
    ])
  })

  it("creates empty buckets for fleets with no devices", () => {
    const fleets = [makeFleet({ id: "fleet-a" }), makeFleet({ id: "fleet-b" })]
    const groups = groupDevicesByFleet([], fleets)
    expect(groups.byFleet.get("fleet-a")).toEqual([])
    expect(groups.byFleet.get("fleet-b")).toEqual([])
    expect(groups.individuals).toEqual([])
  })
})

describe("DevicesGroupedList", () => {
  it("renders the empty state when there are no devices", () => {
    renderList({ devices: [], fleets: [] })
    expect(screen.queryByTestId("devices-grouped-list")).not.toBeInTheDocument()
    expect(screen.queryByTestId("devices-list")).not.toBeInTheDocument()
    expect(screen.getByText(/No devices enrolled yet/i)).toBeInTheDocument()
  })

  it("renders flat (no Individual header) for a single unfleeted device", () => {
    renderList({
      devices: [makeDevice({ device_id: "solo", fleet_id: null })],
      fleets: [],
    })
    // Flat list is rendered directly — no group wrapper or Individual header.
    expect(screen.getByTestId("devices-list")).toBeInTheDocument()
    expect(screen.queryByTestId("devices-grouped-list")).not.toBeInTheDocument()
    expect(
      screen.queryByTestId("fleet-section-individual"),
    ).not.toBeInTheDocument()
    expect(screen.getByTestId("device-row-solo")).toBeInTheDocument()
  })

  it("renders flat when every device is unfleeted regardless of count", () => {
    renderList({
      devices: [
        makeDevice({ device_id: "a", fleet_id: null }),
        makeDevice({ device_id: "b", fleet_id: null }),
      ],
      fleets: [],
    })
    expect(screen.getByTestId("devices-list")).toBeInTheDocument()
    expect(screen.queryByTestId("devices-grouped-list")).not.toBeInTheDocument()
    expect(
      screen.queryByTestId("fleet-section-individual"),
    ).not.toBeInTheDocument()
  })

  it("renders a single fleet section when all devices are in one fleet", () => {
    renderList({
      devices: [
        makeDevice({ device_id: "d1", fleet_id: "fleet-a" }),
        makeDevice({ device_id: "d2", fleet_id: "fleet-a" }),
      ],
      fleets: [makeFleet({ id: "fleet-a", name: "Fleet A" })],
    })
    const section = screen.getByTestId("fleet-section-fleet-a")
    expect(section).toBeInTheDocument()
    expect(within(section).getByText("Fleet A")).toBeInTheDocument()
    expect(within(section).getByTestId("device-row-d1")).toBeInTheDocument()
    expect(within(section).getByTestId("device-row-d2")).toBeInTheDocument()
    expect(
      screen.queryByTestId("fleet-section-individual"),
    ).not.toBeInTheDocument()
    expect(
      within(section).getByTestId("fleet-section-fleet-a-counts"),
    ).toHaveTextContent("2 devices")
  })

  it("renders mixed: 2 fleet sections + Individual with the right grouping", () => {
    renderList({
      devices: [
        makeDevice({ device_id: "f-a-1", fleet_id: "fleet-a" }),
        makeDevice({ device_id: "f-b-1", fleet_id: "fleet-b" }),
        makeDevice({ device_id: "indiv-1", fleet_id: null }),
        makeDevice({ device_id: "indiv-2", fleet_id: null }),
      ],
      fleets: [
        makeFleet({ id: "fleet-a", name: "Fleet A" }),
        makeFleet({ id: "fleet-b", name: "Fleet B" }),
      ],
    })
    const a = screen.getByTestId("fleet-section-fleet-a")
    const b = screen.getByTestId("fleet-section-fleet-b")
    const indiv = screen.getByTestId("fleet-section-individual")
    expect(within(a).getByTestId("device-row-f-a-1")).toBeInTheDocument()
    expect(within(b).getByTestId("device-row-f-b-1")).toBeInTheDocument()
    expect(within(indiv).getByTestId("device-row-indiv-1")).toBeInTheDocument()
    expect(within(indiv).getByTestId("device-row-indiv-2")).toBeInTheDocument()
    // Individual section count reflects the bucket length, not the total
    // device count.
    expect(within(indiv).getByText(/2 devices/)).toBeInTheDocument()
  })

  it("groups a device under its fleet's name via the populated fleet_id (VG-16)", () => {
    // Backend now serialises `fleet_id` (+ `fleet_name`); the device must
    // render inside the matching fleet section, whose header shows the
    // fleet name, and expose the per-row "Move to fleet" control.
    renderList({
      devices: [
        makeDevice({
          device_id: "fleeted",
          fleet_id: "fleet-a",
          fleet_name: "Production Fleet",
        }),
      ],
      fleets: [makeFleet({ id: "fleet-a", name: "Production Fleet" })],
    })
    const section = screen.getByTestId("fleet-section-fleet-a")
    // Header name (the fleet link) comes from the fleets list.
    expect(
      within(section).getByTestId("fleet-section-fleet-a-link"),
    ).toHaveTextContent("Production Fleet")
    // The device is inside that section (not Individual).
    expect(within(section).getByTestId("device-row-fleeted")).toBeInTheDocument()
    expect(
      screen.queryByTestId("fleet-section-individual"),
    ).not.toBeInTheDocument()
    // The row carries the "Move to fleet" control.
    expect(
      screen.getByTestId("device-fleet-control-fleeted"),
    ).toBeInTheDocument()
  })

  it("uses rollup counts in the header when supplied", () => {
    renderList({
      devices: [makeDevice({ device_id: "d1", fleet_id: "fleet-a" })],
      fleets: [makeFleet({ id: "fleet-a", name: "Fleet A" })],
      rollups: [
        makeRollup({
          fleet_id: "fleet-a",
          device_count: 12,
          degraded_count: 3,
        }),
      ],
    })
    const counts = screen.getByTestId("fleet-section-fleet-a-counts")
    expect(counts).toHaveTextContent("12 devices")
    expect(counts).toHaveTextContent("3 degraded")
  })

  it("toggles aria-expanded when the fleet header is clicked", () => {
    renderList({
      devices: [makeDevice({ device_id: "d1", fleet_id: "fleet-a" })],
      fleets: [makeFleet({ id: "fleet-a" })],
    })
    const toggle = screen.getByTestId("fleet-section-fleet-a-toggle")
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByTestId("device-row-d1")).toBeInTheDocument()
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    // Collapsed body is unmounted — the device row should be gone.
    expect(screen.queryByTestId("device-row-d1")).not.toBeInTheDocument()
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    expect(screen.getByTestId("device-row-d1")).toBeInTheDocument()
  })

  it("emits an Activity link that targets the Activity page with ?fleet_id=<id>", () => {
    renderList({
      devices: [makeDevice({ device_id: "d1", fleet_id: "fleet-a" })],
      fleets: [makeFleet({ id: "fleet-a" })],
    })
    const link = screen.getByTestId("fleet-section-fleet-a-activity-link")
    expect(link).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/audit?fleet_id=fleet-a",
    )
  })

  it("links the fleet name to the fleet page while the chevron still collapses", () => {
    renderList({
      devices: [makeDevice({ device_id: "d1", fleet_id: "fleet-a" })],
      fleets: [makeFleet({ id: "fleet-a", name: "Fleet A" })],
    })
    const link = screen.getByTestId("fleet-section-fleet-a-link")
    expect(link).toHaveAttribute("href", "/workspaces/ws-1/projects/p-1/fleets/fleet-a")
    expect(link).toHaveTextContent("Fleet A")
    const toggle = screen.getByTestId("fleet-section-fleet-a-toggle")
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "false")
  })

  it("collapses empty fleets into one line that expands to fleet links", () => {
    renderList({
      devices: [makeDevice({ device_id: "indiv", fleet_id: null })],
      fleets: [
        makeFleet({ id: "fleet-a", name: "Empty Fleet" }),
        makeFleet({ id: "fleet-b", name: "Other Empty" }),
      ],
    })
    // No full section chrome for empty fleets.
    expect(screen.queryByTestId("fleet-section-fleet-a-toggle")).not.toBeInTheDocument()
    const line = screen.getByTestId("fleet-sections-empty")
    expect(line).toHaveAttribute("data-count", "2")
    const toggle = screen.getByTestId("fleet-sections-empty-toggle")
    expect(toggle).toHaveTextContent("2 empty fleets")
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    const section = screen.getByTestId("fleet-section-fleet-a")
    expect(within(section).getByTestId("fleet-section-fleet-a-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/fleets/fleet-a",
    )
    expect(within(section).getByText(/No devices in this fleet yet/i)).toBeInTheDocument()
  })

  it("under a state filter, a populated fleet with no matching device is NOT an empty fleet", () => {
    // Canary has 2 active devices; the user clicked the Silent tile, so the
    // rendered list only holds the one silent device from Fleet B. Canary
    // must stay a section that says "No silent devices", keep its real
    // device count, and the "empty fleets" line must only count Ghost
    // (which truly has no devices).
    const canary1 = makeDevice({ device_id: "canary-1", fleet_id: "canary" })
    const canary2 = makeDevice({ device_id: "canary-2", fleet_id: "canary" })
    const silentB = makeDevice({
      device_id: "silent-b",
      fleet_id: "fleet-b",
      last_heartbeat_at: minutesAgo(120),
    })
    const all = [canary1, canary2, silentB]
    renderList({
      devices: [silentB],
      allDevices: all,
      filterLabel: "Silent",
      fleets: [
        makeFleet({ id: "canary", name: "Canary" }),
        makeFleet({ id: "fleet-b", name: "Fleet B" }),
        makeFleet({ id: "ghost", name: "Ghost" }),
      ],
    })

    const canary = screen.getByTestId("fleet-section-canary")
    expect(within(canary).getByTestId("fleet-section-canary-toggle")).toBeInTheDocument()
    expect(within(canary).getByTestId("fleet-section-canary-counts")).toHaveTextContent(
      "2 devices",
    )
    expect(within(canary).getByTestId("fleet-section-canary-no-match")).toHaveTextContent(
      "No silent devices in this fleet.",
    )
    expect(within(canary).queryByText(/No devices in this fleet yet/i)).not.toBeInTheDocument()

    const b = screen.getByTestId("fleet-section-fleet-b")
    expect(within(b).getByTestId("device-row-silent-b")).toBeInTheDocument()

    const emptyLine = screen.getByTestId("fleet-sections-empty")
    expect(emptyLine).toHaveAttribute("data-count", "1")
    expect(screen.getByTestId("fleet-sections-empty-toggle")).toHaveTextContent("1 empty fleet")
    fireEvent.click(screen.getByTestId("fleet-sections-empty-toggle"))
    expect(screen.getByTestId("fleet-section-ghost")).toBeInTheDocument()
    expect(screen.queryByTestId("fleet-section-ghost-toggle")).not.toBeInTheDocument()
  })

  it("without allDevices, judges empty fleets from the rendered list (back-compat)", () => {
    renderList({
      devices: [makeDevice({ device_id: "d1", fleet_id: "fleet-a" })],
      fleets: [makeFleet({ id: "fleet-a" }), makeFleet({ id: "fleet-b", name: "B" })],
    })
    expect(screen.getByTestId("fleet-section-fleet-a-toggle")).toBeInTheDocument()
    expect(screen.getByTestId("fleet-sections-empty")).toHaveAttribute("data-count", "1")
  })

  it("uses the singular for one empty fleet", () => {
    renderList({
      devices: [makeDevice({ device_id: "indiv", fleet_id: null })],
      fleets: [makeFleet({ id: "fleet-a", name: "Empty Fleet" })],
    })
    expect(screen.getByTestId("fleet-sections-empty-toggle")).toHaveTextContent("1 empty fleet")
  })
})
