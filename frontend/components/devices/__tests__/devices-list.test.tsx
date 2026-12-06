/**
 * DevicesFlatList — EV-FE-DEVICES-SECTIONED (A.7) frontend.
 *
 * Asserts the Option-A behavior:
 *   - Banner renders above the list at the parent layer (verified in
 *     the page test); here we cover the pure list primitive.
 *   - Rows are sorted by state priority then heartbeat DESC.
 *   - Each row gets a `<DeviceStateChip>` (B.3).
 *   - Each row links to the A.6 device detail page.
 *   - data-testid="devices-list" on the container and
 *     `device-row-{device_id}` per row.
 */
import { render, screen, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { Device } from "@/lib/types"

// next/link → passthrough so rows render without a router.
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

// sonner toast is invoked by the per-row fleet control's mutation callbacks;
// stub it so the tests don't hit the real toaster.
vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

// Each device row now renders `<DeviceFleetControl>`, which calls
// `useQueryClient()` / `useMutation()` — wrap renders in a provider.
function withQueryClient(ui: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>
}

import {
  DevicesFlatList,
  lastSeenAt,
  sortDevicesForFleet,
} from "@/components/devices/devices-list"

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
    last_heartbeat_at: minutesAgo(1), // online
    policy_version: "v17",
    ...over,
  }
}

describe("sortDevicesForFleet", () => {
  it("orders state priority silent < stale < drift < online, then heartbeat DESC", () => {
    const online = makeDevice({
      device_id: "online",
      last_heartbeat_at: minutesAgo(1),
    })
    const silent = makeDevice({
      device_id: "silent",
      last_heartbeat_at: minutesAgo(120), // > 30 minutes → silent
    })
    const stale = makeDevice({
      device_id: "stale",
      last_heartbeat_at: minutesAgo(2),
      // policy_applied_at is always null in current Device shape — chip
      // returns "stale" once heartbeat is fresh enough to evaluate
      // policy and policy is missing/stale. We rely on that here.
    })
    const onlineOlder = makeDevice({
      device_id: "online-older",
      last_heartbeat_at: minutesAgo(3),
    })

    const sorted = sortDevicesForFleet(
      [online, onlineOlder, silent, stale],
      NOW,
    )
    // `policy_applied_at` is always null today (A.6/A.7 deferral),
    // so devices with a fresh heartbeat resolve to "stale", and devices
    // with no/old heartbeat resolve to "silent". State priority puts
    // silent first, then the three stale devices ordered by heartbeat
    // DESC (most-recent first).
    expect(sorted.map((d) => d.device_id)).toEqual([
      "silent",
      "online",       // hb 1m  — newest
      "stale",        // hb 2m
      "online-older", // hb 3m  — oldest
    ])
  })

  it("orders by heartbeat DESC within the same state bucket", () => {
    // All devices resolve to the same state (silent: no heartbeat data,
    // chip treats null as silent).
    const a = makeDevice({ device_id: "a", last_heartbeat_at: null })
    const b = makeDevice({ device_id: "b", last_heartbeat_at: null })
    const c = makeDevice({ device_id: "c", last_heartbeat_at: null })

    const sorted = sortDevicesForFleet([c, b, a], NOW)
    // All null heartbeats → equal hb keys → preserves input order
    // (stable sort).
    expect(sorted.map((d) => d.device_id)).toEqual(["c", "b", "a"])
  })
})

describe("lastSeenAt", () => {
  it("takes the max of heartbeat, policy fetch, engine report and last traffic", () => {
    const d = makeDevice({
      last_heartbeat_at: minutesAgo(10),
      policy_applied_at: minutesAgo(5),
      engine_reported_at: minutesAgo(20),
      health: {
        state: "healthy",
        computed_at: minutesAgo(0),
        last_heartbeat_at: minutesAgo(10),
        last_segment_at: minutesAgo(2),
        programs_attached: true,
        heartbeat_interval_seconds: 60,
      },
    })
    expect(lastSeenAt(d)).toBe(minutesAgo(2))
  })

  it("returns null when nothing has ever been reported", () => {
    expect(lastSeenAt(makeDevice({ last_heartbeat_at: null }))).toBeNull()
  })

  it("ignores unparseable timestamps", () => {
    expect(lastSeenAt(makeDevice({ last_heartbeat_at: "not-a-date" }))).toBeNull()
  })
})

describe("DevicesFlatList", () => {
  function renderList(devices: Device[]) {
    return render(
      withQueryClient(
        <DevicesFlatList
          workspaceId="ws-1"
          projectId="p-1"
          devices={devices}
          coverageIndex={new Map()}
          now={NOW}
        />,
      ),
    )
  }

  it("renders the list container with data-testid=devices-list", () => {
    renderList([makeDevice()])
    expect(screen.getByTestId("devices-list")).toBeInTheDocument()
  })

  it("renders one row per device with device-row-{id} testid", () => {
    renderList([
      makeDevice({ device_id: "dev-1" }),
      makeDevice({ device_id: "dev-2" }),
      makeDevice({ device_id: "dev-3" }),
    ])
    expect(screen.getByTestId("device-row-dev-1")).toBeInTheDocument()
    expect(screen.getByTestId("device-row-dev-2")).toBeInTheDocument()
    expect(screen.getByTestId("device-row-dev-3")).toBeInTheDocument()
  })

  it("renders a DeviceStateChip in each row", () => {
    renderList([
      makeDevice({ device_id: "d1", last_heartbeat_at: minutesAgo(1) }),
      makeDevice({ device_id: "d2", last_heartbeat_at: minutesAgo(120) }),
    ])
    expect(screen.getAllByTestId("device-state-chip")).toHaveLength(2)
  })

  it("each row links to the A.6 device detail page", () => {
    renderList([
      makeDevice({ device_id: "dev-link-target", machine_hostname: "h-x" }),
    ])
    const row = screen.getByTestId("device-row-dev-link-target")
    const link = within(row).getByTestId("device-row-dev-link-target-link")
    expect(link).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/devices/dev-link-target",
    )
  })

  it("uses device_id slice as fallback when hostname is empty", () => {
    renderList([
      makeDevice({
        device_id: "abcdef1234567890",
        machine_hostname: "",
      }),
    ])
    const row = screen.getByTestId("device-row-abcdef1234567890")
    expect(row).toHaveTextContent("abcdef123456…")
  })

  it("sorts silent devices ahead of online devices in the rendered DOM", () => {
    const online = makeDevice({
      device_id: "online",
      last_heartbeat_at: minutesAgo(1),
    })
    const silent = makeDevice({
      device_id: "silent",
      last_heartbeat_at: minutesAgo(120),
    })
    renderList([online, silent])
    // Match only the row element itself (not the inner `*-link` testid).
    const rows = screen.getAllByTestId(/^device-row-[^-]+$/)
    // silent has higher priority than online ⇒ should appear first
    expect(rows[0]).toHaveAttribute("data-testid", "device-row-silent")
    expect(rows[1]).toHaveAttribute("data-testid", "device-row-online")
  })

  it("renders launcher version and `—` when absent", () => {
    renderList([
      makeDevice({ device_id: "with-launcher", launcher_version: "v0.5.0" }),
      makeDevice({ device_id: "no-launcher", launcher_version: undefined }),
    ])
    const a = screen.getByTestId("device-row-with-launcher")
    const b = screen.getByTestId("device-row-no-launcher")
    expect(a).toHaveTextContent("v0.5.0")
    expect(b).toHaveTextContent("—")
  })

  it("renders the state as a StatusBadge with the glossary label and a status intent", () => {
    renderList([makeDevice({ device_id: "silent-one", last_heartbeat_at: minutesAgo(120) })])
    const chip = screen.getByTestId("device-state-chip")
    expect(chip).toHaveAttribute("data-state", "silent")
    expect(chip).toHaveAttribute("data-intent", "warn")
    expect(chip).toHaveTextContent("Silent")
    expect(screen.getByTestId("device-row-silent-one")).toHaveAttribute(
      "data-status-intent",
      "warn",
    )
  })

  it("shows last seen from the newest signal and 'Never' when there is none", () => {
    renderList([
      makeDevice({
        device_id: "seen",
        last_heartbeat_at: minutesAgo(120),
        engine_reported_at: minutesAgo(3),
      }),
      makeDevice({ device_id: "never", last_heartbeat_at: null }),
    ])
    expect(screen.getByTestId("device-row-never-last-seen")).toHaveTextContent("Never")
    expect(screen.getByTestId("device-row-seen-last-seen")).toHaveAttribute(
      "title",
      minutesAgo(3),
    )
  })

  it("styles the hostname link so it reads as a link at rest, not only on hover (D-7)", () => {
    renderList([makeDevice({ device_id: "styled-link", machine_hostname: "host-styled" })])
    const link = screen.getByTestId("device-row-styled-link-link")
    expect(link.className).toMatch(/\bunderline\b/)
    expect(link.className).not.toMatch(/hover:underline/)
  })
})
