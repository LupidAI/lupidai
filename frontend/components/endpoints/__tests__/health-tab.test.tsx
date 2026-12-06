/**
 * DeviceHealthBand (UX-40, W3-T7) — ported from the old Health tab test.
 *
 *   - Stat band counts are correct for a mixed fleet.
 *   - Each tile links to the `?state=` filtered Devices page; the active
 *     tile links back to the unfiltered page.
 *   - `?state=` parsing accepts the status-registry aliases.
 *   - `useProjectDevices` issues the project-scoped device-list query.
 */
import { render, renderHook, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

// next/link → passthrough so tiles render as plain anchors.
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

const devicesListMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    devices: {
      list: (...a: unknown[]) => devicesListMock(...a),
    },
  },
}))

import {
  DEVICE_STATE_PARAM,
  DeviceHealthBand,
  countDeviceStates,
  parseDeviceStateParam,
  resolveListDeviceState,
  useProjectDevices,
} from "@/components/endpoints/health-tab"
import type { DeviceState } from "@/components/devices/device-state-chip"
import type { Device } from "@/lib/types"

const NOW = new Date("2026-06-01T12:00:00.000Z")

function minutesAgo(n: number): string {
  return new Date(NOW.getTime() - n * 60_000).toISOString()
}

function makeDevice(over: Partial<Device> & { device_id: string }): Device {
  return {
    machine_hostname: over.machine_hostname ?? `host-${over.device_id}`,
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: over.last_heartbeat_at ?? minutesAgo(1),
    policy_version: over.policy_version ?? "v17",
    ...over,
  }
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const hrefFor = (state: DeviceState | null) =>
  state ? `/devices?state=${DEVICE_STATE_PARAM[state]}` : "/devices"

beforeEach(() => {
  devicesListMock.mockReset()
})

describe("DeviceHealthBand", () => {
  it("renders the five tiles with counts for a mixed fleet", () => {
    // - "silent" → last heartbeat 120 min ago (> 30 min threshold).
    // - "online" → fresh heartbeat (< 5 min). `policy_applied_at` is null
    //   in the list payload, but the device reports a `policy_version`, so
    //   (N20) it resolves to ONLINE — not STALE.
    // - "offline" → heartbeat 2 days ago.
    // - "drift" → fresh heartbeat but the server flagged an engine update.
    const devices = [
      makeDevice({ device_id: "dev-silent", last_heartbeat_at: minutesAgo(120) }),
      makeDevice({ device_id: "dev-fresh-a", last_heartbeat_at: minutesAgo(1) }),
      makeDevice({ device_id: "dev-fresh-b", last_heartbeat_at: minutesAgo(2) }),
      makeDevice({ device_id: "dev-offline", last_heartbeat_at: minutesAgo(60 * 48) }),
      makeDevice({ device_id: "dev-drift", engine_update_available: true }),
    ]
    render(<DeviceHealthBand devices={devices} now={NOW} hrefFor={hrefFor} />)

    expect(screen.getByTestId("endpoints-stat-band")).toHaveAttribute("data-total", "5")
    expect(screen.getByTestId("endpoints-stat-active")).toHaveTextContent("2")
    expect(screen.getByTestId("endpoints-stat-silent")).toHaveTextContent("1")
    expect(screen.getByTestId("endpoints-stat-offline")).toHaveTextContent("1")
    expect(screen.getByTestId("endpoints-stat-stale")).toHaveTextContent("0")
    expect(screen.getByTestId("endpoints-stat-drift")).toHaveTextContent("1")

    // Glossary labels (never "Stale-policy" / "Version-drift").
    expect(screen.getByTestId("endpoints-stat-stale")).toHaveTextContent("Policy out of date")
    expect(screen.getByTestId("endpoints-stat-drift")).toHaveTextContent("Outdated engine")
  })

  it("a zero count is neutral and a non-zero attention count is coloured", () => {
    render(
      <DeviceHealthBand
        devices={[makeDevice({ device_id: "s", last_heartbeat_at: minutesAgo(120) })]}
        now={NOW}
      />,
    )
    expect(screen.getByTestId("endpoints-stat-stale")).toHaveAttribute("data-intent", "neutral")
    expect(screen.getByTestId("endpoints-stat-silent")).toHaveAttribute("data-intent", "warn")
  })

  it("tiles link to the ?state= filter; the active tile links back to the unfiltered page", () => {
    render(
      <DeviceHealthBand
        devices={[makeDevice({ device_id: "a" })]}
        now={NOW}
        active="silent"
        hrefFor={hrefFor}
      />,
    )
    expect(screen.getByTestId("endpoints-stat-active")).toHaveAttribute(
      "href",
      "/devices?state=active",
    )
    expect(screen.getByTestId("endpoints-stat-stale")).toHaveAttribute(
      "href",
      "/devices?state=stale_policy",
    )
    expect(screen.getByTestId("endpoints-stat-silent")).toHaveAttribute("href", "/devices")
    expect(screen.getByTestId("endpoints-stat-silent-wrap")).toHaveAttribute("data-active", "true")
  })

  it("renders plain tiles (no links) without hrefFor", () => {
    render(<DeviceHealthBand devices={[makeDevice({ device_id: "a" })]} now={NOW} />)
    expect(screen.getByTestId("endpoints-stat-active").tagName).toBe("DIV")
  })
})

describe("state helpers", () => {
  it("parseDeviceStateParam accepts registry aliases and rejects junk", () => {
    expect(parseDeviceStateParam("active")).toBe("online")
    expect(parseDeviceStateParam("online")).toBe("online")
    expect(parseDeviceStateParam("silent")).toBe("silent")
    expect(parseDeviceStateParam("disconnected")).toBe("offline")
    expect(parseDeviceStateParam("stale_policy")).toBe("stale")
    expect(parseDeviceStateParam("version_drift")).toBe("drift")
    expect(parseDeviceStateParam("outdated_engine")).toBe("drift")
    expect(parseDeviceStateParam("garbage")).toBeNull()
    expect(parseDeviceStateParam(null)).toBeNull()
  })

  it("DEVICE_STATE_PARAM round-trips through parseDeviceStateParam", () => {
    for (const [state, param] of Object.entries(DEVICE_STATE_PARAM)) {
      expect(parseDeviceStateParam(param)).toBe(state)
    }
  })

  it("resolveListDeviceState promotes server engine flags to Outdated engine", () => {
    expect(
      resolveListDeviceState(makeDevice({ device_id: "a", engine_below_minimum: true }), NOW),
    ).toBe("drift")
    // Silent wins over an engine flag — no contact is the louder signal.
    expect(
      resolveListDeviceState(
        makeDevice({ device_id: "b", engine_below_minimum: true, last_heartbeat_at: minutesAgo(120) }),
        NOW,
      ),
    ).toBe("silent")
  })

  it("countDeviceStates sums every state", () => {
    const counts = countDeviceStates(
      [
        makeDevice({ device_id: "a" }),
        makeDevice({ device_id: "b", last_heartbeat_at: null }),
      ],
      NOW,
    )
    expect(counts).toEqual({ online: 1, silent: 1, offline: 0, stale: 0, drift: 0 })
  })
})

describe("useProjectDevices", () => {
  it("issues the project-scoped device-list query with the right params", async () => {
    devicesListMock.mockResolvedValueOnce({ devices: [], total: 0 })
    const { result } = renderHook(() => useProjectDevices("ws-1", "p-1"), {
      wrapper: ({ children }) => wrap(children),
    })
    await waitFor(() => expect(result.current.isSuccess).toBe(true))
    expect(devicesListMock).toHaveBeenCalledWith({
      workspace_id: "ws-1",
      project_id: "p-1",
    })
  })
})
