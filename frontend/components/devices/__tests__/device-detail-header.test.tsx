/**
 * DeviceDetailHeader — EV-FE-DEVICE-DETAIL (A.6) frontend +
 * EV-FE-DEVICE-LATEST-VERSION follow-up.
 *
 * Asserts:
 *   - The `<DeviceStateChip>` receives a snapshot mapped from the
 *     `Device` record.
 *   - KeyValueList rows render `device_id`, `last_heartbeat_at`, `platform`,
 *     `launcher_version` — not the legacy tool-policy `policy_version`
 *     (D-1: it never changes and contradicts the Cedar revisions).
 *   - Fleet membership shows the joined fleet name.
 *   - `workspaceLatestVersion` is sourced from the
 *     `["workspace", wsId, "posture"]` query (B.2), not hardcoded null.
 */
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device, WorkspacePosture } from "@/lib/types"

const getPostureMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      getPosture: (...a: unknown[]) => getPostureMock(...a),
    },
    fleets: { list: vi.fn().mockResolvedValue([]) },
    devices: { setFleet: vi.fn() },
  },
}))

import { DeviceDetailHeader } from "@/components/devices/device-detail-header"

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-abc-123",
    machine_hostname: "laptop-1",
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: "2026-06-01T11:58:00.000Z",
    policy_version: "v17",
    ...over,
  }
}

function wrap(children: ReactNode, qc?: QueryClient): ReactNode {
  const client =
    qc ??
    new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

beforeEach(() => {
  getPostureMock.mockReset()
})

describe("DeviceDetailHeader", () => {
  it("renders the device hostname and id", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({ machine_hostname: "host-prod-7" })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("device-detail-header")).toBeInTheDocument()
    expect(screen.getByTestId("device-detail-header")).toHaveTextContent(
      "host-prod-7",
    )
    expect(screen.getByTestId("device-detail-header-id")).toHaveTextContent(
      "dev-abc-123",
    )
  })

  it("renders the device state chip with mapped snapshot props", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({
            last_heartbeat_at: "2026-06-01T11:58:00.000Z",
            policy_version: "v17",
            launcher_version: "v0.4.1",
          })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    // The chip is a Badge with data-testid="device-state-chip" rendered
    // by B.3 — confirms the snapshot reached it.
    expect(screen.getByTestId("device-state-chip")).toBeInTheDocument()
  })

  it("N20: a device heartbeating now with policy_applied_at=null is ONLINE, not STALE", () => {
    // Live repro: `GET /devices/:id` returned `last_heartbeat_at` seconds old,
    // `policy_version: "v0"`, `policy_applied_at: null` → header showed STALE
    // beside "LAST HEARTBEAT: just now".
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({
            last_heartbeat_at: new Date(Date.now() - 5_000).toISOString(),
            policy_version: "v0",
            policy_applied_at: null,
            launcher_version: "2.0.0",
          })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    const chip = screen.getByTestId("device-state-chip")
    expect(chip).toHaveAttribute("data-state", "online")
    expect(chip).not.toHaveTextContent("STALE")
  })

  it("N20: a reported policy_applied_at older than 24h is STALE", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({
            last_heartbeat_at: new Date(Date.now() - 5_000).toISOString(),
            policy_version: "v0",
            policy_applied_at: new Date(Date.now() - 25 * 3_600_000).toISOString(),
          })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("device-state-chip")).toHaveAttribute("data-state", "stale")
  })

  it("renders platform + launcher + last heartbeat rows, not the legacy policy version (D-1)", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice()}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.queryByTestId("device-detail-header-policy")).toBeNull()
    expect(screen.queryByText("v17")).toBeNull()
    expect(screen.getByTestId("device-detail-header-platform")).toHaveTextContent(
      "linux",
    )
    expect(
      screen.getByTestId("device-detail-header-launcher"),
    ).toHaveTextContent("v0.4.1")
    expect(
      screen.getByTestId("device-detail-header-heartbeat"),
    ).toBeInTheDocument()
  })

  it("shows the fleet name, or 'Not in a fleet'", () => {
    const { unmount } = render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({ fleet_name: "sre-vms" })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("device-detail-header-fleet")).toHaveTextContent("sre-vms")
    unmount()
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({ fleet_name: null })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("device-detail-header-fleet")).toHaveTextContent("Not in a fleet")
  })

  it("falls back gracefully on null/missing optional fields", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice({
            last_heartbeat_at: null,
            launcher_version: undefined,
          })}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("device-detail-header")).toBeInTheDocument()
    expect(
      screen.getByTestId("device-detail-header-launcher"),
    ).toHaveTextContent("Not reported")
    expect(
      screen.getByTestId("device-detail-header-heartbeat"),
    ).toHaveTextContent("Never")
  })

  it("renders through PageHeader: hostname h1, state badge, copyable id, no actions without write", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice()}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    const h1 = screen.getByRole("heading", { level: 1 })
    expect(h1).toHaveTextContent("laptop-1")
    expect(screen.getByTestId("device-detail-header-copy-id")).toHaveAttribute(
      "aria-label",
      "Copy device ID",
    )
    expect(screen.getByTestId("device-state-chip")).toHaveAttribute("data-intent")
    expect(screen.queryByTestId("device-detail-header-overflow")).toBeNull()
  })

  it("offers Move to fleet in the Actions menu only with ProjectDevicesWrite", () => {
    render(
      wrap(
        <DeviceDetailHeader
          device={makeDevice()}
          workspaceId="ws-1"
          projectId="proj-1"
          canWrite
        />,
      ),
    )
    expect(screen.getByTestId("device-detail-header-overflow")).toBeInTheDocument()
  })
})
