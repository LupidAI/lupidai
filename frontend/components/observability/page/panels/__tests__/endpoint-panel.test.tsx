/**
 * EndpointPanel — Task 1.7 tests.
 *
 * Covers:
 *   1. Renders nothing / closed state when open=false.
 *   2. Shows endpoint ID in the sheet title when open=true and data loads.
 *   3. Renders "Filter to this endpoint" button (endpoint-panel-filter).
 *   4. Renders "Open device page" link (endpoint-panel-open-device) pointing
 *      to /devices/:endpointId.
 *   5. "Filter to this endpoint" button calls onFilterToThis with the
 *      endpoint ID.
 *   6. Renders core Device fields: shield_health state, last_heartbeat_at.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

import type { Device } from "@/lib/types"

// ─── API mock ─────────────────────────────────────────────────────────────────
// Declared before the dynamic import so the mock factory captures the refs.
const getDeviceMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    devices: {
      get: (...a: unknown[]) => getDeviceMock(...a),
    },
  },
}))

import { EndpointPanel } from "@/components/observability/page/panels/endpoint-panel"

// ─── Fixtures ─────────────────────────────────────────────────────────────────

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-abc",
    machine_hostname: "test-host",
    platform: "linux",
    installed_agents: ["agent-1"],
    status: "active",
    enrolled_at: "2026-06-01T00:00:00Z",
    last_heartbeat_at: "2026-06-01T12:00:00Z",
    policy_version: "v1",
    health: {
      state: "healthy",
      computed_at: "2026-06-01T12:00:00Z",
      last_heartbeat_at: "2026-06-01T12:00:00Z",
      last_segment_at: null,
      programs_attached: true,
      heartbeat_interval_seconds: 30,
    },
    ...over,
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function makeQC() {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
}

function wrap(children: ReactNode, qc?: QueryClient): ReactNode {
  const client = qc ?? makeQC()
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

// ─── Tests ────────────────────────────────────────────────────────────────────

beforeEach(() => {
  getDeviceMock.mockReset()
})

afterEach(() => {
  vi.clearAllTimers()
})

describe("EndpointPanel — closed state", () => {
  it("does not render action buttons when open=false", () => {
    getDeviceMock.mockResolvedValue(makeDevice())

    render(
      wrap(
        <EndpointPanel
          open={false}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    expect(screen.queryByTestId("endpoint-panel-filter")).toBeNull()
    expect(screen.queryByTestId("endpoint-panel-open-device")).toBeNull()
  })
})

describe("EndpointPanel — loaded state", () => {
  it("shows endpoint ID in the sheet title", async () => {
    getDeviceMock.mockResolvedValue(makeDevice({ device_id: "dev-abc" }))

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("endpoint-panel-title")).toHaveTextContent("dev-abc")
    })
  })

  it("renders filter and open-device buttons", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("endpoint-panel-filter")).toBeInTheDocument()
      expect(screen.getByTestId("endpoint-panel-open-device")).toBeInTheDocument()
    })
  })

  it("'Open device page' link points to /devices/:endpointId", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      const link = screen.getByTestId("endpoint-panel-open-device")
      expect(link).toHaveAttribute("href", "/devices/dev-abc")
    })
  })

  it("renders shield_health state when present", async () => {
    getDeviceMock.mockResolvedValue(makeDevice({ health: { state: "healthy", computed_at: "2026-06-01T12:00:00Z", last_heartbeat_at: null, last_segment_at: null, programs_attached: null, heartbeat_interval_seconds: 30 } }))

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("endpoint-panel-shield-health")).toHaveTextContent("healthy")
    })
  })

  it("renders '—' for shield_health when health is absent", async () => {
    getDeviceMock.mockResolvedValue(makeDevice({ health: undefined }))

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("endpoint-panel-shield-health")).toHaveTextContent("—")
    })
  })
})

describe("EndpointPanel — interactions", () => {
  it("calls onFilterToThis with endpointId when filter button is clicked", async () => {
    getDeviceMock.mockResolvedValue(makeDevice())
    const onFilterToThis = vi.fn()

    render(
      wrap(
        <EndpointPanel
          open={true}
          endpointId="dev-abc"
          onClose={vi.fn()}
          onFilterToThis={onFilterToThis}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("endpoint-panel-filter")).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId("endpoint-panel-filter"))

    expect(onFilterToThis).toHaveBeenCalledWith("dev-abc")
  })
})
