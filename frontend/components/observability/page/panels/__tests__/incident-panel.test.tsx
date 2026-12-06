/**
 * IncidentPanel — Task 1.6 tests.
 *
 * Covers:
 *   1. Renders nothing / closed state when open=false.
 *   2. Shows title (incident-panel-title) with rule name from query data.
 *   3. Renders action buttons: ack, snooze, suppress, open-full.
 *   4. "Open full" is a link to /alerts/:firingId.
 *   5. Ack button calls api.alerts.ack.
 *   6. Snooze button calls api.alerts.snooze.
 *   7. Suppress button calls api.alerts.suppress.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"

import type { ProjectFiringDetail } from "@/lib/types"

// ─── API mock ────────────────────────────────────────────────────────────────
// Declared before the dynamic import so the mock factory captures the refs.
const getFiringMock = vi.fn()
const ackMock = vi.fn()
const snoozeMock = vi.fn()
const suppressMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      getProjectFiring: (...a: unknown[]) => getFiringMock(...a),
      ack: (...a: unknown[]) => ackMock(...a),
      snooze: (...a: unknown[]) => snoozeMock(...a),
      suppress: (...a: unknown[]) => suppressMock(...a),
    },
  },
}))

// sonner toast mock — IncidentPanel calls toast.success/error on mutations
vi.mock("sonner", () => ({
  toast: {
    success: vi.fn(),
    error: vi.fn(),
  },
}))

import { IncidentPanel } from "@/components/observability/page/panels/incident-panel"

// ─── Fixtures ────────────────────────────────────────────────────────────────

function makeFiring(over: Partial<ProjectFiringDetail> = {}): ProjectFiringDetail {
  return {
    alert_id: "firing-abc",
    rule_id: "rule-1",
    rule_name: "Excessive tool calls",
    severity: "critical",
    status: "open",
    first_seen_at: "2026-06-01T00:00:00Z",
    last_seen_at: "2026-06-01T01:00:00Z",
    occurrence_count: 3,
    dedup_key: "dedup-123",
    device_id: "device-1",
    incident_id: null,
    contributing_event_ids: ["evt-1", "evt-2"],
    notes_md: null,
    ...over,
  }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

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

// ─── Tests ───────────────────────────────────────────────────────────────────

beforeEach(() => {
  getFiringMock.mockReset()
  ackMock.mockReset()
  snoozeMock.mockReset()
  suppressMock.mockReset()
})

afterEach(() => {
  vi.clearAllTimers()
})

describe("IncidentPanel — closed state", () => {
  it("does not render action buttons when open=false", () => {
    getFiringMock.mockResolvedValue(makeFiring())

    render(
      wrap(
        <IncidentPanel
          open={false}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    expect(screen.queryByTestId("incident-panel-ack")).toBeNull()
    expect(screen.queryByTestId("incident-panel-snooze")).toBeNull()
    expect(screen.queryByTestId("incident-panel-suppress")).toBeNull()
    expect(screen.queryByTestId("incident-panel-open-full")).toBeNull()
  })
})

describe("IncidentPanel — loaded state", () => {
  it("shows title with rule_name from query data", async () => {
    getFiringMock.mockResolvedValue(makeFiring({ rule_name: "Excessive tool calls" }))

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("incident-panel-title")).toHaveTextContent(
        "Excessive tool calls",
      )
    })
  })

  it("renders all four action buttons", async () => {
    getFiringMock.mockResolvedValue(makeFiring())

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("incident-panel-ack")).toBeInTheDocument()
      expect(screen.getByTestId("incident-panel-snooze")).toBeInTheDocument()
      expect(screen.getByTestId("incident-panel-suppress")).toBeInTheDocument()
      expect(screen.getByTestId("incident-panel-open-full")).toBeInTheDocument()
    })
  })

  it("'Open full' link points to /alerts/:firingId", async () => {
    getFiringMock.mockResolvedValue(makeFiring())

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      const link = screen.getByTestId("incident-panel-open-full")
      expect(link).toHaveAttribute("href", "/alerts/firing-abc")
    })
  })
})

describe("IncidentPanel — mutations", () => {
  it("calls api.alerts.ack when Ack button is clicked", async () => {
    getFiringMock.mockResolvedValue(makeFiring())
    ackMock.mockResolvedValue({})

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("incident-panel-ack")).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId("incident-panel-ack"))

    await waitFor(() => {
      expect(ackMock).toHaveBeenCalledWith("ws-1", "proj-1", "firing-abc")
    })
  })

  it("calls api.alerts.snooze with default duration when Snooze button is clicked", async () => {
    getFiringMock.mockResolvedValue(makeFiring())
    snoozeMock.mockResolvedValue({ firing_id: "firing-abc", snoozed_until: "" })

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("incident-panel-snooze")).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId("incident-panel-snooze"))

    await waitFor(() => {
      expect(snoozeMock).toHaveBeenCalledWith("firing-abc", expect.any(Number))
    })
  })

  it("calls api.alerts.suppress when Suppress button is clicked", async () => {
    getFiringMock.mockResolvedValue(makeFiring())
    suppressMock.mockResolvedValue({})

    render(
      wrap(
        <IncidentPanel
          open={true}
          firingId="firing-abc"
          workspaceId="ws-1"
          projectId="proj-1"
          onClose={vi.fn()}
        />,
      ),
    )

    await waitFor(() => {
      expect(screen.getByTestId("incident-panel-suppress")).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId("incident-panel-suppress"))

    await waitFor(() => {
      expect(suppressMock).toHaveBeenCalledWith("ws-1", "proj-1", "firing-abc")
    })
  })
})
