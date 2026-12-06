/**
 * EV-FE-POSTURE-DASHBOARD (B.2) — posture dashboard integration tests.
 *
 * Covers:
 *   - Happy-path render of all four lanes (stat band, hot firings,
 *     per-project cards, audit hint) with mocked posture payload.
 *   - Polling cadence configured to 30 s.
 *   - 5xx fallback: zeros + warning chip; the dashboard keeps polling.
 *   - Empty workspace: zeros, no project cards, no firings, no error chip.
 *   - Cedar gate denial → dashboard hidden.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { WorkspacePosture } from "@/lib/types"

// ───────────────────────── mocks ─────────────────────────

const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock, replace: vi.fn() }),
  useSearchParams: () => ({ get: () => null }),
}))

let allowedActions: Set<string> | undefined = new Set(["WorkspaceAuditRead"])
// WS-FE-EFFECTIVE-ACTIONS-LIVE — hook returns
// `{ actions, isLoading, isError, role }`, not a bare `Set<Action>`.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: allowedActions,
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

const getPostureMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    workspaces: {
      getPosture: (...args: unknown[]) => getPostureMock(...args),
    },
  },
}))

// ──────────────────────── fixtures ────────────────────────

function buildPosture(over: Partial<WorkspacePosture> = {}): WorkspacePosture {
  return {
    stat_band: {
      open_alerts_by_severity: { critical: 4, warning: 2 },
      silent_devices: 7,
      stale_policy_devices: 3,
      audit_anomalies_24h: 1,
    },
    hot_firings: [
      {
        alert_id: "alt-1",
        rule_name: "Policy denied tool call",
        project_id: "proj-aaa",
        project_name: "Alpha",
        severity: "critical",
        status: "open",
        first_seen_at: "2026-06-01T11:55:00.000Z",
        last_seen_at: "2026-06-01T11:55:00.000Z",
        occurrence_count: 3,
        device_id: "dev-1",
      },
      {
        alert_id: "alt-2",
        rule_name: "Silent device",
        project_id: "proj-bbb",
        project_name: "Bravo",
        severity: "critical",
        status: "open",
        first_seen_at: "2026-06-01T11:50:00.000Z",
        last_seen_at: "2026-06-01T11:50:00.000Z",
        occurrence_count: 1,
        device_id: null,
      },
    ],
    projects: [
      {
        project_id: "proj-aaa",
        name: "Alpha",
        open_critical: 2,
        open_warning: 1,
        silent_devices: 1,
        latest_version: "1.2.3",
        has_audit_anomaly: true,
      },
      {
        project_id: "proj-bbb",
        name: "Bravo",
        open_critical: 0,
        open_warning: 0,
        silent_devices: 0,
        latest_version: null,
        has_audit_anomaly: false,
      },
    ],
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

beforeEach(() => {
  pushMock.mockReset()
  getPostureMock.mockReset()
  allowedActions = new Set(["WorkspaceAuditRead"])
})

// ───────────────────────── tests ─────────────────────────

describe("PostureDashboard", () => {
  it("renders all four lanes with mocked posture data", async () => {
    getPostureMock.mockResolvedValue(buildPosture())

    const { PostureDashboard } = await import(
      "@/components/observability/posture-dashboard"
    )
    render(wrap(<PostureDashboard workspaceId="ws-1" />))

    expect(await screen.findByTestId("posture-dashboard")).toBeInTheDocument()
    expect(screen.getByTestId("posture-stat-band")).toBeInTheDocument()
    expect(screen.getByTestId("hot-firings-list")).toBeInTheDocument()

    // Stat band numbers — open alerts is the sum across severities.
    expect(
      await screen.findByTestId("posture-stat-open_alerts"),
    ).toHaveTextContent("6")
    expect(screen.getByTestId("posture-stat-silent_devices")).toHaveTextContent(
      "7",
    )
    expect(screen.getByTestId("posture-stat-stale_policy")).toHaveTextContent(
      "3",
    )
    expect(
      screen.getByTestId("posture-stat-audit_anomalies"),
    ).toHaveTextContent("1")

    // Hot firings — two rows.
    expect(screen.getByTestId("hot-firing-row-alt-1")).toBeInTheDocument()
    expect(screen.getByTestId("hot-firing-row-alt-2")).toBeInTheDocument()

    // Project cards — two cards.
    expect(
      screen.getByTestId("project-health-card-proj-aaa"),
    ).toBeInTheDocument()
    expect(
      screen.getByTestId("project-health-card-proj-bbb"),
    ).toBeInTheDocument()

    // Audit anomaly indicator only on the project that has one.
    expect(
      screen.getByTestId("project-health-card-proj-aaa-audit-anomaly"),
    ).toBeInTheDocument()
    expect(
      screen.queryByTestId("project-health-card-proj-bbb-audit-anomaly"),
    ).toBeNull()

    // Bottom audit link.
    expect(screen.getByTestId("posture-audit-hint")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/audit",
    )
  })

  it("configures a 30 s refetchInterval on the posture query", async () => {
    getPostureMock.mockResolvedValue(buildPosture())

    const { PostureDashboard } = await import(
      "@/components/observability/posture-dashboard"
    )

    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })
    render(
      <QueryClientProvider client={qc}>
        <PostureDashboard workspaceId="ws-1" />
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(getPostureMock).toHaveBeenCalled()
    })

    // TanStack Query v5 stores `refetchInterval` on the active observer
    // (it is not persisted on the cached `Query.options`). Walk the
    // observers attached to the posture cache entry and assert against
    // the live observer — this catches any future drift to 5s / 60s.
    const q = qc
      .getQueryCache()
      .find({ queryKey: ["workspace", "ws-1", "posture"] })
    expect(q).toBeDefined()
    const observers = q?.observers ?? []
    expect(observers.length).toBeGreaterThan(0)
    const observerOpts = observers[0]?.options as
      | { refetchInterval?: number | false }
      | undefined
    expect(observerOpts?.refetchInterval).toBe(30_000)
  })

  it("renders zeros + warning chip when the posture query errors (spec §10)", async () => {
    getPostureMock.mockRejectedValue(new Error("500"))

    const { PostureDashboard } = await import(
      "@/components/observability/posture-dashboard"
    )
    render(wrap(<PostureDashboard workspaceId="ws-1" />))

    expect(
      await screen.findByTestId("posture-unavailable-chip"),
    ).toBeInTheDocument()

    // Stat band still rendered, all zeros.
    expect(screen.getByTestId("posture-stat-band")).toBeInTheDocument()
    expect(screen.getByTestId("posture-stat-open_alerts")).toHaveTextContent(
      "0",
    )
    expect(screen.getByTestId("posture-stat-silent_devices")).toHaveTextContent(
      "0",
    )

    // No firings, no project cards.
    expect(screen.getByTestId("hot-firings-empty")).toBeInTheDocument()
    expect(screen.getByTestId("posture-projects-empty")).toBeInTheDocument()
  })

  it("renders zeros + no error chip on an empty workspace", async () => {
    getPostureMock.mockResolvedValue(
      buildPosture({
        stat_band: {
          open_alerts_by_severity: {},
          silent_devices: 0,
          stale_policy_devices: 0,
          audit_anomalies_24h: 0,
        },
        hot_firings: [],
        projects: [],
      }),
    )

    const { PostureDashboard } = await import(
      "@/components/observability/posture-dashboard"
    )
    render(wrap(<PostureDashboard workspaceId="ws-1" />))

    expect(await screen.findByTestId("posture-dashboard")).toBeInTheDocument()
    expect(screen.queryByTestId("posture-unavailable-chip")).toBeNull()
    expect(screen.getByTestId("hot-firings-empty")).toBeInTheDocument()
    expect(screen.getByTestId("posture-projects-empty")).toBeInTheDocument()
    expect(
      await screen.findByTestId("posture-stat-open_alerts"),
    ).toHaveTextContent("0")
  })

  it("hides the dashboard when Cedar denies WorkspaceAuditRead", async () => {
    allowedActions = new Set()
    getPostureMock.mockResolvedValue(buildPosture())

    const { PostureDashboard } = await import(
      "@/components/observability/posture-dashboard"
    )
    render(wrap(<PostureDashboard workspaceId="ws-1" />))

    // ActionGate(fallback="hide") renders nothing — neither the
    // dashboard root nor the underlying lanes are mounted, so the
    // posture query is never issued.
    await waitFor(() => {
      expect(getPostureMock).not.toHaveBeenCalled()
    })
    expect(screen.queryByTestId("posture-dashboard")).toBeNull()
  })
})
