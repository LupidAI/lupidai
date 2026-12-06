/**
 * EV-FE-ALERTS-LIST (A.4) — alerts list integration tests.
 *
 * Covers the six scenarios called out in the task plan:
 *   1. Facet click filters the list (severity bucketing).
 *   2. SSE event invalidates `["project", projectId, "alerts"]`.
 *   3. Ack mutation invalidates both the alerts query AND the workspace
 *      posture query (the B.2 consumer hook).
 *   4. SSE consumer reconnects on `onerror` via setTimeout.
 *   5. Dedup-aware rendering: the backend's pre-deduped rows are NOT
 *      re-grouped client-side; each row's `occurrence_count` is rendered.
 *   6. Cedar-gated: when `ActionGate` denies, the list does not render.
 */
import { render, screen, waitFor, act, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { Alert } from "@/lib/types"

// ───────────────────────── mocks ─────────────────────────

const replaceMock = vi.fn()
const searchParamsGetMock = vi.fn<(key: string) => string | null>(() => null)

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock }),
  useSearchParams: () => ({ get: searchParamsGetMock }),
}))

// `useEffectiveActions` drives `<ActionGate>`. We control allow/deny per
// test by tweaking this set before render.
let allowedActions: Set<string> | undefined = new Set([
  "ProjectAlertsView",
  "ProjectAlertsAcknowledge",
])

// WS-FE-EFFECTIVE-ACTIONS-LIVE changed the hook return shape from a
// bare `Set<Action>` to `{ actions, isLoading, isError, role }`. The
// mock has to match the new shape so `<ActionGate>` destructures
// `.actions` correctly (otherwise it sees `undefined` and renders the
// loading placeholder instead of either children or the deny fallback).
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: allowedActions,
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

// API surface — every method this component calls.
const listMock = vi.fn()
const ackMock = vi.fn()
const suppressMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      list: (...args: unknown[]) => listMock(...args),
      ack: (...args: unknown[]) => ackMock(...args),
      suppress: (...args: unknown[]) => suppressMock(...args),
    },
  },
}))

// Sonner toast: silence + observability.
const toastSuccess = vi.fn()
const toastError = vi.fn()
vi.mock("sonner", () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))

// Capture the most recently constructed EventSource so individual tests
// can trigger a `message` frame / `onerror` synthetically. As of DATA-5
// the consumer's SSE hook delegates to the canonical `useSseStream`, which
// listens via `addEventListener("message")` and only reconnects when the
// errored source is `readyState === EventSource.CLOSED` — the mock mirrors
// that contract.
type Listener = (event: Event) => void

interface FakeEventSource {
  url: string
  readyState: number
  onopen: (() => void) | null
  onerror: (() => void) | null
  close: () => void
  addEventListener: (type: string, cb: Listener) => void
  /** Test helper: dispatch a default `message` frame. */
  emitMessage: () => void
}

let lastEventSource: FakeEventSource | null = null
let eventSourceConstructed = 0

// `new EventSource(url)` invokes this as a constructor. Returning an
// object from a constructor function makes `new` use that object as the
// instance, sidestepping the `this`-alias lint while still satisfying
// the consumer's `new`-call contract.
function MockEventSource(this: void, url: string): FakeEventSource {
  const listeners = new Map<string, Set<Listener>>()
  const es: FakeEventSource = {
    url,
    // 2 === EventSource.CLOSED — the reconnect path keys off this.
    readyState: 2,
    onopen: null,
    onerror: null,
    close: vi.fn(),
    addEventListener: (type, cb) => {
      const set = listeners.get(type) ?? new Set<Listener>()
      set.add(cb)
      listeners.set(type, set)
    },
    emitMessage: () => {
      const event = new MessageEvent("message", { data: "" })
      for (const cb of listeners.get("message") ?? []) cb(event)
    },
  }
  eventSourceConstructed += 1
  lastEventSource = es
  return es
}

// ──────────────────────── fixtures ────────────────────────

function alert(over: Partial<Alert>): Alert {
  // Default `incident_root_alert_id` self-references so each fixture row
  // is its own incident root unless the test overrides it (matching how
  // C1 emits roots: a singleton firing is its own root). Most existing
  // tests want one row = one incident, so the override is opt-in.
  const base: Alert = {
    alert_id: "alert-1",
    ts: "2026-06-01T11:55:00.000Z",
    alert_type: "policy_deny",
    severity: "critical",
    title: "Policy denied tool call",
    detail: {},
    acked: false,
    status: "open",
    occurrence_count: 1,
    dedup_key: "dk-1",
    last_seen_at: "2026-06-01T11:55:00.000Z",
    incident_root_alert_id: over.alert_id ?? "alert-1",
  }
  return { ...base, ...over }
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
  replaceMock.mockReset()
  searchParamsGetMock.mockReset().mockReturnValue(null)
  listMock.mockReset()
  ackMock.mockReset()
  suppressMock.mockReset()
  toastSuccess.mockReset()
  toastError.mockReset()
  lastEventSource = null
  eventSourceConstructed = 0
  allowedActions = new Set([
    "ProjectAlertsView",
    "ProjectAlertsAcknowledge",
  ])
  ;(
    globalThis as unknown as {
      EventSource: new (url: string) => FakeEventSource
    }
  ).EventSource = MockEventSource as unknown as new (
    url: string,
  ) => FakeEventSource
  ;(
    globalThis as unknown as { EventSource: { CLOSED: number } }
  ).EventSource.CLOSED = 2
})

afterEach(() => {
  vi.useRealTimers()
})

// ───────────────────────── tests ─────────────────────────

describe("AlertsList", () => {
  it("renders the shell with severity facets and a row per firing", async () => {
    listMock.mockResolvedValue({
      alerts: [
        alert({ alert_id: "a1", severity: "critical" }),
        alert({ alert_id: "a2", severity: "warning", title: "Warn" }),
        alert({ alert_id: "a3", severity: "info", title: "Info-y" }),
      ],
      total: 3,
      unacked_count: 3,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    expect(await screen.findByTestId("alerts-list")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-severity-facet")).toBeInTheDocument()
    expect(await screen.findByTestId("alerts-row-a1")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-row-a2")).toBeInTheDocument()
    expect(screen.getByTestId("alerts-row-a3")).toBeInTheDocument()
  })

  it("scenario 1 — facet click filters the visible rows", async () => {
    listMock.mockResolvedValue({
      alerts: [
        alert({ alert_id: "crit", severity: "critical" }),
        alert({ alert_id: "warn", severity: "warning" }),
      ],
      total: 2,
      unacked_count: 2,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    await screen.findByTestId("alerts-row-crit")
    await screen.findByTestId("alerts-row-warn")

    fireEvent.click(screen.getByTestId("alerts-severity-facet-critical"))

    expect(screen.getByTestId("alerts-row-crit")).toBeInTheDocument()
    expect(screen.queryByTestId("alerts-row-warn")).toBeNull()

    // URL persistence — `router.replace` fires (debounced 300ms).
    await waitFor(
      () => {
        expect(replaceMock).toHaveBeenCalled()
      },
      { timeout: 1000 },
    )
    const lastCall = replaceMock.mock.calls.at(-1) as
      | [string, { scroll: boolean }]
      | undefined
    expect(lastCall?.[0]).toContain("severity=critical")
  })

  it("scenario 2 — SSE 'changed' message refetches the project alerts query", async () => {
    let callIdx = 0
    listMock.mockImplementation(() => {
      callIdx += 1
      if (callIdx === 1) {
        return Promise.resolve({
          alerts: [alert({ alert_id: "first" })],
          total: 1,
          unacked_count: 1,
        })
      }
      return Promise.resolve({
        alerts: [
          alert({ alert_id: "first" }),
          alert({ alert_id: "second", title: "Newcomer" }),
        ],
        total: 2,
        unacked_count: 2,
      })
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    await screen.findByTestId("alerts-row-first")
    // Pre-event: at least one fetch has happened. TanStack Query v5 may issue
    // an extra mount-time fetch under parallel load (staleTime/refetchOnMount),
    // so an exact `toHaveBeenCalledTimes(1)` here is a race. Assert the query
    // fired, then reset the counter so the SSE refetch is measured in isolation.
    expect(listMock).toHaveBeenCalled()
    listMock.mockClear()

    // Fire an SSE notification synthetically.
    await waitFor(() => {
      expect(lastEventSource).not.toBeNull()
    })
    act(() => {
      lastEventSource?.emitMessage()
    })

    // The SSE 'changed' frame invalidates the query → exactly one refetch,
    // which surfaces the second row.
    await screen.findByTestId("alerts-row-second")
    await waitFor(() => {
      expect(listMock).toHaveBeenCalledTimes(1)
    })
  })

  it("scenario 3 — ack mutation invalidates alerts AND workspace posture queries", async () => {
    listMock.mockResolvedValue({
      alerts: [alert({ alert_id: "to-ack" })],
      total: 1,
      unacked_count: 1,
    })
    ackMock.mockResolvedValue({})

    // Build a custom QueryClient so we can observe `invalidateQueries`.
    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false, refetchOnWindowFocus: false },
        mutations: { retry: false },
      },
    })
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      <QueryClientProvider client={qc}>
        <AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />
      </QueryClientProvider>,
    )

    await screen.findByTestId("alerts-row-to-ack")
    invalidateSpy.mockClear()

    fireEvent.click(screen.getByTestId("alerts-row-to-ack-ack"))

    await waitFor(() => {
      // api.alerts.ack signature is (workspaceId, projectId, alertId).
      expect(ackMock).toHaveBeenCalledWith("ws-1", "p-1", "to-ack")
    })

    await waitFor(() => {
      const calls = invalidateSpy.mock.calls.map((c) => c[0]?.queryKey)
      const hasAlerts = calls.some(
        (k) => Array.isArray(k) && k[0] === "project" && k[2] === "alerts",
      )
      const hasPosture = calls.some(
        (k) =>
          Array.isArray(k) && k[0] === "workspace" && k[2] === "posture",
      )
      expect(hasAlerts).toBe(true)
      expect(hasPosture).toBe(true)
    })
  })

  it("scenario 4 — SSE consumer reconnects after onerror via setTimeout", async () => {
    vi.useFakeTimers()
    listMock.mockResolvedValue({
      alerts: [alert({ alert_id: "r1" })],
      total: 1,
      unacked_count: 1,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    // Flush microtasks so the EventSource is created.
    await act(async () => {
      await Promise.resolve()
    })
    expect(eventSourceConstructed).toBe(1)

    // Simulate transport failure.
    act(() => {
      lastEventSource?.onerror?.()
    })
    expect(lastEventSource?.close).toHaveBeenCalled()

    // Reconnect should NOT happen synchronously — it's debounced via setTimeout.
    expect(eventSourceConstructed).toBe(1)

    // Advance past the reconnect delay (4s in the implementation).
    await act(async () => {
      vi.advanceTimersByTime(4_000)
      await Promise.resolve()
    })

    expect(eventSourceConstructed).toBe(2)
  })

  it("scenario 5 — pre-deduped rows render occurrence_count without client-side grouping", async () => {
    // Two firings sharing the same dedup_key should still render as two
    // rows: the BACKEND owns dedup (one open row per (tenant, dedup_key)
    // via mig 087's u_alerts_open_dedup). If the API ever returns two
    // rows with the same dedup_key, that's a data-correctness issue, not
    // something the FE silently merges. We assert the FE does NOT merge.
    listMock.mockResolvedValue({
      alerts: [
        alert({
          alert_id: "open-row",
          dedup_key: "shared-key",
          occurrence_count: 42,
          status: "open",
        }),
        alert({
          alert_id: "resolved-row",
          dedup_key: "shared-key",
          occurrence_count: 7,
          status: "resolved",
        }),
      ],
      total: 2,
      unacked_count: 1,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    const openRow = await screen.findByTestId("alerts-row-open-row")
    const resolvedRow = await screen.findByTestId("alerts-row-resolved-row")

    expect(openRow).toHaveAttribute("data-dedup-key", "shared-key")
    expect(resolvedRow).toHaveAttribute("data-dedup-key", "shared-key")
    expect(openRow).toHaveTextContent("42")
    expect(resolvedRow).toHaveTextContent("7")
  })

  it("scenario 6 — Cedar-denied principal does not render the inner list", async () => {
    // Deny `ProjectAlertsView`. With `fallback="hide"` the outer gate
    // returns null, so the list testid never mounts and the API is
    // never called.
    allowedActions = new Set<string>()
    listMock.mockResolvedValue({
      alerts: [alert({ alert_id: "should-not-show" })],
      total: 1,
      unacked_count: 1,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    // Give react-query a tick to mount; the gate should still be hiding.
    await act(async () => {
      await Promise.resolve()
    })

    expect(screen.queryByTestId("alerts-list")).toBeNull()
    expect(listMock).not.toHaveBeenCalled()
  })

  it("C2 — groupByIncident collapses alerts sharing root id", async () => {
    const { groupByIncident } = await import(
      "@/components/alerts/alerts-list"
    )
    const alerts: Alert[] = [
      alert({ alert_id: "a", incident_root_alert_id: "a" }),
      alert({ alert_id: "b", incident_root_alert_id: "a" }),
      alert({ alert_id: "c", incident_root_alert_id: "c" }),
    ]
    const groups = groupByIncident(alerts)
    expect(groups).toHaveLength(2)
    expect(groups[0].members).toHaveLength(2)
    expect(groups[0].root_alert_id).toBe("a")
    expect(groups[1].members).toHaveLength(1)
    expect(groups[1].root_alert_id).toBe("c")
  })

  it("C2 — groupByIncident preserves first-occurrence order across incidents", async () => {
    const { groupByIncident } = await import(
      "@/components/alerts/alerts-list"
    )
    const alerts: Alert[] = [
      alert({ alert_id: "x", incident_root_alert_id: "x" }),
      alert({ alert_id: "y", incident_root_alert_id: "y" }),
      alert({ alert_id: "x2", incident_root_alert_id: "x" }),
    ]
    const groups = groupByIncident(alerts)
    expect(groups.map((g) => g.root_alert_id)).toEqual(["x", "y"])
    expect(groups[0].members.map((m) => m.alert_id)).toEqual(["x", "x2"])
  })

  it("C2 — list renders one row per incident, expands to show members on click", async () => {
    listMock.mockResolvedValue({
      alerts: [
        alert({
          alert_id: "root",
          incident_root_alert_id: "root",
          severity: "critical",
          title: "Root firing",
        }),
        alert({
          alert_id: "member",
          incident_root_alert_id: "root",
          severity: "warning",
          title: "Member firing",
        }),
        alert({
          alert_id: "solo",
          incident_root_alert_id: "solo",
          severity: "info",
          title: "Standalone",
        }),
      ],
      total: 3,
      unacked_count: 3,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    // Initially: root + solo visible; member hidden behind expand.
    await screen.findByTestId("alerts-row-root")
    expect(screen.getByTestId("alerts-row-solo")).toBeInTheDocument()
    expect(screen.queryByTestId("alerts-row-member")).toBeNull()

    // The root row advertises "+1 more" and shows an expand affordance.
    const expandBtn = screen.getByTestId("incident-expand-root")
    expect(expandBtn).toBeInTheDocument()
    // Solo (single-member) incident gets no expand affordance.
    expect(screen.queryByTestId("incident-expand-solo")).toBeNull()

    fireEvent.click(expandBtn)

    // After expand: member row visible.
    expect(screen.getByTestId("alerts-row-member")).toBeInTheDocument()

    // Re-clicking collapses.
    fireEvent.click(expandBtn)
    expect(screen.queryByTestId("alerts-row-member")).toBeNull()
  })

  it("hydrates the severity filter from the URL on mount", async () => {
    searchParamsGetMock.mockImplementation((k) =>
      k === "severity" ? "warning" : null,
    )
    listMock.mockResolvedValue({
      alerts: [
        alert({ alert_id: "crit", severity: "critical" }),
        alert({ alert_id: "warn", severity: "warning" }),
      ],
      total: 2,
      unacked_count: 2,
    })

    const { AlertsList } = await import("@/components/alerts/alerts-list")
    render(
      wrap(<AlertsList scope="project" workspaceId="ws-1" projectId="p-1" />),
    )

    await screen.findByTestId("alerts-list")
    expect(
      await screen.findByTestId("alerts-severity-facet-warning"),
    ).toHaveAttribute("aria-selected", "true")
    // Critical row hidden by the URL-derived filter.
    await waitFor(() => {
      expect(screen.queryByTestId("alerts-row-crit")).toBeNull()
    })
    expect(screen.getByTestId("alerts-row-warn")).toBeInTheDocument()
  })
})
