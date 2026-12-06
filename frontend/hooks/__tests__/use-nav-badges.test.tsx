/**
 * W2-T6 — nav badge hooks (workspace + project) map onto the nav `badgeKey`s,
 * only fetch what the operator may read, and never render a 0.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { HitlRequest } from "@/lib/types"

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"

let workspaceActions: string[] = []
let projectActions: string[] = []
let projectKind: "agent" | "endpoint" = "endpoint"
const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString()

const api = vi.hoisted(() => ({
  me: {
    effectiveActions: vi.fn(async (scope: { kind: string }) => ({
      tenant_id: "t",
      actions: scope.kind === "project" ? projectActions : workspaceActions,
      role: null,
      expires_at: null,
      computed_at: "2026-01-01T00:00:00Z",
    })),
  },
  workspaces: {
    hitl: {
      list: vi.fn(async () => ({
        requests: [
          { request_id: "a", status: "pending", created_at: minutesAgo(10), context: { hitl_timeout_secs: 600 } },
          { request_id: "b", status: "pending", created_at: minutesAgo(1), context: {} },
          { request_id: "c", status: "approved", created_at: minutesAgo(30), context: {} },
        ],
      })),
    },
    alerts: { list: vi.fn(async () => ({ alerts: [], total: 4, unacked_count: 4 })) },
    declaredToolsDriftSummary: vi.fn(async () => ({ workspace_id: WS, agents: [], total_candidates: 9, total_agents_with_drift: 2 })),
    getPosture: vi.fn(async () => ({ stat_band: { silent_devices: 3 } })),
  },
  orphans: { list: vi.fn(async () => ({ orphans: [], total: 1 })) },
  projects: { get: vi.fn(async () => ({ project_id: P, workspace_id: WS, kind: projectKind })) },
  addons: {
    getEffective: vi.fn(async () => ({
      addons: { "addon.policy.hitl": { enabled: true }, "addon.detection.alerts": { enabled: false } },
    })),
  },
  hitl: {
    list: vi.fn(async () => ({
      requests: [
        { request_id: "x", status: "pending", project_id: P, created_at: minutesAgo(1), context: {} },
        { request_id: "y", status: "pending", project_id: "other", created_at: minutesAgo(1), context: {} },
      ],
    })),
  },
  alerts: { list: vi.fn(async () => ({ alerts: [], total: 7, unacked_count: 7 })) },
  devices: {
    list: vi.fn(async () => ({
      total: 3,
      devices: [
        { device_id: "d1", status: "connected", last_heartbeat_at: minutesAgo(1), policy_version: "v1" },
        { device_id: "d2", status: "connected", last_heartbeat_at: minutesAgo(45), policy_version: "v1" },
        { device_id: "d3", status: "connected", last_heartbeat_at: null, policy_version: "v1" },
      ],
    })),
  },
  revisions: {
    listPending: vi.fn(async () => [
      { revision_id: "r1", project_id: P },
      { revision_id: "r2", project_id: P },
      { revision_id: "r3", project_id: "other" },
    ]),
  },
}))

vi.mock("@/lib/api", () => ({ api }))

import { useProjectBadgesQuery } from "@/hooks/use-project-badges-query"
import {
  approvalsBadge,
  navBadgeFor,
  oldestApprovalOverdue,
  useWorkspaceBadgesQuery,
} from "@/hooks/use-workspace-badges-query"

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  workspaceActions = ["WorkspaceRead", "WorkspaceAuditRead", "WorkspaceAlertsView", "WorkspaceHitlView"]
  projectActions = ["ProjectRead", "ProjectHitlView", "ProjectAlertsView", "ProjectRevisionRead"]
  projectKind = "endpoint"
})

describe("approval urgency", () => {
  const req = (createdMinAgo: number, timeout?: number): HitlRequest =>
    ({
      request_id: String(createdMinAgo),
      agent_id: "a",
      tenant_id: "t",
      action: "x",
      resource: "y",
      status: "pending",
      created_at: minutesAgo(createdMinAgo),
      context: timeout === undefined ? {} : { hitl_timeout_secs: timeout },
    }) as HitlRequest

  it("is red only when the OLDEST pending request is past half its timeout", () => {
    expect(oldestApprovalOverdue([req(6, 600), req(1)])).toBe(true)
    expect(oldestApprovalOverdue([req(4, 600), req(1)])).toBe(false)
    // Oldest carries no timeout → nothing to judge by.
    expect(oldestApprovalOverdue([req(60), req(6, 600)])).toBe(false)
    expect(approvalsBadge([req(6, 600)]).badge).toEqual({ count: 1, tone: "danger" })
    expect(approvalsBadge([req(1, 600)]).badge).toEqual({ count: 1, tone: "warn" })
  })

  it("navBadgeFor never returns a zero badge", () => {
    expect(navBadgeFor({ byKey: { alerts: { count: 0, tone: "danger" } } }, "alerts")).toBeNull()
    expect(navBadgeFor({ byKey: {} }, "alerts")).toBeNull()
    expect(navBadgeFor(undefined, "alerts")).toBeNull()
    expect(navBadgeFor({ byKey: { drift: { count: 2, tone: "warn" } } }, "drift")).toEqual({ count: 2, tone: "warn" })
  })
})

describe("useWorkspaceBadgesQuery", () => {
  it("maps approvals / alerts / drift (+orphans) / silent devices onto badge keys", async () => {
    const { result } = renderHook(() => useWorkspaceBadgesQuery(WS), { wrapper })
    await waitFor(() => expect(result.current.data.silentDevices).toBe(3))
    await waitFor(() => expect(result.current.data.drift).toBe(3))
    const d = result.current.data
    expect(d.approvalsPending).toBe(2)
    expect(d.approvalsOverdue).toBe(true)
    expect(d.alertsUnacked).toBe(4)
    expect(d.byKey.approvals).toEqual({ count: 2, tone: "danger" })
    expect(d.byKey.alerts).toEqual({ count: 4, tone: "danger" })
    expect(d.byKey.drift).toEqual({ count: 3, tone: "warn" })
    expect(d).not.toHaveProperty("memberCount")
  })

  it("does not fetch a counter the operator may not read", async () => {
    workspaceActions = ["WorkspaceRead"]
    const { result } = renderHook(() => useWorkspaceBadgesQuery(WS), { wrapper })
    await waitFor(() => expect(api.orphans.list).toHaveBeenCalled())
    expect(api.workspaces.hitl.list).not.toHaveBeenCalled()
    expect(api.workspaces.alerts.list).not.toHaveBeenCalled()
    expect(api.workspaces.getPosture).not.toHaveBeenCalled()
    expect(result.current.data.byKey.approvals).toBeUndefined()
  })

  it("does nothing without a real workspace id", () => {
    renderHook(() => useWorkspaceBadgesQuery("new"), { wrapper })
    expect(api.me.effectiveActions).not.toHaveBeenCalled()
  })
})

describe("useProjectBadgesQuery", () => {
  it("endpoint project: approvals, silent devices and pending revisions; alerts add-on off → no fetch", async () => {
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P), { wrapper })
    await waitFor(() => expect(result.current.data.silentDevices).toBe(2))
    await waitFor(() => expect(result.current.data.revisionsPending).toBe(2))
    await waitFor(() => expect(result.current.data.approvalsPending).toBe(1))
    expect(api.alerts.list).not.toHaveBeenCalled()
    const d = result.current.data
    expect(d.alertsUnacked).toBe(0)
    expect(d.byKey.silentDevices).toEqual({ count: 2, tone: "warn" })
    expect(d.byKey.revisionsPending).toEqual({ count: 2, tone: "warn" })
    expect(d.byKey.alerts).toBeUndefined()
  })

  it("agent project: device list is never fetched", async () => {
    projectKind = "agent"
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, { kind: "agent" }), { wrapper })
    await waitFor(() => expect(result.current.data.revisionsPending).toBe(2))
    expect(api.devices.list).not.toHaveBeenCalled()
    expect(result.current.data.silentDevices).toBe(0)
  })

  it("accepts the legacy agentId third argument", async () => {
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, "agent-1"), { wrapper })
    await waitFor(() => expect(result.current.data.approvalsPending).toBe(1))
  })
})

// FR-T5: the counters zero-fill for the nav; KPI tiles read these flags so a
// count that is not actually known never renders as a confident 0.
describe("useProjectBadgesQuery — known / countsLoading / denied", () => {
  afterEach(() => {
    // Vitest 4: mockReset restores each vi.fn's original implementation.
    api.me.effectiveActions.mockReset()
    api.addons.getEffective.mockReset()
    api.hitl.list.mockReset()
    api.alerts.list.mockReset()
  })

  const alertsOn = async () => ({
    addons: { "addon.policy.hitl": { enabled: true }, "addon.detection.alerts": { enabled: true } },
  })

  it("reports both counts as loading (not known) until RBAC actions resolve", async () => {
    let release: () => void = () => {}
    api.me.effectiveActions.mockImplementationOnce(
      (scope: { kind: string }) =>
        new Promise((resolve) => {
          release = () =>
            resolve({
              tenant_id: "t",
              actions: scope.kind === "project" ? projectActions : workspaceActions,
              role: null,
              expires_at: null,
              computed_at: "2026-01-01T00:00:00Z",
            })
        }),
    )
    api.addons.getEffective.mockImplementation(alertsOn)
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, { kind: "endpoint" }), { wrapper })
    // The hitl/alerts queries are disabled here (isLoading=false), yet the
    // counts are still pending.
    expect(result.current.countsLoading).toEqual({ approvals: true, alerts: true })
    expect(result.current.known).toEqual({ approvals: false, alerts: false })
    await waitFor(() => expect(api.addons.getEffective).toHaveBeenCalled())
    expect(result.current.countsLoading).toEqual({ approvals: true, alerts: true })

    release()
    await waitFor(() => expect(result.current.known).toEqual({ approvals: true, alerts: true }))
    expect(result.current.countsLoading).toEqual({ approvals: false, alerts: false })
    expect(result.current.denied).toEqual({ approvals: false, alerts: false })
    expect(result.current.data.approvalsPending).toBe(1)
    expect(result.current.data.alertsUnacked).toBe(7)
  })

  it("without ProjectHitlView / ProjectAlertsView: denied, not loading, not known (data still 0)", async () => {
    projectActions = ["ProjectRead", "ProjectRevisionRead"]
    api.addons.getEffective.mockImplementation(alertsOn)
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, { kind: "endpoint" }), { wrapper })
    await waitFor(() => expect(result.current.denied).toEqual({ approvals: true, alerts: true }))
    await waitFor(() => expect(result.current.countsLoading).toEqual({ approvals: false, alerts: false }))
    expect(result.current.known).toEqual({ approvals: false, alerts: false })
    expect(api.hitl.list).not.toHaveBeenCalled()
    expect(api.alerts.list).not.toHaveBeenCalled()
    // The nav badge keeps zero-filling (no badge), unchanged.
    expect(result.current.data.approvalsPending).toBe(0)
    expect(result.current.data.byKey.approvals).toBeUndefined()
  })

  it("a failed approvals or alerts fetch is not known (the nav badge stays quiet)", async () => {
    api.addons.getEffective.mockImplementation(alertsOn)
    api.hitl.list.mockRejectedValueOnce(new Error("500 Internal Server Error"))
    api.alerts.list.mockRejectedValueOnce(new Error("500 Internal Server Error"))
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, { kind: "endpoint" }), { wrapper })
    await waitFor(() => expect(api.alerts.list).toHaveBeenCalled())
    await waitFor(() => expect(api.hitl.list).toHaveBeenCalled())
    await waitFor(() => expect(result.current.countsLoading).toEqual({ approvals: false, alerts: false }))
    expect(result.current.known).toEqual({ approvals: false, alerts: false })
    expect(result.current.denied).toEqual({ approvals: false, alerts: false })
    expect(result.current.data.approvalsPending).toBe(0)
    expect(result.current.data.alertsUnacked).toBe(0)
    expect(result.current.data.byKey.alerts).toBeUndefined()
  })

  it("a failed RBAC lookup stops reporting loading (no endless skeleton)", async () => {
    api.me.effectiveActions.mockImplementation(async () => {
      throw new Error("500 Internal Server Error")
    })
    api.addons.getEffective.mockImplementation(alertsOn)
    const { result } = renderHook(() => useProjectBadgesQuery(WS, P, { kind: "endpoint" }), { wrapper })
    expect(result.current.countsLoading.approvals).toBe(true)
    await waitFor(() => expect(result.current.countsLoading).toEqual({ approvals: false, alerts: false }))
    expect(result.current.known).toEqual({ approvals: false, alerts: false })
    expect(result.current.denied).toEqual({ approvals: false, alerts: false })
  })
})
