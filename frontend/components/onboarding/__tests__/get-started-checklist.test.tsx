/**
 * Get-started checklist (W3-T1) — step derivation + render tests.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"

const listProjectsMock = vi.fn()
const eventsListMock = vi.fn()
const devicesListMock = vi.fn()
const policiesListMock = vi.fn()
const keysListMock = vi.fn()
const effectiveActionsMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    me: { effectiveActions: (...a: unknown[]) => effectiveActionsMock(...a) },
    projects: { list: (...a: unknown[]) => listProjectsMock(...a) },
    events: { list: (...a: unknown[]) => eventsListMock(...a) },
    devices: { list: (...a: unknown[]) => devicesListMock(...a) },
    policies: { list: (...a: unknown[]) => policiesListMock(...a) },
    projectKeys: { list: (...a: unknown[]) => keysListMock(...a) },
  },
}))

const WS = { workspace_id: "ws-1", name: "Alpha", member_count: 1 }

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

beforeEach(() => {
  listProjectsMock.mockReset()
  eventsListMock.mockReset()
  devicesListMock.mockReset()
  policiesListMock.mockReset()
  keysListMock.mockReset()
  effectiveActionsMock.mockReset()
  effectiveActionsMock.mockResolvedValue({ tenant_id: "t", actions: [], role: null, expires_at: null, computed_at: "" })
  eventsListMock.mockResolvedValue({ events: [], total: 0, facets: null })
  devicesListMock.mockResolvedValue({ devices: [], total: 0 })
  policiesListMock.mockResolvedValue({ policies: [], total: 0 })
  keysListMock.mockResolvedValue({ keys: [] })
  try {
    window.localStorage.clear()
  } catch {
    // ignore
  }
})

describe("buildSteps", () => {
  it("derives endpoint steps from devices, heartbeats, events, policy and posture", async () => {
    const { buildSteps } = await import("@/components/onboarding/get-started-checklist")
    const steps = buildSteps(
      "endpoint",
      { sdkEvents: 0, endpointEvents: 3, deniedEvents: 0, keys: 0, policies: 0, devices: 2, heartbeats: 1, enforcing: false },
      { workspaceId: "ws-1", projectId: "p-1", memberCount: 1 },
    )
    expect(steps.map((s) => [s.id, s.done])).toEqual([
      ["enroll", true],
      ["heartbeat", true],
      ["commands", true],
      ["policy", false],
      ["enforce", false],
    ])
    expect(steps[0]?.href).toBe("/workspaces/ws-1/projects/p-1/devices")
  })

  it("derives SDK steps and marks the invite step from member_count", async () => {
    const { buildSteps } = await import("@/components/onboarding/get-started-checklist")
    const steps = buildSteps(
      "sdk",
      { sdkEvents: 10, endpointEvents: 0, deniedEvents: 1, keys: 1, policies: 0, devices: 0, heartbeats: 0, enforcing: false },
      { workspaceId: "ws-1", projectId: "p-1", memberCount: 2 },
    )
    expect(steps.map((s) => [s.id, s.done])).toEqual([
      ["key", true],
      ["call", true],
      ["block", true],
      ["policy", false],
      ["invite", true],
    ])
    expect(steps[2]?.href).toBe("/workspaces/ws-1/projects/p-1/audit?outcome=denied")
  })

  it("starts with 'create a project' when the workspace has none", async () => {
    const { buildSteps } = await import("@/components/onboarding/get-started-checklist")
    const steps = buildSteps(
      "none",
      { sdkEvents: 0, endpointEvents: 0, deniedEvents: 0, keys: 0, policies: 0, devices: 0, heartbeats: 0, enforcing: false },
      { workspaceId: "ws-1", projectId: null, memberCount: 1, canCreateProject: true },
    )
    expect(steps[0]?.id).toBe("project")
    expect(steps[0]?.done).toBe(false)
    expect(steps[0]?.href).toBe("/workspaces/ws-1/projects/new")
  })

  // Issue #27 — the 'project' step linked to /projects/new without a
  // WorkspaceProjectCreate check.
  it("never links to /projects/new without WorkspaceProjectCreate (fail closed)", async () => {
    const { buildSteps } = await import("@/components/onboarding/get-started-checklist")
    const signals = { sdkEvents: 0, endpointEvents: 0, deniedEvents: 0, keys: 0, policies: 0, devices: 0, heartbeats: 0, enforcing: false }
    for (const canCreateProject of [false, undefined]) {
      const steps = buildSteps("none", signals, {
        workspaceId: "ws-1",
        projectId: null,
        memberCount: 1,
        canCreateProject,
      })
      const project = steps.find((s) => s.id === "project")
      expect(project?.href).toBeNull()
      expect(steps.some((s) => s.href?.endsWith("/projects/new"))).toBe(false)
    }
  })

  // While the effective actions load (`undefined`) an owner/admin must not
  // briefly read "Ask a workspace owner or admin"; only a resolved deny says so.
  it("keeps the neutral description while actions load and asks an owner only on deny", async () => {
    const { buildSteps } = await import("@/components/onboarding/get-started-checklist")
    const signals = { sdkEvents: 0, endpointEvents: 0, deniedEvents: 0, keys: 0, policies: 0, devices: 0, heartbeats: 0, enforcing: false }
    const step = (canCreateProject: boolean | undefined) =>
      buildSteps("none", signals, { workspaceId: "ws-1", projectId: null, memberCount: 1, canCreateProject }).find(
        (s) => s.id === "project",
      )
    expect(step(undefined)?.description).not.toMatch(/ask a workspace owner or admin/i)
    expect(step(false)?.description).toMatch(/ask a workspace owner or admin/i)
    expect(step(true)?.description).not.toMatch(/ask a workspace owner or admin/i)
  })
})

describe("GetStartedChecklist", () => {
  it("renders endpoint steps with progress and deep links", async () => {
    listProjectsMock.mockResolvedValue({
      projects: [{ project_id: "p-1", workspace_id: "ws-1", tenant_id: "t", name: "Laptops", slug: "laptops", archetype: "custom", kind: "endpoint", agent_id: "a-1", created_at: "", updated_at: "" }],
      total: 1,
    })
    devicesListMock.mockResolvedValue({
      devices: [{ device_id: "d-1", last_heartbeat_at: "2026-06-01T00:00:00Z", enforcement: { governance_posture: "observe" } }],
      total: 1,
    })
    const { GetStartedChecklist } = await import("@/components/onboarding/get-started-checklist")
    wrap(<GetStartedChecklist workspace={WS} />)

    const root = await screen.findByTestId("get-started-checklist")
    expect(root).toHaveAttribute("data-kind", "endpoint")
    expect(root).toHaveTextContent("2 of 5 done")
    expect(screen.getByTestId("get-started-checklist-step-enroll")).toHaveAttribute("data-done", "true")
    expect(screen.getByTestId("get-started-checklist-step-heartbeat")).toHaveAttribute("data-done", "true")
    expect(screen.getByTestId("get-started-checklist-step-commands")).toHaveAttribute("data-done", "false")
    expect(screen.getByTestId("get-started-checklist-step-commands")).toHaveAttribute(
      "aria-current",
      "step",
    )
    // The enforce/observe toggle lives on the endpoint project home, not on
    // /settings.
    expect(screen.getByTestId("get-started-checklist-step-enforce")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1",
    )
  })

  it("hides itself once every step is done, and honours a stored dismissal", async () => {
    listProjectsMock.mockResolvedValue({
      projects: [{ project_id: "p-1", workspace_id: "ws-1", tenant_id: "t", name: "Bot", slug: "bot", archetype: "custom", kind: "agent", agent_id: "a-1", created_at: "", updated_at: "" }],
      total: 1,
    })
    eventsListMock.mockResolvedValue({
      events: [],
      total: 5,
      facets: { plane: [{ value: "sdk", count: 5 }], outcome: [{ value: "denied", count: 1 }], event_type: [], agent: [], device: [], severity: [] },
    })
    policiesListMock.mockResolvedValue({ policies: [{ name: "p", size_bytes: 1 }], total: 1 })
    keysListMock.mockResolvedValue({ keys: [{ id: "k" }] })

    const { GetStartedChecklist, isChecklistDismissed } = await import(
      "@/components/onboarding/get-started-checklist"
    )
    const { unmount } = wrap(<GetStartedChecklist workspace={{ ...WS, member_count: 3 }} />)
    await waitFor(() => expect(listProjectsMock).toHaveBeenCalled())
    await waitFor(() => expect(keysListMock).toHaveBeenCalled())
    // Complete → nothing rendered.
    await waitFor(() => expect(screen.queryByTestId("get-started-checklist")).toBeNull())
    unmount()

    // Incomplete + dismiss → stored per workspace.
    policiesListMock.mockResolvedValue({ policies: [], total: 0 })
    wrap(<GetStartedChecklist workspace={{ ...WS, member_count: 3 }} />)
    fireEvent.click(await screen.findByTestId("get-started-checklist-dismiss"))
    await waitFor(() => expect(screen.queryByTestId("get-started-checklist")).toBeNull())
    expect(isChecklistDismissed("ws-1")).toBe(true)
  })

  it("renders the project step as text, not a link, for a caller without WorkspaceProjectCreate", async () => {
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })
    const { GetStartedChecklist } = await import("@/components/onboarding/get-started-checklist")
    wrap(<GetStartedChecklist workspace={WS} />)

    const step = await screen.findByTestId("get-started-checklist-step-project")
    expect(step.tagName).not.toBe("A")
    expect(step).not.toHaveAttribute("href")
    expect(step).toHaveAttribute("aria-disabled", "true")
    expect(step).toHaveTextContent(/ask a workspace owner or admin/i)
    expect(document.querySelector('a[href="/workspaces/ws-1/projects/new"]')).toBeNull()
  })

  it("links the project step to /projects/new for a caller with WorkspaceProjectCreate", async () => {
    listProjectsMock.mockResolvedValue({ projects: [], total: 0 })
    effectiveActionsMock.mockResolvedValue({
      tenant_id: "t",
      actions: ["WorkspaceRead", "WorkspaceProjectCreate"],
      role: "WorkspaceAdmin",
      expires_at: null,
      computed_at: "",
    })
    const { GetStartedChecklist } = await import("@/components/onboarding/get-started-checklist")
    wrap(<GetStartedChecklist workspace={WS} />)

    await waitFor(() =>
      expect(screen.getByTestId("get-started-checklist-step-project")).toHaveAttribute(
        "href",
        "/workspaces/ws-1/projects/new",
      ),
    )
  })
})
