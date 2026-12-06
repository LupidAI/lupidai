/**
 * FiringDetailPage — light integration tests.
 *
 * EV-FE-FIRING-DETAIL (A.5). Asserts:
 *   - Tab switching mutates `?tab=` via `router.replace`.
 *   - The disabled Causality tab is hidden (UX-38); ?tab=causality falls back.
 *   - Acknowledge / Resolve are the primary header actions (W6-T7).
 *   - EventExplorer is scoped by project UUID + the firing's padded window
 *     and forced to the firing's device (R12c, #4 item 1).
 *   - Initial tab is read from `?tab=` query param.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { ProjectFiringDetail } from "@/lib/types"

const replaceMock = vi.fn()
const searchParamsGetMock = vi.fn<(key: string) => string | null>(() => null)
const searchParamsToStringMock = vi.fn(() => "")
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock, push: vi.fn() }),
  useSearchParams: () => ({
    get: searchParamsGetMock,
    toString: searchParamsToStringMock,
  }),
}))

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p-uuid-1", workspace_id: "ws-uuid-1", name: "P" },
  }),
}))

vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({
    workspace: { workspace_id: "ws-uuid-1", slug: "ws-1", name: "WS" },
  }),
}))

let allowedActions: Set<string> | undefined = new Set([
  "ProjectAlertsView",
  "ProjectAlertsAcknowledge",
])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => allowedActions,
}))

const getFiringMock = vi.fn()
const transitionMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      getProjectFiring: (...a: unknown[]) => getFiringMock(...a),
      transition: (...a: unknown[]) => transitionMock(...a),
      getProjectFiringNotes: vi.fn(),
      putProjectFiringNotes: vi.fn(),
    },
  },
}))

// EventExplorer stubbed: we only care that it received the right props.
const explorerPropsSpy = vi.fn()
vi.mock("@/components/events/event-explorer", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  EventExplorer: (props: any) => {
    explorerPropsSpy(props)
    return (
      <div
        data-testid={`stub-${props.testId}`}
        data-scope={JSON.stringify(props.scope)}
        data-initial-from={props.initialFilters?.from ?? ""}
        data-initial-to={props.initialFilters?.to ?? ""}
        data-forced-device={props.forcedFilters?.devices?.[0] ?? ""}
      />
    )
  },
}))

import FiringDetailPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/alerts/[firing_id]/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const firing = (over: Partial<ProjectFiringDetail>): ProjectFiringDetail => ({
  alert_id: "firing-1",
  rule_id: "rule-1",
  rule_name: "Rule",
  severity: "critical",
  status: "open",
  first_seen_at: "2026-06-01T10:00:00.000Z",
  last_seen_at: "2026-06-01T11:00:00.000Z",
  occurrence_count: 3,
  dedup_key: "dk-1",
  device_id: "dev-9",
  incident_id: null,
  contributing_event_ids: ["evt-a", "evt-b"],
  notes_md: null,
  notes_updated_at: null,
  notes_updated_by: null,
  ...over,
})

function renderPage() {
  return render(
    wrap(
      <FiringDetailPage
        params={Promise.resolve({
          ws: "ws-1",
          p: "p-1",
          firing_id: "firing-1",
        })}
      />,
    ),
  )
}

beforeEach(() => {
  replaceMock.mockReset()
  searchParamsGetMock.mockReset().mockReturnValue(null)
  searchParamsToStringMock.mockReset().mockReturnValue("")
  getFiringMock.mockReset()
  transitionMock.mockReset().mockResolvedValue({ alert_id: "firing-1", updated: true })
  explorerPropsSpy.mockReset()
  allowedActions = new Set([
    "ProjectAlertsView",
    "ProjectAlertsAcknowledge",
  ])
})

describe("FiringDetailPage", () => {
  it("renders the three tabs with the correct data-testids", async () => {
    getFiringMock.mockResolvedValue(firing({}))
    renderPage()

    await screen.findByTestId("firing-tab-timeline")
    expect(screen.getByTestId("firing-tab-timeline")).toBeInTheDocument()
    expect(screen.getByTestId("firing-tab-audit")).toHaveTextContent("Events")
    expect(screen.getByTestId("firing-tab-notes")).toBeInTheDocument()
  })

  it("clicking the audit tab updates ?tab=audit via router.replace", async () => {
    getFiringMock.mockResolvedValue(firing({}))
    renderPage()

    await screen.findByTestId("firing-tab-audit")
    fireEvent.click(screen.getByTestId("firing-tab-audit"))

    await waitFor(() => {
      expect(replaceMock).toHaveBeenCalled()
    })
    const lastCall = replaceMock.mock.calls.at(-1) as
      | [string, { scroll: boolean }]
      | undefined
    expect(lastCall?.[0]).toContain("tab=audit")
  })

  it("hides the disabled Causality tab; an old ?tab=causality link falls back to Timeline", async () => {
    searchParamsGetMock.mockImplementation((key: string) =>
      key === "tab" ? "causality" : null,
    )
    getFiringMock.mockResolvedValue(firing({}))
    renderPage()

    const timeline = await screen.findByTestId("firing-tab-timeline")
    expect(screen.queryByTestId("firing-tab-causality")).toBeNull()
    expect(screen.queryByTestId("firing-tabpanel-causality")).toBeNull()
    await waitFor(() => expect(timeline).toHaveAttribute("data-active"))
  })

  it("Acknowledge is the primary action on an open alert and moves it to investigating", async () => {
    getFiringMock.mockResolvedValue(firing({ status: "open" }))
    renderPage()

    const ack = await screen.findByTestId("firing-acknowledge")
    expect(screen.getByTestId("firing-resolve")).toBeInTheDocument()
    fireEvent.click(ack)
    await waitFor(() =>
      expect(transitionMock).toHaveBeenCalledWith("ws-1", "p-1", "firing-1", {
        status: "investigating",
      }),
    )
  })

  it("Resolve is the only lifecycle action once acknowledged, and none once closed", async () => {
    getFiringMock.mockResolvedValue(firing({ status: "investigating" }))
    const { unmount } = renderPage()

    const resolve = await screen.findByTestId("firing-resolve")
    expect(screen.queryByTestId("firing-acknowledge")).toBeNull()
    fireEvent.click(resolve)
    await waitFor(() =>
      expect(transitionMock).toHaveBeenCalledWith("ws-1", "p-1", "firing-1", {
        status: "resolved",
      }),
    )
    unmount()

    getFiringMock.mockResolvedValue(firing({ status: "resolved" }))
    renderPage()
    await screen.findByTestId("firing-create-suppression")
    expect(screen.queryByTestId("firing-resolve")).toBeNull()
    expect(screen.queryByTestId("firing-acknowledge")).toBeNull()
  })

  it("scopes the Audit tab by project UUID + padded firing window + device", async () => {
    getFiringMock.mockResolvedValue(
      firing({
        first_seen_at: "2026-06-01T10:00:00.000Z",
        last_seen_at: "2026-06-01T11:00:00.000Z",
        device_id: "dev-9",
      }),
    )
    renderPage()

    await screen.findByTestId("firing-tab-audit")
    // base-ui mounts all TabsContent panels (keepMounted), so the stub is
    // readable without switching tabs.
    const stub = await screen.findByTestId("stub-firing-events")
    expect(JSON.parse(stub.getAttribute("data-scope") ?? "{}")).toEqual({
      kind: "project",
      workspaceId: "ws-uuid-1",
      projectId: "p-uuid-1",
    })
    // ± 5 minutes around the firing — never an agent-id gate (#4 item 1).
    expect(stub).toHaveAttribute("data-initial-from", "2026-06-01T09:55:00.000Z")
    expect(stub).toHaveAttribute("data-initial-to", "2026-06-01T11:05:00.000Z")
    expect(stub).toHaveAttribute("data-forced-device", "dev-9")
  })

  it("reads the initial tab from ?tab= when present", async () => {
    searchParamsGetMock.mockImplementation((key: string) =>
      key === "tab" ? "notes" : null,
    )
    getFiringMock.mockResolvedValue(firing({}))
    renderPage()

    // The TabsList element with data-active determines the visible tab.
    const notesTrigger = await screen.findByTestId("firing-tab-notes")
    await waitFor(() => {
      expect(notesTrigger).toHaveAttribute("data-active")
    })
  })

  it("renders the error fallback when the firing query fails", async () => {
    getFiringMock.mockRejectedValue(new Error("boom"))
    renderPage()

    await screen.findByTestId("firing-detail-error")
    expect(screen.getByTestId("firing-detail-error")).toHaveTextContent(
      /Couldn't load this alert/,
    )
  })

  it("renders a Create suppression rule action prefilling rule_id + severity (R42)", async () => {
    getFiringMock.mockResolvedValue(
      firing({ rule_id: "rule-42", severity: "warning" }),
    )
    renderPage()

    const link = (await screen.findByTestId(
      "firing-create-suppression",
    )) as HTMLAnchorElement
    expect(link).toBeInTheDocument()
    // The action deep-links to the suppression-rules create form with
    // the firing's criteria pre-filled.
    const href = link.getAttribute("href") ?? ""
    expect(href).toContain(
      "/workspaces/ws-1/projects/p-1/suppression-rules",
    )
    expect(href).toContain("create=1")
    expect(href).toContain("rule_id=rule-42")
    expect(href).toContain("severity=warning")
  })

  it("denied principal hides the inner detail", async () => {
    allowedActions = new Set<string>()
    getFiringMock.mockResolvedValue(firing({}))
    renderPage()

    // Outer ActionGate has fallback="hide", so neither loading nor
    // detail testids should appear.
    expect(screen.queryByTestId("firing-detail-loading")).toBeNull()
    expect(screen.queryByTestId("firing-detail")).toBeNull()
  })
})
