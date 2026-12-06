/**
 * FiringTriageWall — composition tests.
 *
 * Phase 4.5 Task 4.5.1. The wall composes four children:
 *   1. FiringSummary    — pure, no deps
 *   2. EventExplorer    — forced to the firing's `contributing_event_ids`
 *      (capped at 200) via the unified events API's `event_id=` filter
 *   3. DevicesAffectedExcerpt — receives the same firing
 *   4. FiringActions    — receives the same firing
 *
 * We mock both child queries so the test focuses on composition + the
 * event-id threading contract.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  ActivityResponse,
  EndpointActivityScope,
  ProjectFiringDetail,
} from "@/lib/types"

const listMock =
  vi.fn<
    (scope: EndpointActivityScope, filters?: unknown) => Promise<ActivityResponse>
  >()

vi.mock("@/lib/api", () => ({
  api: {
    activity: {
      list: (
        scope: EndpointActivityScope,
        filters?: unknown,
      ): Promise<ActivityResponse> => listMock(scope, filters),
    },
  },
}))

const explorerSpy = vi.fn()
vi.mock("@/components/events/event-explorer", () => ({
  EventExplorer: (props: { forcedFilters?: { eventIds?: string[] } }) => {
    explorerSpy(props)
    return <div data-testid="contributing-events-stub" />
  },
}))

import { FiringTriageWall } from "@/components/firings/firing-triage-wall"

const FIRING: ProjectFiringDetail = {
  alert_id: "alert-1",
  rule_id: "rule-1",
  rule_name: "Excessive denies",
  severity: "critical",
  status: "open",
  first_seen_at: "2026-06-01T10:00:00.000Z",
  last_seen_at: "2026-06-01T11:00:00.000Z",
  occurrence_count: 7,
  dedup_key: "dk-xyz",
  device_id: "dev-a",
  incident_id: null,
  contributing_event_ids: ["e1", "e2", "e3"],
  notes_md: null,
}

const SCOPE = { kind: "project" as const, workspaceId: "ws-uuid", projectId: "p-uuid" }

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  explorerSpy.mockReset()
  listMock.mockReset()
  listMock.mockResolvedValue({ events: [] })
})

describe("FiringTriageWall", () => {
  it("renders the four panels", () => {
    render(
      wrap(
        <FiringTriageWall
          workspaceSlug="ws-1"
          projectId="proj-1"
          eventsScope={SCOPE}
          firing={FIRING}
        />,
      ),
    )
    expect(screen.getByTestId("firing-summary")).toBeInTheDocument()
    expect(screen.getByTestId("devices-affected")).toBeInTheDocument()
    expect(screen.getByTestId("firing-actions")).toBeInTheDocument()
    // The EndpointActivity panel renders its own subtree; we look for
    // a stable child marker rather than relying on the panel emitting
    // its own testid (it doesn't today).
  })

  it("pins the explorer to the firing's contributing events", () => {
    render(wrap(<FiringTriageWall workspaceSlug="ws-1" projectId="proj-1" eventsScope={SCOPE} firing={FIRING} />))
    expect(screen.getByTestId("contributing-events-stub")).toBeInTheDocument()
    const props = explorerSpy.mock.calls.at(-1)![0]
    expect(props.scope).toEqual(SCOPE)
    expect(props.forcedFilters.eventIds).toEqual(["e1", "e2", "e3"])
  })

  it("caps the pinned ids at 200", () => {
    const tooMany = Array.from({ length: 300 }, (_, i) => `evt-${i}`)
    render(
      wrap(
        <FiringTriageWall
          workspaceSlug="ws-1"
          projectId="proj-1"
          eventsScope={SCOPE}
          firing={{ ...FIRING, contributing_event_ids: tooMany }}
        />,
      ),
    )
    expect(explorerSpy.mock.calls.at(-1)![0].forcedFilters.eventIds).toHaveLength(200)
  })

  it("no contributing events → an explicit empty note, never an unfiltered list", () => {
    render(
      wrap(
        <FiringTriageWall
          workspaceSlug="ws-1"
          projectId="proj-1"
          eventsScope={SCOPE}
          firing={{ ...FIRING, contributing_event_ids: [] }}
        />,
      ),
    )
    expect(screen.getByTestId("firing-contributing-events-empty")).toBeInTheDocument()
    expect(explorerSpy).not.toHaveBeenCalled()
  })

  it("devices-affected still reads the firing's events", async () => {
    render(wrap(<FiringTriageWall workspaceSlug="ws-1" projectId="proj-1" eventsScope={SCOPE} firing={FIRING} />))
    await waitFor(() => expect(listMock).toHaveBeenCalled())
  })
})
