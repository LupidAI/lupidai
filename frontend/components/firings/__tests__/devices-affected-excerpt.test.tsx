/**
 * DevicesAffectedExcerpt — render tests.
 *
 * Phase 4.5 Task 4.5.1. Pulls activity rows for the firing's
 * `contributing_event_ids` via `api.activity.list({ event_id_in: ... })`
 * and groups them by `device_id` into a top-5 list.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  ActivityResponse,
  ActivityRow,
  EndpointActivityScope,
  ProjectFiringDetail,
} from "@/lib/types"

// ─── Mocks ──────────────────────────────────────────────────────────────────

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

import { DevicesAffectedExcerpt } from "@/components/firings/devices-affected-excerpt"

// ─── Fixtures ───────────────────────────────────────────────────────────────

function row(over: Partial<ActivityRow> = {}): ActivityRow {
  return {
    event_id: "ev-1",
    ts: "2026-06-01T10:00:00.000Z",
    device_id: "dev-a",
    kind: "request",
    sni: null,
    prompt_preview: null,
    verdict: null,
    process_path: null,
    process_pid: null,
    process_uid: null,
    tier: null,
    policy_hash: null,
    decision_source: null,
    advice: null,
    firings: [],
    ...over,
  }
}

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
  device_id: null,
  incident_id: null,
  contributing_event_ids: ["e1", "e2", "e3", "e4"],
  notes_md: null,
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  listMock.mockReset()
})

describe("DevicesAffectedExcerpt", () => {
  it("renders one row per distinct device_id ordered by event count", async () => {
    listMock.mockResolvedValue({
      events: [
        row({ event_id: "e1", device_id: "dev-a" }),
        row({ event_id: "e2", device_id: "dev-a" }),
        row({ event_id: "e3", device_id: "dev-b" }),
        row({ event_id: "e4", device_id: "dev-a" }),
      ],
    })

    render(
      wrap(
        <DevicesAffectedExcerpt
          firing={FIRING}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )

    // Wait for the query to settle.
    await waitFor(() => expect(listMock).toHaveBeenCalled())

    const rows = await screen.findAllByTestId(/^devices-affected-row-/)
    expect(rows).toHaveLength(2)
    // dev-a should be first (3 events) — top-N is ordered by event count
    // descending.
    expect(rows[0]).toHaveAttribute("data-device-id", "dev-a")
    expect(rows[1]).toHaveAttribute("data-device-id", "dev-b")
  })

  it("threads contributing_event_ids through the activity filter", async () => {
    listMock.mockResolvedValue({ events: [] })

    render(
      wrap(
        <DevicesAffectedExcerpt
          firing={FIRING}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )

    await waitFor(() => expect(listMock).toHaveBeenCalled())

    const [scope, filters] = listMock.mock.calls[0]
    expect(scope).toEqual({
      kind: "project",
      workspaceId: "ws-1",
      projectId: "proj-1",
    })
    expect(filters).toMatchObject({
      event_id_in: ["e1", "e2", "e3", "e4"],
    })
  })

  it("renders an empty-state when contributing_event_ids is empty", () => {
    listMock.mockResolvedValue({ events: [] })
    render(
      wrap(
        <DevicesAffectedExcerpt
          firing={{ ...FIRING, contributing_event_ids: [] }}
          workspaceId="ws-1"
          projectId="proj-1"
        />,
      ),
    )
    expect(screen.getByTestId("devices-affected-empty")).toBeInTheDocument()
    // The query should not have fired — nothing to look up.
    expect(listMock).not.toHaveBeenCalled()
  })
})
