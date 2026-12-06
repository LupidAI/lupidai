/**
 * R12c (issue #4 WS3–WS6) — the shared EventExplorer: server-side filters,
 * facets, keyset paging, live `after=` polling that appends, distinct
 * empty / error states, readable rows and actionable detail links. Mounted
 * through the tenant audit page so the page wiring is covered too.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { UnifiedEvent, UnifiedPage } from "@/lib/events"

const { listMock } = vi.hoisted(() => ({ listMock: vi.fn() }))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "t1" } }, status: "authenticated" }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock("@/components/action-gate", () => ({
  ActionGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))
vi.mock("@/lib/api", () => ({ api: { events: { list: listMock } } }))

import TenantAuditPage from "@/app/(dashboard)/tenant/audit/page"
import { EventExplorer, eventLinks } from "@/components/events/event-explorer"

function ev(id: string, over: Partial<UnifiedEvent> = {}): UnifiedEvent {
  return {
    id,
    ts: "2026-06-01T11:00:00.000Z",
    plane: "sdk",
    event_type: "tool_use_denied",
    summary: `Denied tool ${id}`,
    outcome: "denied",
    agent_id: "11111111-1111-1111-1111-111111111111",
    agent_name: "Support Bot",
    workspace_id: "w1",
    workspace_name: "Alpha",
    project_id: "p1",
    project_name: "Helpdesk",
    reason: "forbid: no shell",
    raw: { secret: "raw-json" },
    cursor: `c_${id}`,
    ...over,
  }
}

function page(events: UnifiedEvent[], over: Partial<UnifiedPage> = {}): UnifiedPage {
  return {
    events,
    next_cursor: null,
    head_cursor: events[0]?.cursor ?? null,
    total: events.length,
    facets: {
      plane: [
        { value: "sdk", count: 40 },
        { value: "endpoint", count: 2 },
      ],
      event_type: [{ value: "tool_use_denied", count: 42 }],
      outcome: [{ value: "denied", count: 42 }],
      agent: [{ value: "11111111-1111-1111-1111-111111111111", count: 42, label: "Support Bot" }],
      device: [],
      severity: [],
    },
    ...over,
  }
}

function renderUi(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

const lastParams = () => listMock.mock.calls.at(-1)![1] as URLSearchParams

beforeEach(() => {
  listMock.mockReset()
})
afterEach(() => {
  vi.useRealTimers()
})

describe("EventExplorer", () => {
  it("tenant page: every plane in one list with names, project, reason and server totals", async () => {
    listMock.mockResolvedValue(page([ev("1"), ev("2", { plane: "endpoint", device_id: "d1", device_name: "laptop-7", agent_id: null, agent_name: null })], { total: 42 }))
    renderUi(<TenantAuditPage />)

    const list = await screen.findByTestId("events-list")
    expect(listMock.mock.calls[0][0]).toEqual({ kind: "tenant" })
    expect(listMock.mock.calls[0][1].get("facets")).toBe("true")
    expect(within(list).getByText("Denied tool 1")).toBeInTheDocument()
    expect(within(list).getAllByText(/Support Bot/).length).toBeGreaterThan(0)
    expect(within(list).getByText(/laptop-7/)).toBeInTheDocument()
    expect(screen.getByTestId("event-reason-1")).toHaveTextContent("forbid: no shell")
    expect(screen.getByTestId("event-project-1")).toHaveTextContent("Alpha / Helpdesk")
    // Absolute date + time, never just "14:32".
    expect(screen.getByTestId("event-row-1").querySelector("time")?.textContent).toMatch(/2026/)
    // Exact server total, not the loaded row count.
    expect(screen.getByTestId("events-total")).toHaveTextContent("42 events")
    // Server-side facet counts.
    expect(screen.getByTestId("facet-plane-sdk")).toHaveTextContent("40")
    expect(screen.getByTestId("facet-agent-11111111-1111-1111-1111-111111111111")).toHaveTextContent("Support Bot")
  })

  it("facet clicks and search re-query the SERVER", async () => {
    listMock.mockResolvedValue(page([ev("1")]))
    renderUi(<EventExplorer scope={{ kind: "workspace", workspaceId: "w1" }} liveDefault={false} />)
    await screen.findByTestId("events-list")

    fireEvent.click(screen.getByTestId("facet-plane-endpoint"))
    await waitFor(() => expect(lastParams().get("plane")).toBe("endpoint"))
    expect(screen.getByTestId("events-active-filters")).toHaveTextContent("Endpoint")

    fireEvent.change(screen.getByTestId("events-search"), { target: { value: "rm -rf" } })
    await waitFor(() => expect(lastParams().get("q")).toBe("rm -rf"), { timeout: 2000 })

    fireEvent.click(screen.getByTestId("events-include-simulated"))
    await waitFor(() => expect(lastParams().get("include_simulated")).toBe("true"))
  })

  it("forced filters are always sent and cannot be removed", async () => {
    listMock.mockResolvedValue(page([ev("1")]))
    renderUi(
      <EventExplorer
        scope={{ kind: "project", workspaceId: "w1", projectId: "p1" }}
        forcedFilters={{ devices: ["d9"], dims: { customer: "acme" } }}
        liveDefault={false}
      />,
    )
    await screen.findByTestId("events-list")
    expect(lastParams().get("device_id")).toBe("d9")
    expect(lastParams().get("dim[customer]")).toBe("acme")
    fireEvent.click(screen.getByTestId("events-clear"))
    await waitFor(() => expect(lastParams().get("device_id")).toBe("d9"))
  })

  it("Load older pages by keyset cursor and appends", async () => {
    listMock
      .mockResolvedValueOnce(page([ev("2")], { next_cursor: "c_2", total: 2 }))
      .mockResolvedValueOnce(page([ev("1")], { next_cursor: null, total: 2, facets: null }))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    fireEvent.click(await screen.findByTestId("events-load-older"))
    await screen.findByTestId("event-row-1")
    expect(lastParams().get("before")).toBe("c_2")
    expect(lastParams().has("facets")).toBe(false)
    expect(screen.getByTestId("event-row-2")).toBeInTheDocument()
    expect(screen.queryByTestId("events-load-older")).toBeNull()
  })

  it("live mode polls after=<head> and prepends only new rows", async () => {
    listMock.mockResolvedValueOnce(page([ev("1")], { head_cursor: "c_1" }))
    listMock.mockResolvedValue(page([ev("2")], { head_cursor: "c_2", facets: null }))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} />)
    await screen.findByTestId("event-row-1")
    await waitFor(() => expect(screen.getByTestId("event-row-2")).toBeInTheDocument(), { timeout: 3000 })
    const liveCall = listMock.mock.calls.find((c) => (c[1] as URLSearchParams).get("after") === "c_1")
    expect(liveCall).toBeDefined()
    const rows = within(screen.getByTestId("events-list")).getAllByRole("button")
    expect(rows[0]).toHaveAttribute("data-testid", "event-row-2")
    expect(screen.getByTestId("events-total")).toHaveTextContent("2 events")
  })

  it("an empty view in live mode re-polls until the first events arrive", async () => {
    listMock.mockResolvedValueOnce(page([], { total: 0, head_cursor: null, facets: null }))
    listMock.mockResolvedValue(page([ev("first")]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} initialFilters={{ range: "all" }} />)
    expect(await screen.findByTestId("events-empty")).toBeInTheDocument()
    expect(await screen.findByTestId("event-row-first", undefined, { timeout: 7000 })).toBeInTheDocument()
  }, 10_000)

  it("tells 'no events yet' apart from 'filtered out'", async () => {
    listMock.mockResolvedValue(page([], { total: 0, facets: null }))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} initialFilters={{ range: "all" }} liveDefault={false} />)
    expect(await screen.findByTestId("events-empty")).toHaveTextContent(/No events yet/)

    listMock.mockResolvedValue(page([], { total: 0, facets: null }))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} initialFilters={{ range: "all", outcomes: ["denied"] }} liveDefault={false} />)
    await waitFor(() => expect(screen.getAllByTestId("events-empty").at(-1)).toHaveTextContent(/No events match/))
  })

  it("a failed query is an error state with retry, never an empty list", async () => {
    listMock.mockRejectedValueOnce(new Error("events: response failed validation"))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    expect(await screen.findByTestId("events-error")).toHaveTextContent("failed validation")
    expect(screen.queryByTestId("events-empty")).toBeNull()
    listMock.mockResolvedValue(page([ev("1")]))
    await act(async () => {
      fireEvent.click(screen.getByText("Retry"))
    })
    expect(await screen.findByTestId("event-row-1")).toBeInTheDocument()
  })

  it("detail sheet shows decision fields and actionable links", async () => {
    listMock.mockResolvedValue(page([ev("1", { session_id: "sess-1", policy_hash: "abc123", device_id: "d1" })]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    fireEvent.click(await screen.findByTestId("event-row-1"))
    const detail = await screen.findByTestId("event-detail")
    expect(within(detail).getByTestId("event-detail-summary")).toHaveTextContent("Denied tool 1")
    expect(within(detail).getByText("forbid: no shell")).toBeInTheDocument()
    expect(within(detail).getByTestId("event-link-session")).toHaveAttribute("href", "/workspaces/w1/projects/p1/sessions?session=sess-1")
    expect(within(detail).getByTestId("event-link-policy")).toHaveAttribute("href", "/workspaces/w1/projects/p1/policies")
    expect(within(detail).getByTestId("event-link-device")).toHaveAttribute("href", "/workspaces/w1/projects/p1/devices/d1")
  })
})

describe("EventExplorer deep links", () => {
  it("a link to one event filters by id on the server and opens it", async () => {
    listMock.mockResolvedValue(page([ev("e1")]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} initialFilters={{ eventIds: ["e1"], range: "all" }} liveDefault={false} />)
    expect(await screen.findByTestId("event-detail-summary")).toHaveTextContent("Denied tool e1")
    expect(lastParams().get("event_id")).toBe("e1")
    expect(lastParams().has("from")).toBe(false)
  })
})

describe("eventLinks", () => {
  it("links nothing without a project and HITL events to approvals", () => {
    expect(eventLinks(ev("1", { project_id: null }))).toEqual([])
    const links = eventLinks(ev("1", { event_type: "hitl_required", outcome: "pending" }))
    expect(links.map((l) => l.testId)).toContain("event-link-hitl")
  })
})

describe("EventExplorer — UX overhaul W3-T4", () => {
  const burst = (n: number) =>
    Array.from({ length: n }, (_, i) =>
      ev(`b${i}`, {
        ts: `2026-06-01T11:${String(59 - i).padStart(2, "0")}:00.000Z`,
        plane: "endpoint",
        event_type: "endpoint_identity_unresolved",
        summary: "unidentified agent process",
        outcome: "observed",
        severity: "medium",
        agent_id: null,
        agent_name: null,
        device_id: "d1",
        device_name: "laptop-7",
        reason: null,
      }),
    )

  it("asPageHeader renders the title as the page h1; embedded explorers keep an h2", async () => {
    listMock.mockResolvedValue(page([ev("1")]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} title="Events" asPageHeader liveDefault={false} />)
    await screen.findByTestId("events-list")
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Events")
    expect(screen.getByTestId("event-explorer-header")).toBeInTheDocument()

    listMock.mockResolvedValue(page([ev("2")]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} title="Agent activity" liveDefault={false} testId="embedded" />)
    await screen.findByTestId("event-row-2")
    expect(screen.getByRole("heading", { level: 2, name: "Agent activity" })).toBeInTheDocument()
  })

  it("rows: a sticky column header, a left rule by outcome, the humanised type with the raw type in title, and a StatusBadge outcome", async () => {
    listMock.mockResolvedValue(
      page([
        ev("deny", { outcome: "denied", severity: "high" }),
        ev("hold", { outcome: "pending", event_type: "hitl_required" }),
        ev("ok", { outcome: "allowed", event_type: "tool_invoked" }),
      ]),
    )
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    const list = await screen.findByTestId("events-list")
    expect(screen.getByTestId("events-list-header")).toHaveTextContent(/Time.*Event.*Agent \/ Device.*Outcome.*Severity/)
    // Denied / pending rows are identifiable without reading: intent on the row + danger/warn rule.
    const rule = (id: string) => screen.getByTestId(`event-row-${id}`).closest("li")
    expect(rule("deny")).toHaveAttribute("data-outcome-intent", "danger")
    expect(rule("deny")?.className).toContain("border-l-status-danger-fg")
    expect(rule("hold")).toHaveAttribute("data-outcome-intent", "pending")
    expect(rule("hold")?.className).toContain("border-l-status-warn-fg")
    expect(rule("ok")?.className).toContain("border-l-transparent")
    expect(screen.getByTestId("event-outcome-deny")).toHaveTextContent("Blocked")
    expect(screen.getByTestId("event-outcome-hold")).toHaveTextContent("Awaiting approval")
    // Summary first, humanised type second with the raw type on hover.
    expect(within(list).getByTitle("tool_use_denied")).toHaveTextContent("Tool call blocked")
    expect(within(list).getByTitle("hitl_required")).toHaveTextContent("Approval required")
    // Severity as a dot badge.
    expect(within(screen.getByTestId("event-row-deny")).getByText("High")).toBeInTheDocument()
    // Agent via EntityLink: the name leads, never the raw id.
    expect(within(screen.getByTestId("event-row-deny")).getAllByText("Support Bot").length).toBeGreaterThan(0)
    expect(within(list).queryByText("11111111-1111-1111-1111-111111111111")).toBeNull()
  })

  it("collapses 18 identical consecutive rows into one ×18 row that expands in place", async () => {
    listMock.mockResolvedValue(page([ev("first"), ...burst(18), ev("last")], { total: 20 }))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    const list = await screen.findByTestId("events-list")
    // 1 + 1 (burst) + 1 top-level rows.
    expect(list.querySelectorAll(":scope > li").length).toBe(3)
    expect(screen.getByTestId("event-burst-count-b0")).toHaveTextContent("×18")
    expect(screen.queryByTestId("event-row-b5")).toBeNull()
    // The time cell is a range.
    const toggle = screen.getByTestId("event-burst-toggle-b0")
    expect(toggle.querySelector("time")?.textContent).toMatch(/–/)
    expect(toggle).toHaveAttribute("aria-expanded", "false")

    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-expanded", "true")
    expect(within(screen.getByTestId("event-burst-rows-b0")).getAllByRole("listitem")).toHaveLength(18)
    // The header badge has its own id, so the head event's outcome id is unique once expanded.
    expect(screen.getByTestId("event-burst-outcome-b0")).toBeInTheDocument()
    expect(screen.getAllByTestId("event-outcome-b0")).toHaveLength(1)
    // Expanded rows open the detail sheet like any row.
    fireEvent.click(screen.getByTestId("event-row-b5"))
    expect(await screen.findByTestId("event-detail-summary")).toHaveTextContent("unidentified agent process")
  })

  it("the outcome bar and histogram sit above the list; a bucket click sets the window on the server", async () => {
    listMock.mockResolvedValue(
      page([ev("a", { ts: "2026-06-01T11:00:00.000Z" }), ev("b", { ts: "2026-06-01T10:00:00.000Z", outcome: "allowed" })], {
        facets: {
          plane: [],
          event_type: [],
          outcome: [
            { value: "denied", count: 5 },
            { value: "allowed", count: 7 },
          ],
          agent: [],
          device: [],
          severity: [],
        },
      }),
    )
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    await screen.findByTestId("events-list")
    expect(screen.getByTestId("events-summary")).toHaveTextContent(/Based on the 2 most recent events loaded/)
    expect(screen.getByTestId("events-outcome-bar-legend-blocked")).toHaveTextContent("5")
    expect(screen.getByTestId("events-outcome-bar-legend-allowed")).toHaveTextContent("7")

    // Clicking a segment applies the outcome facet.
    fireEvent.click(within(screen.getByTestId("events-outcome-bar-legend-blocked")).getByRole("button"))
    await waitFor(() => expect(lastParams().get("outcome")).toBe("denied"))

    // Brushing one histogram bucket sets from/to.
    fireEvent.pointerDown(await screen.findByTestId("events-volume-bucket-0"), { button: 0 })
    fireEvent.pointerUp(window)
    await waitFor(() => expect(lastParams().get("to")).not.toBeNull())
    const from = lastParams().get("from") as string
    const to = lastParams().get("to") as string
    expect(Date.parse(from)).toBeLessThan(Date.parse(to))
    expect(screen.getByTestId("events-window-chip")).toBeInTheDocument()
    expect(screen.getByTestId("events-range")).toHaveValue("custom")
  })

  it("facets: human labels with raw tooltips, severity worst-first, an Only action and the Attention group", async () => {
    listMock.mockResolvedValue(
      page([ev("1")], {
        facets: {
          plane: [{ value: "sdk", count: 3 }],
          event_type: [{ value: "endpoint_identity_unresolved", count: 3 }],
          outcome: [
            { value: "allowed", count: 2 },
            { value: "denied", count: 1 },
            { value: "pending", count: 4 },
          ],
          agent: [],
          device: [],
          severity: [
            { value: "low", count: 1 },
            { value: "critical", count: 2 },
            { value: "high", count: 3 },
          ],
        },
      }),
    )
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    await screen.findByTestId("events-list")
    const facets = screen.getByTestId("events-facets")
    expect(screen.getByTestId("facet-event_type-endpoint_identity_unresolved")).toHaveTextContent("Unidentified agent process")
    expect(screen.getByTestId("facet-event_type-endpoint_identity_unresolved")).toHaveAttribute("title", "endpoint_identity_unresolved")
    expect(screen.getByTestId("facet-outcome-denied")).toHaveTextContent("Blocked")
    // No mono-uppercase section labels.
    expect(within(facets).getByText("Event type").className).not.toMatch(/uppercase|font-mono/)
    // Severity sorted worst first.
    const sev = within(facets)
      .getAllByTestId(/^facet-severity-/)
      .map((b) => b.textContent)
    expect(sev[0]).toMatch(/^Critical/)
    expect(sev[1]).toMatch(/^High/)
    expect(sev[2]).toMatch(/^Low/)
    // Attention group counts + apply.
    expect(screen.getByTestId("facet-attention-blocked")).toHaveTextContent("1")
    expect(screen.getByTestId("facet-attention-pending")).toHaveTextContent("4")
    expect(screen.getByTestId("facet-attention-high")).toHaveTextContent("5")
    fireEvent.click(screen.getByTestId("facet-attention-high"))
    await waitFor(() => expect(lastParams().get("severity")?.split(",").sort()).toEqual(["critical", "high"]))
    // "Only" replaces the list with that single value.
    fireEvent.click(await screen.findByTestId("facet-only-outcome-pending"))
    await waitFor(() => expect(lastParams().get("outcome")).toBe("pending"))
    fireEvent.click(await screen.findByTestId("facet-only-outcome-allowed"))
    await waitFor(() => expect(lastParams().get("outcome")).toBe("allowed"))
  })

  it("toolbar: view controls, a divider, then Export CSV and scope tools; test-ids unchanged", async () => {
    listMock.mockResolvedValue(page([ev("1")]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} tools={<span data-testid="scope-tools">tools</span>} />)
    await screen.findByTestId("events-list")
    const toolbar = screen.getByTestId("events-toolbar")
    expect(within(toolbar).getByRole("group", { name: "View" })).toContainElement(screen.getByTestId("events-range"))
    expect(within(toolbar).getByRole("group", { name: "View" })).toContainElement(screen.getByTestId("events-live-toggle"))
    expect(screen.getByTestId("events-export-csv")).toHaveTextContent("Export CSV")
    expect(within(toolbar).getByTestId("scope-tools")).toBeInTheDocument()
    for (const id of ["events-search", "events-tz-toggle", "events-include-simulated", "events-total", "events-facets-toggle"]) {
      expect(screen.getByTestId(id)).toBeInTheDocument()
    }
  })
})

describe("EventExplorer — W3P-T3 review fixes", () => {
  it("the row grid is a container query on the list column, not a viewport breakpoint, with a real Event minimum", async () => {
    listMock.mockResolvedValue(page([ev("a"), ev("b", { outcome: "allowed" })]))
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    const list = await screen.findByTestId("events-list")
    const header = screen.getByTestId("events-list-header")
    const row = screen.getByTestId("event-row-a")
    // The list column (grandparent of the card) is the query container.
    const container = list.closest(".\\@container\\/events")
    expect(container).not.toBeNull()
    expect(container).toContainElement(header)
    // Header and rows switch on at @3xl of that container; nothing keys off `md:`.
    for (const el of [header, row]) {
      expect(el.className).toContain("@3xl/events:grid-cols-[10rem_minmax(12rem,1fr)_minmax(8rem,11rem)_7.5rem_6rem]")
      expect(el.className).not.toMatch(/\bmd:grid/)
    }
    expect(header.className).toContain("@3xl/events:grid")
    expect(row.className).toContain("@3xl/events:items-center")
  })

  it("the histogram wrapper contains the sr-only table with table-fixed and does not clip, so the bucket tooltip is never cut off", async () => {
    listMock.mockResolvedValue(
      page([ev("a", { ts: "2026-06-01T11:00:00.000Z" }), ev("b", { ts: "2026-06-01T10:00:00.000Z", outcome: "allowed" })]),
    )
    renderUi(<EventExplorer scope={{ kind: "tenant" }} liveDefault={false} />)
    const volume = await screen.findByTestId("events-volume")
    const wrapper = volume.parentElement
    // The sr-only table is what used to widen <main>; table-layout: fixed
    // keeps its 1px width without any overflow clip on the wrapper.
    expect(wrapper?.className).toContain("[&_table.sr-only]:table-fixed")
    expect(wrapper?.className).not.toMatch(/\boverflow-/)
    expect(wrapper?.className).toContain("min-w-0")
    expect(wrapper?.querySelector("table.sr-only")).not.toBeNull()
  })
})
