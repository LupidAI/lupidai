/**
 * W5-T2 — one source of truth for the agent's observed tool calls.
 *
 * Guarantees:
 *   1. Control-plane actions (`project.created`, `create_project`,
 *      `mint_api_key`, `vault_list_leases`) never appear as tool calls: the
 *      observed card reads the tool-call-only rollup, never the generic
 *      per-tool audit aggregate that lists every audit row with a `tool`.
 *   2. "Observed tool calls" and "Tools to declare" share one query (one
 *      request) and show the same tools and the same count.
 *   3. The tool-call event-type list matches the API's set.
 *   4. Titles are the glossary titles; empty panels are one line.
 */
import { render, screen, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { CustomerToolUsageResponse, DeclaredToolCandidatesResponse } from "@/lib/types"

const candidatesMock = vi.fn<(ws: string, p: string, id: string) => Promise<DeclaredToolCandidatesResponse>>()
const customerToolsMock = vi.fn<() => Promise<CustomerToolUsageResponse>>()

vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      declaredToolsCandidates: (ws: string, p: string, id: string) => candidatesMock(ws, p, id),
      promoteDeclaredTools: vi.fn(),
    },
    audit: {
      customerTools: () => customerToolsMock(),
    },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", isLoading: false }),
}))

vi.mock("@/hooks/use-proposal-outcome-toast", () => ({
  handleProposalOutcome: vi.fn(),
}))

import { ObservedToolsPanel } from "@/components/agent/observed-tools-panel"
import { PromoteCandidatesPanel } from "@/components/agent/promote-candidates-panel"
import {
  TOOL_CALL_EVENT_TYPES,
  isToolCallEventType,
  observedToolCallsActivityHref,
} from "@/hooks/use-observed-tool-calls"
import { filtersFromSearchParams } from "@/lib/events"

const CONTROL_PLANE = ["project.created", "create_project", "mint_api_key", "vault_list_leases"]

// What the unfiltered per-tool aggregate returned on the live r06 project:
// every row is a console/admin action, none is a tool the agent called.
const CUSTOMER_TOOLS: CustomerToolUsageResponse = {
  project_id: "p1",
  page_count: 1,
  limit: 50,
  tools: CONTROL_PLANE.map((tool) => ({
    tool,
    event_count: 1,
    denied_count: 0,
    distinct_sessions: 1,
    last_seen_at: "2026-11-12T21:43:00Z",
  })),
}

const CANDIDATES: DeclaredToolCandidatesResponse = {
  agent_id: "agent-1",
  declared_tools: ["search_docs"],
  drift_count: 2,
  candidates: [
    {
      tool: "search_docs",
      event_count: 12,
      denied_count: 0,
      distinct_sessions: 3,
      last_seen_at: "2026-11-12T21:43:00Z",
      already_declared: true,
      drift: false,
    },
    {
      tool: "send_email",
      event_count: 4,
      denied_count: 2,
      distinct_sessions: 2,
      last_seen_at: "2026-11-12T21:40:00Z",
      already_declared: false,
      drift: true,
    },
    {
      tool: "read_file",
      event_count: 1,
      denied_count: 0,
      distinct_sessions: 1,
      last_seen_at: "2026-11-12T21:30:00Z",
      already_declared: false,
      drift: true,
    },
  ],
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const props = { wsId: "ws1", pId: "p1", agentId: "agent-1", enabled: true }

describe("observed tool calls — single source", () => {
  beforeEach(() => {
    customerToolsMock.mockResolvedValue(CUSTOMER_TOOLS)
  })
  afterEach(() => {
    candidatesMock.mockReset()
    customerToolsMock.mockReset()
  })

  it("never lists control-plane actions as tool calls", async () => {
    candidatesMock.mockResolvedValue(CANDIDATES)
    render(wrap(<ObservedToolsPanel {...props} />))

    const list = await screen.findByTestId("observed-tools-list")
    for (const action of CONTROL_PLANE) {
      expect(within(list).queryByText(action)).toBeNull()
      expect(screen.queryByTestId(`observed-tool-row-${action}`)).toBeNull()
    }
    expect(screen.getByTestId("observed-tool-row-search_docs")).toBeInTheDocument()
    expect(screen.getByTestId("observed-tool-row-send_email")).toBeInTheDocument()
    // The unfiltered aggregate is not read at all.
    expect(customerToolsMock).not.toHaveBeenCalled()
  })

  it("shows one line, not control-plane rows, when the agent made no tool calls", async () => {
    candidatesMock.mockResolvedValue({ agent_id: "agent-1", declared_tools: [], drift_count: 0, candidates: [] })
    render(wrap(<ObservedToolsPanel {...props} />))

    const empty = await screen.findByTestId("observed-tools-empty")
    expect(empty.textContent).toBe("No tool calls observed yet.")
    expect(screen.queryByTestId("observed-tools-list")).toBeNull()
    for (const action of CONTROL_PLANE) expect(screen.queryByText(action)).toBeNull()
    // Explanations live in the info popover, not a paragraph in the body.
    const content = screen.getByTestId("observed-tools-panel-content")
    expect(content.querySelectorAll("p")).toHaveLength(1)
  })

  it("observed and to-declare cards share one request and agree on the count", async () => {
    candidatesMock.mockResolvedValue(CANDIDATES)
    render(
      wrap(
        <>
          <ObservedToolsPanel {...props} />
          <PromoteCandidatesPanel {...props} />
        </>,
      ),
    )

    const observed = await screen.findByTestId("observed-tools-list")
    const toDeclare = await screen.findByTestId("promote-candidates-list")
    expect(candidatesMock).toHaveBeenCalledTimes(1)

    const observedTools = within(observed).getAllByRole("listitem").map((li) => li.getAttribute("data-testid")?.replace("observed-tool-row-", ""))
    const declareTools = within(toDeclare).getAllByRole("listitem").map((li) => li.getAttribute("data-testid")?.replace("promote-candidate-", ""))
    expect(observedTools).toEqual(declareTools)

    // Header counts agree: 3 tools observed in both cards; 2 not declared.
    expect(within(screen.getByTestId("observed-tools-panel")).getByText("3")).toBeInTheDocument()
    expect(within(screen.getByTestId("promote-candidates-panel")).getByText("3 observed")).toBeInTheDocument()
    expect(screen.getByTestId("drift-count").textContent).toContain("2 not declared")
    expect(screen.getByTestId("promote-tag-drift-send_email")).toBeInTheDocument()
    expect(screen.getByTestId("promote-tag-declared-search_docs")).toBeInTheDocument()
    expect(screen.getByTestId("promote-selected-btn")).toBeDisabled()
  })

  it("uses the glossary titles in sentence case", async () => {
    candidatesMock.mockResolvedValue(CANDIDATES)
    render(
      wrap(
        <>
          <ObservedToolsPanel {...props} />
          <PromoteCandidatesPanel {...props} />
        </>,
      ),
    )
    expect(await screen.findByRole("heading", { name: "Observed tool calls" })).toBeInTheDocument()
    expect(screen.getByRole("heading", { name: "Tools to declare" })).toBeInTheDocument()
    expect(screen.queryByText(/Tools \(observed\)/i)).toBeNull()
  })
})

describe("tool-call event types", () => {
  it("matches the API's TOOL_CALL_EVENT_TYPES set", () => {
    expect([...TOOL_CALL_EVENT_TYPES]).toEqual([
      "llm_tool_call_observed",
      "llm_tool_call_allowed",
      "llm_tool_call_blocked",
      "mcp_tool_call",
    ])
  })

  it("rejects control-plane and model event types", () => {
    for (const t of ["project.created", "create_project", "mint_api_key", "revision_approve", "llm_call", "", null, undefined]) {
      expect(isToolCallEventType(t)).toBe(false)
    }
    expect(isToolCallEventType("mcp_tool_call")).toBe(true)
    expect(isToolCallEventType("llm_tool_call_blocked")).toBe(true)
  })

  it("links Activity filtered to this agent's tool-call events", () => {
    const href = observedToolCallsActivityHref("ws1", "p1", "agent-1")
    const url = new URL(href, "http://x")
    expect(url.pathname).toBe("/workspaces/ws1/projects/p1/audit")
    expect(url.searchParams.get("agent")).toBe("agent-1")
    expect(url.searchParams.get("event_type")?.split(",")).toEqual([...TOOL_CALL_EVENT_TYPES])
  })

  it("gives the Activity link an explicit window instead of Activity's 7d default", () => {
    const now = Date.parse("2026-11-13T12:00:00Z")
    const url = new URL(observedToolCallsActivityHref("ws1", "p1", "agent-1", [], now), "http://x")
    const from = url.searchParams.get("from")
    expect(from).not.toBeNull()
    // ~30 days back (floored to the minute, minus one minute of slack).
    const days = (now - Date.parse(from as string)) / 86_400_000
    expect(days).toBeGreaterThanOrEqual(30)
    expect(days).toBeLessThan(30.01)
    // The audit page parses it (filtersFromSearchParams accepts `from`).
    expect(filtersFromSearchParams(url.searchParams).from).toBe(from)
  })

  it("widens the window to cover a tool last called before the default window", () => {
    const now = Date.parse("2026-11-13T12:00:00Z")
    const old = "2026-08-01T09:30:15Z" // ~104 days back
    const href = observedToolCallsActivityHref(
      "ws1",
      "p1",
      "agent-1",
      [{ last_seen_at: "2026-11-12T00:00:00Z" }, { last_seen_at: old }, { last_seen_at: "garbage" }],
      now,
    )
    const from = new URL(href, "http://x").searchParams.get("from") as string
    expect(Date.parse(from)).toBeLessThanOrEqual(Date.parse(old))
    expect(Date.parse(old) - Date.parse(from)).toBeLessThan(2 * 60_000)
  })
})
