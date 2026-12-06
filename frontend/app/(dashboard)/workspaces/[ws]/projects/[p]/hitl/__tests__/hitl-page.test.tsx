/**
 * OPEN-25 — HITL page SSE credentials + query-key alignment tests.
 *
 * Covers:
 *   1. `new EventSource` is constructed with `{ withCredentials: true }`.
 *   2. A successful `decide` mutation from `HitlCard` invalidates the
 *      `hitlKeys.root(ws, p)` prefix (which busts `hitlKeys.list`).
 *   3. An SSE `onmessage` event invalidates the `hitlKeys.root(ws, p)` prefix.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import { hitlKeys } from "@/lib/query-keys"
import type { HitlResponse, Project } from "@/lib/types"

// ───────────────────────── mocks ─────────────────────────

const WS = "ws-1"
const PROJECT = "proj-1"
const AGENT = "agent-abcdef12-3456"

const project: Project = {
  project_id: PROJECT,
  workspace_id: WS,
  tenant_id: "t-1",
  name: "Proj",
  slug: "proj",
  archetype: "general" as Project["archetype"],
  agent_id: AGENT,
  created_at: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:00:00.000Z",
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project,
    effectiveAddons: { addons: {} },
  }),
}))

// PermissionGate consumes useAuth — grant operator so the approve/deny
// buttons render.
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: "operator",
    isSuperAdmin: false,
    isOwner: false,
    isAdmin: false,
    isOperator: true,
    isViewer: true,
  }),
}))

// Approve/deny are gated on the approve-class action the decide route
// requires. Tests flip this set to model an approver vs a viewer.
let grantedActions = new Set<string>(["ProjectHitlView", "ProjectRevisionApprove"])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: grantedActions,
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

const listMock = vi.fn<(...args: unknown[]) => Promise<HitlResponse>>()
const decideMock = vi.fn<(...args: unknown[]) => Promise<unknown>>()

vi.mock("@/lib/api", () => ({
  api: {
    hitl: {
      list: (...args: unknown[]) => listMock(...args),
      decide: (...args: unknown[]) => decideMock(...args),
    },
  },
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

// Capture EventSource constructions (url + options) so we can assert
// `withCredentials` and synthesise `onmessage`.
type Listener = (event: Event) => void

interface FakeEventSource {
  url: string
  withCredentials: boolean
  readyState: number
  onopen: (() => void) | null
  onerror: ((event: Event) => void) | null
  close: () => void
  addEventListener: (type: string, cb: Listener) => void
  /** Test helper: dispatch a default `message` frame. */
  emitMessage: () => void
}

let lastEventSource: FakeEventSource | null = null
let lastEventSourceInit: EventSourceInit | undefined
let eventSourceConstructed = 0

function MockEventSource(
  this: void,
  url: string,
  init?: EventSourceInit,
): FakeEventSource {
  const listeners = new Map<string, Set<Listener>>()
  const es: FakeEventSource = {
    url,
    withCredentials: init?.withCredentials ?? false,
    readyState: 1,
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
  lastEventSourceInit = init
  return es
}

import HitlPage from "../page"

// ──────────────────────── helpers ────────────────────────

function makeClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
}

function wrap(qc: QueryClient, children: ReactNode): ReactNode {
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function pendingRequest() {
  return {
    request_id: "req-1",
    agent_id: AGENT,
    tenant_id: "t-1",
    action: "send_email",
    resource: "mailer",
    context: {},
    created_at: new Date().toISOString(),
    status: "pending" as const,
  }
}

beforeEach(() => {
  listMock.mockReset()
  decideMock.mockReset()
  lastEventSource = null
  lastEventSourceInit = undefined
  eventSourceConstructed = 0
  ;(
    globalThis as unknown as {
      EventSource: new (url: string, init?: EventSourceInit) => FakeEventSource
    }
  ).EventSource = MockEventSource as unknown as new (
    url: string,
    init?: EventSourceInit,
  ) => FakeEventSource
  ;(
    globalThis as unknown as { EventSource: { CLOSED: number } }
  ).EventSource.CLOSED = 2
})

afterEach(() => {
  vi.useRealTimers()
})

// ───────────────────────── tests ─────────────────────────

describe("HitlPage", () => {
  it("opens the SSE stream with withCredentials: true", async () => {
    listMock.mockResolvedValue({ requests: [] })
    const qc = makeClient()
    render(wrap(qc, <HitlPage />))

    await waitFor(() => expect(eventSourceConstructed).toBe(1))
    expect(lastEventSourceInit).toEqual({ withCredentials: true })
    expect(lastEventSource?.withCredentials).toBe(true)
  })

  it("invalidates hitlKeys.root on a successful decide from HitlCard", async () => {
    listMock.mockResolvedValue({ requests: [pendingRequest()] })
    decideMock.mockResolvedValue({})

    const qc = makeClient()
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")
    qc.setQueryData(hitlKeys.list(WS, PROJECT), { requests: [] })

    render(wrap(qc, <HitlPage />))

    // Open the Approve confirmation dialog (the trigger button in the card),
    // then click the dialog's confirm action. Both carry the "Approve" label,
    // so the confirm action is the second matching button once the portal opens.
    const trigger = await screen.findByRole("button", { name: /Approve/ })
    fireEvent.click(trigger)

    const confirm = await waitFor(() => {
      const buttons = screen.getAllByRole("button", { name: /^Approve$/ })
      const action = buttons.find((b) => b !== trigger)
      if (!action) throw new Error("confirm action not yet rendered")
      return action
    })
    fireEvent.click(confirm)

    await waitFor(() => expect(decideMock).toHaveBeenCalledTimes(1))
    // HitlCard.onSuccess invalidates the scoped root prefix, which busts the
    // page list query (`hitlKeys.list`, a tuple-equal of `hitlKeys.root`) and
    // the inline-queue widget (a root-prefixed 4-tuple) in one call.
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: hitlKeys.root(WS, PROJECT),
      }),
    )
    expect(hitlKeys.list(WS, PROJECT)).toEqual(hitlKeys.root(WS, PROJECT))
  })

  it("hides approve/deny from a viewer who lacks the approve action", async () => {
    grantedActions = new Set<string>(["ProjectHitlView"])
    try {
      listMock.mockResolvedValue({ requests: [pendingRequest()] })
      const qc = makeClient()
      render(wrap(qc, <HitlPage />))

      // The pending request still renders for the viewer...
      await waitFor(() => expect(listMock).toHaveBeenCalled())
      await screen.findAllByText(/send.?email/i)
      // ...but there is nothing to click that the backend would refuse.
      expect(screen.queryByRole("button", { name: /^Approve$/ })).toBeNull()
      expect(screen.queryByRole("button", { name: /^Deny$/ })).toBeNull()
    } finally {
      grantedActions = new Set<string>(["ProjectHitlView", "ProjectRevisionApprove"])
    }
  })

  it("invalidates hitlKeys.root when an SSE message arrives", async () => {
    listMock.mockResolvedValue({ requests: [] })
    const qc = makeClient()
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")
    render(wrap(qc, <HitlPage />))

    await waitFor(() => expect(lastEventSource).not.toBeNull())
    invalidateSpy.mockClear()
    lastEventSource?.emitMessage()

    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: hitlKeys.root(WS, PROJECT),
    })
  })
})
