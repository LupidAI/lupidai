/**
 * OPEN-25 — InlineHitlQueue query-key alignment tests.
 *
 * Covers:
 *   1. Renders "No approvals pending." when the API returns an empty list.
 *   2. After a successful `decide` mutation, BOTH
 *      `hitlKeys.inlineQueue(ws, p)` and `hitlKeys.list(ws, p)` are
 *      invalidated (marked stale) via the shared `hitlKeys.root` prefix.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import { hitlKeys } from "@/lib/query-keys"
import type { EffectiveAddonsResponse, HitlResponse } from "@/lib/types"

// ───────────────────────── mocks ─────────────────────────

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

// `useEffectiveActions` drives `<ActionGate>`; grant the approve-class
// action the decide route requires so the approve/deny buttons render.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["ProjectHitlView", "ProjectRevisionApprove"]),
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

import { InlineHitlQueue } from "../inline-hitl-queue"

// `useHitlSse` constructs `new EventSource(...)`, which jsdom does not
// provide. A no-op stub keeps the widget mountable; the SSE behaviour
// itself is covered by `hooks/__tests__` + the HITL page test.
interface FakeEventSource {
  url: string
  withCredentials: boolean
  onerror: ((event: Event) => void) | null
  onopen: (() => void) | null
  readyState: number
  close: () => void
  addEventListener: (type: string, cb: (event: Event) => void) => void
}
function MockEventSource(
  this: void,
  url: string,
  init?: EventSourceInit,
): FakeEventSource {
  return {
    url,
    withCredentials: init?.withCredentials ?? false,
    onerror: null,
    onopen: null,
    readyState: 1,
    close: () => {},
    addEventListener: () => {},
  }
}

// ──────────────────────── fixtures ────────────────────────

const WS = "ws-1"
const PROJECT = "proj-1"
const AGENT = "agent-1"

function addons(enabled: boolean): EffectiveAddonsResponse {
  return {
    addons: {
      "addon.policy.hitl": enabled
        ? { enabled: true, source: "project", config: {} }
        : { enabled: false, source: "project", config: {} },
    },
  } as unknown as EffectiveAddonsResponse
}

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

beforeEach(() => {
  listMock.mockReset()
  decideMock.mockReset()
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

// ───────────────────────── tests ─────────────────────────

describe("InlineHitlQueue", () => {
  it("renders 'No approvals pending.' when the list is empty", async () => {
    listMock.mockResolvedValue({ requests: [] })
    const qc = makeClient()
    render(
      wrap(
        qc,
        <InlineHitlQueue
          projectId={PROJECT}
          agentId={AGENT}
          workspaceId={WS}
          effectiveAddons={addons(true)}
        />,
      ),
    )
    await waitFor(() =>
      expect(screen.getByTestId("hitl-queue-empty")).toBeInTheDocument(),
    )
    expect(screen.getByTestId("hitl-queue-empty")).toHaveTextContent(
      "No approvals pending.",
    )
  })

  it("invalidates both the inline-queue and the full list key on a successful decide", async () => {
    listMock.mockResolvedValue({
      requests: [
        {
          request_id: "req-1",
          agent_id: AGENT,
          tenant_id: "t-1",
          action: "send_email",
          resource: "mailer",
          context: {},
          created_at: new Date().toISOString(),
          status: "pending",
        },
      ],
    })
    decideMock.mockResolvedValue({})

    const qc = makeClient()
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries")

    // Seed the full-page list key so its post-mutation stale flag can be
    // asserted. The inline-queue's OWN query (rendered below) populates
    // `hitlKeys.inlineQueue` — seeding it here with `staleTime` would suppress
    // the fetch and the pending row would never render.
    qc.setQueryData(hitlKeys.list(WS, PROJECT), { requests: [] })

    render(
      wrap(
        qc,
        <InlineHitlQueue
          projectId={PROJECT}
          agentId={AGENT}
          workspaceId={WS}
          effectiveAddons={addons(true)}
        />,
      ),
    )

    const approveBtn = await screen.findByTestId("hitl-queue-approve-req-1")
    approveBtn.click()

    await waitFor(() => expect(decideMock).toHaveBeenCalledTimes(1))

    // The mutation invalidates the scoped root prefix. `hitlKeys.root` is a
    // strict prefix of both `hitlKeys.inlineQueue` (4-element) and
    // `hitlKeys.list` (3-element), so TanStack's prefix-match busts both in one
    // call — the contract this widget relies on. We assert the call itself
    // rather than the post-refetch `isInvalidated` flag, which an active query
    // immediately clears when its refetch resolves.
    await waitFor(() =>
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: hitlKeys.root(WS, PROJECT),
      }),
    )
    // Both keys share the root prefix, so a single root invalidation matches
    // both query caches under TanStack's matchQuery semantics.
    expect(hitlKeys.inlineQueue(WS, PROJECT).slice(0, 3)).toEqual(
      hitlKeys.root(WS, PROJECT),
    )
    expect(hitlKeys.list(WS, PROJECT)).toEqual(hitlKeys.root(WS, PROJECT))
  })

  it("renders nothing when the HITL add-on is disabled", () => {
    listMock.mockResolvedValue({ requests: [] })
    const qc = makeClient()
    const { container } = render(
      wrap(
        qc,
        <InlineHitlQueue
          projectId={PROJECT}
          agentId={AGENT}
          workspaceId={WS}
          effectiveAddons={addons(false)}
        />,
      ),
    )
    expect(container).toBeEmptyDOMElement()
  })
})
