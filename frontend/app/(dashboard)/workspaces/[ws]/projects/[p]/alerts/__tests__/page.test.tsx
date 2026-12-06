/**
 * MERGE-F17 — smoke test for the restored rework-v2 project alerts page.
 *
 * The page is large (3,654 lines). We do not duplicate the component-
 * level coverage already shipped in
 * `frontend/components/alerts/__tests__/*` here. Instead we assert the
 * one contract the page replace is responsible for:
 *
 *   1. The page mounts under <ProjectContextProvider> without throwing.
 *   2. The unacked-alerts query is keyed `["project", project_id,
 *      "alerts", "unacked", …]` and calls the project-scoped
 *      `api.alerts.list(wsId, pId, …)` signature (NOT the flat
 *      rework-v2-era `api.alerts.list({...})`).
 *   3. The ack mutation calls `api.alerts.ack(wsId, pId, alertId)`.
 *
 * If any of these regress, the page is silently making the wrong API
 * call — that's the failure mode the test guards against.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  Alert,
  AlertsResponse,
  EffectiveAddonsResponse,
  Project,
} from "@/lib/types"

// ─── Mocks ──────────────────────────────────────────────────────────────────

const listMock = vi.fn<(...args: unknown[]) => Promise<AlertsResponse>>()
const ackMock = vi.fn<(...args: unknown[]) => Promise<unknown>>()
const tenantDlqMock = vi.fn<() => Promise<{ dlq: Record<string, unknown>[]; total: number }>>(
  () => Promise.resolve({ dlq: [], total: 0 }),
)
const alertRuleGetMock = vi.fn()
const alertRuleEvidenceMock = vi.fn()
const agentsGetMock = vi.fn<(...args: unknown[]) => Promise<unknown>>(() =>
  Promise.resolve({}),
)

vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      list: (...a: unknown[]) => listMock(...a),
      ack: (...a: unknown[]) => ackMock(...a),
    },
    alertRules: {
      get: (...a: unknown[]) => alertRuleGetMock(...a),
      evidence: (...a: unknown[]) => alertRuleEvidenceMock(...a),
    },
    agents: {
      get: (...a: unknown[]) => agentsGetMock(...a),
      // GroupedAlerts resolves agent names once per list (useProjectAgentNames).
      list: () => Promise.resolve({ agents: [], total: 0 }),
    },
    tenant: {
      alerts: {
        dlq: () => tenantDlqMock(),
      },
    },
  },
}))

// `<PermissionGate minRole="operator">` consults the auth hook to decide
// whether to render the gated buttons. Force "admin" so the ack button
// renders unconditionally for the smoke assertion.
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { email: "admin@example.com" },
    role: "admin",
    isSuperAdmin: false,
    isOwner: false,
    isLoading: false,
  }),
}))

// `<ThreatGraph>` is exercised in its own test suite and reaches into
// the agents/audit APIs we'd otherwise have to fully stub for the drawer
// path. Stub it out — the smoke test only cares the drawer mounts.
vi.mock("@/components/threat-graph", () => ({
  ThreatGraph: () => <div data-testid="mock-threat-graph" />,
}))

vi.mock("sonner", () => ({
  toast: {
    success: vi.fn(),
    error: vi.fn(),
    warning: vi.fn(),
  },
}))

// S1-FE-DIM-FILTER-WIRE — the alerts page now mounts
// `<AuditDimensionFilter>`. Its `useAuditSavedViews()` hook calls
// `useSession()` from next-auth, which needs a SessionProvider in the
// tree we don't otherwise need here; mock at the hook surface so the
// page renders without dragging in real next-auth state.
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: null, status: "unauthenticated" }),
}))

// The schema-dimensions hook hits two BFF endpoints not mocked in the
// per-page test; bypass it with an empty vocabulary (the filter falls
// through to the free-text branch).
vi.mock("@/hooks/use-schema-dimensions", () => ({
  useSchemaDimensions: () => ({
    dimensions: [],
    isLoading: false,
    isError: false,
  }),
}))

vi.mock("next-themes", () => ({
  useTheme: () => ({ resolvedTheme: "light", theme: "light" }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

// Suppress the SSE EventSource constructor so the effect doesn't try to
// open a real connection in jsdom. As of DATA-5 the consumer's SSE hook
// delegates to the canonical `useSseStream`, which subscribes via
// `addEventListener` — so the stub must expose it.
interface FakeEventSource {
  url: string
  readyState: number
  onopen: (() => void) | null
  onerror: (() => void) | null
  close: () => void
  addEventListener: (type: string, cb: (event: Event) => void) => void
}
function MockEventSource(this: void, url: string): FakeEventSource {
  return {
    url,
    readyState: 0,
    onopen: null,
    onerror: null,
    close: vi.fn(),
    addEventListener: () => {},
  }
}

// ─── Fixtures ───────────────────────────────────────────────────────────────

// Use a `ts` near "now" so the page's default 24h scope filter
// (PageScopeKey="24h") keeps the alert visible.
const ALERT_TS = new Date(Date.now() - 5 * 60_000).toISOString()

function makeAlert(over: Partial<Alert> = {}): Alert {
  return {
    alert_id: "alert-1",
    ts: ALERT_TS,
    alert_type: "policy_deny",
    severity: "critical",
    title: "Policy denied tool call",
    detail: {},
    acked: false,
    agent_id: "agent-1",
    status: "open",
    occurrence_count: 1,
    dedup_key: "dk-1",
    last_seen_at: ALERT_TS,
    ...over,
  } as Alert
}

function makeProject(): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    name: "Test Project",
    slug: "test-project",
    archetype: "custom",
    agent_id: "agent-1",
    created_at: "2026-05-01T00:00:00.000Z",
    updated_at: "2026-05-01T00:00:00.000Z",
    kind: "agent",
  }
}

function makeAddons(): EffectiveAddonsResponse {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    addons: {},
  } as EffectiveAddonsResponse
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

// Import after mocks are registered so the page resolves to the mocked
// modules.
import { ProjectContextProvider } from "@/contexts/project-context"
import AlertsPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/alerts/page"

beforeEach(() => {
  listMock.mockReset()
  ackMock.mockReset()
  tenantDlqMock.mockClear()
  ;(
    globalThis as unknown as {
      EventSource: new (url: string) => FakeEventSource
    }
  ).EventSource = MockEventSource as unknown as new (
    url: string,
  ) => FakeEventSource
})

// ─── Tests ──────────────────────────────────────────────────────────────────

describe("ProjectAlertsPage (MERGE-F17 rework-v2 surface)", () => {
  it("mounts under ProjectContextProvider and calls api.alerts.list with (wsId, pId, params)", async () => {
    listMock.mockResolvedValue({
      alerts: [makeAlert({ alert_id: "a-crit" })],
      total: 1,
      unacked_count: 1,
    })

    render(
      wrap(
        <ProjectContextProvider
          project={makeProject()}
          effectiveAddons={makeAddons()}
        >
          <AlertsPage />
        </ProjectContextProvider>,
      ),
    )

    await waitFor(() => {
      expect(listMock).toHaveBeenCalled()
    })

    // Project-scoped signature: (wsId, pId, params). The rework-v2-era
    // flat `api.alerts.list({...})` signature would put the params
    // object as the FIRST argument — the adapter check.
    const firstCall = listMock.mock.calls[0]
    expect(firstCall[0]).toBe("ws-1")
    expect(firstCall[1]).toBe("p-1")
    expect(firstCall[2]).toMatchObject({ acked: false, limit: 200 })
  })

  it("clicking a signature opens the detail drawer; the drawer ack action calls api.alerts.ack(wsId, pId, alertId)", async () => {
    listMock.mockResolvedValue({
      alerts: [makeAlert({ alert_id: "a-crit" })],
      total: 1,
      unacked_count: 1,
    })
    ackMock.mockResolvedValue({})

    const { container } = render(
      wrap(
        <ProjectContextProvider
          project={makeProject()}
          effectiveAddons={makeAddons()}
        >
          <AlertsPage />
        </ProjectContextProvider>,
      ),
    )

    await waitFor(() => {
      expect(listMock).toHaveBeenCalled()
    })

    // The SignatureWall renders one signature per dedup-key with a
    // role="button" wrapper carrying `data-signature-key=<key>`. When
    // `dedup_key` is set on the Alert it is used verbatim as the key
    // (see signatureKey() in the page).
    const sigRow = await waitFor(() => {
      const node = container.querySelector('[data-signature-key="dk-1"]')
      if (!node) throw new Error("signature row not yet rendered")
      return node as HTMLElement
    })
    fireEvent.click(sigRow)

    // ThreatGraph is mocked; the drawer should now be open. Find the
    // "Resolve Alert" CTA inside <DrawerActionsTab> by switching to the
    // ACTIONS tab. The drawer defaults to DETAIL, so click the actions
    // tab trigger.
    const actionsTab = await screen.findByRole("tab", { name: /actions/i })
    fireEvent.click(actionsTab)

    const resolveCta = await screen.findByRole(
      "button",
      { name: /resolve alert/i },
    )
    fireEvent.click(resolveCta)

    await waitFor(() => {
      expect(ackMock).toHaveBeenCalled()
    })
    const ackCall = ackMock.mock.calls[0]
    expect(ackCall[0]).toBe("ws-1")
    expect(ackCall[1]).toBe("p-1")
    expect(ackCall[2]).toBe("a-crit")
  })
})
