/**
 * S1-FE-CUSTOMERS-TAB — per-customer drilldown page unit tests.
 *
 * The page composes the sub-tabs (Users, Sessions, Activity, Alerts, Tool
 * usage, MCP) plus an "Overrides" card (UX-53)
 * with a page-level forced predicate `dim_<scoping_dim>=<scope_value>`.
 * These tests stub the heavy children (EventExplorer) and the network
 * surface, and assert:
 *
 *   1. The header renders display_name + first/last seen + event_count.
 *   2. All four sub-tabs are reachable from the strip.
 *   3. The Audit sub-tab locks <EventExplorer> to the customer (dim pivot).
 *   4. The Sessions + Alerts sub-tabs filter to the customer slice via
 *      the same buildChipPredicate the audit shell uses.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  AgentUser,
  Alert,
  CustomerSession,
  CustomerToolUsage,
} from "@/lib/types"

// ────────── next/navigation ──────────
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  useSearchParams: () => ({ get: () => null, toString: () => "" }),
}))

// ────────── next/link ──────────
vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

// ────────── project + workspace context ──────────
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: {
      project_id: "p-1",
      workspace_id: "ws-1",
      tenant_id: "t-1",
      name: "Acme",
      slug: "acme",
      archetype: "agent",
      kind: "agent",
      agent_id: "agent-1",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    },
    effectiveAddons: {
      tenant_id: "t-1",
      workspace_id: "ws-1",
      project_id: "p-1",
      addons: {},
    },
  }),
}))
vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => ({
    workspace: {
      workspace_id: "ws-1",
      tenant_id: "t-1",
      name: "WS",
      slug: "ws",
      my_role: "admin",
    },
  }),
}))
vi.mock("@/lib/project-path", () => ({
  useProjectBasePath: () => "/workspaces/ws-1/projects/p-1",
}))

// ────────── effective actions (RBAC gate) ──────────
// S1-FE-CUSTOMERS-TAB added a `ProjectScopesRead` gate on the drilldown page;
// without it the page renders the access-denied banner. Grant the action so
// the drilldown content renders.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["ProjectScopesRead"]),
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

// ────────── auth ──────────
// The header mounts <CustomerClassifyControl> (operator-gated) and, as of B5,
// <CustomerPostureControl> (admin-gated — the backend requires Admin on the
// posture PUT). Stub useAuth as an admin so both controls render without a
// <SessionProvider>.
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    isOperator: true,
    isAdmin: true,
    role: "admin",
    isLoading: false,
  }),
}))

// ────────── stub EventExplorer — assert prop arrival, not rendering ──────────
const auditShellMock = vi.fn()
vi.mock("@/components/events/event-explorer", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  EventExplorer: (props: any) => {
    auditShellMock(props)
    return <div data-testid="audit-shell-stub" />
  },
}))

// ────────── api ──────────
// The sub-tabs fetch server-side-narrowed slices: Sessions/Tool Usage hit the
// dedicated `api.audit.customerSessions` / `api.audit.customerTools` rollups
// (the backend applies the dim filter), and Alerts hits `api.alerts.list` with
// a `dim` param (also server-filtered — no client-side predicate anymore).
const schemaMock = vi.fn()
const scopesMock = vi.fn()
const customerSessionsMock = vi.fn()
const customerToolsMock = vi.fn()
const alertsMock = vi.fn()
// B5 — the Users sub-tab lists a customer's users via the `?customer_id=`
// filter; the header posture control reads/writes the flat customer-posture API.
const usersMock = vi.fn()
const customerPostureMock = vi.fn()
const setCustomerPostureMock = vi.fn()
// UX-53 — the Overrides card reads the agent record (agent-wide posture),
// the scoped + agent-level DLP configs and the identity-model labels.
const agentGetMock = vi.fn()
const dlpScopeMock = vi.fn()
const dlpMock = vi.fn()
const identityModelMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    agents: {
      get: (...a: unknown[]) => agentGetMock(...a),
      dlpScope: (...a: unknown[]) => dlpScopeMock(...a),
      dlp: (...a: unknown[]) => dlpMock(...a),
      identityModel: (...a: unknown[]) => identityModelMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
      scopes: (...a: unknown[]) => scopesMock(...a),
      users: (...a: unknown[]) => usersMock(...a),
      customerPosture: (...a: unknown[]) => customerPostureMock(...a),
      setCustomerPosture: (...a: unknown[]) => setCustomerPostureMock(...a),
    },
    audit: {
      customerSessions: (...a: unknown[]) => customerSessionsMock(...a),
      customerTools: (...a: unknown[]) => customerToolsMock(...a),
    },
    alerts: {
      list: (...a: unknown[]) => alertsMock(...a),
    },
  },
}))

import CustomerDrilldownPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/agent/customers/[scope_value]/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function makeSession(overrides: Partial<CustomerSession>): CustomerSession {
  return {
    session_id: "s-1",
    first_seen_at: "2026-06-01T00:00:00Z",
    last_seen_at: "2026-06-01T01:00:00Z",
    event_count: 12,
    denied_count: 0,
    tools: [],
    ...overrides,
  }
}

function makeTool(overrides: Partial<CustomerToolUsage>): CustomerToolUsage {
  return {
    tool: "web_search",
    event_count: 9,
    denied_count: 0,
    distinct_sessions: 3,
    last_seen_at: "2026-06-01T01:00:00Z",
    ...overrides,
  }
}

function makeUser(overrides: Partial<AgentUser>): AgentUser {
  return {
    agent_user_id: "u-1",
    agent_id: "agent-1",
    canonical_user_id: "canon-1",
    display_name: "Jane Doe",
    user_trust: "verified",
    is_anonymous: false,
    first_seen_at: "2026-05-01T00:00:00Z",
    last_seen_at: "2026-06-01T01:00:00Z",
    total_sessions: 4,
    total_requests: 37,
    total_tool_calls: 12,
    current_ip: null,
    ip_change_count: 0,
    tier: "enterprise",
    tier_source: "session",
    ...overrides,
  }
}

function makeAlert(overrides: Partial<Alert>): Alert {
  return {
    alert_id: "a-1",
    ts: "2026-06-01T00:00:00Z",
    alert_type: "policy_deny",
    severity: "critical",
    title: "Sample",
    detail: {},
    acked: false,
    ...overrides,
  } as Alert
}

beforeEach(() => {
  auditShellMock.mockReset()
  schemaMock.mockReset()
  scopesMock.mockReset()
  customerSessionsMock.mockReset()
  customerToolsMock.mockReset()
  alertsMock.mockReset()
  usersMock.mockReset()
  customerPostureMock.mockReset()
  setCustomerPostureMock.mockReset()
  agentGetMock.mockReset()
  dlpScopeMock.mockReset()
  dlpMock.mockReset()
  identityModelMock.mockReset()

  agentGetMock.mockResolvedValue({
    agent_id: "agent-1",
    name: "support-agent",
    status: "active",
    governance_posture: "enforce",
  })
  dlpScopeMock.mockResolvedValue({ config: null })
  dlpMock.mockResolvedValue({ config: { per_kind: { EMAIL: "block" }, min_severity: null, custom_regex: [] } })
  // Unconfigured identity model → blank labels; the page falls back to the
  // scoping dimension's noun ("account_id" → "Account").
  identityModelMock.mockResolvedValue({ primary_key: null, label: "", label_plural: "" })

  // B5 defaults — one user seen under the acme customer, no per-customer
  // posture override yet (so the header control reads "inherit").
  usersMock.mockResolvedValue({
    agent_id: "agent-1",
    users: [makeUser({ agent_user_id: "u-acme", display_name: "Acme Admin" })],
    limit: 200,
    offset: 0,
  })
  customerPostureMock.mockResolvedValue([])
  setCustomerPostureMock.mockResolvedValue({
    scope_value: "acme_corp",
    posture: "enforce",
  })

  // Default mocks — a normal schema with `account_id` scoping, two scope
  // entries (`acme_corp` matches the URL param).
  schemaMock.mockResolvedValue({
    tenant_id: "t-1",
    agent_id: "agent-1",
    version: 1,
    scoping_dimension: "account_id",
    definition: { version: 1, scoping_dimension: "account_id", dimensions: [], enrichments: {} },
    created_at: "2026-01-01T00:00:00Z",
  })
  scopesMock.mockResolvedValue({
    entries: [
      {
        value: "acme_corp",
        first_seen_at: "2026-01-01T00:00:00Z",
        last_seen_at: "2026-06-01T00:00:00Z",
        event_count: 117,
        metadata: { display_name: "Acme Corporation" },
        archived_at: null,
      },
    ],
  })
  // The customer-sessions rollup is already narrowed server-side by the dim
  // filter, so it returns only the acme slice.
  customerSessionsMock.mockResolvedValue({
    project_id: "p-1",
    sessions: [makeSession({ session_id: "s-acme", tools: ["web_search"] })],
    page_count: 1,
    limit: 100,
  })
  customerToolsMock.mockResolvedValue({
    project_id: "p-1",
    tools: [makeTool({ tool: "web_search" })],
    page_count: 1,
    limit: 100,
  })
  // Alerts are likewise server-filtered (the page applies no client-side
  // predicate), so the endpoint returns only the acme alert.
  alertsMock.mockResolvedValue({
    alerts: [makeAlert({ alert_id: "alert-acme", title: "Acme alert" })],
    total: 1,
    unacked_count: 1,
  })
})

function renderPage(scopeValue = "acme_corp"): void {
  render(
    wrap(
      <CustomerDrilldownPage
        params={Promise.resolve({
          ws: "ws-1",
          p: "p-1",
          scope_value: encodeURIComponent(scopeValue),
        })}
      />,
    ),
  )
}

describe("CustomerDrilldownPage", () => {
  it("renders the header with display_name + scope_value + locked chip", async () => {
    renderPage()
    await waitFor(() => {
      expect(screen.getByTestId("customer-drilldown-name")).toHaveTextContent(
        "Acme Corporation",
      )
    })
    // UX-53 — the locked chip names the dimension in plain words
    // ("Account: Acme Corporation"), never the raw `dim_x = v` predicate.
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toHaveTextContent("Account: Acme Corporation"),
    )
    expect(screen.queryByText(/dim_account_id/)).toBeNull()
    // The raw scope value sits in a copy chip.
    expect(
      screen.getByTestId("customer-drilldown-scope-value"),
    ).toHaveTextContent("acme_corp")
    expect(
      screen.getByTestId("customer-drilldown-scope-value-copy"),
    ).toBeInTheDocument()
  })

  it("uses the identity-model label for the dimension when one is set", async () => {
    identityModelMock.mockResolvedValue({
      primary_key: "account_id",
      label: "Merchant",
      label_plural: "Merchants",
    })
    renderPage()
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toHaveTextContent("Merchant: Acme Corporation"),
    )
    expect(screen.getByTestId("customer-drilldown-back")).toHaveTextContent(
      "Back to Merchants",
    )
  })

  it("groups the four overrides in one card with current vs inherited values", async () => {
    customerPostureMock.mockResolvedValue([
      {
        scope_value: "acme_corp",
        posture: "observe",
        updated_by_email: "admin@example.com",
        updated_at: "2026-06-01T00:00:00Z",
      },
    ])
    renderPage()
    const card = await screen.findByTestId("customer-drilldown-overrides")

    // The controls live in the card, not the header.
    const header = screen.getByTestId("customer-drilldown-header")
    for (const id of [
      "customer-classify-trigger-acme_corp",
      "customer-posture-trigger-acme_corp",
      "dlp-config-trigger-acme_corp",
      "customer-add-policy-link",
    ]) {
      await waitFor(() => expect(screen.getByTestId(id)).toBeInTheDocument())
      expect(card).toContainElement(screen.getByTestId(id))
      expect(header).not.toContainElement(screen.getByTestId(id))
    }

    // Posture: this customer observes; the agent-wide default is enforce.
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-override-posture-current"),
      ).toHaveTextContent("Observe"),
    )
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-override-posture-inherited"),
      ).toHaveTextContent("Agent: Enforce"),
    )
    // DLP: no customer override → inherits the agent's own rules.
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-override-dlp-current"),
      ).toHaveTextContent("Inherits"),
    )
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-override-dlp-inherited"),
      ).toHaveTextContent("Agent rules"),
    )
    expect(dlpScopeMock).toHaveBeenCalledWith("agent-1", "acme_corp")
    // Classification: not classified yet → inherits the traffic-derived class.
    expect(
      screen.getByTestId("customer-override-classification-current"),
    ).toHaveTextContent("Not classified")
    expect(
      screen.getByTestId("customer-override-classification-inherited"),
    ).toHaveTextContent("From traffic: Unattributed")
    // Policy edit routes to Policies, pre-scoped to this customer.
    expect(screen.getByTestId("customer-add-policy-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/policies?customer_id=acme_corp",
    )
  })

  it("defaults to the Sessions sub-tab and queries the dim-scoped rollup", async () => {
    renderPage()
    // Sessions tab is the default; the server-narrowed acme session renders.
    await waitFor(() => {
      expect(
        screen.getByTestId("customer-session-row-s-acme"),
      ).toBeInTheDocument()
    })
    // The rollup is invoked with (workspaceId, projectId, { dim }) so the
    // backend applies the customer filter — verify the dim binding is sent.
    const call = customerSessionsMock.mock.calls.at(-1) as
      | [string, string, { dim?: Record<string, string> }]
      | undefined
    expect(call?.[0]).toBe("ws-1")
    expect(call?.[1]).toBe("p-1")
    expect(call?.[2]?.dim).toEqual({ account_id: "acme_corp" })
  })

  it("switches to Audit and locks the explorer to this customer + agent", async () => {
    renderPage()
    await waitFor(() => {
      // Schema has resolved, so the locked chip is on.
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toBeInTheDocument()
    })
    fireEvent.click(screen.getByTestId("customer-drilldown-tab-audit"))

    await waitFor(() => {
      expect(screen.getByTestId("audit-shell-stub")).toBeInTheDocument()
    })
    const lastCall = auditShellMock.mock.calls.at(-1)
    expect(lastCall).toBeDefined()
    // The scoping dimension becomes a server-side `dim[account_id]=acme_corp`
    // pivot the operator can't remove.
    expect(lastCall![0].forcedFilters).toEqual({
      agents: ["agent-1"],
      dims: { account_id: "acme_corp" },
    })
    expect(lastCall![0].scope).toEqual({
      kind: "project",
      workspaceId: "ws-1",
      projectId: "p-1",
    })
  })

  it("Alerts tab filters by the forced predicate", async () => {
    renderPage()
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId("customer-drilldown-tab-alerts"))
    await waitFor(() => {
      expect(
        screen.getByTestId("customer-alert-row-alert-acme"),
      ).toBeInTheDocument()
    })
    // Filtering is server-side now (the page applies no client-side
    // predicate), so the alerts list is queried with the dim binding.
    const call = alertsMock.mock.calls.at(-1) as
      | [string, string, { dim?: Record<string, string> }]
      | undefined
    expect(call?.[2]?.dim).toEqual({ account_id: "acme_corp" })
  })

  it("Tool Usage tab renders the per-tool rollup", async () => {
    renderPage()
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId("customer-drilldown-tab-tools"))
    // Tool Usage is a real rollup now (not the old "coming soon" placeholder):
    // the panel renders once api.audit.customerTools resolves.
    await waitFor(() => {
      expect(screen.getByTestId("customer-tools-panel")).toBeInTheDocument()
    })
    const call = customerToolsMock.mock.calls.at(-1) as
      | [string, string, { dim?: Record<string, string> }]
      | undefined
    expect(call?.[2]?.dim).toEqual({ account_id: "acme_corp" })
  })

  it("Users tab lists the customer's users and links to the user detail route", async () => {
    renderPage()
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-drilldown-locked-chip"),
      ).toBeInTheDocument(),
    )

    fireEvent.click(screen.getByTestId("customer-drilldown-tab-users"))

    // The row renders once the customer-filtered user list resolves.
    await waitFor(() => {
      expect(
        screen.getByTestId("customer-user-row-u-acme"),
      ).toBeInTheDocument()
    })

    // The list is fetched with the `customer_id` filter (B2) so the backend
    // narrows to this customer's slice.
    const call = usersMock.mock.calls.at(-1) as
      | [string, string, string, { customer_id?: string }]
      | undefined
    expect(call?.[2]).toBe("agent-1")
    expect(call?.[3]?.customer_id).toBe("acme_corp")

    // Each row links to the existing user-detail route → customer→user→session.
    expect(
      screen.getByTestId("customer-user-link-u-acme"),
    ).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/users/u-acme",
    )
  })

  it("posture control renders the current value and PUTs on change", async () => {
    renderPage()

    // The header control renders the current posture (no override → Inherit).
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-posture-trigger-acme_corp"),
      ).toBeInTheDocument(),
    )
    // Reads the per-customer posture overrides for this agent.
    expect(customerPostureMock).toHaveBeenCalledWith("agent-1")

    // Open the popover, pick Enforce, save.
    fireEvent.click(screen.getByTestId("customer-posture-trigger-acme_corp"))
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-posture-select"),
      ).toBeInTheDocument(),
    )
    fireEvent.change(screen.getByTestId("customer-posture-select"), {
      target: { value: "enforce" },
    })
    fireEvent.click(screen.getByTestId("customer-posture-save"))

    await waitFor(() => {
      expect(setCustomerPostureMock).toHaveBeenCalledWith(
        "agent-1",
        "acme_corp",
        "enforce",
      )
    })
  })

  it("posture control sends null (inherit → DELETE) when reset to inherit", async () => {
    // Seed an existing enforce override so the control starts on Enforce and we
    // can flip it back to Inherit.
    customerPostureMock.mockResolvedValue([
      {
        scope_value: "acme_corp",
        posture: "enforce",
        updated_by_email: "admin@example.com",
        updated_at: "2026-06-01T00:00:00Z",
      },
    ])
    setCustomerPostureMock.mockResolvedValue({
      scope_value: "acme_corp",
      posture: null,
    })

    renderPage()
    // Wait for the override query to resolve so the trigger reflects "enforce"
    // before we flip it — guarantees `current === "enforce"` at open time.
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-posture-trigger-acme_corp"),
      ).toHaveTextContent(/enforce/i),
    )

    fireEvent.click(screen.getByTestId("customer-posture-trigger-acme_corp"))
    await waitFor(() =>
      expect(
        screen.getByTestId("customer-posture-select"),
      ).toBeInTheDocument(),
    )
    fireEvent.change(screen.getByTestId("customer-posture-select"), {
      target: { value: "inherit" },
    })
    fireEvent.click(screen.getByTestId("customer-posture-save"))

    await waitFor(() => {
      expect(setCustomerPostureMock).toHaveBeenCalledWith(
        "agent-1",
        "acme_corp",
        null,
      )
    })
  })
})
