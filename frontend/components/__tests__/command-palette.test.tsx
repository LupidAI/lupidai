/**
 * CommandPalette — scope-aware groups (W2-T6) + entity search kinds (D5).
 *
 * Scope-aware palette (UX plan W2-T6):
 *   - "Go to" is the current scope's resolved nav: an endpoint project lists
 *     Devices / Policies / Activity and NOT Vault / Agent; an agent project
 *     lists Agent / Credentials and not Devices.
 *   - Items whose add-on is off are listed with the reason and open the
 *     add-on page.
 *   - Workspace scope: "Agents" → /workspaces/[ws]/agents, and there is no
 *     duplicate Home / Workspaces row.
 *   - "Actions" carries the scope's task verbs; "Switch" the workspaces and
 *     the current workspace's projects.
 *
 * D5 — the two search slices added by the backend pg_trgm + kinds commit
 * (40e41222) render in the palette:
 *
 *   - `Devices` section, hostname label, navigates to
 *     `/workspaces/{ws}/projects/{p}/devices/{device_id}`.
 *   - `Alert rules` section, rule-name label, navigates to
 *     `/workspaces/{ws}/projects/{p}/alert-rules/{rule_id}`.
 *
 * Rows whose scope IDs are NULL (pre-enrol device or tenant-wide rule)
 * stay visible but the underlying button is disabled — matches the
 * existing agent_user / audit_id contract-gap pattern.
 */
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { SearchResponse } from "@/lib/types"

// ── Mocks ───────────────────────────────────────────────────────────────────
const pushMock = vi.fn()
// Mutable so each test can pick the scope the palette opens in.
let currentPath = ""
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
  usePathname: () => currentPath,
}))

// Mutable so a test can open the palette as a non-admin operator.
let currentRole = "admin"
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: currentRole, isAdmin: currentRole === "admin", isSuperAdmin: false }),
}))

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"
const P2 = "33333333-3333-4333-8333-333333333333"
let projectKind: "agent" | "endpoint" = "endpoint"
let addons: Record<string, { enabled: boolean }> = {}

const searchMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    search: { query: (...a: unknown[]) => searchMock(...a) },
    projects: {
      get: async () => ({ project_id: P, workspace_id: WS, name: "Laptops", kind: projectKind }),
      list: async () => ({
        projects: [
          { project_id: P, workspace_id: WS, name: "Laptops", slug: "laptops", kind: projectKind },
          { project_id: P2, workspace_id: WS, name: "Support bot", slug: "support-bot", kind: "agent" },
        ],
      }),
    },
    workspaces: {
      list: async () => ({
        workspaces: [{ workspace_id: WS, name: "Acme", slug: "acme" }],
      }),
    },
    addons: { getEffective: async () => ({ addons }) },
    me: {
      effectiveActions: async (scope: { kind: string }) => ({
        tenant_id: "t",
        actions:
          scope.kind === "project"
            ? [
                "ProjectRead", "ProjectAuditRead", "ProjectSessionsRead", "ProjectUsersRead",
                "ProjectAlertsView", "ProjectPoliciesRead", "ProjectPoliciesWrite",
                "ProjectRevisionRead", "ProjectCapabilityRead", "ProjectHitlView",
                "ProjectVaultRead", "ProjectKeyManage", "ProjectAddonConfigure",
                "ProjectAccessRead", "ProjectSettingsWrite", "ProjectDevicesWrite",
                "ProjectMemberInvite",
              ]
            : [
                "WorkspaceRead", "WorkspaceAuditRead", "WorkspaceAlertsView",
                "WorkspaceHitlView", "WorkspaceProjectCreate", "WorkspaceAccessRead",
                "WorkspaceSettingsWrite", "WorkspaceMemberInvite",
              ],
        role: null,
        expires_at: null,
        computed_at: "2026-01-01T00:00:00Z",
      }),
    },
  },
}))

// `formatWithTz` is only used by audit-event rows in this test path; safe
// to leave un-mocked.

import { CommandPalette } from "@/components/command-palette"

// ── Helpers ─────────────────────────────────────────────────────────────────
function wrap(children: ReactNode): ReactNode {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

function openPalette() {
  // The component listens for `Ctrl+K` (or `Cmd+K`) on `window`.
  act(() => {
    window.dispatchEvent(
      new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true }),
    )
  })
}

async function typeQuery(value: string) {
  const input = (await screen.findByPlaceholderText(
    /search pages, settings/i,
  )) as HTMLInputElement
  await act(async () => {
    fireEvent.change(input, { target: { value } })
  })
  return input
}

const DEVICE_ID = "dev-abc-123"
const RULE_ID = "rule-xyz-789"
const WS_ID = "ws-1"
const PROJ_ID = "proj-1"

function searchResponse(overrides?: Partial<SearchResponse["results"]>): SearchResponse {
  return {
    query: "prod",
    total: 2,
    results: {
      devices: [
        {
          device_id: DEVICE_ID,
          machine_hostname: "prod-laptop-01",
          workspace_id: WS_ID,
          project_id: PROJ_ID,
        },
      ],
      alert_rules: [
        {
          rule_id: RULE_ID,
          name: "prod denial spike",
          workspace_id: WS_ID,
          project_id: PROJ_ID,
        },
      ],
      ...overrides,
    },
  }
}

// ── Tests ───────────────────────────────────────────────────────────────────
describe("CommandPalette — D5 device + alert_rule kinds", () => {
  beforeEach(() => {
    pushMock.mockReset()
    searchMock.mockReset()
    currentPath = ""
  })

  it("renders Devices + Alert rules sections from a search response", async () => {
    searchMock.mockResolvedValue(searchResponse())

    render(wrap(<CommandPalette />))
    openPalette()
    await typeQuery("prod")

    // Section headings + result rows
    await waitFor(() => {
      expect(screen.getByText("Devices")).toBeInTheDocument()
      expect(screen.getByText("Alert rules")).toBeInTheDocument()
    })

    expect(screen.getByTestId(`global-search-device-${DEVICE_ID}`)).toBeInTheDocument()
    expect(screen.getByText("prod-laptop-01")).toBeInTheDocument()
    expect(screen.getByTestId(`global-search-alert-rule-${RULE_ID}`)).toBeInTheDocument()
    expect(screen.getByText("prod denial spike")).toBeInTheDocument()
  })

  it("clicking a device hit navigates to the device-detail route", async () => {
    searchMock.mockResolvedValue(searchResponse())

    render(wrap(<CommandPalette />))
    openPalette()
    await typeQuery("prod")

    const row = await screen.findByTestId(`global-search-device-${DEVICE_ID}`)
    await act(async () => {
      fireEvent.click(row)
    })

    expect(pushMock).toHaveBeenCalledWith(
      `/workspaces/${WS_ID}/projects/${PROJ_ID}/devices/${DEVICE_ID}`,
    )
  })

  it("clicking an alert-rule hit navigates to the alert-rule detail route", async () => {
    searchMock.mockResolvedValue(searchResponse())

    render(wrap(<CommandPalette />))
    openPalette()
    await typeQuery("prod")

    const row = await screen.findByTestId(`global-search-alert-rule-${RULE_ID}`)
    await act(async () => {
      fireEvent.click(row)
    })

    expect(pushMock).toHaveBeenCalledWith(
      `/workspaces/${WS_ID}/projects/${PROJ_ID}/alert-rules/${RULE_ID}`,
    )
  })

  it("disables rows whose workspace/project scope is NULL", async () => {
    // Device with no `agents` rows yet → scope NULL.
    // Tenant-wide rule → scope NULL.
    searchMock.mockResolvedValue(
      searchResponse({
        devices: [
          {
            device_id: DEVICE_ID,
            machine_hostname: "",
            workspace_id: null,
            project_id: null,
          },
        ],
        alert_rules: [
          {
            rule_id: RULE_ID,
            name: "tenant-wide rule",
            workspace_id: null,
            project_id: null,
          },
        ],
      }),
    )

    render(wrap(<CommandPalette />))
    openPalette()
    await typeQuery("prod")

    const devRow = (await screen.findByTestId(
      `global-search-device-${DEVICE_ID}`,
    )) as HTMLButtonElement
    const ruleRow = (await screen.findByTestId(
      `global-search-alert-rule-${RULE_ID}`,
    )) as HTMLButtonElement

    expect(devRow.disabled).toBe(true)
    expect(ruleRow.disabled).toBe(true)
    // Device hostname empty → falls back to device_id as the label.
    expect(devRow.textContent).toContain(DEVICE_ID)

    await act(async () => {
      fireEvent.click(devRow)
      fireEvent.click(ruleRow)
    })
    expect(pushMock).not.toHaveBeenCalled()
  })
})

// ── Scope-aware groups (W2-T6) ──────────────────────────────────────────────

/** Open the palette and wait until the project's kind has resolved. */
async function openAndSettle(expectTestId: string) {
  render(wrap(<CommandPalette />))
  openPalette()
  await screen.findByTestId(expectTestId)
}

function gotoGroup() {
  return screen.getByTestId("palette-group-goto")
}

describe("CommandPalette — scope-aware Go to", () => {
  beforeEach(() => {
    pushMock.mockReset()
    searchMock.mockReset()
    searchMock.mockResolvedValue({ query: "", total: 0, results: {} })
    currentRole = "admin"
    projectKind = "endpoint"
    addons = {
      "addon.audit.core": { enabled: true },
      "addon.detection.alerts": { enabled: true },
      "addon.policy.hitl": { enabled: true },
    }
  })

  it("endpoint project lists Devices / Policies / Activity and not Vault / Agent", async () => {
    currentPath = `/workspaces/${WS}/projects/${P}/policies`
    await openAndSettle("palette-nav-devices")

    const goto = within(gotoGroup())
    expect(goto.getByTestId("palette-nav-devices")).toHaveTextContent("Devices")
    expect(goto.getByTestId("palette-nav-policies")).toHaveTextContent("Policies")
    expect(goto.getByTestId("palette-nav-activity")).toHaveTextContent("Activity")
    expect(goto.queryByTestId("palette-nav-agent")).not.toBeInTheDocument()
    expect(goto.queryByTestId("palette-nav-credentials")).not.toBeInTheDocument()
    expect(goto.queryByTestId("palette-nav-vault")).not.toBeInTheDocument()
    expect(goto.queryByText("Vault")).not.toBeInTheDocument()
    // Endpoint-only verb is offered; the chord hint is the scope's.
    expect(screen.getByTestId("palette-task-enroll-device")).toBeInTheDocument()
    expect(goto.getByTestId("palette-nav-devices")).toHaveTextContent("G·A")
  })

  it("agent project lists Agent + Credentials (with sub-tabs) and not Devices", async () => {
    projectKind = "agent"
    currentPath = `/workspaces/${WS}/projects/${P}`
    await openAndSettle("palette-nav-agent")

    const goto = within(gotoGroup())
    expect(goto.getByTestId("palette-nav-credentials")).toBeInTheDocument()
    // Sub-tabs are listed (except the one that is the parent's landing page).
    expect(goto.getByTestId("palette-nav-api-keys")).toHaveTextContent("Credentials")
    expect(goto.queryByTestId("palette-nav-vault")).not.toBeInTheDocument()
    expect(goto.queryByTestId("palette-nav-devices")).not.toBeInTheDocument()
    expect(screen.queryByTestId("palette-task-enroll-device")).not.toBeInTheDocument()
  })

  it("an item whose add-on is off is listed with the reason and opens the add-on page", async () => {
    addons = { ...addons, "addon.detection.alerts": { enabled: false } }
    currentPath = `/workspaces/${WS}/projects/${P}`
    await openAndSettle("palette-nav-devices")

    const row = await screen.findByTestId("palette-nav-alerts")
    await waitFor(() => expect(row).toHaveAttribute("data-state", "disabled"))
    expect(row).toHaveTextContent("Turn on the Alerts add-on")
    await act(async () => {
      fireEvent.click(row)
    })
    expect(pushMock).toHaveBeenCalledWith(`/workspaces/${WS}/projects/${P}/integrations`)
  })

  it("workspace scope: Agents → /workspaces/[ws]/agents and no duplicate Home/Workspaces row", async () => {
    currentPath = `/workspaces/${WS}/members`
    await openAndSettle("palette-nav-agents")

    const goto = within(gotoGroup())
    expect(goto.getAllByText("Home")).toHaveLength(1)
    expect(goto.queryByText("Workspaces")).not.toBeInTheDocument()
    await act(async () => {
      fireEvent.click(goto.getByTestId("palette-nav-agents"))
    })
    expect(pushMock).toHaveBeenCalledWith(`/workspaces/${WS}/agents`)
  })

  it("Switch lists the workspaces and the current workspace's projects", async () => {
    currentPath = `/workspaces/${WS}/projects/${P}`
    await openAndSettle("palette-switch-project-" + P2)

    expect(screen.getByTestId(`palette-switch-workspace-${WS}`)).toHaveTextContent("Current workspace")
    expect(screen.getByTestId(`palette-switch-project-${P}`)).toHaveTextContent("Current project")
    await act(async () => {
      fireEvent.click(screen.getByTestId(`palette-switch-project-${P2}`))
    })
    expect(pushMock).toHaveBeenCalledWith(`/workspaces/${WS}/projects/${P2}`)
  })

  it("tenant settings pages only appear once the operator types", async () => {
    currentPath = `/workspaces/${WS}/members`
    await openAndSettle("palette-nav-agents")
    expect(screen.getByTestId("palette-tenant-team")).toBeInTheDocument()
    expect(screen.queryByTestId("palette-settings-retention")).not.toBeInTheDocument()

    await typeQuery("retention")
    expect(await screen.findByTestId("palette-settings-retention")).toBeInTheDocument()
  })

  it.each(["viewer", "operator"])(
    "a %s still gets Compliance (open to every role) but not the admin-only tenant pages",
    async (role) => {
      currentRole = role
      currentPath = `/workspaces/${WS}/members`
      await openAndSettle("palette-tenant-compliance")
      const row = screen.getByTestId("palette-tenant-compliance")
      expect(row).toHaveTextContent("Compliance")
      expect(screen.queryByTestId("palette-tenant-team")).not.toBeInTheDocument()
      expect(screen.queryByTestId("palette-tenant-billing")).not.toBeInTheDocument()
      await act(async () => {
        fireEvent.click(row)
      })
      expect(pushMock).toHaveBeenCalledWith("/tenant/compliance")
    },
  )

  it("filters by keywords (\"vault\" finds nothing on an endpoint project)", async () => {
    currentPath = `/workspaces/${WS}/projects/${P}`
    await openAndSettle("palette-nav-devices")
    await typeQuery("vault")
    expect(screen.queryByTestId("palette-nav-credentials")).not.toBeInTheDocument()
    await typeQuery("laptops")
    expect(screen.getByTestId("palette-nav-devices")).toBeInTheDocument()
  })
})
