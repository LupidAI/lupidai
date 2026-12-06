/**
 * W2-T6 — G-chords resolve against the VISIBLE items of the current scope's
 * resolved nav (`lib/nav/config.ts` via `resolveNav`), falling back to the
 * workspace (inside a project) and then the tenant nav. A chord with no
 * visible target does nothing.
 *
 * Coverage:
 *   1. ROUTE-EXISTENCE — every chord that resolves on an agent project maps
 *      to a real `app/(dashboard)/**\/page.tsx` on disk.
 *   2. Kind-aware: G·A → Agent (agent project) / Devices (endpoint project);
 *      G·V does nothing on an endpoint project (no Credentials there).
 *   3. G·P → project Approvals, else the workspace's when the project item is hidden.
 *   4. Workspace scope: G·A → workspace Agents; G·S (project-only) does nothing.
 *   5. Tenant chords: G·C (Compliance, every role) and G·U (Team, admins only).
 *   6. chordLegend lists only available chords, with the scope's labels.
 *   7. Typing guard — chords ignored while focused in an <input>.
 */
import { existsSync } from "node:fs"
import { join } from "node:path"

import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, render, renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

// ── Mocks ───────────────────────────────────────────────────────────────────
const pushMock = vi.fn()
let currentPath = "/"
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock }),
  usePathname: () => currentPath,
}))

let currentRole: string | null = "admin"
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: currentRole,
    isAdmin: currentRole === "admin" || currentRole === "superadmin",
    isSuperAdmin: currentRole === "superadmin",
  }),
}))

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"
const PROJECT_BASE = `/workspaces/${WS}/projects/${P}`

let projectKind: "agent" | "endpoint" | "infra" = "agent"
let projectActions: string[] = []
let workspaceActions: string[] = []
let addons: Record<string, { enabled: boolean }> = {}

const ALL_PROJECT_ACTIONS = [
  "ProjectRead", "ProjectAuditRead", "ProjectSessionsRead", "ProjectUsersRead",
  "ProjectAlertsView", "ProjectPoliciesRead", "ProjectPoliciesWrite", "ProjectRevisionRead",
  "ProjectCapabilityRead", "ProjectHitlView", "ProjectVaultRead", "ProjectKeyManage",
  "ProjectAddonConfigure", "ProjectAccessRead", "ProjectSettingsWrite", "ProjectDevicesWrite",
  "ProjectMemberInvite",
]
const ALL_WORKSPACE_ACTIONS = [
  "WorkspaceRead", "WorkspaceAuditRead", "WorkspaceAlertsView", "WorkspaceHitlView",
  "WorkspaceProjectCreate", "WorkspaceAccessRead", "WorkspaceSettingsWrite", "WorkspaceMemberInvite",
]

vi.mock("@/lib/api", () => ({
  api: {
    projects: {
      get: async () => ({ project_id: P, workspace_id: WS, name: "Proj", kind: projectKind }),
    },
    addons: { getEffective: async () => ({ addons }) },
    me: {
      effectiveActions: async (scope: { kind: string }) => ({
        tenant_id: "t",
        actions: scope.kind === "project" ? projectActions : workspaceActions,
        role: null,
        expires_at: null,
        computed_at: "2026-01-01T00:00:00Z",
      }),
    },
  },
}))

import { chordLegend, useNavShortcuts, useScopeNav } from "@/hooks/use-nav-shortcuts"

// ── Helpers ───────────────────────────────────────────────────────────────────
function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

function Harness() {
  useNavShortcuts()
  return null
}

/** Render the chord hook at `path` and wait for the scope's queries to settle. */
async function renderAt(path: string) {
  currentPath = path
  // A probe that exposes the resolved nav so we can wait for it to settle.
  const probe = renderHook(() => useScopeNav(), { wrapper })
  render(<Harness />, { wrapper })
  await waitFor(() => {
    const nav = probe.result.current
    if (nav.scope === "project") expect(nav.kind).not.toBeNull()
  })
  // Let the effective-actions/add-on queries of the Harness tree resolve too.
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20))
  })
  return probe
}

function chord(second: string) {
  act(() => {
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "g", bubbles: true }))
    window.dispatchEvent(new KeyboardEvent("keydown", { key: second, bubbles: true }))
  })
}

function lastPush(): string | null {
  const call = pushMock.mock.calls.at(-1)
  return call ? (call[0] as string) : null
}

const APP_DIR = join(process.cwd(), "app", "(dashboard)")
function assertRouteExists(concrete: string) {
  const path = concrete.replace(/[?#].*$/, "")
  let template = path
  const proj = path.match(/^\/workspaces\/[^/]+\/projects\/[^/]+(\/.*)?$/)
  const ws = path.match(/^\/workspaces\/[^/]+(\/.*)?$/)
  if (proj) template = `/workspaces/[ws]/projects/[p]${proj[1] ?? ""}`
  else if (path !== "/workspaces" && ws) template = `/workspaces/[ws]${ws[1] ?? ""}`
  const file = join(APP_DIR, template, "page.tsx")
  expect(existsSync(file), `no page.tsx for chord route ${concrete} (template ${template})`).toBe(true)
}

beforeEach(() => {
  pushMock.mockReset()
  currentPath = "/"
  currentRole = "admin"
  projectKind = "agent"
  projectActions = [...ALL_PROJECT_ACTIONS]
  workspaceActions = [...ALL_WORKSPACE_ACTIONS]
  addons = {
    "addon.audit.core": { enabled: true },
    "addon.detection.alerts": { enabled: true },
    "addon.policy.hitl": { enabled: true },
  }
})

// ── Tests ─────────────────────────────────────────────────────────────────────
describe("useNavShortcuts — route existence", () => {
  it("every chord available on an agent project resolves to a real on-disk route", async () => {
    const probe = await renderAt(`${PROJECT_BASE}/agent`)
    const legend = chordLegend(probe.result.current.chain)
    expect(legend.length).toBeGreaterThan(5)
    for (const entry of legend) {
      pushMock.mockReset()
      chord(entry.letter)
      const dest = lastPush()
      expect(dest, `chord g+${entry.letter} pushed nothing`).not.toBeNull()
      expect(dest).toMatch(/^\/(workspaces|tenant)(\/|$)/)
      assertRouteExists(dest as string)
    }
  })
})

describe("useNavShortcuts — project scope is kind-aware", () => {
  it("agent project: g+a → Agent, g+v → Credentials (vault), g+s → Sessions", async () => {
    await renderAt(`${PROJECT_BASE}/policies`)
    chord("a")
    expect(lastPush()).toBe(`${PROJECT_BASE}/agent`)
    chord("v")
    expect(lastPush()).toBe(`${PROJECT_BASE}/vault`)
    chord("s")
    expect(lastPush()).toBe(`${PROJECT_BASE}/sessions`)
  })

  it("endpoint project: g+a → Devices and g+v does nothing", async () => {
    projectKind = "endpoint"
    await renderAt(`${PROJECT_BASE}/policies`)
    chord("a")
    expect(lastPush()).toBe(`${PROJECT_BASE}/devices`)
    pushMock.mockReset()
    chord("v")
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("g+p → project Approvals when visible", async () => {
    await renderAt(`${PROJECT_BASE}/agent`)
    chord("p")
    expect(lastPush()).toBe(`${PROJECT_BASE}/hitl`)
  })

  it("g+p falls back to the workspace's Approvals when the project item is hidden", async () => {
    projectActions = ALL_PROJECT_ACTIONS.filter((a) => a !== "ProjectHitlView")
    await renderAt(`${PROJECT_BASE}/agent`)
    chord("p")
    expect(lastPush()).toBe(`/workspaces/${WS}/approvals`)
  })

  it("g+l is a no-op while the Activity add-on is off (item disabled, not visible)", async () => {
    addons = { ...addons, "addon.audit.core": { enabled: false } }
    await renderAt(`${PROJECT_BASE}/agent`)
    chord("l")
    // Falls back to the workspace's Activity (a visible target), never the disabled project page.
    expect(lastPush()).toBe(`/workspaces/${WS}/audit`)
  })
})

describe("useNavShortcuts — workspace scope", () => {
  it("g+a → the workspace's Agents; g+h → Home", async () => {
    await renderAt(`/workspaces/${WS}/members`)
    chord("a")
    expect(lastPush()).toBe(`/workspaces/${WS}/agents`)
    chord("h")
    expect(lastPush()).toBe(`/workspaces/${WS}`)
  })

  it("project-only chords (g+s, g+v) do nothing", async () => {
    await renderAt(`/workspaces/${WS}/members`)
    chord("s")
    chord("v")
    expect(pushMock).not.toHaveBeenCalled()
  })
})

describe("useNavShortcuts — tenant chords", () => {
  it("admins: g+c → Compliance and g+u → Team from any scope", async () => {
    await renderAt(`${PROJECT_BASE}/agent`)
    chord("c")
    expect(lastPush()).toBe("/tenant/compliance")
    chord("u")
    expect(lastPush()).toBe("/tenant/operators")
  })

  it.each(["viewer", "operator"])(
    "%s outside /tenant: g+c → Compliance (no minRole), g+u (admin-only Team) does nothing",
    async (role) => {
      currentRole = role
      const probe = await renderAt(`/workspaces/${WS}/members`)
      chord("c")
      expect(lastPush()).toBe("/tenant/compliance")
      pushMock.mockReset()
      chord("u")
      expect(pushMock).not.toHaveBeenCalled()
      const letters = chordLegend(probe.result.current.chain).map((e) => e.letter)
      expect(letters).toContain("c")
      expect(letters).not.toContain("u")
    },
  )

  it("no scope (/workspaces): workspace chords do nothing", async () => {
    await renderAt("/workspaces")
    chord("a")
    chord("h")
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("no scope (/workspaces): a viewer still gets g+c → Compliance", async () => {
    currentRole = "viewer"
    await renderAt("/workspaces")
    chord("c")
    expect(lastPush()).toBe("/tenant/compliance")
  })
})

describe("chordLegend", () => {
  it("endpoint project: lists Devices for G·A and omits G·V", async () => {
    projectKind = "endpoint"
    const probe = await renderAt(`${PROJECT_BASE}/policies`)
    const legend = chordLegend(probe.result.current.chain)
    const byLetter = Object.fromEntries(legend.map((e) => [e.letter, e.label]))
    expect(byLetter.a).toBe("Devices")
    expect(byLetter.y).toBe("Policies")
    expect(byLetter.l).toBe("Activity")
    expect(byLetter.v).toBeUndefined()
    expect(legend.map((e) => e.key)).toContain("G · A")
  })

  it("accepts a single scope's sections as well as a chain", async () => {
    const probe = await renderAt(`/workspaces/${WS}/members`)
    const legend = chordLegend(probe.result.current.workspaceSections)
    expect(legend.map((e) => e.letter)).toEqual(["h", "a", "p", "l", "n"])
  })
})

describe("useNavShortcuts — guarded", () => {
  it("unknown keys (g+o, g+w) do nothing", async () => {
    await renderAt(`${PROJECT_BASE}/agent`)
    chord("o")
    chord("w")
    expect(pushMock).not.toHaveBeenCalled()
  })

  it("ignores chords while typing in an input", async () => {
    await renderAt(`${PROJECT_BASE}/agent`)
    const input = document.createElement("input")
    document.body.appendChild(input)
    input.focus()
    chord("a")
    expect(pushMock).not.toHaveBeenCalled()
    input.remove()
  })
})
