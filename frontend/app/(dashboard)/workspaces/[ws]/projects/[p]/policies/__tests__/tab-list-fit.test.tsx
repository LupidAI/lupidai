/**
 * W1P-T4 — the right-panel tab list (Shell commands / Files / Analytics)
 * must stay inside its card. At 1440px with the sidebar docked the 4/12
 * column is ~335px of header width; the old px-3 icon+label triggers summed
 * to ~409px, CardHeader (a grid) widened to fit them, and the card's
 * overflow-hidden clipped "Analytics" to "An".
 *
 * jsdom has no layout, so this pins the structural guarantees the live
 * screenshots in .claude/plan/evidence/ux-overhaul/W1P-T4/ rely on:
 *   - the list is min-w-0 (cannot widen the grid past the card), wraps, and
 *     is not pinned to the 32px line-variant height;
 *   - every trigger is flex-none + compact px-2;
 *   - the decorative icons hide under a narrow card header via the
 *     @container/card-header query, so all three labels fit on one row.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "endpoint",
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT }),
}))

vi.mock("@/lib/project-path", () => ({
  useProjectBasePath: () => "/workspaces/ws-1/projects/proj-1",
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, isAdmin: true, role: "admin", isLoading: false }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}))

const agentsListMock = vi.fn()
const policiesListMock = vi.fn()
const getForAgentMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      simulate: vi.fn(),
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
    },
    workspaces: {
      agents: { list: (...a: unknown[]) => agentsListMock(...a) },
    },
    tenant: {
      policies: { reload: vi.fn() },
    },
  },
}))

import PoliciesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/policies/page"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const DEVICE_AGENT = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, "", "/workspaces/ws-1/projects/proj-1/policies")
  agentsListMock.mockResolvedValue({
    agents: [
      { agent_id: PROJECT.agent_id, name: "sre-agent", declared_tools: [] },
      { agent_id: DEVICE_AGENT, name: "device:ip-172-31-11-49", declared_tools: [] },
    ],
    total: 2,
    offset: 0,
    limit: 200,
  })
  policiesListMock.mockResolvedValue({
    policies: [{ name: `${DEVICE_AGENT}.cedar`, size_bytes: 120, author_mode: "manual" }],
    total: 1,
  })
  getForAgentMock.mockResolvedValue({
    agent_id: DEVICE_AGENT,
    policy: "// device policy\npermit(principal, action, resource);",
  })
})

function triggersOf(list: HTMLElement): HTMLElement[] {
  return Array.from(list.querySelectorAll<HTMLElement>('[data-slot="tabs-trigger"]'))
}

describe("W1P-T4 — Policies right-panel tab list fits its card", () => {
  it("renders all three endpoint tabs inside a min-w-0, wrapping list", async () => {
    render(wrap(<PoliciesPage />))
    const list = await screen.findByTestId("policies-tab-list")
    await waitFor(() => expect(triggersOf(list)).toHaveLength(3))

    const labels = triggersOf(list).map((t) => t.textContent?.replace(/\d+$/, "").trim())
    expect(labels).toEqual(["Shell commands", "Files", "Coverage"])

    // The list may never widen CardHeader's grid track past the card.
    expect(list.className).toMatch(/\bmin-w-0\b/)
    expect(list.className).toMatch(/\bflex-wrap\b/)
    // Wrapped rows need the fixed 32px line-variant height released.
    expect(list.className).toMatch(/\bh-auto\b/)
    // Kept the shell tab's existing hook.
    expect(screen.getByTestId("policies-tab-shell")).toBe(triggersOf(list)[0])
  })

  it("uses compact, non-stretching triggers whose icons hide under a narrow card header", async () => {
    render(wrap(<PoliciesPage />))
    const list = await screen.findByTestId("policies-tab-list")
    await waitFor(() => expect(triggersOf(list)).toHaveLength(3))

    for (const trigger of triggersOf(list)) {
      expect(trigger.className).toMatch(/\bflex-none\b/)
      expect(trigger.className).toMatch(/\bpx-2\b/)
      expect(trigger.className).not.toMatch(/\bpx-3\b/)
      const icon = trigger.querySelector("svg")
      expect(icon).not.toBeNull()
      expect(icon?.getAttribute("class") ?? "").toContain("@max-[400px]/card-header:hidden")
    }
  })
})
