/**
 * SuppressionRulesPage — RTL tests (R42 Part 1).
 *
 * Asserts:
 *   - The list mounts and renders rows from `api.suppressionRules.list`.
 *   - The create form fires `api.suppressionRules.create` with the
 *     criteria the operator typed (empty keys dropped).
 *   - A `?create=1&rule_id=…&severity=…` deep-link opens the create form
 *     pre-filled (the firing-detail "Create suppression rule" path).
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  EffectiveAddonsResponse,
  Project,
  SuppressionRule,
} from "@/lib/types"

// ── Mocks (registered before the page import) ──────────────────────────────

const searchParamsGetMock = vi.fn<(key: string) => string | null>(() => null)
vi.mock("next/navigation", () => ({
  useSearchParams: () => ({ get: searchParamsGetMock }),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { email: "admin@example.com" },
    role: "admin",
    isSuperAdmin: false,
    isOwner: false,
    isLoading: false,
  }),
}))

const listMock = vi.fn<() => Promise<SuppressionRule[]>>()
const createMock = vi.fn<(...a: unknown[]) => Promise<SuppressionRule>>()
const updateMock = vi.fn<(...a: unknown[]) => Promise<unknown>>()
const removeMock = vi.fn<(...a: unknown[]) => Promise<unknown>>()
vi.mock("@/lib/api", () => ({
  api: {
    suppressionRules: {
      list: () => listMock(),
      create: (...a: unknown[]) => createMock(...a),
      update: (...a: unknown[]) => updateMock(...a),
      remove: (...a: unknown[]) => removeMock(...a),
    },
  },
}))

import { ProjectContextProvider } from "@/contexts/project-context"
import SuppressionRulesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/suppression-rules/page"

function makeProject(): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
  } as Project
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
  return (
    <QueryClientProvider client={qc}>
      <ProjectContextProvider
        project={makeProject()}
        effectiveAddons={makeAddons()}
      >
        {children}
      </ProjectContextProvider>
    </QueryClientProvider>
  )
}

const rule = (over: Partial<SuppressionRule>): SuppressionRule => ({
  id: "sup-1",
  tenant_id: "t-1",
  scope_kind: "tenant",
  scope_id: null,
  criteria: { tool: "shell" },
  created_by: "op@example.com",
  created_at: "2026-06-01T10:00:00.000Z",
  expires_at: null,
  is_active: true,
  ...over,
})

beforeEach(() => {
  searchParamsGetMock.mockReset().mockReturnValue(null)
  listMock.mockReset()
  createMock.mockReset()
  updateMock.mockReset()
  removeMock.mockReset()
})

describe("SuppressionRulesPage", () => {
  it("renders rules returned by api.suppressionRules.list", async () => {
    listMock.mockResolvedValue([rule({ id: "sup-1", criteria: { tool: "shell" } })])
    render(wrap(<SuppressionRulesPage />))

    await screen.findByTestId("suppression-rules-table")
    expect(screen.getByTestId("suppression-row-sup-1")).toBeInTheDocument()
    expect(screen.getByTestId("suppression-rules-table")).toHaveTextContent(
      "tool=shell",
    )
  })

  it("create form fires api.suppressionRules.create with the typed criteria", async () => {
    listMock.mockResolvedValue([])
    createMock.mockResolvedValue(rule({ id: "sup-new" }))
    render(wrap(<SuppressionRulesPage />))

    // Open the create form from the empty state.
    const newBtn = await screen.findByTestId("suppression-empty-new-btn")
    fireEvent.click(newBtn)

    const toolField = await screen.findByTestId("suppression-field-tool")
    fireEvent.change(toolField, { target: { value: "python_exec" } })

    fireEvent.click(screen.getByTestId("suppression-create-submit"))

    await waitFor(() => {
      expect(createMock).toHaveBeenCalled()
    })
    // Empty keys dropped — only `tool` survives.
    expect(createMock).toHaveBeenCalledWith({
      criteria: { tool: "python_exec" },
    })
  })

  it("opens the create form pre-filled from a ?create=1 deep-link", async () => {
    listMock.mockResolvedValue([])
    searchParamsGetMock.mockImplementation((key: string) => {
      if (key === "create") return "1"
      if (key === "rule_id") return "rule-42"
      if (key === "severity") return "warning"
      return null
    })
    render(wrap(<SuppressionRulesPage />))

    const ruleField = (await screen.findByTestId(
      "suppression-field-rule_id",
    )) as HTMLInputElement
    expect(ruleField.value).toBe("rule-42")
    const sevField = screen.getByTestId(
      "suppression-field-severity",
    ) as HTMLInputElement
    expect(sevField.value).toBe("warning")
  })
})
