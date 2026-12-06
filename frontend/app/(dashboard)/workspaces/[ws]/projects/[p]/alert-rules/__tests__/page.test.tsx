/**
 * Alert rules list — empty state (UX overhaul W6-T7, UX-38 / UX-09).
 *
 * Asserts:
 *   - The empty state offers 5 starter templates that prefill the existing
 *     rule editor via `?draft=` (disabled, valid event types).
 *   - "Create your first rule" keeps its test-id and links to the blank editor.
 *   - "Built-in system alerts are already on → View" links to the alerts
 *     page filtered to built-in alerts.
 *   - Viewers see the templates replaced by who can add rules.
 *   - The page title is sentence case; a populated list skips the templates.
 */
import { render, screen } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { decodeRuleDraft, upsertRuleSchema } from "@/lib/alert-rule-dsl"
import type { AlertRule } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/projects/p-1/alert-rules",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({ ws: "ws-1", p: "p-1" }),
}))

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { project_id: "p-uuid-1", workspace_id: "ws-uuid-1", name: "P" },
  }),
}))

let role: string | null = "operator"
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role, isLoading: false }),
}))

vi.mock("@/components/alert-rules/detection-pressure-field", () => ({
  DetectionPressureField: () => <div data-testid="pressure-field-stub" />,
}))

const listMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    alertRules: {
      list: (...a: unknown[]) => listMock(...a),
      remove: vi.fn(),
      upsert: vi.fn(),
    },
  },
}))

import AlertRulesPage from "../page"

function wrap(children: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return render(<QueryClientProvider client={qc}>{children}</QueryClientProvider>)
}

const TEMPLATE_IDS = [
  "denial-spike",
  "device-silent",
  "secret-pii",
  "unidentified-agent",
  "approval-timeouts",
]

beforeEach(() => {
  role = "operator"
  listMock.mockReset().mockResolvedValue({ rules: [], total: 0 })
})

describe("AlertRulesPage empty state", () => {
  it("offers five starter templates that prefill the rule editor", async () => {
    wrap(<AlertRulesPage />)

    await screen.findByTestId("alert-rules-empty")
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Alert rules")

    for (const id of TEMPLATE_IDS) {
      const card = screen.getByTestId(`rule-template-${id}`)
      const href = card.getAttribute("href") ?? ""
      expect(href.startsWith("/workspaces/ws-1/projects/p-1/alert-rules/new?draft=")).toBe(true)
      const draft = decodeRuleDraft(new URL(href, "http://x").searchParams.get("draft"))
      expect(draft?.enabled).toBe(false)
      expect(draft?.name).toBeTruthy()
      expect(draft?.match_predicate).toBeTruthy()
      // The editor's own validator accepts the draft as-is.
      const parsed = upsertRuleSchema.safeParse(draft)
      expect(parsed.success, `${id}: ${JSON.stringify(parsed.error?.issues)}`).toBe(true)
      // Every template carries an icon.
      expect(card.querySelector("svg")).not.toBeNull()
    }
    expect(screen.getByTestId("rule-template-denial-spike")).toHaveTextContent("Spike in denials")
    expect(screen.getByTestId("rule-template-device-silent")).toHaveTextContent("Device silent > 15 min")
  })

  it("keeps 'Create your first rule' and links built-in system alerts", async () => {
    wrap(<AlertRulesPage />)

    const blank = await screen.findByTestId("empty-new-rule-btn")
    expect(blank).toHaveAttribute("href", "/workspaces/ws-1/projects/p-1/alert-rules/new")
    expect(blank).toHaveTextContent("Create your first rule")

    expect(screen.getByText("Built-in system alerts are already on.")).toBeInTheDocument()
    expect(screen.getByTestId("builtin-alerts-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/alerts?source=system",
    )
    expect(screen.getByTestId("new-rule-btn")).toBeInTheDocument()
  })

  it("viewers see who can add rules instead of the templates", async () => {
    role = "viewer"
    wrap(<AlertRulesPage />)

    await screen.findByTestId("alert-rules-empty")
    expect(screen.queryByTestId("rule-template-denial-spike")).toBeNull()
    expect(screen.getByText(/Ask a project admin or operator/)).toBeInTheDocument()
    // The built-in alerts pointer is still useful read-only.
    expect(screen.getByTestId("builtin-alerts-link")).toBeInTheDocument()
  })

  it("a populated list skips the templates", async () => {
    const rule: AlertRule = {
      rule_id: "r-1",
      name: "Tool failures",
      enabled: true,
      match_predicate: { leaf: { field: "event_type", op: "eq", value: "tool_error" } },
      metric: "count",
      window_secs: 300,
      threshold: 5,
      plane: "auto",
      action: {
        alert_type: "tool_failures",
        severity: "warning",
        title_template: "t",
        dedup_key_template: "d",
        suppress_system: false,
      },
    } as AlertRule
    listMock.mockResolvedValue({ rules: [rule], total: 1 })
    wrap(<AlertRulesPage />)

    await screen.findByTestId("rule-row-r-1")
    expect(screen.queryByTestId("alert-rules-empty")).toBeNull()
  })
})
