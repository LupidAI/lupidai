/**
 * EV-FE-ALERT-RULES-SYSTEM-BADGE — `readOnlyFields` prop integration test.
 *
 * Asserts that passing `readOnlyFields={["name", "predicate"]}` to the
 * shared <RuleBuilder /> locks the rule-name Input and every condition-row
 * value Input. The enable/disable switch + Save button are intentionally
 * NOT locked — the backend allows operators to flip `enabled` on system
 * rules, only `name` / `match_predicate` mutations are rejected.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi } from "vitest"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { AlertRuleSchema, UpsertAlertRuleRequest } from "@/lib/types"

// ───────────────────────── mocks ─────────────────────────

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => ({ get: () => null }),
}))

vi.mock("@/lib/project-path", () => ({
  useProjectBasePath: () => "/workspaces/ws-test/projects/proj-test",
}))

vi.mock("@/lib/api", () => {
  // Inlined inside the factory because `vi.mock` is hoisted above the
  // top-level `const schemaFixture = …`, which then throws a TDZ error
  // when the factory closes over the not-yet-initialised binding.
  const schemaFixture: AlertRuleSchema = {
    fields: [
      {
        name: "event_type",
        label: "Event type",
        type: "enum",
        description: "Audit event type",
        enum_values: ["agent_action.deny"],
      },
    ],
    ops: [
      { value: "eq", label: "equals" },
      { value: "in", label: "is one of" },
      { value: "gt", label: ">" },
    ],
    metrics: [{ value: "count", label: "Count", needs_arg: false }],
    planes: [
      { value: "auto", label: "Automatic" },
      { value: "streaming", label: "Streaming" },
      { value: "scheduled", label: "Scheduled" },
    ],
    event_types: ["agent_action.deny"],
    detail_prefix: "detail.",
    detail_keys: {},
  }
  return {
    api: {
      alertRules: {
        schema: vi.fn().mockResolvedValue(schemaFixture),
        upsert: vi.fn(),
        test: vi.fn(),
      },
    },
  }
})

// `sonner` ships as ESM with side-effecting toast state; stub it so the
// builder's `import { toast } from "sonner"` resolves cleanly in jsdom.
vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

// ───────────────────── module under test ─────────────────────
// Imported after mocks so the module graph picks them up.
import { RuleBuilder } from "@/components/alert-rules/rule-builder"

function wrap(ui: ReactNode) {
  // A fresh QueryClient per test keeps the schema cache from leaking.
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>
}

const baseInitial: Partial<UpsertAlertRuleRequest> = {
  name: "Tool deny spike",
  enabled: true,
  match_predicate: {
    leaf: { field: "event_type", op: "eq", value: "agent_action.deny" },
  },
  metric: "count",
  metric_arg: null,
  group_by: null,
  window_secs: 3600,
  threshold: 5,
  plane: "auto",
  schedule_secs: null,
  action: {
    alert_type: "tool_deny_spike",
    severity: "warning",
    title_template: "{{rule_name}} fired",
    dedup_key_template: "{{tenant_id}}:{{rule_id}}",
    suppress_system: false,
  },
}

describe("RuleBuilder readOnlyFields", () => {
  it("renders the rule-name input disabled when readOnlyFields includes 'name'", async () => {
    render(
      wrap(
        <RuleBuilder
          ruleId="rule-system-1"
          wsId="ws-1"
          pId="proj-1"
          initial={baseInitial}
          isEdit
          readOnlyFields={["name", "predicate"]}
        />,
      ),
    )

    const nameInput = await screen.findByTestId("rule-name-input")
    expect(nameInput).toBeDisabled()
  })

  it("renders the predicate value input disabled when readOnlyFields includes 'predicate'", async () => {
    render(
      wrap(
        <RuleBuilder
          ruleId="rule-system-1"
          wsId="ws-1"
          pId="proj-1"
          initial={baseInitial}
          isEdit
          readOnlyFields={["name", "predicate"]}
        />,
      ),
    )

    // Wait for the schema query to settle so the root condition row mounts.
    await waitFor(() =>
      expect(screen.getByTestId("predicate-row-0")).toBeInTheDocument(),
    )

    // For `event_type eq <enum>`, the value editor is the SearchableSelect's
    // <input> — it shares the `predicate-value-${index}` testid with the
    // free-text Input branch, so this assertion works for either render.
    const valueInput = screen.getByTestId("predicate-value-0")
    expect(valueInput).toBeDisabled()

    // The "Add condition" button is part of the predicate surface and
    // must be locked in lock-step with the inputs.
    expect(screen.getByTestId("predicate-add-row")).toBeDisabled()
  })

  it("leaves inputs enabled when readOnlyFields is omitted", async () => {
    render(
      wrap(
        <RuleBuilder
          ruleId="rule-operator-1"
          wsId="ws-1"
          pId="proj-1"
          initial={baseInitial}
          isEdit
        />,
      ),
    )

    const nameInput = await screen.findByTestId("rule-name-input")
    expect(nameInput).not.toBeDisabled()

    await waitFor(() =>
      expect(screen.getByTestId("predicate-row-0")).toBeInTheDocument(),
    )
    expect(screen.getByTestId("predicate-value-0")).not.toBeDisabled()
    expect(screen.getByTestId("predicate-add-row")).not.toBeDisabled()
  })
})
