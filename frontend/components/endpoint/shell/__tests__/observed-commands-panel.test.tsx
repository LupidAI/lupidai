/**
 * Task H — ObservedCommandsPanel: loading / empty / error / data states,
 * allowable vs not-allowable rows (disabled control + plain reason), the
 * base-shell-denied banner, the unanalyzable section, and that "Allow
 * selected" opens the confirmation dialog with only allowable rows.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const roleMock = vi.fn(() => "admin")
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: roleMock(),
    isLoading: false,
    isAdmin: roleMock() !== "viewer",
    isOwner: false,
    isSuperAdmin: false,
    user: { tenant_id: "t1" },
  }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("@/lib/api", () => ({
  api: {
    policies: { getForAgent: vi.fn(async () => ({ agent_id: "a1", policy: "" })) },
    tenantSettings: { get: vi.fn(async () => ({ allow_self_approve_low_risk_shell: true })) },
    endpointCommands: { allow: vi.fn() },
  },
}))

import { ObservedCommandsPanel } from "../observed-commands-panel"
import { observedCommandSchema, type ObservedCommand } from "@/lib/shell-commands"

const zero = { allowed: 0, denied: 0, would_block: 0, forbid: 0 }
function row(extra: Partial<Record<string, unknown>>): ObservedCommand {
  return observedCommandSchema.parse({
    agent_id: "a1", action: "tool:bash:journalctl", tool: "bash", bin: "journalctl", verb: null, count: 12,
    last_seen: new Date().toISOString(), example_command_redacted: "journalctl -u nginx --since today",
    counts: { ...zero, denied: 9 }, tier: "low", tier_source: "catalog", hard_floor: false,
    catalog_example: "journalctl --no-pager", catalog_rationale: "reads the journal",
    current_verdict: { decision: "deny", deny_kind: "default_deny" }, allowable: true, not_allowable_reason: null,
    ...extra,
  })
}

function renderPanel(props: Partial<Parameters<typeof ObservedCommandsPanel>[0]> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(
    <QueryClientProvider client={qc}>
      <ObservedCommandsPanel
        wsId="w1" pId="p1" agentId="a1" agentName="sre-agent"
        rows={[]} unanalyzable={[]} isLoading={false} error={null}
        {...props}
      />
    </QueryClientProvider>,
  )
}

beforeEach(() => roleMock.mockReturnValue("admin"))

describe("ObservedCommandsPanel", () => {
  it("shows a skeleton while loading", () => {
    renderPanel({ isLoading: true })
    expect(screen.getByTestId("observed-commands-loading")).toBeInTheDocument()
  })

  it("shows an error state", () => {
    renderPanel({ error: new Error("boom") })
    expect(screen.getByTestId("observed-commands-error")).toHaveTextContent("boom")
  })

  it("explains how to get data when empty (Observe vs Enforce wording)", () => {
    renderPanel({ posture: "enforce" })
    expect(screen.getByTestId("observed-commands-empty")).toHaveTextContent(/Switch the agent to Observe/)
  })

  it("renders rows human-readably with tier, status and accepted form", () => {
    renderPanel({
      rows: [
        row({}),
        row({ action: "tool:bash:kubectl:get", bin: "kubectl", verb: "get", tier_source: "override" }),
      ],
    })
    expect(screen.getByTestId("observed-row-tool:bash:journalctl")).toHaveTextContent("journalctl")
    expect(screen.getByTestId("observed-row-tool:bash:journalctl")).toHaveTextContent("journalctl --no-pager")
    expect(screen.getByTestId("observed-row-tool:bash:kubectl:get")).toHaveTextContent("kubectl get")
    expect(screen.getByTestId("observed-tier-tool:bash:kubectl:get")).toHaveTextContent(/customized/)
    expect(screen.getByTestId("observed-status-tool:bash:journalctl")).toHaveAttribute("data-status", "blocked")
  })

  it("disables not-allowable rows and says why in plain words", () => {
    renderPanel({
      rows: [
        row({ action: "tool:bash:curl", bin: "curl", tier: "high", hard_floor: true, allowable: false, not_allowable_reason: "hard_floor",
              current_verdict: { decision: "deny", deny_kind: "hard_floor" } }),
        row({ action: "tool:bash:frobnicate", bin: "frobnicate", tier: "unknown", allowable: false, not_allowable_reason: "unknown_tier" }),
      ],
    })
    expect(screen.getByTestId("observed-select-tool:bash:curl")).toBeDisabled()
    expect(screen.getByTestId("observed-reason-tool:bash:curl")).toHaveTextContent(/Never allowed/)
    expect(screen.getByTestId("observed-status-tool:bash:curl")).toHaveAttribute("data-status", "never")
    expect(screen.getByTestId("observed-reason-tool:bash:frobnicate")).toHaveTextContent(/ask an admin to classify/)
  })

  it("warns when the base shell tool itself is denied (base row is not listed as a command)", () => {
    renderPanel({
      rows: [row({}), row({ action: "tool:bash", bin: null, tier: "unknown", allowable: false, not_allowable_reason: "base_tool_action" })],
    })
    expect(screen.getByTestId("observed-base-shell-denied")).toBeInTheDocument()
    expect(screen.queryByTestId("observed-row-tool:bash")).not.toBeInTheDocument()
  })

  it("maps a syntax reason to plain language with a rewrite hint (H-6)", () => {
    renderPanel({
      unanalyzable: [{ agent_id: "a1", tool: "bash", reason: "unanalyzable shell command: `$` expansion in a word", count: 3,
        last_seen: new Date().toISOString(), example_command_redacted: "echo $HOME" }],
    })
    const sec = screen.getByTestId("observed-unanalyzable")
    expect(sec).toHaveTextContent(/variable or command substitution/i)
    expect(screen.getByTestId("observed-unanalyzable-hint")).toHaveTextContent(/pass the literal value/i)
  })

  it("gives a specific, non-generic reason for a device/proc path with no rewrite (P-1)", () => {
    renderPanel({
      unanalyzable: [{ agent_id: "a1", tool: "bash", reason: "argument names /proc or a path under it (process environment / memory / fds)", count: 1,
        last_seen: new Date().toISOString(), example_command_redacted: "cat /proc/self/environ" }],
    })
    const sec = screen.getByTestId("observed-unanalyzable")
    expect(sec).toHaveTextContent(/device or \/proc path/i)
    expect(screen.getByTestId("observed-unanalyzable-hint")).toHaveTextContent(/never readable/i)
    // Never the misleading generic syntax rephrase hint for a path that can't be rewritten.
    expect(sec).not.toHaveTextContent(/backticks/i)
  })

  it("selects allowable rows and opens the confirmation dialog", async () => {
    renderPanel({ rows: [row({}), row({ action: "tool:bash:rm", bin: "rm", tier: "high", allowable: false, not_allowable_reason: "forbidden_by_policy" })] })
    const btn = screen.getByTestId("observed-allow-selected")
    expect(btn).toBeDisabled()
    fireEvent.click(screen.getByTestId("observed-select-all"))
    expect(screen.getByTestId("observed-selected-count")).toHaveTextContent("1 selected")
    fireEvent.click(btn)
    expect(await screen.findByTestId("shell-change-dialog")).toBeInTheDocument()
    expect(screen.getByTestId("shell-change-add-tool:bash:journalctl")).toBeInTheDocument()
    expect(screen.queryByTestId("shell-change-add-tool:bash:rm")).not.toBeInTheDocument()
  })

  it("hides the Allow controls for viewers", () => {
    roleMock.mockReturnValue("viewer")
    renderPanel({ rows: [row({})] })
    expect(screen.queryByTestId("observed-allow-selected")).not.toBeInTheDocument()
    expect(screen.queryByTestId("observed-select-tool:bash:journalctl")).not.toBeInTheDocument()
  })
})
