/**
 * UX-21 / W4-T3 — the Shell commands tab never shows a bare "*": wildcard
 * grants read "Any command", carry a High badge and a wildcard icon, rows
 * group by tool, forbids say what and when, and overlapping allow/forbid
 * rules get a "forbid always wins" line.
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "owner", isLoading: false, isAdmin: true, isOwner: true, isSuperAdmin: false, user: { tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
const observed = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    endpointCommands: {
      observed: (...a: unknown[]) => observed(...a), simulate: vi.fn(), allow: vi.fn(),
      allowDryRun: vi.fn(async (_w: unknown, _p: unknown, b: { actions: string[] }) => ({
        dry_run: true, expected_state: "applied", self_approvable: true, will_self_approve: true, will_self_approve_blocker: null,
        added_actions: b.actions, cedar_diff: { mode: "append", base_policy_sha256: "s", added: "x" } })),
    },
    shellCatalog: { list: vi.fn(async () => ({ catalog_version: "v", tool: "bash", tools: ["bash"], entries: [], bins: [] })) },
    policies: { getForAgent: vi.fn(async () => ({ policy: "" })), updateForProject: vi.fn() },
    tenantSettings: { get: vi.fn(async () => ({ allow_self_approve_low_risk_shell: true })) },
  },
}))

import { ShellCommandsTab } from "../shell-commands-tab"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"
const DEFAULT_POLICY = readFileSync(
  join(__dirname, "../../../../../crates/agentum-policy-bundle/src/templates/endpoint_default.cedar"),
  "utf8",
).replaceAll("<AGENT_ID>", AGENT)

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  observed.mockReset().mockResolvedValue({
    catalog_version: "x", from: "a", to: "b", truncated: false, unanalyzable: [], actions: [],
  })
})

describe("ShellCommandsTab — wildcards and forbids (UX-21)", () => {
  it("renders the default policy without any bare '*' row", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={DEFAULT_POLICY} />)
    const allowed = screen.getByTestId("shell-allowed")
    // Every row and the forbid list are words, never a lone asterisk.
    for (const el of allowed.querySelectorAll("li, code")) {
      expect(el.textContent?.trim()).not.toBe("*")
    }
    expect(allowed.textContent).not.toMatch(/(^|[\s,:])\*(,|\s|$)/)

    const bashRow = screen.getByTestId("shell-handwritten-tool:Bash:*")
    expect(bashRow).toHaveTextContent("Any command")
    expect(bashRow.querySelector("[data-wildcard='true']")).not.toBeNull()
    expect(bashRow.querySelector("[data-tier='high']")).not.toBeNull()

    // Grouped by tool, one header per tool.
    expect(screen.getByTestId("shell-allowed-group-Bash")).toHaveTextContent(/Via\s*Bash/)
    expect(screen.getByTestId("shell-allowed-group-exec_command")).toBeInTheDocument()

    // The floor forbid says what and when.
    const forbid = screen.getByTestId("shell-forbidden-rule-0")
    expect(forbid).toHaveTextContent("Any command via bash, Bash, shell, exec_command or run_shell_command")
    expect(forbid).toHaveTextContent(/when a built-in safety check trips: sensitive paths/)

    // Allow and forbid overlap → forbid-wins explainer.
    expect(screen.getByTestId("shell-forbid-wins")).toHaveTextContent("Forbid rules always win")
  })

  it("shows no forbid-wins line when allows and forbids don't overlap", () => {
    const policy = [
      'permit(principal, action == Agentum::Action::"tool:bash:df", resource);',
      'forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);',
    ].join("\n")
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={policy} />)
    expect(screen.getByTestId("shell-forbidden-rule-0")).toHaveTextContent(/rm\s*— always/)
    expect(screen.queryByTestId("shell-forbid-wins")).toBeNull()
    // A single tool with only concrete commands needs no group header.
    expect(screen.queryByTestId("shell-allowed-group-bash")).toBeNull()
  })
})
