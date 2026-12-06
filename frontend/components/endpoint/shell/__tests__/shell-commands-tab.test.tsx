/**
 * Task H — Policies → Shell commands tab: lists the managed block (removable),
 * hand-written permits (read-only) and forbids; quick-picks observed
 * allowable commands; routes pure observed additions via Allow and removals
 * via a policy revision.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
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
import { renderAllowedBlock } from "@/lib/shell-commands"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"
const LIVE = [
  'permit(principal, action in [Agentum::Action::"tool:bash", Agentum::Action::"tool:bash:df"], resource);',
  'forbid(principal, action == Agentum::Action::"tool:bash:rm", resource);',
  "",
  renderAllowedBlock(AGENT, ["tool:bash:uptime"]),
  "",
].join("\n")

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  observed.mockReset().mockResolvedValue({
    catalog_version: "x", from: "a", to: "b", truncated: false, unanalyzable: [],
    actions: [{
      agent_id: AGENT, action: "tool:bash:journalctl", tool: "bash", bin: "journalctl", verb: null, count: 3,
      last_seen: "2026-10-07T00:00:00Z", example_command_redacted: "journalctl -n 5",
      counts: { allowed: 0, denied: 3, would_block: 0, forbid: 0 }, tier: "low", tier_source: "catalog",
      hard_floor: false, catalog_example: "journalctl --no-pager", current_verdict: { decision: "deny", deny_kind: "default_deny" },
      allowable: true, not_allowable_reason: null,
    }],
  })
})

describe("ShellCommandsTab", () => {
  it("lists managed, hand-written and forbidden commands", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    expect(screen.getByTestId("shell-allowed-tool:bash:uptime")).toBeInTheDocument()
    expect(screen.getByTestId("shell-handwritten-tool:bash:df")).toHaveTextContent(/edit in Cedar/)
    expect(screen.getByTestId("shell-forbidden")).toHaveTextContent("rm")
  })

  it("shows an empty state with no grants", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={'permit(principal, action == Agentum::Action::"tool:bash", resource);'} />)
    expect(screen.getByTestId("shell-allowed-empty")).toBeInTheDocument()
  })

  it("stages an observed command and reviews it through the Allow route", async () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    fireEvent.click(await screen.findByTestId("shell-pick-tool:bash:journalctl"))
    expect(screen.getByTestId("shell-staged")).toHaveTextContent("journalctl")
    fireEvent.click(screen.getByTestId("shell-staged-review"))
    expect(await screen.findByTestId("shell-change-dialog")).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toHaveTextContent("Allow now"))
  })

  it("routes removals through a policy revision (never self-approved)", async () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    fireEvent.click(screen.getByTestId("shell-remove-tool:bash:uptime"))
    expect(screen.getByTestId("shell-allowed-tool:bash:uptime")).toHaveTextContent("will be removed")
    fireEvent.click(screen.getByTestId("shell-staged-review"))
    expect(await screen.findByTestId("shell-change-routing")).toHaveTextContent(/never self-approved/)
    expect(screen.getByTestId("shell-change-submit")).toHaveTextContent("Submit for approval")
  })
})

describe("R95-9 hand-written rows show the catalog risk tier", () => {
  it("renders a tier badge for a hand-written permit from the shell catalog", async () => {
    const { api } = await import("@/lib/api")
    vi.mocked(api.shellCatalog.list).mockResolvedValueOnce({
      catalog_version: "v", tool: "bash", tools: ["bash"], bins: [],
      entries: [{
        action: "tool:bash:df", bin: "df", verb: null, tier: "medium", catalog_tier: "medium",
        tier_source: "catalog", hard_floor: false, catalogued: true, rationale: null,
        example_command: "df -h", denied_flags: [], required_flags: [], refuses_arguments: false,
      }],
    } as never)
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    await waitFor(() =>
      expect(screen.getByTestId("shell-handwritten-tool:bash:df")).toHaveTextContent(/medium/i),
    )
  })
})

describe("W4P-T3 command in both the managed block and a hand-written permit", () => {
  const BOTH = [
    'permit(principal, action in [Agentum::Action::"tool:bash", Agentum::Action::"tool:bash:uptime"], resource);',
    "",
    renderAllowedBlock(AGENT, ["tool:bash:uptime", "tool:bash:whoami"]),
    "",
  ].join("\n")

  it("renders one managed row that keeps the hand-written hint", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={BOTH} />)
    expect(screen.getAllByTestId("shell-allowed-tool:bash:uptime")).toHaveLength(1)
    expect(screen.queryByTestId("shell-handwritten-tool:bash:uptime")).not.toBeInTheDocument()
    expect(screen.getByTestId("shell-allowed-handwritten-tool:bash:uptime")).toHaveTextContent(
      /hand-written rule · edit in Cedar/,
    )
    // A managed-only command gets no hint.
    expect(screen.queryByTestId("shell-allowed-handwritten-tool:bash:whoami")).not.toBeInTheDocument()
  })

  it("is honest that Remove only edits the managed list", async () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={BOTH} />)
    const remove = screen.getByTestId("shell-remove-tool:bash:uptime")
    expect(remove).toHaveAccessibleName(/managed list.*hand-written rule still allows it/i)
    fireEvent.click(remove)
    const row = screen.getByTestId("shell-allowed-tool:bash:uptime")
    expect(row).not.toHaveTextContent("will be removed")
    expect(screen.getByTestId("shell-remove-still-allowed-tool:bash:uptime")).toHaveTextContent(
      /still allowed by the hand-written rule/,
    )
    expect(screen.getByTestId("shell-staged-still-allowed")).toHaveTextContent(/stays allowed by a hand-written rule/)
    // Undo restores the plain state.
    fireEvent.click(screen.getByTestId("shell-remove-tool:bash:uptime"))
    expect(screen.queryByTestId("shell-staged")).not.toBeInTheDocument()
  })

  it("keeps the plain 'will be removed' copy for managed-only commands", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={BOTH} />)
    fireEvent.click(screen.getByTestId("shell-remove-tool:bash:whoami"))
    expect(screen.getByTestId("shell-allowed-tool:bash:whoami")).toHaveTextContent("will be removed")
    expect(screen.queryByTestId("shell-staged-still-allowed")).not.toBeInTheDocument()
  })
})
