/**
 * Task H3 — wiring of the H2 backend APIs: catalog browser, server dry-run
 * diff + self-approval prediction in the Allow dialog, propose-path CAS,
 * pending posture from the agent read, editor-dirty guard mid-review.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"

const auth = { role: "owner", isOwner: true, isSuperAdmin: false }
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ ...auth, isLoading: false, isAdmin: !["viewer", "operator"].includes(auth.role), user: { tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))
const getForAgent = vi.fn()
const allow = vi.fn()
const allowDryRun = vi.fn()
const updateForProject = vi.fn()
const getById = vi.fn()
const revList = vi.fn()
const observed = vi.fn()
const catalogList = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      getForAgent: (...a: unknown[]) => getForAgent(...a),
      updateForProject: (...a: unknown[]) => updateForProject(...a),
    },
    tenantSettings: { get: vi.fn(async () => ({})) },
    endpointCommands: {
      allow: (...a: unknown[]) => allow(...a),
      allowDryRun: (...a: unknown[]) => allowDryRun(...a),
      observed: (...a: unknown[]) => observed(...a),
      simulate: vi.fn(),
    },
    agents: { getById: (...a: unknown[]) => getById(...a), update: vi.fn() },
    revisions: { list: (...a: unknown[]) => revList(...a) },
    shellCatalog: { list: (...a: unknown[]) => catalogList(...a) },
  },
}))

import { ShellChangeDialog, type ShellChangeDialogProps } from "../shell-change-dialog"
import { EndpointPostureCard } from "../endpoint-posture-card"
import { ShellCommandsTab } from "../shell-commands-tab"
import { renderAllowedBlock } from "@/lib/shell-commands"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"
const LIVE = 'permit(principal, action == Agentum::Action::"tool:bash", resource);'
const SERVER_ADDED = "// lupid:allowed-commands\npermit(\n    principal == SERVER_EXACT,\n    action in [],\n    resource\n);"

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}
function dialog(p: Partial<ShellChangeDialogProps> = {}) {
  return wrap(
    <ShellChangeDialog
      open onOpenChange={() => {}} wsId="w1" pId="p1" agentId={AGENT} via="allow"
      adds={[{ action: "tool:bash:journalctl", tier: "low" }]}
      {...p}
    />,
  )
}
const dry = (extra: Record<string, unknown> = {}) => ({
  dry_run: true, expected_state: "applied", self_approvable: true, self_approval_reason: null,
  will_self_approve: true, will_self_approve_blocker: null, added_actions: ["tool:bash:journalctl"],
  cedar_diff: { mode: "append", base_policy_sha256: "base-sha", added: SERVER_ADDED },
  proposed_policy: `${LIVE}\n\n${SERVER_ADDED}\n`, ...extra,
})
const entry = (action: string, extra: Record<string, unknown> = {}) => {
  const [, , bin, verb] = action.split(":")
  return {
    action, bin, verb: verb ?? null, tier: "low", catalog_tier: "low", tier_source: "catalog", hard_floor: false,
    catalogued: true, rationale: `${bin} rationale`, example_command: `${bin} --no-pager`, denied_flags: [], required_flags: [],
    refuses_arguments: false, ...extra,
  }
}
const CATALOG = {
  catalog_version: "2026-10-07.4", tool: "bash", tools: ["bash"],
  entries: [
    entry("tool:bash:journalctl", { denied_flags: ["--follow", "-f"], required_flags: [{ any_of: ["--no-pager"], why: "no pager" }] }),
    entry("tool:bash:kubectl:get"),
    entry("tool:bash:kubectl:exec", { tier: "high", catalog_tier: "high", hard_floor: true }),
    entry("tool:bash:git:log", { tier: "low", catalog_tier: "medium", tier_source: "override" }),
    entry("tool:bash:curl", { tier: "high", catalog_tier: "high", hard_floor: true }),
  ],
  bins: [{ bin: "kubectl", bin_action: null, verbs: ["get", "exec"] }],
}

beforeEach(() => {
  Object.assign(auth, { role: "owner", isOwner: true, isSuperAdmin: false })
  getForAgent.mockReset().mockResolvedValue({ agent_id: AGENT, policy: LIVE })
  allow.mockReset()
  allowDryRun.mockReset().mockResolvedValue(dry())
  updateForProject.mockReset()
  getById.mockReset()
  revList.mockReset().mockResolvedValue([])
  observed.mockReset().mockResolvedValue({ catalog_version: "v", from: "a", to: "b", truncated: false, actions: [], unanalyzable: [] })
  catalogList.mockReset().mockResolvedValue(CATALOG)
})

describe("Allow dialog uses the server dry run", () => {
  it("shows 'Checking approval rules…' and blocks submit until the dry run answers", async () => {
    let resolve: (v: unknown) => void = () => {}
    allowDryRun.mockReturnValue(new Promise(r => { resolve = r }))
    dialog()
    expect(await screen.findByTestId("shell-change-checking")).toHaveTextContent("Checking approval rules…")
    expect(screen.getByTestId("shell-change-submit")).toBeDisabled()
    expect(screen.queryByText(/applies immediately/)).not.toBeInTheDocument()
    resolve(dry())
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
  })

  it("renders the SERVER's exact diff and prediction, and pins the real call to the previewed base", async () => {
    allow.mockResolvedValue({ revision_id: "r1", state: "applied", self_approvable: true, self_approved: true,
      added_actions: ["tool:bash:journalctl"], cedar_diff: { mode: "append", added: SERVER_ADDED } })
    dialog()
    const diff = await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(diff).toHaveAttribute("data-source", "server"))
    expect(diff).toHaveTextContent("SERVER_EXACT")
    expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "true")
    expect(allowDryRun).toHaveBeenCalledWith("w1", "p1", expect.objectContaining({ actions: ["tool:bash:journalctl"], auto_approve: true }))
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    await screen.findByTestId("shell-change-result-applied")
    expect(allow.mock.calls[0][2]).toMatchObject({ expected_base_sha256: "base-sha", auto_approve: true })
  })

  it("explains the server's blocker when it will not self-approve", async () => {
    allowDryRun.mockResolvedValue(dry({ will_self_approve: false, will_self_approve_blocker: "setting_off", self_approvable: false, self_approval_reason: "setting_off", expected_state: "awaiting_approval" }))
    dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveTextContent(/Self-approval is off/))
    expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "false")
  })

  it("H-4: skips the dry run until the risk is acknowledged (a guaranteed-to-fail request), then runs it", async () => {
    allowDryRun.mockResolvedValue(dry({ will_self_approve: false, will_self_approve_blocker: "action_not_low_tier" }))
    dialog({ adds: [{ action: "tool:bash:git:log", tier: "medium" }] })
    expect(await screen.findByTestId("shell-change-preview-needs-ack")).toBeInTheDocument()
    expect(allowDryRun).not.toHaveBeenCalled()
    fireEvent.click(screen.getByTestId("shell-change-risk-ack"))
    await waitFor(() => expect(allowDryRun).toHaveBeenCalledWith("w1", "p1", expect.objectContaining({ acknowledge_risk: true })))
    await waitFor(() => expect(screen.getByTestId("shell-change-diff")).toHaveAttribute("data-source", "server"))
  })

  it("auto_approve_error on a queued result tells the operator to approve on Revisions", async () => {
    allow.mockResolvedValue({ revision_id: "r2", state: "awaiting_approval", self_approvable: true, self_approved: false,
      added_actions: [], cedar_diff: { mode: "append", added: "x" }, auto_approve_error: { status: 422, body: { error: "no key" } } })
    dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-auto-approve-error")).toHaveTextContent(
      "Self-approval didn't complete — approve it on the Revisions page",
    )
  })

  it("409 stale_base: the live policy changed — reload and re-apply", async () => {
    allow.mockRejectedValue(new ApiStatusError("stale_base", 409, { error: "stale_base", current_base_sha256: "new" }))
    dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-stale")).toHaveTextContent("The live policy changed — reload and re-apply your edit")
  })

  it("refuses submit when the Cedar editor becomes dirty mid-review", async () => {
    const { rerender } = dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    const qc = new QueryClient()
    rerender(
      <QueryClientProvider client={qc}>
        <ShellChangeDialog open onOpenChange={() => {}} wsId="w1" pId="p1" agentId={AGENT} via="allow"
          adds={[{ action: "tool:bash:journalctl", tier: "low" }]} editorDirty />
      </QueryClientProvider>,
    )
    expect(await screen.findByTestId("shell-change-editor-dirty")).toBeInTheDocument()
    expect(screen.getByTestId("shell-change-submit")).toBeDisabled()
  })
})

describe("propose path CAS", () => {
  it("sends expected_base_sha256 of the loaded live policy and maps a server 409 to the stale UI", async () => {
    const live = `${LIVE}\n\n${renderAllowedBlock(AGENT, ["tool:bash:ls", "tool:bash:uptime"])}\n`
    getForAgent.mockResolvedValue({ agent_id: AGENT, policy: live })
    updateForProject.mockRejectedValue(new ApiStatusError("stale_base", 409, { error: "stale_base", current_base_sha256: "x" }))
    dialog({ via: "propose", adds: [], removes: ["tool:bash:ls"] })
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-stale")).toHaveTextContent("The live policy changed")
    const sent = updateForProject.mock.calls[0][4] as string
    expect(sent).toMatch(/^[0-9a-f]{64}$/)
    expect(allowDryRun).not.toHaveBeenCalled()
  })
})

describe("posture uses pending_posture_change", () => {
  it("shows the pending change from the agent read without listing revisions", async () => {
    getById.mockResolvedValue({ agent_id: "a1", governance_posture: null,
      pending_posture_change: { revision_id: "rv-1", to: "observe", state: "awaiting_approval" } })
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    const p = await screen.findByTestId("endpoint-posture-pending")
    expect(p).toHaveTextContent(/Observe/)
    expect(p.querySelector("a")).toHaveAttribute("href", "/workspaces/w1/projects/p1/revisions/rv-1")
    expect(revList).not.toHaveBeenCalled()
  })
})

describe("catalog browser", () => {
  it("groups by bin with verb rows, tiers, rationale, flag notes and examples; hard floors locked", async () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    const kube = await screen.findByTestId("shell-catalog-bin-kubectl")
    expect(within(kube).getByTestId("shell-catalog-item-tool:bash:kubectl:get")).toBeEnabled()
    expect(within(kube).getByTestId("shell-catalog-item-tool:bash:kubectl:exec")).toBeDisabled()
    expect(within(kube).getByTestId("shell-catalog-locked-tool:bash:kubectl:exec")).toHaveTextContent("Never allowed — can run arbitrary programs")
    const jr = screen.getByTestId("shell-catalog-bin-journalctl")
    expect(jr).toHaveTextContent("journalctl rationale")
    expect(jr).toHaveTextContent("journalctl --no-pager")
    expect(screen.getByTestId("shell-catalog-flags-tool:bash:journalctl")).toHaveTextContent("--follow")
    expect(screen.getByTestId("shell-catalog-flags-tool:bash:journalctl")).toHaveTextContent("--no-pager")
    expect(screen.getByTestId("shell-catalog-bin-git")).toHaveTextContent(/customized/)
  })

  it("searches and stages via checkboxes (Admin+)", async () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    fireEvent.change(await screen.findByTestId("shell-catalog-search"), { target: { value: "kube" } })
    expect(screen.queryByTestId("shell-catalog-bin-journalctl")).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId("shell-catalog-item-tool:bash:kubectl:get"))
    expect(screen.getByTestId("shell-staged")).toHaveTextContent("kubectl get")
  })

  it("is read-only for non-admins", async () => {
    auth.role = "operator"
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    await screen.findByTestId("shell-catalog-bin-kubectl")
    expect(screen.queryByTestId("shell-catalog-item-tool:bash:kubectl:get")).not.toBeInTheDocument()
  })

  it("shows a warning, not an empty catalog, when it fails to load", async () => {
    catalogList.mockRejectedValue(new Error("boom"))
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} />)
    expect(await screen.findByTestId("shell-catalog-error")).toHaveTextContent(/couldn't load the command catalog/i)
  })
})
