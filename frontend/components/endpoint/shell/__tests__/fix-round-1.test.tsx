/**
 * Task H fix round 1 — regression tests for review findings I-1..I-6 and
 * minors m-2/m-3/m-5/m-6/m-7/m-9.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"

const auth = { role: "admin", isOwner: false, isSuperAdmin: false }
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ ...auth, isLoading: false, isAdmin: auth.role !== "viewer", user: { tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))
const getForAgent = vi.fn()
const settingsGet = vi.fn()
const allow = vi.fn()
const allowDryRun = vi.fn()
const updateForProject = vi.fn()
const getById = vi.fn()
const revList = vi.fn()
const observed = vi.fn()
const getOverride = vi.fn()
const putOverride = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      getForAgent: (...a: unknown[]) => getForAgent(...a),
      updateForProject: (...a: unknown[]) => updateForProject(...a),
    },
    tenantSettings: { get: (...a: unknown[]) => settingsGet(...a) },
    endpointCommands: { allow: (...a: unknown[]) => allow(...a), allowDryRun: (...a: unknown[]) => allowDryRun(...a), observed: (...a: unknown[]) => observed(...a), simulate: vi.fn() },
    agents: { getById: (...a: unknown[]) => getById(...a), update: vi.fn() },
    revisions: { list: (...a: unknown[]) => revList(...a) },
    shellCatalog: {
      listOverridesSafe: vi.fn(async () => ({ catalog_version: "v", overrides: [], restricted: false })),
      getOverride: (...a: unknown[]) => getOverride(...a),
      putOverride: (...a: unknown[]) => putOverride(...a),
      deleteOverride: vi.fn(),
    },
  },
}))

import { ShellChangeDialog, type ShellChangeDialogProps } from "../shell-change-dialog"
import { EndpointPostureCard } from "../endpoint-posture-card"
import { ShellCommandsTab } from "../shell-commands-tab"
import { CatalogOverridesPanel } from "../catalog-overrides-panel"
import { previewAllow, renderAllowedBlock } from "@/lib/shell-commands"

const AGENT = "21a252e1-e6f2-4270-96b7-e73da7d5cda4"
const LIVE = 'permit(principal, action == Agentum::Action::"tool:bash", resource);'

// H3: a faithful stand-in for the server dry run (mirrors the Task D/E gate
// inputs these tests vary: tier, tenant setting, Owner, auto_approve, ack).
let settingOn = true
function fakeDryRun(_w: unknown, _p: unknown, body: { actions: string[]; acknowledge_risk?: boolean; auto_approve?: boolean }) {
  const medium = body.actions.some(a => a.includes(":git:"))
  if (medium && !body.acknowledge_risk)
    return Promise.reject(new ApiStatusError("actions_not_allowable", 422, {
      error: "actions_not_allowable", dry_run: true, refusals: [{ action: body.actions[0], reason: "risk_not_acknowledged" }] }))
  const gate = medium ? "action_not_low_tier" : !settingOn ? "setting_off" : !auth.isOwner ? "approver_not_tenant_owner_or_superadmin" : null
  const blocker = gate ?? (body.auto_approve ? null : "auto_approve_not_requested")
  return Promise.resolve({
    dry_run: true, expected_state: blocker ? "awaiting_approval" : "applied",
    self_approvable: gate === null, self_approval_reason: gate,
    will_self_approve: blocker === null, will_self_approve_blocker: blocker,
    added_actions: body.actions,
    cedar_diff: { mode: "append", base_policy_sha256: "base-sha", added: renderAllowedBlock(AGENT, body.actions) },
  })
}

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
const queued = {
  revision_id: "rev-1", state: "awaiting_approval", self_approvable: false, self_approval_reason: "setting_off",
  self_approved: false, added_actions: ["tool:bash:journalctl"], cedar_diff: { mode: "append", added: "x" },
}

beforeEach(() => {
  settingOn = true
  allowDryRun.mockReset().mockImplementation(fakeDryRun)
  Object.assign(auth, { role: "admin", isOwner: false, isSuperAdmin: false })
  getForAgent.mockReset().mockResolvedValue({ agent_id: AGENT, policy: LIVE })
  settingsGet.mockReset().mockResolvedValue({ allow_self_approve_low_risk_shell: true })
  allow.mockReset()
  updateForProject.mockReset()
  getById.mockReset()
  revList.mockReset().mockResolvedValue([])
  observed.mockReset().mockResolvedValue({ catalog_version: "v", from: "a", to: "b", truncated: false, actions: [], unanalyzable: [] })
  getOverride.mockReset()
  putOverride.mockReset()
})

describe("I-3 server ordering", () => {
  it("sorts requested actions in byte order like Rust Vec<String>::sort", () => {
    const p = previewAllow("", AGENT, ["tool:bash:uptime", "tool:bash:kubectl:get", "tool:bash:journalctl", "tool:bash:Z"])
    expect(p.added).toBe(renderAllowedBlock(AGENT, ["tool:bash:Z", "tool:bash:journalctl", "tool:bash:kubectl:get", "tool:bash:uptime"]))
  })
  it("appends sorted new actions after existing ones on merge", () => {
    const live = renderAllowedBlock(AGENT, ["tool:bash:zz"]) + "\n"
    expect(previewAllow(live, AGENT, ["tool:bash:df", "tool:bash:cat"]).added).toBe(
      renderAllowedBlock(AGENT, ["tool:bash:zz", "tool:bash:cat", "tool:bash:df"]),
    )
  })
})

describe("I-1 auto-approve only when expected", () => {
  it("does not request auto-approve when the box says second approver; labels it Expected", async () => {
    allow.mockResolvedValue(queued)
    dialog()
    const routing = await screen.findByTestId("shell-change-routing")
    await waitFor(() => expect(routing).toHaveAttribute("data-immediate", "false"))
    expect(routing).toHaveTextContent(/^Expected:/)
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    await screen.findByTestId("shell-change-result-queued")
    expect(allow.mock.calls[0][2]).toMatchObject({ auto_approve: false })
  })

  it("offers self-approval on the Revisions page when the queued result is self-approvable", async () => {
    Object.assign(auth, { role: "owner", isOwner: true })
    allow.mockResolvedValue({ ...queued, self_approvable: true, self_approval_reason: null })
    dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "true"))
    fireEvent.click(screen.getByTestId("shell-change-auto-approve")) // opt out
    await waitFor(() => expect(allowDryRun).toHaveBeenLastCalledWith("w1", "p1", expect.objectContaining({ auto_approve: false })))
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-self-approve-hint")).toHaveTextContent(/approve this yourself/)
    expect(allow.mock.calls[0][2]).toMatchObject({ auto_approve: false })
  })
})

describe("I-4 / m-2 / m-3 outcomes", () => {
  it("409 with a revision id: approved but not applied, with a link", async () => {
    allow.mockRejectedValue(new ApiStatusError("stale_revision", 409, { error: "stale_revision", revision_id: "rev-7", state: "rolled_back" }))
    dialog()
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    const el = await screen.findByTestId("shell-change-result-approved-not-applied")
    expect(el).toHaveTextContent(/Approved but not applied/)
    expect(el.querySelector("a")).toHaveAttribute("href", "/workspaces/w1/projects/p1/revisions/rev-7")
    expect(screen.queryByTestId("shell-change-refresh")).not.toBeInTheDocument()
  })

  it("unknown propose response shape is not reported as applied", async () => {
    updateForProject.mockResolvedValue({ weird: true })
    dialog({ via: "propose" })
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-unknown")).toHaveTextContent(/check Revisions/)
    expect(screen.queryByTestId("shell-change-result-applied")).not.toBeInTheDocument()
  })

  it("surfaces auto_approve_error", async () => {
    Object.assign(auth, { role: "owner", isOwner: true })
    allow.mockResolvedValue({ ...queued, self_approvable: true, auto_approve_error: { status: 422, body: { error: "approval key missing" } } })
    dialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "true"))
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-auto-approve-error")).toHaveTextContent(/approval key missing/)
  })

  it("m-6: drops unsafe action ids before sending", async () => {
    allow.mockResolvedValue(queued)
    dialog({ adds: [{ action: "tool:bash:journalctl", tier: "low" }, { action: 'tool:bash:x"y', tier: "low" }] })
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    await screen.findByTestId("shell-change-result-queued")
    expect(allow.mock.calls[0][2].actions).toEqual(["tool:bash:journalctl"])
  })
})

describe("I-2 / I-5 posture", () => {
  it("null posture reads as Enforce (default) with the second-approver note", async () => {
    getById.mockResolvedValue({ agent_id: "a1", governance_posture: null })
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    await waitFor(() => expect(screen.getByTestId("endpoint-posture-current")).toHaveTextContent("Enforce (default)"))
    expect(screen.getByTestId("endpoint-posture-enforce")).toHaveAttribute("aria-checked", "true")
    expect(screen.getByTestId("endpoint-posture-second-approver-note")).toBeInTheDocument()
    expect(screen.getByTestId("endpoint-posture-observe")).toHaveTextContent(
      /aren't allowed run anyway and are logged with the reason/,
    )
  })
})

describe("I-6 / m-5 / m-9 shell tab", () => {
  it("blocks review while the Cedar editor has unsaved edits", async () => {
    observed.mockResolvedValue({
      catalog_version: "v", from: "a", to: "b", truncated: false, unanalyzable: [],
      actions: [{ agent_id: AGENT, action: "tool:bash:df", tool: "bash", bin: "df", verb: null, count: 1, last_seen: "2026-10-07T00:00:00Z",
        example_command_redacted: "df", counts: { allowed: 0, denied: 1, would_block: 0, forbid: 0 }, tier: "low", tier_source: "catalog",
        hard_floor: false, catalog_example: "df", current_verdict: { decision: "deny", deny_kind: "default_deny" }, allowable: true }],
    })
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} policyLoading={false} editorDirty />)
    fireEvent.click(await screen.findByTestId("shell-pick-tool:bash:df"))
    expect(screen.getByTestId("shell-staged-review")).toBeDisabled()
    expect(screen.getByTestId("shell-staged-editor-dirty")).toHaveTextContent("Save or discard your Cedar edits first")
  })

  it("shows a loading state instead of 'no policy yet'", () => {
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={null} policyLoading />)
    expect(screen.getByTestId("shell-allowed-loading")).toBeInTheDocument()
    expect(screen.queryByText(/no policy yet/)).not.toBeInTheDocument()
  })

  it("hides add controls from viewers", async () => {
    auth.role = "viewer"
    wrap(<ShellCommandsTab wsId="w1" pId="p1" agentId={AGENT} livePolicy={LIVE} policyLoading={false} />)
    expect(screen.queryByTestId("shell-quick-picks")).not.toBeInTheDocument()
    expect(screen.queryByTestId("test-command-box")).toBeInTheDocument()
  })
})

describe("m-7 overrides copy", () => {
  it("required reason is not labelled optional; reset allowed for uncatalogued overrides; lookup refreshes after write", async () => {
    getOverride
      .mockResolvedValueOnce({ action: "tool:bash:frob", tier: "high", tier_source: "override", catalog_tier: "unknown", hard_floor: false,
        customized: true, catalogued: false, flag_protection: false, catalog_version: "v", override: null })
      .mockResolvedValue({ action: "tool:bash:frob", tier: "medium", tier_source: "override", catalog_tier: "unknown", hard_floor: false,
        customized: true, catalogued: false, flag_protection: false, catalog_version: "v", override: null })
    putOverride.mockResolvedValue({ outcome: "queued", revision_id: "r" })
    wrap(<CatalogOverridesPanel />)
    fireEvent.change(await screen.findByTestId("override-lookup-input"), { target: { value: "tool:bash:frob" } })
    fireEvent.click(screen.getByTestId("override-lookup-go"))
    await screen.findByTestId("override-lookup-result")
    expect(screen.getByTestId("override-reset")).toBeInTheDocument()
    fireEvent.change(screen.getByTestId("override-tier-select"), { target: { value: "medium" } })
    expect(screen.getByTestId("override-reason-label")).toHaveTextContent("(required)")
    expect(screen.getByTestId("override-routing")).toHaveTextContent(/only Medium → Low can be self-approved/)
    fireEvent.change(screen.getByTestId("override-reason"), { target: { value: "r" } })
    fireEvent.click(screen.getByTestId("override-save"))
    await waitFor(() => expect(getOverride).toHaveBeenCalledTimes(2))
  })
})
