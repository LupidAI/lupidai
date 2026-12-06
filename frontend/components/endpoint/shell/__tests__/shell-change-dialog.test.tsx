/**
 * Task H — ShellChangeDialog: exact diff preview, self-approve vs second
 * approver expectation, risk-acknowledgement gating, base-shell warning, and
 * the server outcomes (200 applied, 202 queued, 422 per-action refusals,
 * 409 stale) plus stale detection on the propose path. Never optimistic.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"

const auth = { role: "owner", isOwner: true, isSuperAdmin: false }
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ ...auth, isLoading: false, isAdmin: true, user: { tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
const getForAgent = vi.fn()
const settingsGet = vi.fn()
const allow = vi.fn()
const allowDryRun = vi.fn()
const updateForProject = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    policies: {
      getForAgent: (...a: unknown[]) => getForAgent(...a),
      updateForProject: (...a: unknown[]) => updateForProject(...a),
    },
    tenantSettings: { get: (...a: unknown[]) => settingsGet(...a) },
    endpointCommands: { allow: (...a: unknown[]) => allow(...a), allowDryRun: (...a: unknown[]) => allowDryRun(...a) },
  },
}))

import { ShellChangeDialog, type ShellChangeDialogProps } from "../shell-change-dialog"
import { renderAllowedBlock } from "@/lib/shell-commands"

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

function renderDialog(p: Partial<ShellChangeDialogProps> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(
    <QueryClientProvider client={qc}>
      <ShellChangeDialog
        open onOpenChange={() => {}} wsId="w1" pId="p1" agentId={AGENT} agentName="sre-agent" via="allow"
        adds={[{ action: "tool:bash:journalctl", tier: "low", example: "journalctl --no-pager" }]}
        {...p}
      />
    </QueryClientProvider>,
  )
}

const okResponse = {
  revision_id: "rev-1", state: "applied", self_approvable: true, self_approval_reason: null, self_approved: true,
  added_actions: ["tool:bash:journalctl"],
  cedar_diff: { mode: "append", added: renderAllowedBlock(AGENT, ["tool:bash:journalctl"]) },
  catalog_version: "2026-10-07.4",
}

beforeEach(() => {
  settingOn = true
  allowDryRun.mockReset().mockImplementation(fakeDryRun)
  Object.assign(auth, { role: "owner", isOwner: true, isSuperAdmin: false })
  getForAgent.mockReset().mockResolvedValue({ agent_id: AGENT, policy: LIVE })
  settingsGet.mockReset().mockResolvedValue({ allow_self_approve_low_risk_shell: true })
  allow.mockReset()
  updateForProject.mockReset()
})

describe("ShellChangeDialog", () => {
  it("previews the exact Cedar block that will be added", async () => {
    renderDialog()
    const diff = await screen.findByTestId("shell-change-diff")
    expect(diff).toHaveTextContent('Agentum::Action::"tool:bash:journalctl"')
    expect(diff).toHaveTextContent(`principal == Agentum::Agent::"${AGENT}"`)
    expect(screen.getByTestId("shell-change-add-tool:bash:journalctl")).toHaveTextContent("journalctl --no-pager")
  })

  it("expects self-approval for Low additions by an Owner with the setting on, and applies", async () => {
    allow.mockResolvedValue(okResponse)
    renderDialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "true"))
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-applied")).toHaveTextContent(/Self-approved/)
    expect(allow.mock.calls[0][2]).toEqual({
      agent_id: AGENT, actions: ["tool:bash:journalctl"], acknowledge_risk: false, auto_approve: true,
      expected_base_sha256: "base-sha",
    })
  })

  it("expects a second approver when the setting is off, and shows the queued state", async () => {
    settingOn = false
    allow.mockResolvedValue({ ...okResponse, state: "awaiting_approval", self_approvable: false, self_approval_reason: "setting_off", self_approved: false })
    renderDialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveTextContent(/Self-approval is off/))
    expect(screen.getByTestId("shell-change-routing")).toHaveAttribute("data-immediate", "false")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    const queued = await screen.findByTestId("shell-change-result-queued")
    expect(queued).toHaveTextContent(/not enforced yet/)
    expect(screen.getByTestId("shell-change-revision-link")).toHaveAttribute("href", "/workspaces/w1/projects/p1/revisions/rev-1")
  })

  it("expects a second approver for non-Owners", async () => {
    Object.assign(auth, { role: "admin", isOwner: false })
    renderDialog()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveTextContent(/Only a tenant Owner/))
  })

  it("gates Medium/High behind a risk acknowledgement", async () => {
    allow.mockResolvedValue({ ...okResponse, state: "awaiting_approval", self_approved: false, self_approval_reason: "action_not_low_tier" })
    renderDialog({ adds: [{ action: "tool:bash:git:log", tier: "medium" }] })
    const submit = await screen.findByTestId("shell-change-submit")
    await screen.findByTestId("shell-change-diff")
    expect(submit).toBeDisabled()
    await waitFor(() => expect(screen.getByTestId("shell-change-routing")).toHaveTextContent(/Acknowledge the risk/))
    fireEvent.click(screen.getByTestId("shell-change-risk-ack"))
    await waitFor(() => expect(submit).toBeEnabled())
    expect(screen.getByTestId("shell-change-routing")).toHaveTextContent(/Medium or High/)
    fireEvent.click(submit)
    await screen.findByTestId("shell-change-result-queued")
    expect(allow.mock.calls[0][2]).toMatchObject({ acknowledge_risk: true, auto_approve: false })
  })

  it("warns when the shell itself is not permitted", async () => {
    renderDialog({ baseShellDenied: true })
    expect(await screen.findByTestId("shell-change-base-shell-warning")).toBeInTheDocument()
  })

  it("renders 422 per-action refusals in plain words", async () => {
    allow.mockRejectedValue(new ApiStatusError("actions_not_allowable", 422, {
      error: "actions_not_allowable",
      refusals: [{ action: "tool:bash:journalctl", reason: "not_observed" }],
    }))
    renderDialog()
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-refused")).toHaveTextContent(/Not seen from this agent/)
  })

  it("handles a 409 stale conflict with a refresh affordance", async () => {
    // Propose-time CAS: no revision was created (no revision_id) ⇒ nothing applied, refresh.
    allow.mockRejectedValue(new ApiStatusError("conflict", 409, { error: "live policy changed" }))
    renderDialog()
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-stale")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("shell-change-refresh"))
    await waitFor(() => expect(screen.queryByTestId("shell-change-result-stale")).not.toBeInTheDocument())
    expect(getForAgent.mock.calls.length).toBeGreaterThanOrEqual(2)
  })

  it("propose path: refuses to submit when the live policy moved under the preview", async () => {
    const live = `${LIVE}\n\n${renderAllowedBlock(AGENT, ["tool:bash:uptime", "tool:bash:ls"])}\n`
    getForAgent.mockResolvedValueOnce({ agent_id: AGENT, policy: live }).mockResolvedValue({ agent_id: AGENT, policy: `${live}// edited\n` })
    renderDialog({ via: "propose", adds: [], removes: ["tool:bash:ls"] })
    expect(await screen.findByTestId("shell-change-routing")).toHaveTextContent(/never self-approved/)
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    expect(await screen.findByTestId("shell-change-result-stale")).toBeInTheDocument()
    expect(updateForProject).not.toHaveBeenCalled()
  })

  it("propose path: submits the edited policy and shows the queued revision", async () => {
    const live = `${LIVE}\n\n${renderAllowedBlock(AGENT, ["tool:bash:uptime", "tool:bash:ls"])}\n`
    getForAgent.mockResolvedValue({ agent_id: AGENT, policy: live })
    updateForProject.mockResolvedValue({ outcome: "queued_awaiting_approval", revision_id: "rev-9" })
    renderDialog({ via: "propose", adds: [], removes: ["tool:bash:ls"] })
    await screen.findByTestId("shell-change-diff")
    await waitFor(() => expect(screen.getByTestId("shell-change-submit")).toBeEnabled())
    fireEvent.click(screen.getByTestId("shell-change-submit"))
    await screen.findByTestId("shell-change-result-queued")
    expect(updateForProject).toHaveBeenCalledWith(
      "w1", "p1", AGENT, `${LIVE}\n\n${renderAllowedBlock(AGENT, ["tool:bash:uptime"])}\n`, expect.stringMatching(/^[0-9a-f]{64}$/),
    )
  })
})
