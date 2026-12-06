/**
 * Task I — readable Cedar review: semantic summary first (sentence, chip,
 * dangerous removed blocks), unified Cedar diff, the one-step
 * "Approve & apply" ceremony (success + approved-but-not-applied 409) and the
 * "live on device" indicator (applied / waiting / not confirmed).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isLoading: false, user: { email: "a@b.com", tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
const revGet = vi.fn()
const canonicalBytes = vi.fn()
const approve = vi.fn()
const approveAndApply = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      get: (...a: unknown[]) => revGet(...a),
      canonicalBytes: (...a: unknown[]) => canonicalBytes(...a),
      approve: (...a: unknown[]) => approve(...a),
      approveAndApply: (...a: unknown[]) => approveAndApply(...a),
    },
  },
}))

import {
  CedarSemanticSummary,
  UnifiedCedarDiff,
  commandLabel,
  summarySentence,
} from "../cedar-semantic-summary"
import { AccessChangeChip } from "../access-change-chip"
import { SignApproveDialog, type ApproveAndApplyOutcome } from "../sign-approve-dialog"
import { LiveOnDevicesPanel, shouldShowLiveOnDevices } from "../live-on-devices-panel"
import type { CedarSemanticDiff, Revision } from "@/lib/types"

const AGENT = "1a2b3c4d-0000-0000-0000-000000000000"

function sem(over: Partial<CedarSemanticDiff> = {}): CedarSemanticDiff {
  return {
    added_permits: [], removed_permits: [], added_forbids: [], removed_forbids: [],
    changed_other: 0, widens: false, narrows: false,
    classification: "no_effect", label: "no effect", parse_error: null,
    ...over,
  }
}
const added = sem({
  widens: true, classification: "widens", label: "widens access",
  added_permits: [{
    principal: `Agentum::Agent::"${AGENT}"`, principal_agent_id: AGENT,
    conditional: false, resource_constrained: false, modifies_existing: true,
    actions: [
      { action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false },
      { action: "tool:bash:systemctl:status", tier: "low", tier_source: "override", hard_floor: false, all_commands: false },
    ],
  }],
})

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

beforeEach(() => {
  revGet.mockReset(); canonicalBytes.mockReset(); approve.mockReset(); approveAndApply.mockReset()
})

describe("semantic summary", () => {
  it("reads as one sentence with commands, tiers and the agent", () => {
    expect(summarySentence(added)).toBe(
      "This change adds 2 commands for agent 1a2b3c4d: journalctl (Low), systemctl status (Low).",
    )
    expect(commandLabel("*")).toBe("all actions")
  })

  it("labels wildcard umbrellas in plain language (Task M #8)", () => {
    expect(commandLabel("tool:bash")).toBe("all bash commands")
    expect(commandLabel("tool:bash:*")).toBe("all bash commands")
    expect(commandLabel("tool:zsh:*")).toBe("all zsh commands")
    expect(commandLabel("tool:bash:git:*")).toBe("git (all subcommands)")
    expect(commandLabel("tool:bash:systemctl:status")).toBe("systemctl status")
    expect(commandLabel("tool:bash:uptime")).toBe("uptime")
  })

  it("shows a red widens chip, the sentence first, and tier chips", () => {
    render(<CedarSemanticSummary semantic={added} baseline="live_policy" />)
    expect(screen.getByTestId("semantic-access-chip")).toHaveTextContent("Widens access")
    expect(screen.getByTestId("semantic-access-chip").className).toMatch(/rose/)
    expect(screen.getByTestId("semantic-summary-sentence")).toHaveTextContent("adds 2 commands")
    expect(screen.getByTestId("semantic-action-tool:bash:systemctl:status")).toHaveTextContent("override")
    expect(screen.getByText("Compared with the policy that is live now.")).toBeInTheDocument()
  })

  it("highlights removed forbids as dangerous", () => {
    const s = sem({
      widens: true, classification: "widens", label: "widens access",
      removed_forbids: [{
        principal: "any principal", principal_agent_id: null, conditional: false,
        resource_constrained: false, modifies_existing: false,
        actions: [{ action: "tool:bash:rm", tier: "high", tier_source: "catalog", hard_floor: false, all_commands: false }],
      }],
    })
    render(<CedarSemanticSummary semantic={s} />)
    const box = screen.getByTestId("semantic-removed-forbids")
    expect(box).toHaveTextContent("dangerous")
    expect(box.className).toMatch(/rose/)
    expect(summarySentence(s)).toBe("This change removes 1 block for any principal: rm (High).")
  })

  it("narrows chip is green; unanalysable change is never 'no effect'", () => {
    render(<AccessChangeChip value="narrows" />)
    expect(screen.getByTestId("revision-access-change")).toHaveTextContent("Narrows access")
    expect(screen.getByTestId("revision-access-change").className).toMatch(/emerald/)
    const unknown = sem({ classification: "unknown", label: "could not analyse", parse_error: "proposed_policy_unparseable" })
    expect(summarySentence(unknown)).toMatch(/could not be analysed \(proposed policy unparseable\)/)
  })

  it("flags a live policy changed since submit", () => {
    render(<CedarSemanticSummary semantic={added} liveChangedSinceSubmit />)
    expect(screen.getByTestId("semantic-live-changed")).toHaveTextContent("refused")
  })

  it("flags umbrella grants as High · all commands", () => {
    const s = sem({
      widens: true, classification: "widens", label: "widens access",
      added_permits: [{
        principal: "any principal", principal_agent_id: null, conditional: false,
        resource_constrained: false, modifies_existing: false,
        actions: [{ action: "tool:bash", tier: "high", tier_source: "umbrella", hard_floor: false, all_commands: true }],
      }],
    })
    render(<CedarSemanticSummary semantic={s} />)
    const chip = screen.getByTestId("semantic-action-tool:bash")
    expect(chip).toHaveTextContent("all bash commands")
    expect(chip).toHaveTextContent("High · all commands")
    expect(summarySentence(s)).toBe("This change adds 1 command for any principal: all bash commands (High · all commands).")
  })

  it("renders the unified Cedar diff lines", () => {
    render(<UnifiedCedarDiff text={"--- live\n+++ proposed\n@@ -1,1 +1,2 @@\n a\n+permit(x);\n"} />)
    const el = screen.getByTestId("unified-cedar-diff")
    expect(el).toHaveTextContent("+permit(x);")
    expect(el).toHaveTextContent("@@ -1,1 +1,2 @@")
  })

  it("R95-1: first revision (before null, no unified) shows the whole policy as added", () => {
    render(
      <UnifiedCedarDiff text={null} before={null} after={"permit(a);\nforbid(b);\n"} />,
    )
    expect(screen.queryByTestId("unified-cedar-diff-empty")).toBeNull()
    const el = screen.getByTestId("unified-cedar-diff")
    expect(el).toHaveTextContent("+permit(a);")
    expect(el).toHaveTextContent("+forbid(b);")
    expect(el).toHaveTextContent("@@ -0,0 +1,2 @@")
  })

  it("R95-1: deletion (after null) shows the whole policy as removed", () => {
    render(<UnifiedCedarDiff text="" before={"permit(a);"} after={null} />)
    const el = screen.getByTestId("unified-cedar-diff")
    expect(el).toHaveTextContent("-permit(a);")
  })

  it("R95-1: both sides absent still reads 'No text changes.'", () => {
    render(<UnifiedCedarDiff text={null} before={null} after={null} />)
    expect(screen.getByTestId("unified-cedar-diff-empty")).toHaveTextContent("No text changes.")
  })
})

describe("approve & apply dialog", () => {
  function openDialog(onOutcome: (o: ApproveAndApplyOutcome) => void) {
    canonicalBytes.mockResolvedValue({ revision_id: "r1", canonical_bytes_hex: "ab", canonical_bytes_sha256_hex: "cd" })
    wrap(
      <SignApproveDialog
        open onOpenChange={() => {}} wsId="w" projectId="p" revisionId="r1" seq={3}
        mode="approve-and-apply" onApproveAndApply={onOutcome}
      />,
    )
  }

  it("posts to approve-and-apply (not approve) and reports applied", async () => {
    approveAndApply.mockResolvedValue({
      revision_id: "r1", state: "live", self_approved: true,
      approval: { decision_id: "d" }, applied: { cedar_hash: "h" },
    })
    const onOutcome = vi.fn()
    openDialog(onOutcome)
    expect(screen.getByText("Sign, approve & apply Revision #3")).toBeInTheDocument()
    const submit = await screen.findByTestId("revision-sign-approve-submit")
    await waitFor(() => expect(submit).not.toBeDisabled())
    expect(submit).toHaveTextContent("Approve & apply")
    fireEvent.click(submit)
    await waitFor(() => expect(onOutcome).toHaveBeenCalled())
    expect(approve).not.toHaveBeenCalled()
    expect(approveAndApply.mock.calls[0][3]).toEqual({ attestation_class: "server_attested", canonical_bytes_hex: "ab" })
    expect(onOutcome.mock.calls[0][0].kind).toBe("applied")
  })

  it("a 409 naming an approved revision is 'approved, not applied' (no retry)", async () => {
    approveAndApply.mockRejectedValue(new ApiStatusError("stale_revision", 409, {
      error: "stale_revision", revision_id: "r1", state: "superseded", approved: true,
    }))
    const onOutcome = vi.fn()
    openDialog(onOutcome)
    const submit = await screen.findByTestId("revision-sign-approve-submit")
    await waitFor(() => expect(submit).not.toBeDisabled())
    fireEvent.click(submit)
    await waitFor(() => expect(onOutcome).toHaveBeenCalled())
    expect(onOutcome.mock.calls[0][0]).toEqual({
      kind: "approved_only", revisionId: "r1", state: "superseded", error: "stale_revision",
    })
    expect(approveAndApply).toHaveBeenCalledTimes(1)
  })

  it("quorum not completable surfaces an inline error and nothing else", async () => {
    approveAndApply.mockRejectedValue(new ApiStatusError("approve_and_apply_unavailable", 409, {
      error: "approve_and_apply_unavailable", reason: "approver_is_submitter", revision_id: "r1",
    }))
    const onOutcome = vi.fn()
    const invalidate = vi.spyOn(QueryClient.prototype, "invalidateQueries")
    openDialog(onOutcome)
    const submit = await screen.findByTestId("revision-sign-approve-submit")
    await waitFor(() => expect(submit).not.toBeDisabled())
    fireEvent.click(submit)
    expect(await screen.findByTestId("revision-sign-approve-error")).toHaveTextContent("would not complete the quorum")
    expect(onOutcome).not.toHaveBeenCalled()
    // Fix round 1: the detail (hint) is refreshed after the refusal.
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["revision", "w", "p", "r1"] })
    invalidate.mockRestore()
  })
})

describe("live on device", () => {
  function rev(over: Partial<Revision>): Revision {
    return {
      revision_id: "r1", parent_revision_id: null, tenant_id: "t", agent_id: "a", state: "live",
      manifest_hash_hex: "", printer_version: 1, binding_mode: "", submitted_by: "u",
      submitted_at: "2026-10-07T00:00:00Z", state_changed_at: new Date().toISOString(),
      is_live: true, governing_revision_id: null, source_system: null, source_commit_sha: null,
      proposed_via: "console", seq: 1, title: "x", quorum: { have: 1, need: 1, met: true },
      changes: { widened: 1, narrowed: 0, neutral: 0 }, access_change: "widens",
      live_on_devices_note: "central served this exact policy",
      ...over,
    } as Revision
  }
  const dev = (fetched: boolean) => ({
    device_id: "dev-1", hostname: "sre-vm", agent_id: "a", fetched,
    last_seen: "2026-10-08T00:00:00Z", bundle_fetched_at: fetched ? "2026-10-08T00:00:05Z" : null,
    reported_bundle_hash: null, signal: "bundle_fetch",
  })

  it("shows live when the device fetched this policy", () => {
    const r = rev({ live_on_devices: [dev(true)] })
    revGet.mockResolvedValue(r)
    wrap(<LiveOnDevicesPanel wsId="w" projectId="p" revisionId="r1" rev={r} />)
    expect(screen.getByTestId("live-device-status-dev-1")).toHaveTextContent("Fetched — the device fetched this change.")
    expect(screen.getByText("central served this exact policy")).toBeInTheDocument()
    // R-3: times are human-readable, not raw ISO strings.
    expect(screen.getByTestId("live-device-dev-1").textContent).not.toMatch(/\d{4}-\d{2}-\d{2}T/)
  })

  it("R-3: a live revision without a device signal says 'Device fetch: unknown', not nothing", () => {
    const r = rev({ live_on_devices: undefined, live_on_devices_note: undefined })
    revGet.mockResolvedValue(r)
    expect(shouldShowLiveOnDevices(r)).toBe(true)
    wrap(<LiveOnDevicesPanel wsId="w" projectId="p" revisionId="r1" rev={r} />)
    expect(screen.getByTestId("live-on-devices-unknown")).toHaveTextContent("Device fetch: unknown")
    expect(revGet).not.toHaveBeenCalled()
  })

  it("R-3: pending / superseded revisions show no device panel", () => {
    expect(shouldShowLiveOnDevices(rev({ state: "awaiting_approval", is_live: false, live_on_devices: undefined }))).toBe(false)
    expect(shouldShowLiveOnDevices(rev({ state: "superseded", is_live: false, live_on_devices: undefined }))).toBe(false)
    expect(shouldShowLiveOnDevices(rev({ state: "superseded", is_live: false, live_on_devices: [] }))).toBe(true)
  })

  it("waits right after apply, then says not confirmed once the window passed", () => {
    const fresh = rev({ live_on_devices: [dev(false)] })
    revGet.mockResolvedValue(fresh)
    const { unmount } = wrap(<LiveOnDevicesPanel wsId="w" projectId="p" revisionId="r1" rev={fresh} />)
    expect(screen.getByTestId("live-device-status-dev-1")).toHaveTextContent("Waiting")
    unmount()
    const old = rev({
      live_on_devices: [dev(false)],
      state_changed_at: new Date(Date.now() - 10 * 60_000).toISOString(),
    })
    // Old apply: the window is anchored to mount + one poll at least; advance time.
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] })
    try {
      wrap(<LiveOnDevicesPanel wsId="w" projectId="p" revisionId="r1" rev={old} />)
      vi.advanceTimersByTime(11_000)
    } finally {
      vi.useRealTimers()
    }
    return waitFor(() =>
      expect(screen.getByTestId("live-device-status-dev-1")).toHaveTextContent("Not confirmed yet — check the device"),
    )
  })

  it("no bound device", () => {
    const r = rev({ live_on_devices: [] })
    revGet.mockResolvedValue(r)
    wrap(<LiveOnDevicesPanel wsId="w" projectId="p" revisionId="r1" rev={r} />)
    expect(screen.getByTestId("live-on-devices-none")).toBeInTheDocument()
  })
})
