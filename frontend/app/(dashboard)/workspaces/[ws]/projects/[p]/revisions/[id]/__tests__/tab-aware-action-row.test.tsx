/**
 * W4-T5 fix round — revision detail action row is tab-aware:
 *  - the Diff tab drops the "Review diff" link (it would point at itself);
 *  - the Signature tab drops the row-level Sign & approve / Approve & apply
 *    and the "Open Signature tab" link — the embedded signing panel owns
 *    that flow there, so only one signing button is on screen;
 *  - the Summary tab keeps all of them (existing tests assert that);
 *  - W4P-T5: the proposer-blocked notice shows on every tab, and the
 *    embedded panel's Sign & approve is disabled up front for the proposer;
 *  - W5-T8: when the server reports approve-and-apply available, the
 *    proposer is cleared for a gated self-approval on BOTH approve paths, so
 *    every tab (row, Signature panel, plain-approve dialog) says so and
 *    nothing claims a second approver is needed;
 *  - the `invalid` wire state gets an explicit "who must act" line instead
 *    of falling through to "No action needed right now."
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

const nav = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  search: "",
}))
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: nav.push, replace: nav.replace }),
  usePathname: () => "/workspaces/w/projects/p/revisions/r1",
  useSearchParams: () => new URLSearchParams(nav.search),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { email: "owner@b.com", role: "ProjectAdmin" } } }),
}))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isLoading: false, user: { email: "owner@b.com", tenant_id: "t1" } }),
}))
vi.mock("@/hooks/use-project-agent-names", () => ({
  useProjectAgentNames: () => ({}),
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: { project_id: "p", name: "Proj", approval_threshold_role: "Admin" } }),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set([
      "ProjectRevisionRead", "ProjectRevisionApprove", "ProjectRevisionApply",
      "ProjectRevisionReject", "ProjectRevisionRollback",
    ]),
    role: "ProjectAdmin",
  }),
}))
const proposer = vi.hoisted(() => ({ isMine: false }))
vi.mock("@/lib/revision-proposer", () => ({
  PROPOSER_BLOCKED_REASON: "You proposed this revision.",
  isMyPseudonym: () => proposer.isMine,
  whoCanApprove: () => "An admin can approve.",
  isSodError: () => false,
  learnPseudonymFromSodError: vi.fn(),
}))
const apiMock = vi.hoisted(() => ({
  get: vi.fn(),
  diff: vi.fn(),
  reject: vi.fn(),
  rollback: vi.fn(),
  canonicalBytes: vi.fn(),
  signingKey: vi.fn(),
}))
vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      get: (...a: unknown[]) => apiMock.get(...a),
      diff: (...a: unknown[]) => apiMock.diff(...a),
      reject: (...a: unknown[]) => apiMock.reject(...a),
      rollback: (...a: unknown[]) => apiMock.rollback(...a),
      canonicalBytes: (...a: unknown[]) => apiMock.canonicalBytes(...a),
      signingKey: (...a: unknown[]) => apiMock.signingKey(...a),
    },
  },
}))

import RevisionDetailPage from "../page"
import type { Revision } from "@/lib/types"

function rev(over: Partial<Revision>): Revision {
  return {
    revision_id: "r1", parent_revision_id: "r0", tenant_id: "t", agent_id: "a", state: "awaiting_approval",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "", submitted_by: "u",
    submitted_at: "2026-10-07T00:00:00Z", state_changed_at: "2026-10-07T00:00:00Z",
    is_live: false, governing_revision_id: null, source_system: null, source_commit_sha: null,
    proposed_via: "console", seq: 4, title: "Edit Cedar policy", quorum: { have: 0, need: 1, met: false },
    changes: { widened: 1, narrowed: 0, neutral: 0 }, access_change: "widens", approvers: [],
    ...over,
  } as Revision
}

async function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const params = Promise.resolve({ ws: "w", p: "p", id: "r1" })
  await act(async () => {
    await params
  })
  await act(async () => {
    render(
      <QueryClientProvider client={qc}>
        <RevisionDetailPage params={params} />
      </QueryClientProvider>,
    )
  })
}

beforeEach(() => {
  nav.push.mockReset()
  nav.replace.mockReset()
  nav.search = ""
  proposer.isMine = false
  for (const fn of Object.values(apiMock)) fn.mockReset()
  apiMock.diff.mockResolvedValue({
    from_revision_id: "r0", to_revision_id: "r1", diff_class: "widened",
    summary: { widened: 1, narrowed: 0, neutral: 0 },
    blocks: [{ id: "cedar:policy", file: "cedar", kind: "CEDAR", title: "Cedar policy", classification: "widened",
      unified: "--- live\n+++ proposed\n@@ -1,0 +1,1 @@\n+permit(x);\n" }],
    semantic: null, baseline: "live_policy", live_changed_since_submit: false,
  })
  apiMock.canonicalBytes.mockResolvedValue({
    canonical_bytes_hex: "deadbeef",
    canonical_bytes_sha256_hex: "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
  })
  apiMock.signingKey.mockResolvedValue({ fingerprint_hex: "abcdef0123456789abcdef0123456789", algorithm: "Ed25519" })
})

describe("revision detail — action row follows the active tab", () => {
  it("Summary tab (default) keeps Sign & approve, Review diff and Open Signature tab", async () => {
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-review-diff")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-open-signing")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-reject")).toBeInTheDocument()
  })

  it("Diff tab drops the self-referential Review diff link but keeps the rest", async () => {
    nav.search = "tab=diff"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-diff")).toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-review-diff")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-review-diff-inline")).not.toBeInTheDocument()
    expect(screen.getByTestId("revision-action-sign-approve")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-open-signing")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-reject")).toBeInTheDocument()
  })

  it("Signature tab shows exactly one signing flow — the embedded panel's", async () => {
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-sign")).toBeInTheDocument()
    expect(await screen.findByTestId("sign-approve-btn")).toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-sign-approve")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-open-signing")).not.toBeInTheDocument()
    // Review diff still makes sense here; Reject stays on the row.
    expect(screen.getByTestId("revision-action-review-diff")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-reject")).toBeInTheDocument()
  })

  it("Signature tab also hides the row-level Approve & apply shortcut", async () => {
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("sign-approve-btn")).toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-sign-approve")).not.toBeInTheDocument()
  })
})

describe("revision detail — proposer can't sign their own revision (W4P-T5)", () => {
  it("Signature tab shows the proposer-blocked notice and a disabled Sign & approve up front", async () => {
    proposer.isMine = true
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-sign")).toBeInTheDocument()
    // The row-level who-must-act line survives the Signature tab's gate.
    const notice = screen.getByTestId("revision-action-proposer-blocked")
    expect(notice).toHaveAttribute("role", "status")
    expect(notice).toHaveTextContent("You proposed this revision. An admin can approve.")
    // The embedded panel's button is disabled before any ceremony runs —
    // even once the canonical payload has loaded.
    await screen.findByTestId("approve-technical-details")
    await waitFor(() => expect(apiMock.canonicalBytes).toHaveBeenCalled())
    const btn = await screen.findByTestId("sign-approve-btn")
    await waitFor(() =>
      expect(screen.getByTestId("sign-foot-card")).toHaveAttribute("data-blocked", "true"),
    )
    expect(btn).toBeDisabled()
    expect(btn).toHaveAttribute("aria-describedby", "sign-approve-blocked")
    expect(screen.getByTestId("sign-approve-blocked")).toHaveTextContent("You proposed this revision.")
    // Still only one signing flow on the tab.
    expect(screen.queryByTestId("revision-action-sign-approve")).not.toBeInTheDocument()
  })

  it("Summary tab keeps the notice next to the disabled row button", async () => {
    proposer.isMine = true
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeDisabled()
    expect(screen.getByTestId("revision-action-proposer-blocked")).toBeInTheDocument()
  })

  it("Diff tab shows the notice too", async () => {
    proposer.isMine = true
    nav.search = "tab=diff"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-diff")).toBeInTheDocument()
    expect(screen.getByTestId("revision-action-proposer-blocked")).toBeInTheDocument()
  })

  it("a proposer cleared for self-approval (approve & apply available) is not blocked on the Signature tab", async () => {
    proposer.isMine = true
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    await waitFor(() => expect(apiMock.canonicalBytes).toHaveBeenCalled())
    const btn = await screen.findByTestId("sign-approve-btn")
    await waitFor(() => expect(btn).toBeEnabled())
    // The server already proved this approval completes the quorum (gated
    // self-approval) — "a different approver is required" would be false.
    expect(screen.queryByTestId("revision-action-proposer-blocked")).not.toBeInTheDocument()
    expect(screen.queryByTestId("sign-approve-blocked")).not.toBeInTheDocument()
    expect(screen.getByTestId("sign-foot-card")).not.toHaveAttribute("data-blocked", "true")
  })

  it("Summary tab with self-approval available: both signing buttons enabled, one true line, no false 'second approver' copy", async () => {
    proposer.isMine = true
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("revision-action-approve-and-apply")).toBeEnabled()
    // W5-T8: plain POST /approve runs the same self-approval gate, so the
    // plain Sign & approve is NOT blocked for this proposer.
    const plain = screen.getByTestId("revision-action-sign-approve")
    expect(plain).toBeEnabled()
    expect(plain).not.toHaveAttribute("title")
    expect(screen.queryByTestId("revision-action-proposer-blocked")).not.toBeInTheDocument()
    expect(screen.getByTestId("revision-action-self-approve-hint")).toHaveTextContent(
      "You can self-approve this low-risk revision.",
    )
    expect(screen.getByTestId("revision-action-row")).not.toHaveTextContent(/second approver/i)
    // W5-T8 fix round: the Approval card and the next-step banner tell the
    // same story — nothing on the Summary tab says only someone else can sign.
    expect(document.body).not.toHaveTextContent(/Someone other than the proposer/i)
    expect(screen.getByTestId("revision-quorum-needs-approver")).toHaveTextContent(
      "Needs one more approval (0/1). You can self-approve this low-risk revision, or another approver can sign.",
    )
    expect(screen.getByTestId("revision-next-step")).toHaveTextContent(
      "Needs one more approval — you can self-approve it, or an admin can approve.",
    )
  })

  it("Summary tab without self-approval keeps the 'someone other than the proposer' Approval caption", async () => {
    proposer.isMine = true
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: false, reason: "approver_is_submitter" } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("revision-quorum-needs-approver")).toHaveTextContent(
      /Someone other than the proposer must approve/,
    )
    expect(screen.getByTestId("revision-next-step")).toHaveTextContent("Needs one more approval. An admin can approve.")
    expect(screen.getByTestId("revision-next-step")).not.toHaveTextContent(/self-approve/i)
  })

  it("a non-proposer with approve & apply available is not told they can self-approve", async () => {
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("revision-quorum-panel")).not.toHaveTextContent(/self-approve/i)
    expect(screen.getByTestId("revision-next-step")).not.toHaveTextContent(/self-approve/i)
  })

  it("Summary tab plain Sign & approve opens an unblocked dialog for a self-approvable proposer", async () => {
    proposer.isMine = true
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    const plain = await screen.findByTestId("revision-action-sign-approve")
    await act(async () => {
      plain.click()
    })
    expect(await screen.findByTestId("revision-sign-approve-dialog")).toBeInTheDocument()
    // Same story as the Signature-tab panel: no proposer block.
    expect(screen.queryByTestId("revision-sign-blocked-proposer")).not.toBeInTheDocument()
  })

  it("Summary tab plain Sign & approve dialog stays blocked when self-approval is NOT available", async () => {
    proposer.isMine = true
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: false, reason: "approver_is_submitter" } } as Partial<Revision>))
    await renderPage()
    // The row button is disabled up front, and no "self-approve" line shows.
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeDisabled()
    expect(screen.getByTestId("revision-action-proposer-blocked")).toHaveTextContent(
      "You proposed this revision. An admin can approve.",
    )
    expect(screen.queryByTestId("revision-action-self-approve-hint")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
  })

  it.each([
    ["summary", ""],
    ["diff", "tab=diff"],
    ["sign", "tab=sign"],
  ])("self-approval available: the %s tab shows the same true line and no blocked notice", async (_name, search) => {
    proposer.isMine = true
    nav.search = search
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("revision-action-self-approve-hint")).toHaveTextContent(
      "You can self-approve this low-risk revision.",
    )
    expect(screen.queryByTestId("revision-action-proposer-blocked")).not.toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(/needs a second approver/i)
  })

  it.each([
    ["summary", ""],
    ["diff", "tab=diff"],
    ["sign", "tab=sign"],
  ])("self-approval NOT available: the %s tab shows the proposer-blocked notice and no self-approve line", async (_name, search) => {
    proposer.isMine = true
    nav.search = search
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-action-proposer-blocked")).toHaveTextContent(
      "You proposed this revision. An admin can approve.",
    )
    expect(screen.queryByTestId("revision-action-self-approve-hint")).not.toBeInTheDocument()
  })

  it("a non-proposer with approve & apply available sees no self-approve line", async () => {
    apiMock.get.mockResolvedValue(rev({ approve_and_apply: { available: true } } as Partial<Revision>))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeEnabled()
    expect(screen.queryByTestId("revision-action-self-approve-hint")).not.toBeInTheDocument()
  })

  it("a non-proposer on the Signature tab gets an enabled button and no notice", async () => {
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    const btn = await screen.findByTestId("sign-approve-btn")
    await waitFor(() => expect(btn).toBeEnabled())
    expect(screen.queryByTestId("revision-action-proposer-blocked")).not.toBeInTheDocument()
    expect(screen.queryByTestId("sign-approve-blocked")).not.toBeInTheDocument()
  })
})

describe("revision detail — who-must-act line for invalid revisions", () => {
  it("'invalid' says it failed validation instead of 'No action needed'", async () => {
    apiMock.get.mockResolvedValue(rev({ state: "invalid" }))
    await renderPage()
    const line = await screen.findByTestId("revision-next-step")
    expect(line).toHaveAttribute("data-kind", "info")
    expect(line).toHaveTextContent("Failed validation. It can't be approved; fix the policy and propose it again.")
    expect(line).not.toHaveTextContent("No action needed")
  })
})
