/**
 * U3 (R-1 / R-6 / R-7) — revision detail:
 *  - "Approve & apply" appears ONLY on a pending revision the server says
 *    this caller can complete (verified here because the live assessment had
 *    no pending revision to check);
 *  - a live tightening revision never says it needs another approver;
 *  - the proposer shows by email; the Details card drops internal terms.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/workspaces/w/projects/p/revisions/r1",
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isLoading: false, user: { email: "sre-approver@example.com", tenant_id: "t1" } }),
}))
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: { project_id: "p", name: "Proj", approval_threshold_role: "Admin" } }),
}))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["ProjectRevisionRead", "ProjectRevisionApprove", "ProjectRevisionApply", "ProjectRevisionReject"]),
    role: "ProjectAdmin",
  }),
}))
const { isMine } = vi.hoisted(() => ({ isMine: vi.fn(() => false) }))
vi.mock("@/lib/revision-proposer", () => ({
  PROPOSER_BLOCKED_REASON: "You proposed this revision.",
  isMyPseudonym: () => isMine(),
  whoCanApprove: () => "An admin can approve.",
}))
const revGet = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { revisions: { get: (...a: unknown[]) => revGet(...a), diff: vi.fn(), canonicalBytes: vi.fn() } },
}))

import RevisionDetailPage from "../page"
import type { Revision } from "@/lib/types"

function rev(over: Partial<Revision>): Revision {
  return {
    revision_id: "r1", parent_revision_id: "r0", tenant_id: "t", agent_id: "a", state: "awaiting_approval",
    manifest_hash_hex: "abc", printer_version: 1, binding_mode: "orchestrator",
    submitted_by: "8e478c28-0000-0000-0000-000000000000",
    submitted_at: "2026-10-07T00:00:00Z", state_changed_at: "2026-10-07T00:00:00Z",
    is_live: false, governing_revision_id: null, source_system: null, source_commit_sha: null,
    proposed_via: "console", seq: 10, title: "Edit agent: governance_posture",
    quorum: { have: 0, need: 1, met: false, approval_path: "pending" },
    changes: { widened: 1, narrowed: 0, neutral: 0 }, access_change: null,
    posture_change: { to: "observe", classification: "widens", summary: "Switches enforcement to Observe" },
    approvers: [],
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
  revGet.mockReset()
  isMine.mockReset()
  isMine.mockReturnValue(false)
})

describe("revision detail — Approve & apply visibility", () => {
  it("a distinct approver sees Approve & apply on a pending revision the server says they can complete", async () => {
    revGet.mockResolvedValue(rev({ approve_and_apply: { available: true, reason: null } }))
    await renderPage()
    expect(await screen.findByTestId("revision-action-approve-and-apply")).toBeEnabled()
    expect(screen.getByTestId("revision-action-sign-approve")).toBeEnabled()
    expect(screen.getByTestId("revision-quorum-needs-approver")).toHaveTextContent("Needs another approver (0/1)")
  })

  it("no Approve & apply when the server says this approval would not complete the quorum", async () => {
    revGet.mockResolvedValue(rev({ approve_and_apply: { available: false, reason: "already_signed" } }))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeEnabled()
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
  })

  it("the proposer cannot plain-approve their own pending revision, and sees why", async () => {
    isMine.mockReturnValue(true)
    revGet.mockResolvedValue(rev({ approve_and_apply: { available: false, reason: "approver_is_submitter" } }))
    await renderPage()
    expect(await screen.findByTestId("revision-action-sign-approve")).toBeDisabled()
    expect(screen.getByTestId("revision-action-proposer-blocked")).toHaveTextContent("You proposed this revision.")
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
  })

  it("never offers Approve & apply on a live revision, even with a stale hint", async () => {
    revGet.mockResolvedValue(
      rev({
        state: "live", is_live: true,
        quorum: { have: 0, need: 0, met: true, approval_path: "fast_path" },
        access_change: "narrows",
        posture_change: { to: "enforce", classification: "narrows", summary: "Switches to Enforce" },
        approve_and_apply: { available: true, reason: null },
      }),
    )
    await renderPage()
    await screen.findByTestId("revision-detail-page")
    expect(screen.queryByTestId("revision-action-approve-and-apply")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-action-sign-approve")).not.toBeInTheDocument()
    const quorum = screen.getByTestId("revision-quorum-panel")
    expect(quorum).toHaveTextContent("Tightening change — applied without a second approver by design")
    expect(quorum).not.toHaveTextContent(/needs another approver/i)
  })
})

describe("revision detail — operator names and plain details", () => {
  it("shows the proposer's email and no internal printer/binding terms", async () => {
    revGet.mockResolvedValue(rev({ submitted_by_display: "nikhil@example.com" }))
    await renderPage()
    expect(await screen.findByTestId("revision-detail-proposer")).toHaveTextContent("nikhil@example.com")
    const details = screen.getByTestId("revision-details-card")
    expect(details).not.toHaveTextContent(/Printer/)
    expect(details).not.toHaveTextContent(/Binding mode/)
    expect(details).not.toHaveTextContent(/orchestrator/)
    expect(details).toHaveTextContent("Console")
  })

  it("falls back to the pseudonym when no email was resolved", async () => {
    revGet.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-detail-proposer")).toHaveTextContent("op-8e478c28")
  })
})
