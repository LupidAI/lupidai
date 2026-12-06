/**
 * W4-T5 (UX-43 / UX-13 / UX-14) — revision detail:
 *  - one page with Summary | Diff | Signature tabs driven by `?tab=`;
 *  - the Summary tab says who must act;
 *  - the Diff tab embeds the diff panel without its standalone header;
 *  - the Signature tab embeds the signing ceremony with the hash inside a
 *    collapsed "Technical details" card and no internal module names;
 *  - Reject and Roll back ask first via ConfirmActionDialog with a required
 *    reason (no `window.confirm`);
 *  - the legacy /diff and /approve routes redirect to the tabs.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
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
vi.mock("@/lib/revision-proposer", () => ({
  PROPOSER_BLOCKED_REASON: "You proposed this revision.",
  isMyPseudonym: () => false,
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
import RevisionDiffRedirectPage from "../diff/page"
import RevisionApproveRedirectPage from "../approve/page"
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

describe("revision detail — tabs", () => {
  it("defaults to the Summary tab and says who must act", async () => {
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-summary")).toBeInTheDocument()
    expect(screen.getByTestId("revision-detail-page")).toHaveAttribute("data-tab", "summary")
    expect(screen.getByTestId("revision-next-step")).toHaveTextContent("Needs one more approval. An admin can approve.")
    expect(screen.queryByTestId("revision-tabpanel-diff")).not.toBeInTheDocument()
    expect(screen.queryByTestId("revision-tabpanel-sign")).not.toBeInTheDocument()
    // In-page links point at the tabs, not the old routes.
    expect(screen.getByTestId("revision-action-review-diff")).toHaveAttribute("href", "/workspaces/w/projects/p/revisions/r1?tab=diff")
    expect(screen.getByTestId("revision-action-open-signing")).toHaveAttribute("href", "/workspaces/w/projects/p/revisions/r1?tab=sign")
    expect(screen.getByTestId("revision-action-review-diff-inline")).toHaveAttribute("href", "/workspaces/w/projects/p/revisions/r1?tab=diff")
  })

  it("clicking a tab rewrites ?tab= in the URL", async () => {
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    await screen.findByTestId("revision-tabpanel-summary")
    fireEvent.click(screen.getByTestId("revision-tab-diff"))
    await waitFor(() =>
      expect(nav.replace).toHaveBeenCalledWith("/workspaces/w/projects/p/revisions/r1?tab=diff", { scroll: false }),
    )
  })

  it("?tab=diff embeds the diff panel without its standalone header", async () => {
    nav.search = "tab=diff"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-diff")).toBeInTheDocument()
    expect(await screen.findByTestId("diff-total-changes")).toHaveTextContent("1 change")
    expect(screen.queryByRole("heading", { name: "Revision diff" })).not.toBeInTheDocument()
    expect(screen.queryByTestId("back-to-revision")).not.toBeInTheDocument()
    expect(screen.getByTestId("revision-action-row")).toBeInTheDocument()
  })

  it("?tab=sign embeds the signing ceremony with the hash inside collapsed Technical details", async () => {
    nav.search = "tab=sign"
    apiMock.get.mockResolvedValue(rev({}))
    await renderPage()
    expect(await screen.findByTestId("revision-tabpanel-sign")).toBeInTheDocument()
    const panel = await screen.findByTestId("revision-approve-panel")
    expect(panel).toHaveAttribute("data-embedded", "true")
    // Sign button and signing-method radios are the headline.
    expect(screen.getByTestId("sign-approve-btn")).toBeInTheDocument()
    expect(screen.getByTestId("attest-server_attested")).toBeInTheDocument()
    // Hash + fingerprint sit in a collapsed disclosure; test-ids are kept.
    const details = screen.getByTestId("approve-technical-details")
    expect(details).toHaveAttribute("data-state", "closed")
    expect(screen.getByTestId("approve-technical-details-content")).not.toBeVisible()
    fireEvent.click(screen.getByTestId("approve-technical-details-toggle"))
    expect(details).toHaveAttribute("data-state", "open")
    expect(await screen.findByTestId("canonical-sha256-value")).toHaveTextContent("5f70bf18")
    expect(screen.getByTestId("signing-key-panel")).toBeInTheDocument()
    // No crate / module names or "canonical bytes" jargon in the copy.
    expect(panel).not.toHaveTextContent(/agentum-revisions|hash_chain|canonical bytes/i)
    expect(panel).not.toHaveTextContent("Attestation class")
    // Standalone-only header is gone in embedded mode.
    expect(screen.queryByRole("heading", { name: "Sign & approve" })).not.toBeInTheDocument()
  })
})

describe("revision detail — confirmations (UX-13)", () => {
  it("Reject opens a confirm dialog that needs a reason, then rejects with it", async () => {
    apiMock.get.mockResolvedValue(rev({}))
    apiMock.reject.mockResolvedValue({})
    const confirmSpy = vi.spyOn(window, "confirm")
    await renderPage()
    fireEvent.click(await screen.findByTestId("revision-action-reject"))
    expect(confirmSpy).not.toHaveBeenCalled()
    expect(apiMock.reject).not.toHaveBeenCalled()
    const dialog = await screen.findByTestId("revision-reject-dialog")
    expect(dialog).toHaveAttribute("data-tone", "danger")
    expect(dialog).toHaveTextContent("Reject revision #4?")
    const confirm = screen.getByTestId("revision-reject-dialog-confirm")
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByTestId("revision-reject-dialog-reason"), { target: { value: "Too broad" } })
    expect(confirm).toBeEnabled()
    fireEvent.click(confirm)
    await waitFor(() => expect(apiMock.reject).toHaveBeenCalledWith("w", "p", "r1", { reason: "Too broad" }))
    await waitFor(() => expect(screen.queryByTestId("revision-reject-dialog")).not.toBeInTheDocument())
    confirmSpy.mockRestore()
  })

  it("Roll back opens a confirm dialog that needs a reason, then rolls back with it", async () => {
    apiMock.get.mockResolvedValue(
      rev({ state: "live", is_live: true, quorum: { have: 1, need: 1, met: true } }),
    )
    apiMock.rollback.mockResolvedValue({ new_revision_id: "r2-new-revision" })
    await renderPage()
    expect(await screen.findByTestId("revision-next-step")).toHaveTextContent(/Live since/)
    fireEvent.click(screen.getByTestId("revision-action-rollback"))
    const dialog = await screen.findByTestId("revision-rollback-dialog")
    expect(dialog).toHaveTextContent("Roll back revision #4?")
    expect(screen.getByTestId("revision-rollback-dialog-confirm")).toBeDisabled()
    fireEvent.change(screen.getByTestId("revision-rollback-dialog-reason"), { target: { value: "Broke prod" } })
    fireEvent.click(screen.getByTestId("revision-rollback-dialog-confirm"))
    await waitFor(() => expect(apiMock.rollback).toHaveBeenCalledWith("w", "p", "r1", "Broke prod"))
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/workspaces/w/projects/p/revisions/r2-new-revision"))
  })

  it("a failed reject keeps the dialog open with the error inline", async () => {
    apiMock.get.mockResolvedValue(rev({}))
    apiMock.reject.mockRejectedValue(new Error("Reject is not available yet"))
    await renderPage()
    fireEvent.click(await screen.findByTestId("revision-action-reject"))
    await screen.findByTestId("revision-reject-dialog")
    fireEvent.change(screen.getByTestId("revision-reject-dialog-reason"), { target: { value: "x" } })
    fireEvent.click(screen.getByTestId("revision-reject-dialog-confirm"))
    expect(await screen.findByTestId("revision-reject-dialog-error")).toHaveTextContent("Reject is not available yet")
    expect(screen.getByTestId("revision-reject-dialog")).toBeInTheDocument()
  })
})

describe("legacy routes redirect to the tabs", () => {
  async function renderRedirect(Page: typeof RevisionDiffRedirectPage) {
    const params = Promise.resolve({ ws: "w", p: "p", id: "r1" })
    await act(async () => {
      await params
    })
    await act(async () => {
      render(<Page params={params} />)
    })
  }

  it("/diff → ?tab=diff", async () => {
    await renderRedirect(RevisionDiffRedirectPage)
    expect(screen.getByTestId("revision-diff-redirect")).toBeInTheDocument()
    await waitFor(() => expect(nav.replace).toHaveBeenCalledWith("/workspaces/w/projects/p/revisions/r1?tab=diff"))
  })

  it("/approve → ?tab=sign", async () => {
    await renderRedirect(RevisionApproveRedirectPage)
    expect(screen.getByTestId("revision-approve-redirect")).toBeInTheDocument()
    await waitFor(() => expect(nav.replace).toHaveBeenCalledWith("/workspaces/w/projects/p/revisions/r1?tab=sign"))
  })
})
