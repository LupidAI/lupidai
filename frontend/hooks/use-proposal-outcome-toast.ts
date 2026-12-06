/**
 * Shared helper for handling the `ProposalOutcome` envelope returned by
 * backend handlers that now route through the Revisions orchestrator
 * (Z25, Z26–Z31). See `crates/agentum-api/src/routes/*.rs` —
 * `Json<serde_json::Value>` carrying `{ outcome, revision_id }`.
 *
 * Reference pattern: `frontend/components/edit-agent-sheet.tsx:167-228`
 * (Z25-FE, the first surface to land this contract).
 *
 * Usage from any mutation's `onSuccess`:
 *
 * ```ts
 * onSuccess: (raw) => {
 *   handleProposalOutcome(raw, {
 *     wsId,
 *     pId,
 *     verbApplied: "Saved",
 *     verbQueued: "Submitted for approval",
 *     onApplied: () => qc.invalidateQueries({ queryKey: ["policies"] }),
 *   })
 * }
 * ```
 *
 * - `applied_live` → `toast.success("<verbApplied> · Revision #<short>")`
 *   with a `View` action that navigates to the revision detail page; the
 *   caller's `onApplied` hook (typically query invalidation) runs.
 * - `queued_awaiting_approval` → `toast.info("<verbQueued> · ...")` with
 *   the same `View` action; `onApplied` is **skipped** because nothing
 *   shipped yet.
 * - Legacy/unknown shape (no `outcome` field) → treated as `applied_live`
 *   success but without a revision link, since pre-Revisions handlers
 *   return raw entity shapes.
 */
import { toast } from "sonner"

export type ProposalOutcome =
  | { outcome: "applied_live"; revision_id: string }
  | { outcome: "queued_awaiting_approval"; revision_id: string }

export interface HandleProposalOutcomeOptions {
  /**
   * Workspace id, used to build the `View` revision link. Pass `null`
   * for surfaces that don't have a project context (e.g. workspace- or
   * tenant-scope addon writes) — the toast will then omit the View
   * action, since the revisions route is project-scoped only.
   */
  wsId: string | null
  /** Project id, used to build the `View` link. `null` skips the action. */
  pId: string | null
  /** Toast title prefix for the `applied_live` path (e.g. `"Saved"`). */
  verbApplied: string
  /** Toast title prefix for the `queued_awaiting_approval` path. */
  verbQueued: string
  /**
   * Side effects to run only when the change actually shipped (cache
   * invalidation, navigation, dialog close, etc.). Skipped on the
   * queued path because the change hasn't applied yet.
   */
  onApplied?: () => void
  /**
   * Side effects to run on the queued path (typically just closing the
   * dialog). Optional — many callers want both paths to close anyway,
   * in which case use `onAny`.
   */
  onQueued?: () => void
  /** Runs on every outcome (queued, applied, or legacy). */
  onAny?: () => void
}

/**
 * Type guard: discriminates a `ProposalOutcome` from any other shape.
 * The runtime check is deliberately loose — we only require a string
 * `outcome` field matching one of the two known variants and a
 * `revision_id` string. Anything else is treated as a legacy response.
 */
export function isProposalOutcome(value: unknown): value is ProposalOutcome {
  if (typeof value !== "object" || value === null) return false
  const v = value as Record<string, unknown>
  if (typeof v.revision_id !== "string") return false
  return (
    v.outcome === "applied_live" || v.outcome === "queued_awaiting_approval"
  )
}

/**
 * Inspect a mutation response, surface the right toast (with a `View`
 * link to the just-created revision), and gate the supplied side
 * effects on the outcome. Returns the discriminated outcome (or `null`
 * for legacy shapes) so callers that need to branch further can.
 */
export function handleProposalOutcome(
  raw: unknown,
  opts: HandleProposalOutcomeOptions,
): ProposalOutcome | null {
  const { wsId, pId, verbApplied, verbQueued, onApplied, onQueued, onAny } =
    opts

  if (!isProposalOutcome(raw)) {
    // Legacy shape (pre-Revisions backend or a sibling endpoint that
    // never routed through the orchestrator). Treat as applied_live —
    // the caller has no revision id to link to, so we skip the View
    // action.
    toast.success(verbApplied)
    onApplied?.()
    onAny?.()
    return null
  }

  const shortRevId = raw.revision_id.slice(0, 8)
  // Revisions are project-scoped today (`/workspaces/:ws/projects/:p/
  // revisions/:id`). When the caller has no project context — addon
  // writes at workspace or tenant scope, for instance — drop the View
  // action rather than ship a broken URL.
  const viewAction =
    wsId && pId
      ? {
          label: "View",
          onClick: () => {
            // Hard navigation to guarantee the revisions route mounts
            // fresh; mirrors edit-agent-sheet.tsx's reference impl.
            window.location.href = `/workspaces/${wsId}/projects/${pId}/revisions/${raw.revision_id}`
          },
        }
      : undefined

  if (raw.outcome === "applied_live") {
    toast.success(
      `${verbApplied} · Revision #${shortRevId}`,
      viewAction ? { action: viewAction } : undefined,
    )
    onApplied?.()
  } else {
    toast.info(
      `${verbQueued} · Revision #${shortRevId}`,
      viewAction ? { action: viewAction } : undefined,
    )
    onQueued?.()
  }
  onAny?.()
  return raw
}
