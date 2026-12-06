"use client"

/**
 * Confirmation dialog for every structured shell-command grant change.
 *
 * Two transports, one review surface:
 *   - `via="allow"`   → `POST …/endpoint/allow-commands` (Task E). Adds only,
 *                       observed + allowable commands. The diff and the
 *                       self-approval prediction come from the server's
 *                       `dry_run: true` preview (H2/H3); the real call is
 *                       pinned to the previewed base (`expected_base_sha256`
 *                       → 409 `stale_base`), re-checks everything, and may
 *                       self-approve + apply in one step.
 *   - `via="propose"` → the project-scoped raw policy PUT with the edited
 *                       managed block, pinned to the live text's fingerprint
 *                       (server-side CAS). Used by the Shell commands editor
 *                       for removals and for commands not yet observed.
 *                       Always a revision; never auto-approved here.
 *
 * Before anything is sent the operator sees: each command with its risk tier,
 * the exact Cedar diff (server dry run on the allow path; a client-side
 * preview with the server's generator rules on the propose path — the server
 * recomputes it), whether it should apply immediately or wait for a second
 * approver (and why), a risk acknowledgement for Medium/High/Unknown, and a
 * warning when the shell itself isn't permitted (the grant would be inert at
 * the endpoint).
 *
 * Never optimistic: grants show as applied only after the server says so.
 */

import { useMemo, useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, CheckCircle2, Clock, Loader2, RefreshCw, ShieldAlert } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import { isProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import {
  allowConflictBodySchema,
  allowRefusalBodySchema,
  byteOrder,
  humanAction,
  isSafeAction,
  needsRiskAck,
  notAllowableCopy,
  previewAllow,
  previewRemove,
  policyFingerprint,
  selfApprovalCopy,
  staleBaseBodySchema,
  type AllowCommandsResponse,
  type AllowRefusal,
  type ShellTier,
} from "@/lib/shell-commands"
import { CedarDiffView, Eyebrow, TierBadge } from "./shell-ui"

export interface ShellChangeItem {
  action: string
  tier: ShellTier
  customized?: boolean
  /** Accepted command form hint, e.g. `journalctl --no-pager`. */
  example?: string | null
}

export interface ShellChangeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  wsId: string
  pId: string
  agentId: string
  agentName?: string
  via: "allow" | "propose"
  adds: ShellChangeItem[]
  removes?: string[]
  /** `true` when the base `tool:<shell>` action is currently denied. */
  baseShellDenied?: boolean
  /** Called after the server accepted the change (applied or queued). */
  onDone?: () => void
  /**
   * The raw Cedar editor has unsaved edits. Submitting would build on the live
   * policy and later collide with the editor draft, so submit is refused.
   */
  editorDirty?: boolean
}

type Result =
  | { kind: "applied"; revisionId: string; diff?: AllowCommandsResponse["cedar_diff"]; selfApproved: boolean }
  | {
      kind: "queued"
      revisionId: string
      reason?: string | null
      /** Server says the caller may approve it themselves (e.g. opted out of auto-approve). */
      selfApprovable?: boolean
      /** Gate passed but the in-request approve failed (Task E `auto_approve_error`). */
      autoApproveError?: string | null
    }
  | { kind: "approved_not_applied"; revisionId: string }
  | { kind: "unknown" }
  | { kind: "refused"; refusals: AllowRefusal[] }
  | { kind: "stale"; revisionId?: string }
  | { kind: "error"; message: string }

/** Human text for Task E's `auto_approve_error: {status, body}`. */
export function describeAutoApproveError(raw: unknown): string | null {
  if (raw == null) return null
  if (typeof raw === "object") {
    const r = raw as { status?: unknown; body?: unknown }
    const body = r.body as { error?: unknown; message?: unknown; self_approval_refused?: unknown } | undefined
    const msg = [body?.self_approval_refused, body?.error, body?.message].find(v => typeof v === "string")
    if (typeof msg === "string") return msg
    if (typeof r.status === "number") return `approve returned ${r.status}`
  }
  return "approval failed"
}

export function policyQueryKey(pId: string, agentId: string) {
  return ["project", pId, "policy", agentId] as const
}

export function ShellChangeDialog({
  open,
  onOpenChange,
  wsId,
  pId,
  agentId,
  agentName,
  via,
  adds,
  removes = [],
  baseShellDenied,
  onDone,
  editorDirty = false,
}: ShellChangeDialogProps) {
  const qc = useQueryClient()
  const [ack, setAck] = useState(false)
  const [autoApprove, setAutoApprove] = useState(true)
  const [result, setResult] = useState<Result | null>(null)

  // Callers mount this dialog only while open, so local state starts fresh
  // for every review (no reset effect needed).

  const policyQ = useQuery({
    queryKey: policyQueryKey(pId, agentId),
    queryFn: () => api.policies.getForAgent(agentId),
    enabled: open && !!agentId,
  })
  const live = policyQ.data?.policy ?? ""

  // m-6: never send an id the server would refuse as `unsupported_characters`
  // (and could never be embedded in Cedar safely); I-3: byte order, like the
  // server's `actions.sort()`.
  const safeAdds = useMemo(() => adds.filter(a => isSafeAction(a.action)), [adds])
  const addActions = useMemo(() => safeAdds.map(a => a.action).sort(byteOrder), [safeAdds])
  const preview = useMemo(() => {
    if (!policyQ.data) return null
    let text = live
    let removed: string | null = null
    let added: string | null = null
    if (removes.length > 0) {
      const r = previewRemove(text, agentId, removes)
      if (r) {
        text = r.proposed
        removed = r.removed
        added = r.added
      }
    }
    if (addActions.length > 0) {
      const a = previewAllow(text, agentId, addActions)
      text = a.proposed
      // When a removal already rewrote the block, the merged block replaces it.
      removed = removed ?? a.removed
      added = a.added
    }
    return { proposed: text, removed, added }
  }, [policyQ.data, live, agentId, removes, addActions])

  const tiers = safeAdds.map(a => a.tier)
  const riskAck = needsRiskAck(tiers)
  const ackSent = riskAck ? ack : false
  // H-4: Medium/High additions are known client-side (via the tier) to need
  // the risk box ticked before the server will even preview them — calling
  // the dry run anyway just buys a guaranteed 422 `risk_not_acknowledged`.
  // Wait for the tick instead of firing a request bound to fail.
  const ackRequired = via === "allow" && riskAck && !ack

  // H3: the server's dry run is the source of truth for the diff and the
  // self-approval prediction. Re-runs when the selection, the risk
  // acknowledgement or the auto-approve choice changes. Writes nothing.
  const dryQ = useQuery({
    queryKey: ["endpoint", "allow-dry-run", wsId, pId, agentId, addActions.join(","), ackSent, autoApprove],
    queryFn: () =>
      api.endpointCommands.allowDryRun(wsId, pId, {
        agent_id: agentId,
        actions: addActions,
        acknowledge_risk: ackSent,
        auto_approve: autoApprove,
      }),
    enabled: open && via === "allow" && addActions.length > 0 && result === null && !ackRequired,
    retry: false,
    staleTime: 0,
    gcTime: 0,
  })
  const dry = dryQ.data
  const dryRefusals = (() => {
    if (!isApiStatus(dryQ.error, 422)) return null
    const b = allowRefusalBodySchema.safeParse(dryQ.error.body)
    return b.success ? b.data.refusals : null
  })()
  const needsAckForPreview =
    ackRequired ||
    (!!dryRefusals && dryRefusals.length > 0 && dryRefusals.every(r => r.reason === "risk_not_acknowledged"))

  // Expected routing. Allow path: the server's prediction; never "applies
  // immediately" until it is known.
  const expectation: { immediate: boolean; checking: boolean; why: string } = (() => {
    if (via === "propose") {
      if (removes.length > 0)
        return {
          immediate: false,
          checking: false,
          why: "Removing commands is never self-approved. If two-person approval is on, a second approver must sign.",
        }
      return {
        immediate: false,
        checking: false,
        why: "Submitted as a revision. Low-risk additions can be self-approved by a tenant Owner on the Revisions page when self-approval is on.",
      }
    }
    if (ackRequired) {
      return {
        immediate: false,
        checking: false,
        why: "Acknowledge the risk below to check whether this applies immediately or needs another approver.",
      }
    }
    if (dry) {
      if (dry.will_self_approve)
        return { immediate: true, checking: false, why: "Low-risk additions only — you can approve this yourself and it applies now." }
      return {
        immediate: false,
        checking: false,
        why:
          dry.will_self_approve_blocker === "auto_approve_not_requested"
            ? "You chose to leave it for an approver."
            : `${selfApprovalCopy(dry.will_self_approve_blocker ?? dry.self_approval_reason)} A second approver must sign.`,
      }
    }
    if (dryQ.isError)
      return {
        immediate: false,
        checking: false,
        why: needsAckForPreview
          ? "Acknowledge the risk to get the server's exact preview."
          : "Couldn't check the approval rules for this change.",
      }
    return { immediate: false, checking: true, why: "" }
  })()

  const submit = useMutation({
    mutationFn: async (): Promise<Result> => {
      if (via === "allow") {
        try {
          const res = await api.endpointCommands.allow(wsId, pId, {
            agent_id: agentId,
            actions: addActions,
            acknowledge_risk: ackSent,
            // Only ask for auto-approve when the server predicted it and the
            // operator kept it (I-1). The real call re-runs the gate.
            auto_approve: autoApprove && dry?.will_self_approve === true,
            // Pin to exactly what was previewed (H2 CAS → 409 stale_base).
            ...(dry?.cedar_diff.base_policy_sha256 ? { expected_base_sha256: dry.cedar_diff.base_policy_sha256 } : {}),
          })
          if (res.state === "applied")
            return { kind: "applied", revisionId: res.revision_id, diff: res.cedar_diff, selfApproved: res.self_approved }
          return {
            kind: "queued",
            revisionId: res.revision_id,
            reason: res.self_approval_reason,
            selfApprovable: res.self_approvable,
            autoApproveError: describeAutoApproveError(res.auto_approve_error),
          }
        } catch (e) {
          if (isApiStatus(e, 422)) {
            const body = allowRefusalBodySchema.safeParse(e.body)
            if (body.success) return { kind: "refused", refusals: body.data.refusals }
          }
          if (isApiStatus(e, 409)) {
            if (staleBaseBodySchema.safeParse(e.body).success) return { kind: "stale" }
            const body = allowConflictBodySchema.safeParse(e.body)
            const rid = body.success ? body.data.revision_id : undefined
            // I-4: a 409 that names a revision means it WAS (self-)approved but
            // apply refused (CAS). Never retry blindly — point at the revision.
            if (rid) return { kind: "approved_not_applied", revisionId: rid }
            return { kind: "stale" }
          }
          throw e
        }
      }
      // propose: re-read live and refuse if it moved under the preview.
      const fresh = await api.policies.getForAgent(agentId)
      if ((fresh.policy ?? "") !== live || !preview) return { kind: "stale" }
      // H3: server-side CAS pinned to the text the preview was built on.
      const base = await policyFingerprint(policyQ.data?.policy ?? null)
      let raw: unknown
      try {
        raw = await api.policies.updateForProject(wsId, pId, agentId, preview.proposed, base)
      } catch (e) {
        // Both shapes: propose-time `stale_base` and apply-time `stale_revision: …`.
        if (isApiStatus(e, 409)) return { kind: "stale" }
        throw e
      }
      if (isProposalOutcome(raw)) {
        return raw.outcome === "applied_live"
          ? { kind: "applied", revisionId: raw.revision_id, selfApproved: false }
          : { kind: "queued", revisionId: raw.revision_id }
      }
      // m-2: an unrecognised envelope is NOT proof it applied.
      return { kind: "unknown" }
    },
    onSuccess: r => {
      setResult(r)
      if (r.kind === "approved_not_applied" || r.kind === "unknown") {
        qc.invalidateQueries({ queryKey: ["revisions"] })
        qc.invalidateQueries({ queryKey: policyQueryKey(pId, agentId) })
      }
      if (r.kind === "applied" || r.kind === "queued") {
        qc.invalidateQueries({ queryKey: ["endpoint", "observed-commands", wsId, pId] })
        qc.invalidateQueries({ queryKey: policyQueryKey(pId, agentId) })
        qc.invalidateQueries({ queryKey: ["project", pId, "policies-list"] })
        qc.invalidateQueries({ queryKey: ["revisions"] })
        onDone?.()
      }
    },
    onError: (e: unknown) => setResult({ kind: "error", message: e instanceof Error ? e.message : "Request failed" }),
  })

  const refreshPreview = () => {
    setResult(null)
    void policyQ.refetch()
    qc.invalidateQueries({ queryKey: ["endpoint", "allow-dry-run", wsId, pId, agentId] })
    qc.invalidateQueries({ queryKey: ["endpoint", "observed-commands", wsId, pId] })
  }

  const done =
    result?.kind === "applied" ||
    result?.kind === "queued" ||
    result?.kind === "approved_not_applied" ||
    result?.kind === "unknown"
  const submitReady =
    !done &&
    !submit.isPending &&
    !!preview &&
    !editorDirty &&
    (via === "propose" || !!dry) &&
    (safeAdds.length > 0 || removes.length > 0) &&
    (!riskAck || ack)
  const revBase = `/workspaces/${wsId}/projects/${pId}/revisions`
  const verb = removes.length > 0 && safeAdds.length === 0 ? "Remove" : "Allow"

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="max-h-[90vh] overflow-y-auto rounded-[var(--radius)] sm:max-w-2xl"
        data-testid="shell-change-dialog"
      >
        <DialogHeader>
          <Eyebrow>{agentName ? `Agent · ${agentName}` : `Agent · ${agentId.slice(0, 8)}`}</Eyebrow>
          <DialogTitle className="text-subhead">
            {verb} {safeAdds.length + removes.length === 1 ? "this command" : `${safeAdds.length + removes.length} commands`}
          </DialogTitle>
          <DialogDescription>
            Review exactly what changes in this agent&apos;s policy before it is submitted.
          </DialogDescription>
        </DialogHeader>

        {/* Commands */}
        <section aria-label="Commands" className="space-y-1.5">
          {safeAdds.map(a => (
            <div
              key={a.action}
              data-testid={`shell-change-add-${a.action}`}
              className="flex flex-wrap items-center gap-x-3 gap-y-1 border border-border px-3 py-2"
            >
              <span className="text-meta font-medium" style={{ color: "var(--audit-outcome-allow)" }} aria-label="add">+</span>
              <code className="font-mono text-body font-medium">{humanAction(a.action)}</code>
              <TierBadge tier={a.tier} customized={a.customized} />
              {a.example && (
                <span className="text-meta text-muted-foreground">
                  runs as <code className="font-mono text-fg-secondary">{a.example}</code>
                </span>
              )}
            </div>
          ))}
          {removes.map(a => (
            <div
              key={a}
              data-testid={`shell-change-remove-${a}`}
              className="flex items-center gap-3 border border-border px-3 py-2"
            >
              <span className="text-meta font-medium" style={{ color: "var(--audit-outcome-deny)" }} aria-label="remove">−</span>
              <code className="font-mono text-body font-medium line-through decoration-1">{humanAction(a)}</code>
            </div>
          ))}
        </section>

        {/* Routing expectation */}
        {!done && (
          <div
            data-testid="shell-change-routing"
            data-immediate={expectation.immediate ? "true" : "false"}
            data-checking={expectation.checking ? "true" : "false"}
            className="flex items-start gap-2 border px-3 py-2 text-body"
            style={{
              borderColor: expectation.immediate
                ? "color-mix(in oklab, var(--audit-outcome-allow) 40%, transparent)"
                : "color-mix(in oklab, var(--audit-outcome-flag) 40%, transparent)",
            }}
          >
            {expectation.immediate ? (
              <CheckCircle2 className="mt-0.5 size-4 shrink-0" style={{ color: "var(--audit-outcome-allow)" }} />
            ) : (
              <Clock className="mt-0.5 size-4 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
            )}
            <div className="space-y-1">
              {expectation.checking ? (
                <p className="font-medium" data-testid="shell-change-checking">
                  <Loader2 className="mr-1.5 inline size-3.5 animate-spin" aria-hidden />
                  Checking approval rules…
                </p>
              ) : (
                <p className="font-medium">
                  Expected: {expectation.immediate ? "applies immediately" : "goes to a second approver"}
                </p>
              )}
              {expectation.why && <p className="text-meta text-muted-foreground">{expectation.why}</p>}
              {via === "allow" && dry?.self_approvable && (
                <label className="flex items-center gap-2 pt-1 text-meta">
                  <input
                    type="checkbox"
                    checked={autoApprove}
                    onChange={e => setAutoApprove(e.target.checked)}
                    data-testid="shell-change-auto-approve"
                    className="size-3.5 accent-[var(--primary)]"
                  />
                  Approve and apply now (uncheck to leave it for someone else to approve)
                </label>
              )}
            </div>
          </div>
        )}

        {baseShellDenied && !done && (
          <div
            data-testid="shell-change-base-shell-warning"
            className="flex items-start gap-2 border border-dashed px-3 py-2 text-meta"
            style={{ borderColor: "var(--audit-outcome-flag)" }}
          >
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
            <span>
              The shell tool itself isn&apos;t permitted for this agent yet, so these commands will still be
              blocked at the endpoint. Permit the shell (e.g. <code className="font-mono">tool:bash</code>) in the
              Cedar editor as well.
            </span>
          </div>
        )}

        {/* Diff */}
        <section aria-label="Policy change" className="space-y-1.5">
          <div className="flex items-baseline justify-between">
            <Eyebrow>Policy change</Eyebrow>
            {result?.kind === "applied" && result.diff ? (
              <span className="text-meta text-muted-foreground">as applied by the server</span>
            ) : via === "allow" && dry ? (
              <span className="text-meta text-muted-foreground">exact change from the server</span>
            ) : via === "allow" ? (
              <span className="text-meta text-muted-foreground" data-testid="shell-change-diff-preview-label">
                Preview — not from the server yet
              </span>
            ) : (
              <span className="text-meta text-muted-foreground">exact text that will be submitted</span>
            )}
          </div>
          {policyQ.isLoading ? (
            <div className="h-24 animate-pulse bg-muted/40" data-testid="shell-change-diff-loading" />
          ) : policyQ.isError ? (
            <p className="text-meta" style={{ color: "var(--audit-outcome-deny)" }} data-testid="shell-change-diff-error">
              Couldn&apos;t load the current policy to preview the change.
            </p>
          ) : result?.kind === "applied" && result.diff ? (
            <CedarDiffView removed={result.diff.removed} added={result.diff.added} testId="shell-change-diff" source="server" />
          ) : via === "allow" && dry ? (
            <CedarDiffView removed={dry.cedar_diff.removed} added={dry.cedar_diff.added} testId="shell-change-diff" source="server" />
          ) : preview ? (
            // Allow path: client placeholder only until the dry run answers.
            // Propose path: this IS the exact text sent (pinned by base sha).
            <CedarDiffView
              removed={preview.removed}
              added={preview.added}
              testId="shell-change-diff"
              source={via === "allow" ? "preview" : "server"}
            />
          ) : null}
          {via === "allow" && needsAckForPreview && (
            <p className="text-meta text-muted-foreground" data-testid="shell-change-preview-needs-ack">
              Tick &ldquo;I understand the risk&rdquo; below to get the server&apos;s exact preview.
            </p>
          )}
          {via === "allow" && dryRefusals && !needsAckForPreview && (
            <div role="alert" className="space-y-1 text-meta" data-testid="shell-change-preview-refused" style={{ color: "var(--audit-outcome-deny)" }}>
              <p className="font-medium">The server would refuse this:</p>
              <ul>
                {dryRefusals.map(r => (
                  <li key={`${r.action}-${r.reason}`}>
                    <code className="font-mono">{humanAction(r.action)}</code> — {notAllowableCopy(r.reason)}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Risk acknowledgement */}
        {riskAck && !done && (
          <label
            className="flex items-start gap-2 border px-3 py-2 text-body"
            style={{ borderColor: "color-mix(in oklab, var(--audit-risk-high) 45%, transparent)" }}
          >
            <input
              type="checkbox"
              checked={ack}
              onChange={e => setAck(e.target.checked)}
              data-testid="shell-change-risk-ack"
              className="mt-0.5 size-4 accent-[var(--destructive)]"
            />
            <span>
              <span className="flex items-center gap-1.5 font-medium">
                <ShieldAlert className="size-4" style={{ color: "var(--audit-risk-high)" }} />
                I understand the risk
              </span>
              <span className="text-meta text-muted-foreground">
                Medium and High risk commands can expose sensitive data, change state, or reach beyond this
                machine. The agent will be able to run them without asking.
              </span>
            </span>
          </label>
        )}

        {/* Results */}
        <div aria-live="polite">
          {result?.kind === "applied" && (
            <div
              role="status"
              data-testid="shell-change-result-applied"
              className="flex items-start gap-2 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-allow)" }}
            >
              <CheckCircle2 className="mt-0.5 size-4 shrink-0" style={{ color: "var(--audit-outcome-allow)" }} />
              <span>
                <span className="font-medium">Applied.</span>{" "}
                {result.selfApproved ? "Self-approved and live now." : "Live now."} The endpoint picks it up within
                about 30 seconds.
                {result.revisionId && (
                  <>
                    {" "}
                    <Link className="underline underline-offset-2" href={`${revBase}/${result.revisionId}`}>
                      View revision
                    </Link>
                  </>
                )}
              </span>
            </div>
          )}
          {result?.kind === "queued" && (
            <div
              role="status"
              data-testid="shell-change-result-queued"
              className="flex items-start gap-2 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-flag)" }}
            >
              <Clock className="mt-0.5 size-4 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
              <span>
                <span className="font-medium">Waiting for approval — not enforced yet.</span>{" "}
                {result.reason ? `${selfApprovalCopy(result.reason)} ` : ""}
                <Link
                  className="underline underline-offset-2"
                  href={`${revBase}/${result.revisionId}`}
                  data-testid="shell-change-revision-link"
                >
                  Open the revision
                </Link>
                {result.selfApprovable && (
                  <span className="mt-1 block text-meta" data-testid="shell-change-self-approve-hint">
                    You can approve this yourself on the{" "}
                    <Link className="underline underline-offset-2" href={`${revBase}/${result.revisionId}`}>
                      Revisions page
                    </Link>
                    .
                  </span>
                )}
                {result.autoApproveError && (
                  <span
                    className="mt-1 block text-meta"
                    style={{ color: "var(--audit-outcome-deny)" }}
                    data-testid="shell-change-auto-approve-error"
                  >
                    Self-approval didn&apos;t complete — approve it on the Revisions page.{" "}
                    <span className="text-muted-foreground">({result.autoApproveError})</span>
                  </span>
                )}
              </span>
            </div>
          )}
          {result?.kind === "approved_not_applied" && (
            <div
              role="alert"
              data-testid="shell-change-result-approved-not-applied"
              className="flex items-start gap-2 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-flag)" }}
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" style={{ color: "var(--audit-outcome-flag)" }} />
              <span>
                <span className="font-medium">Approved but not applied yet</span> — the policy changed since. Nothing
                was enforced.{" "}
                <Link className="underline underline-offset-2" href={`${revBase}/${result.revisionId}`}>
                  Open revision {result.revisionId.slice(0, 8)}
                </Link>
              </span>
            </div>
          )}
          {result?.kind === "unknown" && (
            <div
              role="status"
              data-testid="shell-change-result-unknown"
              className="flex items-start gap-2 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-flag)" }}
            >
              <span>
                Submitted, but the server&apos;s reply wasn&apos;t recognised — outcome unknown, check Revisions.{" "}
                <Link className="underline underline-offset-2" href={revBase}>
                  Open Revisions
                </Link>
              </span>
            </div>
          )}
          {result?.kind === "refused" && (
            <div
              role="alert"
              data-testid="shell-change-result-refused"
              className="space-y-1.5 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-deny)" }}
            >
              <p className="font-medium">Nothing was changed. The server refused:</p>
              <ul className="space-y-1">
                {result.refusals.map(r => (
                  <li key={`${r.action}-${r.reason}`} className="text-meta">
                    <code className="font-mono">{humanAction(r.action)}</code> — {notAllowableCopy(r.reason)}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {result?.kind === "stale" && (
            <div
              role="alert"
              data-testid="shell-change-result-stale"
              className="flex flex-wrap items-center gap-2 border px-3 py-2 text-body"
              style={{ borderColor: "var(--audit-outcome-flag)" }}
            >
              <span>
                <span className="font-medium">The live policy changed — reload and re-apply your edit.</span> Nothing
                was applied; refresh to see the new preview, then submit again.
              </span>
              <Button size="sm" variant="outline" onClick={refreshPreview} data-testid="shell-change-refresh">
                <RefreshCw className="mr-1.5 size-3.5" /> Refresh preview
              </Button>
            </div>
          )}
          {result?.kind === "error" && (
            <p role="alert" data-testid="shell-change-result-error" className="text-body" style={{ color: "var(--audit-outcome-deny)" }}>
              {result.message}
            </p>
          )}
        </div>

        {editorDirty && !done && (
          <p
            role="alert"
            data-testid="shell-change-editor-dirty"
            className="text-meta"
            style={{ color: "var(--audit-outcome-flag)" }}
          >
            The Cedar editor has unsaved edits. Save or discard them before submitting this change.
          </p>
        )}
        <DialogFooter className="rounded-b-[var(--radius)]">
          <Button variant="outline" onClick={() => onOpenChange(false)} data-testid="shell-change-close">
            {done ? "Close" : "Cancel"}
          </Button>
          {!done && (
            <Button onClick={() => submit.mutate()} disabled={!submitReady} data-testid="shell-change-submit">
              {submit.isPending && <Loader2 className="mr-1.5 size-3.5 animate-spin" />}
              {via === "propose"
                ? "Submit for approval"
                : expectation.checking
                  ? "Checking…"
                  : expectation.immediate && autoApprove
                  ? `${verb} now`
                  : "Request approval"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
