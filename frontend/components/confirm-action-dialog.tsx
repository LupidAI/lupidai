"use client"

/**
 * ConfirmActionDialog (UX-13, plan §5 / W1-T4) — the one confirmation for
 * dangerous or consequential actions (suspend, purge, delete, governance
 * switches, self-demote, …).
 *
 *   * `consequence` says, in plain words, what will happen — rendered as a
 *     bullet list (pass an array for several bullets).
 *   * `applies` says when: "Applies immediately" or "Will wait for a second
 *     approver".
 *   * `requireReason` adds a required reason textarea; the reason is passed
 *     to `onConfirm(reason)`.
 *   * `typedConfirm` requires typing an exact string (e.g. the workspace
 *     name) before the confirm button enables.
 *   * `tone="danger"` uses the `destructive-solid` button; `warning` uses the
 *     primary button with a warning glyph.
 *   * While `onConfirm` is in flight (or `pending` is true) both buttons are
 *     disabled and the dialog can't be dismissed. If `onConfirm` rejects, the
 *     dialog stays open with the error inline, so the user can retry or
 *     cancel. On success it closes via `onOpenChange(false)`.
 *
 * Built on `components/ui/alert-dialog` (base-ui), so focus is trapped and
 * outside clicks don't dismiss it.
 */

import * as React from "react"
import { Clock, CircleAlert, Loader2, TriangleAlert, Zap } from "lucide-react"
import { useTranslations } from "next-intl"
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogMedia,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"

export type ConfirmActionTone = "danger" | "warning"
export type ConfirmActionApplies = "now" | "queued"

export interface ConfirmActionReasonOptions {
  label?: string
  placeholder?: string
  /** Minimum trimmed length before confirm enables. Default 1. */
  minLength?: number
}

export interface ConfirmActionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  /** What will happen, in plain words. An array renders one bullet each. */
  consequence: React.ReactNode | React.ReactNode[]
  confirmLabel: string
  cancelLabel?: string
  tone?: ConfirmActionTone
  requireReason?: boolean | ConfirmActionReasonOptions
  /** Exact string the user must type before confirm enables. */
  typedConfirm?: string
  applies?: ConfirmActionApplies
  onConfirm: (reason?: string) => Promise<unknown> | void
  /** External pending flag (e.g. a mutation's isPending). */
  pending?: boolean
  testId?: string
}

// Copy not yet in messages/en.json (W1-T4 doesn't own the catalogue). Kept in
// one place so it can move into a `confirmAction` namespace in one step.
const COPY = {
  appliesNow: "Applies immediately",
  appliesQueued: "Will wait for a second approver",
  reasonLabel: "Reason",
  reasonPlaceholder: "Why are you doing this? This is recorded in the audit log.",
  typedPrefix: "Type",
  typedSuffix: "to confirm",
  working: "Working…",
  fallbackError: "Something went wrong. Nothing was changed.",
} as const

function errorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message
  if (typeof err === "string" && err) return err
  return COPY.fallbackError
}

export function ConfirmActionDialog({
  open,
  onOpenChange,
  title,
  consequence,
  confirmLabel,
  cancelLabel,
  tone = "danger",
  requireReason,
  typedConfirm,
  applies,
  onConfirm,
  pending = false,
  testId = "confirm-action-dialog",
}: ConfirmActionDialogProps) {
  const tCommon = useTranslations("common")
  const reasonId = React.useId()
  const typedId = React.useId()
  const errorId = React.useId()

  const [reason, setReason] = React.useState("")
  const [typed, setTyped] = React.useState("")
  const [submitting, setSubmitting] = React.useState(false)
  const [error, setError] = React.useState<string | null>(null)

  // Fresh form each time the dialog opens.
  const [prevOpen, setPrevOpen] = React.useState(open)
  if (open !== prevOpen) {
    setPrevOpen(open)
    if (open) {
      setReason("")
      setTyped("")
      setError(null)
      setSubmitting(false)
    }
  }

  const reasonOpts: ConfirmActionReasonOptions | null =
    requireReason === true ? {} : requireReason ? requireReason : null
  const minReason = Math.max(1, reasonOpts?.minLength ?? 1)
  const reasonOk = !reasonOpts || reason.trim().length >= minReason
  const typedOk = typedConfirm == null || typed === typedConfirm
  const busy = pending || submitting
  const canConfirm = reasonOk && typedOk && !busy

  const bullets = Array.isArray(consequence) ? consequence : [consequence]

  const handleOpenChange = (next: boolean) => {
    if (!next && busy) return
    onOpenChange(next)
  }

  const handleConfirm = async () => {
    if (!canConfirm) return
    setError(null)
    setSubmitting(true)
    try {
      await onConfirm(reasonOpts ? reason.trim() : undefined)
      setSubmitting(false)
      onOpenChange(false)
    } catch (err) {
      setSubmitting(false)
      setError(errorMessage(err))
    }
  }

  const ToneIcon = tone === "danger" ? CircleAlert : TriangleAlert

  return (
    <AlertDialog open={open} onOpenChange={handleOpenChange}>
      <AlertDialogContent
        data-testid={testId}
        data-tone={tone}
        className="data-[size=default]:sm:max-w-md"
      >
        <AlertDialogHeader>
          <AlertDialogMedia
            className={cn(
              "rounded-full",
              tone === "danger"
                ? "bg-[var(--status-danger-bg)] text-[var(--status-danger-fg)]"
                : "bg-[var(--status-warn-bg)] text-[var(--status-warn-fg)]",
            )}
          >
            <ToneIcon aria-hidden />
          </AlertDialogMedia>
          <AlertDialogTitle className="text-subhead font-semibold">{title}</AlertDialogTitle>
          <AlertDialogDescription
            render={<div />}
            className="w-full text-left text-body text-fg-secondary"
          >
            <ul
              data-testid={`${testId}-consequence`}
              className="list-disc space-y-1 pl-5 marker:text-fg-tertiary"
            >
              {bullets.map((b, i) => (
                <li key={i}>{b}</li>
              ))}
            </ul>
          </AlertDialogDescription>
        </AlertDialogHeader>

        {applies && (
          <p
            data-testid={`${testId}-applies`}
            data-applies={applies}
            className="flex items-center gap-1.5 text-meta font-medium text-fg-secondary"
          >
            {applies === "now" ? (
              <Zap className="size-3.5" aria-hidden />
            ) : (
              <Clock className="size-3.5" aria-hidden />
            )}
            {applies === "now" ? COPY.appliesNow : COPY.appliesQueued}
          </p>
        )}

        {reasonOpts && (
          <div className="flex flex-col gap-1.5">
            <label htmlFor={reasonId} className="text-meta font-medium text-foreground">
              {reasonOpts.label ?? COPY.reasonLabel}
            </label>
            <Textarea
              id={reasonId}
              data-testid={`${testId}-reason`}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={reasonOpts.placeholder ?? COPY.reasonPlaceholder}
              required
              aria-required
              disabled={busy}
              className="min-h-[72px] text-body"
            />
          </div>
        )}

        {typedConfirm != null && (
          <div className="flex flex-col gap-1.5">
            <label htmlFor={typedId} className="text-meta text-fg-secondary">
              {COPY.typedPrefix}{" "}
              <code className="rounded bg-surface-2 px-1 py-0.5 font-mono text-meta text-foreground">
                {typedConfirm}
              </code>{" "}
              {COPY.typedSuffix}
            </label>
            <Input
              id={typedId}
              data-testid={`${testId}-typed`}
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
              className="font-mono text-body md:text-body"
            />
          </div>
        )}

        {error && (
          <p
            id={errorId}
            role="alert"
            data-testid={`${testId}-error`}
            className="flex items-start gap-1.5 rounded border border-[var(--status-danger-border)] bg-[var(--status-danger-bg)] px-2.5 py-2 text-meta text-[var(--status-danger-fg)]"
          >
            <CircleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
            <span className="min-w-0 break-words">{error}</span>
          </p>
        )}

        <AlertDialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => handleOpenChange(false)}
            disabled={busy}
            data-testid={`${testId}-cancel`}
          >
            {cancelLabel ?? tCommon("cancel")}
          </Button>
          <Button
            type="button"
            variant={tone === "danger" ? "destructive-solid" : "default"}
            onClick={handleConfirm}
            disabled={!canConfirm}
            aria-busy={busy || undefined}
            aria-describedby={error ? errorId : undefined}
            data-testid={`${testId}-confirm`}
          >
            {busy && <Loader2 className="size-3.5 animate-spin" aria-hidden />}
            {busy ? COPY.working : confirmLabel}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
