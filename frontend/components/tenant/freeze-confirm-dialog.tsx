"use client"

/**
 * SEC-7 — typed-confirm dialog for the destructive tenant-freeze kill-switch.
 *
 * Shared by both the FREEZE and UNFREEZE flows. The destructive button stays
 * disabled until BOTH gates pass:
 *   1. reason — trimmed ≥ 10 chars (mirrors the backend 400 in
 *      `tenant_freeze.rs::validate_reason`).
 *   2. typed-confirm — the operator must type the tenant name OR the literal
 *      `FREEZE` (case-sensitive) to arm the button. A tenant-wide kill-switch
 *      must never be one-click.
 *
 * Reuses the shipped shadcn/base-ui `AlertDialog`. Note base-ui's
 * `AlertDialogAction` is a plain button that does NOT auto-close, so the
 * caller drives close via `open` + the mutation lifecycle.
 */

import { useEffect, useState } from "react"
import { useTranslations } from "next-intl"

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"

/** The literal an operator may type instead of the tenant name to arm. */
export const FREEZE_CONFIRM_LITERAL = "FREEZE"
const MIN_REASON_LEN = 10

export interface FreezeConfirmDialogProps {
  open: boolean
  onClose: () => void
  /** Called with the trimmed reason once both gates pass and confirm is clicked. */
  onConfirm: (reason: string) => void
  /** True while the mutation is in-flight — disables inputs + confirm. */
  isPending: boolean
  /** "freeze" | "unfreeze" — drives copy + testids + button tone. */
  mode: "freeze" | "unfreeze"
  /**
   * Tenant display name (or id). The operator may type this OR the literal
   * `FREEZE` to arm the destructive button.
   */
  tenantName: string
  /**
   * Blast-radius hint. For freeze: count of active agents that will be
   * suspended. For unfreeze: count of agents that will be reactivated.
   * `undefined` renders a generic tenant-wide warning.
   */
  affectedCount?: number
}

export function FreezeConfirmDialog({
  open,
  onClose,
  onConfirm,
  isPending,
  mode,
  tenantName,
  affectedCount,
}: FreezeConfirmDialogProps) {
  const t = useTranslations("freeze.dialog")
  const [reason, setReason] = useState("")
  const [confirmText, setConfirmText] = useState("")

  // Reset the fields whenever the dialog is (re)opened so a prior aborted
  // attempt never leaks a pre-armed state into the next open.
  useEffect(() => {
    if (open) {
      setReason("")
      setConfirmText("")
    }
  }, [open])

  const isFreeze = mode === "freeze"
  const reasonOk = reason.trim().length >= MIN_REASON_LEN
  const confirmOk =
    confirmText === FREEZE_CONFIRM_LITERAL ||
    (tenantName.length > 0 && confirmText === tenantName)
  const armed = reasonOk && confirmOk && !isPending

  const title = isFreeze ? t("freezeTitle") : t("unfreezeTitle")

  const blastRadius = isFreeze
    ? affectedCount === undefined
      ? t("freezeBlastGeneric")
      : t("freezeBlastCount", { count: affectedCount })
    : affectedCount === undefined
      ? t("unfreezeBlastGeneric")
      : t("unfreezeBlastCount", { count: affectedCount })

  return (
    <AlertDialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !isPending) onClose()
      }}
    >
      <AlertDialogContent
        className="max-w-md"
        data-testid={`tenant-${mode}-dialog`}
      >
        <AlertDialogHeader>
          <AlertDialogTitle data-testid={`tenant-${mode}-dialog-title`}>
            {title}
          </AlertDialogTitle>
          <AlertDialogDescription>{blastRadius}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3 text-left">
          <div>
            <label className="mb-1 block text-sm font-medium">
              {t("reasonLabel", { min: MIN_REASON_LEN })}
            </label>
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              disabled={isPending}
              rows={3}
              placeholder={
                isFreeze
                  ? t("freezeReasonPlaceholder")
                  : t("unfreezeReasonPlaceholder")
              }
              data-testid={`tenant-${mode}-reason`}
            />
            <div className="mt-1 text-xs text-muted-foreground">
              {t("reasonCounter", { count: reason.trim().length, min: MIN_REASON_LEN })}
            </div>
          </div>

          <div>
            <label className="mb-1 block text-sm font-medium">
              {t.rich("typedConfirmLabel", {
                literal: FREEZE_CONFIRM_LITERAL,
                tenant: tenantName || "…",
                lit: (chunks) => (
                  <span className="font-mono font-semibold text-foreground">{chunks}</span>
                ),
                ten: (chunks) => (
                  <span className="font-mono font-semibold text-foreground">{chunks}</span>
                ),
              })}
            </label>
            <Input
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              disabled={isPending}
              autoComplete="off"
              placeholder={FREEZE_CONFIRM_LITERAL}
              data-testid={`tenant-${mode}-typed-confirm`}
            />
          </div>
        </div>

        <AlertDialogFooter>
          <AlertDialogCancel disabled={isPending}>{t("cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={!armed}
            data-testid={`tenant-${mode}-confirm`}
            onClick={(e) => {
              e.preventDefault()
              if (!armed) return
              onConfirm(reason.trim())
            }}
          >
            {isPending
              ? isFreeze
                ? t("freezing")
                : t("unfreezing")
              : isFreeze
                ? t("freezeConfirm")
                : t("unfreezeConfirm")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
