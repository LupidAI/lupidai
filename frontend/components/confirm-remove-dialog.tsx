"use client"

/**
 * Generic confirm-remove dialog.
 *
 * Reused by the workspace + project member admin tables AND the group
 * detail tabs (member removal, grant deletion, group deletion). The
 * `target` prop carries the identifier the parent passed in; when
 * non-null the dialog is open. Closing nulls `target`; confirming
 * invokes `onConfirm()` (which is responsible for any mutation) before
 * closing.
 */

import { useTranslations } from "next-intl"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

type Props = {
  /** Identifier of the row being removed (e.g. an email). `null` = closed. */
  target: string | null
  title: string
  body: string
  confirmLabel?: string
  onClose: () => void
  onConfirm: () => void
}

export function ConfirmRemoveDialog({
  target,
  title,
  body,
  confirmLabel,
  onClose,
  onConfirm,
}: Props) {
  // ENT-7 — fixed dialog chrome ("Cancel" + the default "Remove" confirm label)
  // is catalogue-driven; caller-passed title/body and an explicit confirmLabel
  // override unchanged.
  const t = useTranslations("confirm.remove")
  const open = target !== null
  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent data-testid="confirm-remove-dialog">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{body}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button
            variant="outline"
            onClick={onClose}
            data-testid="confirm-remove-cancel"
          >
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            onClick={onConfirm}
            data-testid="confirm-remove-confirm"
          >
            {confirmLabel ?? t("confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
