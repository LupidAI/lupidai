"use client"

/**
 * Break-glass confirm modal.
 *
 * Captures a reason (trimmed ≥ 10 chars; backend rejects shorter) and a
 * duration in hours (bounded [1, 168]).
 * Posts to `api.workspaces.breakGlass(...)`. On success, surfaces the
 * backend-reported `effective_within_seconds`, `affected_operators`
 * count, and `extended` verb, and invalidates the workspaces list +
 * active-break-glass widget queries.
 */

import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useTranslations } from "next-intl"
import { toast } from "sonner"

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { api } from "@/lib/api"
import type { Workspace, BreakGlassResponse } from "@/lib/types"

export interface BreakGlassModalProps {
  open: boolean
  onClose: () => void
  workspace: Workspace
}

export function BreakGlassModal({ open, onClose, workspace }: BreakGlassModalProps) {
  const t = useTranslations("breakGlass")
  const [reason, setReason] = useState("")
  const [hours, setHours] = useState(24)
  const queryClient = useQueryClient()

  const mutation = useMutation({
    mutationFn: () =>
      api.workspaces.breakGlass(workspace.workspace_id, {
        reason,
        duration_hours: hours,
      }),
    onSuccess: (resp: BreakGlassResponse) => {
      toast.success(resp.extended ? t("toastExtended") : t("toastGranted"), {
        description: `Expires ${new Date(resp.expires_at).toLocaleString()}. ${resp.affected_operators.length} operator(s) affected. Effective within ~${resp.effective_within_seconds}s.`,
      })
      queryClient.invalidateQueries({ queryKey: ["workspaces"] })
      queryClient.invalidateQueries({ queryKey: ["tenant", "break-glass-active"] })
      // Break-glass grants temporary WorkspaceOwner access; the
      // operator's action set at the target workspace (and its projects)
      // just expanded. Flush the live action cache so newly-unlocked CTAs
      // become interactive without a manual refresh.
      queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
      onClose()
    },
    onError: (e: Error) =>
      toast.error(t("toastFailed"), { description: e.message }),
  })

  const isValid = reason.trim().length >= 10 && hours >= 1 && hours <= 168

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-md" data-testid="break-glass-modal">
        <DialogHeader>
          <DialogTitle>{t("title", { workspace: workspace.name })}</DialogTitle>
          <DialogDescription>
            {t("description")}
          </DialogDescription>
        </DialogHeader>

        {/* Inline amber warning — alert.tsx ships only `default` + `destructive`. */}
        <div className="border border-amber-400 bg-amber-50 dark:bg-amber-950/30 text-amber-900 dark:text-amber-100 rounded p-3 text-sm">
          <div className="font-medium">{t("visibleTitle")}</div>
          <div className="mt-1">
            {t("visibleBody")}
          </div>
        </div>

        <div className="space-y-3">
          <div>
            <label className="block text-sm font-medium mb-1">
              {t("reasonLabel")}
            </label>
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={t("reasonPlaceholder")}
              rows={3}
              data-testid="break-glass-reason"
            />
            <div className="text-xs text-muted-foreground mt-1">
              {t("reasonCounter", { count: reason.trim().length })}
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium mb-1">{t("durationLabel")}</label>
            <Select
              value={String(hours)}
              onValueChange={(v) => {
                if (v) setHours(parseInt(v, 10))
              }}
            >
              <SelectTrigger data-testid="break-glass-duration">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="1">{t("duration1h")}</SelectItem>
                <SelectItem value="4">{t("duration4h")}</SelectItem>
                <SelectItem value="24">{t("duration24h")}</SelectItem>
                <SelectItem value="72">{t("duration72h")}</SelectItem>
                <SelectItem value="168">{t("duration168h")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="destructive"
            disabled={!isValid || mutation.isPending}
            onClick={() => mutation.mutate()}
            data-testid="break-glass-confirm"
          >
            {mutation.isPending ? t("granting") : t("submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
