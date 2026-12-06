"use client"

/**
 * N26 — inline notice + "Mint approval key" action shown when an approve
 * attempt failed because the tenant has no active approval key.
 *
 * Admin+ (`useAuth().isAdmin`: admin / owner / superadmin) can mint the key
 * right here via `POST /tenants/:tenant_id/approval-keys/mint`; everyone else
 * is told to contact an administrator. Used by both signing surfaces
 * (`SignApproveDialog`, `RevisionApprovePanel`).
 */
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { KeyRound, Loader2 } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import { APPROVAL_KEY_MISSING_COPY } from "@/lib/approval-errors"
import { useAuth } from "@/hooks/use-auth"
import { Button } from "@/components/ui/button"

export const APPROVAL_KEYS_QUERY_KEY = "approval-keys"

interface Props {
  /** Called after a successful mint so the caller can clear its error state. */
  onMinted?: () => void
}

export function ApprovalKeyMissingNotice({ onMinted }: Props) {
  const { user, isAdmin } = useAuth()
  const qc = useQueryClient()
  const tenantId = user?.tenant_id ?? ""

  const mintM = useMutation({
    mutationFn: () => api.approvalKeys.mint(tenantId),
    onSuccess: (key) => {
      toast.success(`Approval key minted (${key.key_id.slice(0, 8)}…) — you can sign now`)
      void qc.invalidateQueries({ queryKey: [APPROVAL_KEYS_QUERY_KEY, tenantId] })
      onMinted?.()
    },
    onError: (err: Error) => toast.error(err.message || "Mint failed"),
  })

  return (
    <div
      role="alert"
      data-testid="approval-key-missing-notice"
      className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200"
    >
      <div className="flex items-start gap-2">
        <KeyRound className="size-3.5 mt-0.5 shrink-0" />
        <div className="flex-1 space-y-1.5">
          <p className="font-medium">No active approval key</p>
          <p className="text-amber-800/80 dark:text-amber-200/80">
            {APPROVAL_KEY_MISSING_COPY}{" "}
            {isAdmin
              ? "Mint one now — it is tenant-wide and takes effect immediately."
              : "Contact your administrator to mint one."}
          </p>
          {isAdmin && tenantId && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => mintM.mutate()}
              disabled={mintM.isPending}
              data-testid="approval-key-mint-btn"
            >
              {mintM.isPending ? (
                <Loader2 className="size-3.5 animate-spin" />
              ) : (
                <KeyRound className="size-3.5" />
              )}
              Mint approval key
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}
