"use client"

/**
 * SEC-7 — tenant-freeze kill-switch operator UI (W6-T1 layout).
 *
 * Two surfaces, placed separately on the tenant overview so the emergency
 * control never leads the page (UX-56):
 *
 *   1. `placement="banner"` — the active-freeze banner (danger tone), at the
 *      very top, shown ONLY while the tenant is frozen. Says governed traffic
 *      is halted, who froze it / when / why, and offers Unfreeze.
 *
 *   2. `placement="danger-zone"` — a "Danger zone" SectionCard at the bottom,
 *      shown ONLY while the tenant is NOT frozen, carrying the destructive
 *      Freeze trigger.
 *
 *   With no `placement`, whichever of the two applies is rendered (the
 *   original single-mount behaviour).
 *
 * Who sees it: only operators holding `TenantWorkspaceBreakGlass` (the action
 * the backend freeze routes require — tenant owners with break-glass
 * authority). The active-freeze query only runs for them, and it is marked
 * `meta: { accessDenied: "local" }` so a 403 can never escalate to the global
 * access-denied panel and blank the tenant overview (UX-15, W1-T8). Without
 * the permission the component renders nothing.
 *
 * Both actions go through `ConfirmActionDialog` (Principle 9): the
 * consequence in plain words, a required reason (≥10 characters, mirroring the
 * backend's `validate_reason`), and a typed confirmation of the tenant name.
 * On success the active-freeze query is invalidated and a toast reports the
 * backend counts; on failure the dialog stays open with the error inline.
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useSession } from "next-auth/react"
import { useTranslations } from "next-intl"
import { toast } from "sonner"
import { AlertTriangle, Snowflake } from "lucide-react"

import { ActionGate } from "@/components/action-gate"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { api } from "@/lib/api"
import { useEffectiveActions } from "@/hooks/use-effective-actions"

const ACTIVE_KEY = ["tenant", "freeze-active"] as const
const MIN_REASON_LEN = 10

/** Typed-confirm fallback while the tenant name hasn't resolved. */
export const FREEZE_CONFIRM_LITERAL = "FREEZE"

export type TenantFreezePlacement = "banner" | "danger-zone"

export interface TenantFreezeControlProps {
  /** Which surface to render; omitted renders whichever applies. */
  placement?: TenantFreezePlacement
  /**
   * The tenant's display name: the string the operator types to confirm.
   * Falls back to the literal `FREEZE` when not known.
   */
  tenantName?: string | null
}

export function TenantFreezeControl({
  placement,
  tenantName,
}: TenantFreezeControlProps = {}) {
  const t = useTranslations("freeze")
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""
  const confirmText = tenantName?.trim() || FREEZE_CONFIRM_LITERAL

  const qc = useQueryClient()
  const [freezeOpen, setFreezeOpen] = useState(false)
  const [unfreezeOpen, setUnfreezeOpen] = useState(false)

  const { actions } = useEffectiveActions({ kind: "tenant", id: tenantId })
  const canBreakGlass = actions?.has("TenantWorkspaceBreakGlass") ?? false

  const activeQ = useQuery({
    queryKey: ACTIVE_KEY,
    queryFn: () => api.tenantFreeze.getActive(),
    refetchInterval: 30_000,
    enabled: canBreakGlass,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const active = activeQ.data ?? null

  const freezeMut = useMutation({
    mutationFn: (reason: string) => api.tenantFreeze.freeze(reason),
    onSuccess: (res) => {
      toast.success(t("toast.frozenTitle"), {
        description: t("toast.frozenDescription", {
          frozen: res.frozen,
          failed: res.failed > 0 ? t("toast.frozenFailedSuffix", { count: res.failed }) : "",
        }),
      })
      qc.invalidateQueries({ queryKey: ACTIVE_KEY })
      // Suspending every agent changes agent status widely — refresh the
      // agent/workspace views operators may have open.
      qc.invalidateQueries({ queryKey: ["agents"] })
    },
  })

  const unfreezeMut = useMutation({
    mutationFn: (reason: string) => api.tenantFreeze.unfreeze(reason),
    onSuccess: (res) => {
      toast.success(t("toast.unfrozenTitle"), {
        description: t("toast.unfrozenDescription", {
          reactivated: res.reactivated,
          failed: res.failed > 0 ? t("toast.frozenFailedSuffix", { count: res.failed }) : "",
        }),
      })
      qc.invalidateQueries({ queryKey: ACTIVE_KEY })
      qc.invalidateQueries({ queryKey: ["agents"] })
    },
  })

  // Not permitted (or still resolving): the backend would 403 every freeze
  // route, so there is nothing this operator can see or do here.
  if (!canBreakGlass) return null
  // Don't offer Freeze before we know the tenant isn't already frozen.
  if (activeQ.isLoading) return null

  const showBanner = !!active && placement !== "danger-zone"
  const showDangerZone = !active && placement !== "banner"
  if (!showBanner && !showDangerZone) return null

  const reasonOpts = {
    label: t("dialog.reasonLabel", { min: MIN_REASON_LEN }),
    minLength: MIN_REASON_LEN,
  }

  return (
    <>
      {showBanner && active && (
        <div
          className="rounded-lg border border-[var(--status-danger-border)] bg-[var(--status-danger-bg)] p-4 text-[var(--status-danger-fg)]"
          data-testid="tenant-freeze-banner"
          role="alert"
        >
          <div className="flex flex-wrap items-start gap-3">
            <AlertTriangle className="mt-0.5 size-5 shrink-0" aria-hidden />
            <div className="min-w-0 flex-1">
              <h2 className="text-body font-semibold">{t("banner.heading")}</h2>
              <p className="mt-1 text-body">
                Every agent this freeze suspended is denied. Frozen by{" "}
                <span className="font-medium">{active.frozen_by_email}</span> on{" "}
                {new Date(active.frozen_at).toLocaleString()} ·{" "}
                {active.frozen_agent_ids.length}{" "}
                {active.frozen_agent_ids.length === 1 ? "agent" : "agents"} affected.
              </p>
              <p className="mt-1 text-body">
                Reason: <span className="italic">{active.reason}</span>
              </p>
            </div>
            <ActionGate
              action="TenantWorkspaceBreakGlass"
              scope={{ kind: "tenant", id: tenantId }}
              fallback="hide"
            >
              <Button
                variant="destructive-solid"
                size="sm"
                onClick={() => setUnfreezeOpen(true)}
                data-testid="tenant-unfreeze-trigger"
              >
                {t("banner.unfreezeTrigger")}
              </Button>
            </ActionGate>
          </div>
        </div>
      )}

      {showDangerZone && (
        <ActionGate
          action="TenantWorkspaceBreakGlass"
          scope={{ kind: "tenant", id: tenantId }}
          fallback="hide"
        >
          <SectionCard
            title="Danger zone"
            icon={AlertTriangle}
            description="Emergency controls for an active incident. Only owners with break-glass authority see this."
            titleAs="h2"
            className="border-[var(--status-danger-border)]"
            testId="tenant-emergency-controls"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 max-w-2xl">
                <p className="text-body font-medium text-foreground">
                  {t("emergency.freezeTrigger")}
                </p>
                <p className="mt-0.5 text-body text-fg-secondary">
                  {t.rich("emergency.body", {
                    b: (chunks) => <strong className="font-semibold text-foreground">{chunks}</strong>,
                  })}
                </p>
              </div>
              <Button
                variant="destructive"
                size="sm"
                onClick={() => setFreezeOpen(true)}
                data-testid="tenant-freeze-trigger"
              >
                <Snowflake className="size-4" aria-hidden />
                {t("emergency.freezeTrigger")}
              </Button>
            </div>
          </SectionCard>
        </ActionGate>
      )}

      <ConfirmActionDialog
        open={freezeOpen}
        onOpenChange={setFreezeOpen}
        title={t("dialog.freezeTitle")}
        consequence={[
          "Every active agent in the tenant is suspended at once.",
          "Governed LLM and MCP traffic is denied until you unfreeze.",
          "Use this only during an active incident.",
        ]}
        confirmLabel={t("dialog.freezeConfirm")}
        tone="danger"
        applies="now"
        requireReason={{ ...reasonOpts, placeholder: t("dialog.freezeReasonPlaceholder") }}
        typedConfirm={confirmText}
        onConfirm={async (reason) => {
          await freezeMut.mutateAsync(reason ?? "")
        }}
        pending={freezeMut.isPending}
        testId="tenant-freeze-dialog"
      />
      <ConfirmActionDialog
        open={unfreezeOpen}
        onOpenChange={setUnfreezeOpen}
        title={t("dialog.unfreezeTitle")}
        consequence={
          active
            ? t("dialog.unfreezeBlastCount", { count: active.frozen_agent_ids.length })
            : t("dialog.unfreezeBlastGeneric")
        }
        confirmLabel={t("dialog.unfreezeConfirm")}
        tone="warning"
        applies="now"
        requireReason={{ ...reasonOpts, placeholder: t("dialog.unfreezeReasonPlaceholder") }}
        typedConfirm={confirmText}
        onConfirm={async (reason) => {
          await unfreezeMut.mutateAsync(reason ?? "")
        }}
        pending={unfreezeMut.isPending}
        testId="tenant-unfreeze-dialog"
      />
    </>
  )
}
