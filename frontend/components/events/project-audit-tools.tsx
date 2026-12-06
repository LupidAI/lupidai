"use client"

/**
 * R12c — project-scope audit tools shown in the event explorer's toolbar:
 * hash-chain integrity verification (durable posture + break banner) and
 * the admin-only retention prune. Carried over from the retired AuditShell;
 * the evidence-pack "wizard" (a stub that exported nothing) was dropped per
 * issue #4 item 12 — CSV export now lives in the explorer.
 *
 * UX overhaul W3-T4 (UX-13, UX-37): the integrity state is a StatusBadge
 * (neutral "Not verified" · ok "Verified <time>" · danger "Chain broken"
 * linking to the break banner), "Verify integrity" is a secondary button,
 * and "Prune logs…" lives in a ⋯ overflow behind a destructive
 * ConfirmActionDialog (Principle 9) instead of sitting beside Verify.
 */

import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { MoreHorizontal, ShieldCheck, Trash2 } from "lucide-react"
import { toast } from "sonner"

import type { ChainPostureState } from "@/components/audit/chain-posture"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { PermissionGate } from "@/components/permission-gate"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n/audit.en"
import type { Intent } from "@/lib/status"

/** Anchor of the break banner on the project audit page. */
export const CHAIN_BREAK_ANCHOR = "chain-break"

/**
 * Quick retention presets offered by the prune menu (days). The dialog also
 * carries a free number input, so any whole number from `PRUNE_MIN_DAYS` to
 * `PRUNE_MAX_DAYS` works — the presets never narrow what the backend accepts
 * (`prune_audit_log` takes any value ≥ 7).
 */
export const PRUNE_RETENTION_DAYS = [7, 30, 90, 180, 365, 730, 1095, 2555] as const
export const PRUNE_MIN_DAYS = 7
export const PRUNE_MAX_DAYS = 3650
const DEFAULT_RETENTION = 90

/** Human label for a retention span, e.g. "90 days", "1 year", "7 years". */
export function retentionLabel(days: number): string {
  if (days >= 365 && days % 365 === 0) {
    const years = days / 365
    return years === 1 ? "1 year" : `${years} years`
  }
  return `${days} days`
}

/** Whether a prune retention value is one the backend will accept. */
export function isValidRetention(days: number): boolean {
  return Number.isInteger(days) && days >= PRUNE_MIN_DAYS && days <= PRUNE_MAX_DAYS
}

/**
 * Reports what the prune actually did, from the API's own count. The backend
 * answers with the number of rows its store deleted; stores that keep
 * retention by their own schedule (table TTL) can legitimately answer 0, so
 * the UI never promises a deletion it cannot see — it says what happened.
 */
export function pruneResultMessage(data: { pruned: number; older_than_days: number }): {
  kind: "success" | "info"
  message: string
  description?: string
} {
  const window = retentionLabel(data.older_than_days)
  if (data.pruned > 0) {
    const n = data.pruned.toLocaleString("en-US")
    return { kind: "success", message: `${n} ${data.pruned === 1 ? "event" : "events"} removed (older than ${window})` }
  }
  return {
    kind: "info",
    message: `No events removed older than ${window}`,
    description: "Nothing was eligible, or this audit store applies retention automatically on its own schedule.",
  }
}

function toastPruneResult(data: { pruned: number; older_than_days: number }) {
  const r = pruneResultMessage(data)
  if (r.kind === "success") toast.success(r.message, { description: r.description })
  else toast.info(r.message, { description: r.description })
}

export function useChainPosture(workspaceId: string, projectId: string) {
  const [posture, setPosture] = useState<ChainPostureState>({ status: "unknown", lastVerifiedAt: null })
  const verify = useMutation({
    mutationFn: () => api.audit.verify(workspaceId, projectId),
    onMutate: () => setPosture((p) => ({ ...p, status: "verifying" })),
    onSuccess: (data) => {
      const now = new Date().toISOString()
      if (data.valid) {
        setPosture({ status: "verified", lastVerifiedAt: now, batchesChecked: data.batches_checked })
        toast.success(
          data.batches_checked === 0
            ? "No batches to verify yet"
            : `Audit integrity verified: ${data.batches_checked} batches clean`,
        )
      } else {
        setPosture({ status: "broken", lastVerifiedAt: now, breakAt: data.break_at, detail: data.detail })
        toast.error(`Integrity failure at batch ${data.break_at}: ${data.detail ?? "unknown"}`, { duration: 15_000 })
      }
    },
    onError: (e: Error) => {
      // A failed RUN proves nothing either way: restore the prior posture.
      setPosture((p) =>
        p.status === "verifying"
          ? { ...p, status: p.lastVerifiedAt ? (p.breakAt != null ? "broken" : "verified") : "unknown" }
          : p,
      )
      toast.error(e.message)
    },
  })
  return { posture, verify }
}

function formatWhen(iso: string | null): string {
  if (!iso) return ""
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ""
  return d.toLocaleString("en-US", { hour12: false, month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
}

/** Badge label + intent for a chain posture. Exported for tests. */
export function integrityBadge(state: ChainPostureState): { intent: Intent; label: string } {
  switch (state.status) {
    case "verifying":
      return { intent: "info", label: "Verifying…" }
    case "verified": {
      const when = formatWhen(state.lastVerifiedAt)
      return { intent: "ok", label: when ? `Verified ${when}` : "Verified" }
    }
    case "broken":
      return { intent: "danger", label: state.breakAt != null ? `Chain broken at batch ${state.breakAt}` : "Chain broken" }
    default:
      return { intent: "neutral", label: "Not verified" }
  }
}

export function IntegrityBadge({ state }: { state: ChainPostureState }) {
  const { intent, label } = integrityBadge(state)
  const title =
    state.status === "verified" && state.batchesChecked != null
      ? t("audit.posture.clean_detail", { count: state.batchesChecked.toLocaleString("en-US") })
      : state.status === "broken"
        ? state.detail ?? undefined
        : undefined
  const badge = (
    <StatusBadge
      intent={intent}
      label={label}
      data-testid="chain-posture-panel"
      data-posture-status={state.status}
      title={title}
      className={state.status === "verifying" ? "[&_svg]:animate-spin" : undefined}
    />
  )
  if (state.status !== "broken") return badge
  return (
    <a href={`#${CHAIN_BREAK_ANCHOR}`} data-testid="chain-posture-break-link" className="rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50" aria-label={`${label} — jump to details`}>
      {badge}
    </a>
  )
}

export function ProjectAuditTools({
  workspaceId,
  projectId,
  posture,
  onVerify,
  verifying,
}: {
  workspaceId: string
  projectId: string
  posture: ChainPostureState
  onVerify: () => void
  verifying: boolean
}) {
  const qc = useQueryClient()
  const [days, setDays] = useState<number>(DEFAULT_RETENTION)
  // Free-text mirror of `days` so the input can be mid-edit (empty, "5") without
  // snapping; `days` is only trusted when `isValidRetention(days)`.
  const [daysText, setDaysText] = useState(String(DEFAULT_RETENTION))
  const [confirmOpen, setConfirmOpen] = useState(false)
  // Last value that passed validation: restored when the dialog is dismissed
  // mid-edit so the ⋯ menu never shows "Custom (NaN days)…".
  const [lastValidDays, setLastValidDays] = useState<number>(DEFAULT_RETENTION)
  const isPreset = (PRUNE_RETENTION_DAYS as readonly number[]).includes(days)
  const valid = isValidRetention(days)
  const pickDays = (d: number) => {
    setDays(d)
    setDaysText(String(d))
    if (isValidRetention(d)) setLastValidDays(d)
  }
  const prune = useMutation({
    mutationFn: () => api.audit.prune(workspaceId, projectId, days),
    onSuccess: (data) => {
      toastPruneResult(data)
      qc.invalidateQueries({ queryKey: ["events"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })
  return (
    <div className="flex items-center gap-2" data-testid="project-audit-tools">
      <IntegrityBadge state={posture} />
      <Button type="button" variant="outline" size="sm" data-testid="verify-integrity" onClick={onVerify} disabled={verifying}>
        <ShieldCheck aria-hidden /> Verify integrity
      </Button>
      <PermissionGate minRole="admin">
        <DropdownMenu>
          <DropdownMenuTrigger
            render={<Button type="button" variant="outline" size="icon-sm" aria-label="More audit actions" data-testid="audit-tools-overflow" />}
          >
            <MoreHorizontal aria-hidden />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-auto min-w-52">
            <DropdownMenuRadioGroup
              value={isPreset ? String(days) : "custom"}
              onValueChange={(v) => {
                if (v === "custom") {
                  // Custom is set in the dialog; open it straight away.
                  setConfirmOpen(true)
                  return
                }
                pickDays(Number(v))
              }}
            >
              <DropdownMenuLabel className="text-meta text-fg-secondary">Prune keeps the last</DropdownMenuLabel>
              {PRUNE_RETENTION_DAYS.map((d) => (
                <DropdownMenuRadioItem key={d} value={String(d)} data-testid={`prune-retention-${d}`}>
                  {retentionLabel(d)}
                </DropdownMenuRadioItem>
              ))}
              <DropdownMenuRadioItem value="custom" data-testid="prune-retention-custom">
                {!isPreset && valid ? `Custom (${retentionLabel(days)})…` : "Custom…"}
              </DropdownMenuRadioItem>
            </DropdownMenuRadioGroup>
            <DropdownMenuSeparator />
            <DropdownMenuItem variant="destructive" data-testid="prune-trigger" onClick={() => setConfirmOpen(true)}>
              <Trash2 aria-hidden /> {t("audit.prune.trigger")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <ConfirmActionDialog
          open={confirmOpen}
          onOpenChange={(open) => {
            setConfirmOpen(open)
            // Closed without a usable value (empty / out of range): fall back
            // to the last valid retention instead of carrying NaN around.
            if (!open && !isValidRetention(days)) pickDays(lastValidDays)
          }}
          title={t("audit.prune.dialog_title")}
          tone="danger"
          applies="now"
          testId="prune-confirm"
          consequence={[
            <span key="days" className="inline-flex flex-wrap items-center gap-2 text-foreground">
              <Label htmlFor="prune-days" className="text-body font-normal">
                {t("audit.prune.label_delete_prefix")}
              </Label>
              <Input
                id="prune-days"
                data-testid="prune-days-input"
                type="number"
                inputMode="numeric"
                min={PRUNE_MIN_DAYS}
                max={PRUNE_MAX_DAYS}
                step={1}
                value={daysText}
                aria-invalid={!valid || undefined}
                aria-describedby={valid ? undefined : "prune-days-error"}
                onChange={(e) => {
                  const next = e.target.value === "" ? Number.NaN : Number(e.target.value)
                  setDaysText(e.target.value)
                  setDays(next)
                  if (isValidRetention(next)) setLastValidDays(next)
                }}
                className="h-8 w-24 tabular-nums"
              />
              <span>{t("audit.prune.days_suffix")}</span>
              {!valid && (
                <span id="prune-days-error" data-testid="prune-days-error" className="basis-full text-meta text-status-danger-fg">
                  Enter a whole number between {PRUNE_MIN_DAYS} and {PRUNE_MAX_DAYS.toLocaleString("en-US")} days.
                </span>
              )}
            </span>,
            valid
              ? `Asks the audit store to remove every event in this project older than ${retentionLabel(days)}. Events inside the window are kept.`
              : "Asks the audit store to remove every event in this project older than the retention you enter. Events inside the window are kept.",
            "You will see how many events were removed. Removed events cannot be recovered.",
            "Verify integrity will only cover the events that remain.",
          ]}
          confirmLabel="Prune logs"
          pending={prune.isPending}
          onConfirm={() => {
            if (!isValidRetention(days)) {
              // ConfirmActionDialog keeps the dialog open and shows this inline.
              throw new Error(`Retention must be a whole number between ${PRUNE_MIN_DAYS} and ${PRUNE_MAX_DAYS} days.`)
            }
            return prune.mutateAsync()
          }}
        />
      </PermissionGate>
    </div>
  )
}
