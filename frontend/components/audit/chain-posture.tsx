"use client"
/**
 * ChainPosture — SEC-2: persistent chain-integrity posture surfaces.
 *
 * Whole-chain verification used to be a fire-and-forget toast. This makes the
 * RESULT durable and escalatory:
 *   - `ChainPosturePanel` is a small sticky status chip (last-verified time +
 *     a green/red posture indicator) that stays visible in the audit shell.
 *   - `ChainBrokenBanner` is a persistent dashboard banner (not a toast) that
 *     appears only when verification detects a BREAK.
 *
 * Both are driven by a single `ChainPostureState` owned by the shell's
 * verify-integrity mutation, so the existing verify trigger is unchanged —
 * only its result becomes durable. Colors route through semantic tokens
 * (`--audit-outcome-*`); no hardcoded hex.
 */
import { ShieldCheck, ShieldAlert, Loader2, ShieldQuestion } from "lucide-react"
import { t } from "@/lib/i18n/audit.en"
import { cn } from "@/lib/utils"

export type ChainPostureStatus = "unknown" | "verifying" | "verified" | "broken"

export interface ChainPostureState {
  status: ChainPostureStatus
  /** ISO timestamp of the last completed verification (verified OR broken). */
  lastVerifiedAt: string | null
  /** batches_checked from the last clean verification. */
  batchesChecked?: number
  /** break_at batch id when status === "broken". */
  breakAt?: number
  /** backend detail string when status === "broken". */
  detail?: string
}

function formatWhen(iso: string | null): string {
  if (!iso) return "—"
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return "—"
  return d.toLocaleString("en-US", { hour12: false })
}

export function ChainPosturePanel({ state }: { state: ChainPostureState }) {
  const { status } = state

  const token =
    status === "verified"
      ? "var(--audit-outcome-allow)"
      : status === "broken"
        ? "var(--audit-outcome-deny)"
        : "var(--ac-muted, var(--muted-foreground))"

  const Icon =
    status === "verified"
      ? ShieldCheck
      : status === "broken"
        ? ShieldAlert
        : status === "verifying"
          ? Loader2
          : ShieldQuestion

  const label =
    status === "verified"
      ? t("audit.posture.verified")
      : status === "broken"
        ? t("audit.posture.broken")
        : status === "verifying"
          ? t("audit.posture.verifying")
          : t("audit.posture.unknown")

  return (
    <div
      data-testid="chain-posture-panel"
      data-posture-status={status}
      className="inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-meta"
      style={{ borderColor: token, color: token, background: "color-mix(in srgb, currentColor 6%, transparent)" }}
      title={
        status === "verified" && state.batchesChecked != null
          ? t("audit.posture.clean_detail", { count: state.batchesChecked.toLocaleString("en-US") })
          : undefined
      }
    >
      <Icon className={cn("h-3.5 w-3.5", status === "verifying" && "animate-spin")} aria-hidden="true" />
      <span className="font-semibold uppercase tracking-mono">{t("audit.posture.label")}</span>
      <span className="font-medium">{label}</span>
      {state.lastVerifiedAt && status !== "verifying" && (
        <span className="text-muted-foreground">
          {t("audit.posture.last_verified", { when: formatWhen(state.lastVerifiedAt) })}
        </span>
      )}
    </div>
  )
}

export function ChainBrokenBanner({ state }: { state: ChainPostureState }) {
  if (state.status !== "broken") return null

  const body = t("audit.posture.broken_body", {
    batch: state.breakAt != null ? String(state.breakAt) : "?",
    detail: state.detail ?? "unknown",
  })

  return (
    <div
      role="alert"
      aria-label={t("audit.posture.broken_title")}
      data-testid="chain-broken-banner"
      className="flex items-start gap-2.5 border px-4 py-3"
      style={{
        borderRadius: "0",
        borderColor: "color-mix(in srgb, var(--audit-outcome-deny) 40%, transparent)",
        background: "color-mix(in srgb, var(--audit-outcome-deny) 8%, transparent)",
      }}
    >
      <ShieldAlert
        className="h-4 w-4 shrink-0 mt-0.5"
        style={{ color: "var(--audit-outcome-deny)" }}
        aria-hidden="true"
      />
      <div className="min-w-0">
        <p className="text-sm font-semibold" style={{ color: "var(--audit-outcome-deny)" }}>
          {t("audit.posture.broken_title")}
        </p>
        <p className="text-body text-muted-foreground mt-0.5">{body}</p>
      </div>
    </div>
  )
}
