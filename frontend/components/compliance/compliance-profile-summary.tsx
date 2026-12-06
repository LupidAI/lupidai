"use client"

/**
 * Compliance profile — read-only summary on the compliance dashboard
 * (UX-59). The profile is changed in one place, the settings editor at
 * /tenant/settings/compliance (two-person reviewed); this card only shows
 * what is active and links there.
 *
 * Kept test-ids: `compliance-profile-panel` (root),
 * `compliance-profile-picker` (now the "Change" entry point),
 * `masking-mode-degraded-banner`, `compliance-warnings`.
 */

import Link from "next/link"
import { ArrowRight, ShieldCheck, TriangleAlert } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { KeyValueList } from "@/components/ui/key-value-list"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { intentClasses, sentenceCase, type Intent } from "@/lib/status"
import { cn } from "@/lib/utils"
import type { ComplianceWarning, TenantSettingsRecord } from "@/lib/types"

const PROFILE_LABEL: Record<string, string> = {
  standard: "Standard",
  hipaa: "HIPAA",
  pci_dss: "PCI-DSS",
  gdpr: "GDPR",
  fedramp: "FedRAMP",
  minimal: "Minimal",
}

export const CHANGE_PROFILE_HREF = "/tenant/settings/compliance"

export function profileLabel(profile: string | null | undefined): string {
  if (!profile) return "Standard"
  return PROFILE_LABEL[profile] ?? sentenceCase(profile)
}

/** 365 → "1 year", 2555 → "7 years", 90 → "90 days". */
export function formatRetentionDays(days: number | null | undefined): string | null {
  if (days === null || days === undefined || !Number.isFinite(days)) return null
  if (days > 0 && days % 365 === 0) {
    const y = days / 365
    return `${y} year${y === 1 ? "" : "s"}`
  }
  return `${days} day${days === 1 ? "" : "s"}`
}

function warningIntent(sev: string | undefined): Intent {
  if (sev === "error") return "danger"
  if (sev === "warning") return "warn"
  return "info"
}

export function ComplianceProfileSummary({
  settings,
  loading = false,
  className,
}: {
  settings: TenantSettingsRecord | undefined
  loading?: boolean
  className?: string
}) {
  const changeLink = (
    <span data-testid="compliance-profile-picker">
      <Link
        href={CHANGE_PROFILE_HREF}
        data-testid="compliance-profile-change"
        className="inline-flex items-center gap-1 text-body font-medium text-primary hover:underline"
      >
        Change
        <ArrowRight aria-hidden className="size-3.5" />
      </Link>
    </span>
  )

  if (loading) {
    return (
      <SectionCard title="Compliance profile" icon={ShieldCheck} testId="compliance-profile-panel" className={className}>
        <Skeleton className="mb-3 h-5 w-40" />
        <Skeleton className="mb-2 h-4 w-full" />
        <Skeleton className="h-4 w-3/4" />
      </SectionCard>
    )
  }
  if (!settings) return null

  const profile = settings.effective_compliance_profile ?? "standard"
  const framework = settings.effective_compliance_framework
  const description = settings.effective_compliance_description ?? ""
  const controlIds = settings.effective_control_ids ?? []
  const warnings = settings.effective_compliance_warnings ?? []
  const degraded = settings.masking_mode_degraded === true

  return (
    <SectionCard
      title="Compliance profile"
      icon={ShieldCheck}
      testId="compliance-profile-panel"
      meta={<StatusBadge intent="info" label={profileLabel(profile)} icon={null} />}
      actions={changeLink}
      className={className}
      contentClassName="space-y-4"
    >
      {description && <p className="text-body text-fg-secondary">{description}</p>}

      <KeyValueList
        layout="stacked"
        columns={3}
        testId="compliance-profile-facts"
        items={[
          { label: "Framework", value: framework && framework !== "—" ? framework : null },
          {
            label: "Searchable for",
            value: formatRetentionDays(settings.effective_retention_hot_days),
          },
          {
            label: "Archived for",
            value: formatRetentionDays(settings.effective_retention_cold_days),
          },
          {
            label: "Required audit fields",
            value: String((settings.effective_required_audit_fields ?? []).length),
          },
          {
            label: "Required alerts",
            value: String((settings.effective_required_alerts ?? []).length),
          },
        ]}
      />

      {degraded && (
        <div
          data-testid="masking-mode-degraded-banner"
          className={cn("flex items-start gap-2 rounded-md px-3 py-2 text-meta", intentClasses("warn"))}
        >
          <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />
          <span>
            This profile asks for reversible masking (encrypt or tokenize), but audit data is currently
            redacted instead. Audit confidentiality is kept; recovering original values isn&apos;t
            available yet.
          </span>
        </div>
      )}

      {warnings.length > 0 && (
        <div className="space-y-2" data-testid="compliance-warnings">
          <div className="text-meta font-medium text-fg-secondary">Warnings ({warnings.length})</div>
          {warnings.map((w: ComplianceWarning, idx: number) => {
            const intent = warningIntent(w.severity)
            return (
              <div
                key={`${w.code}-${idx}`}
                data-code={w.code}
                className={cn("flex items-start gap-2 rounded-md px-3 py-2 text-meta", intentClasses(intent))}
              >
                <StatusBadge
                  intent={intent}
                  label={intent === "danger" ? "Error" : intent === "warn" ? "Warning" : "Note"}
                  variant="dot"
                  className="text-inherit"
                />
                <span className="leading-relaxed">{w.message}</span>
              </div>
            )
          })}
        </div>
      )}

      {controlIds.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-meta text-fg-secondary">Controls this profile satisfies ({controlIds.length})</div>
          <div className="flex flex-wrap gap-1.5">
            {controlIds.map((cid: string) => (
              <span
                key={cid}
                className="inline-flex items-center rounded border border-border bg-surface-2 px-2 py-0.5 font-mono text-meta text-fg-secondary"
              >
                {cid}
              </span>
            ))}
          </div>
        </div>
      )}
    </SectionCard>
  )
}
