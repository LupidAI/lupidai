"use client"

/**
 * Compliance profile editor (UX-59 profile part / UX-13 / UX-35, plan W6-T3).
 *
 * This is the one home for CHANGING the tenant's compliance profile; the
 * compliance dashboard (`/tenant/compliance`) shows it read-only and links
 * here. Each profile is a card that says what it sets — retention windows,
 * masking, required audit fields and required alerts — so an admin can
 * compare before asking for a change.
 *
 * "Request change" opens a ConfirmActionDialog (before → after, what changes,
 * a reason) and sends the existing governed write
 * (`api.tenantSettings.upsertGoverned({ compliance_profile })`). The profile
 * is an EnforcementCriticalSetting, so whether it waits for a second approver
 * is the SERVER's answer — `allow_self_approve_low_risk_shell_change_requires_approval`
 * (the shared two-person flag for critical tenant settings), not
 * `require_two_person`. Missing counts as queued (fail closed). On a queued
 * outcome we render `<QueuedForApprovalBanner>` and leave the cached settings
 * alone; on an applied-live outcome we refetch.
 *
 * The per-profile facts mirror the backend catalog
 * (`crates/agentum-compliance/src/profiles.rs::profile_spec`). The active
 * card uses the tenant's EFFECTIVE values from the settings record instead,
 * so tightening overrides show up there.
 */

import { useState, type ReactNode } from "react"
import Link from "next/link"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowRight, TriangleAlert } from "lucide-react"

import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { QueuedForApprovalBanner } from "@/components/governance/queued-for-approval-banner"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { KeyValueList } from "@/components/ui/key-value-list"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { useAuth } from "@/hooks/use-auth"
import { useGovernanceMutation } from "@/hooks/use-governance-mutation"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { humanizeEventType, sentenceCase } from "@/lib/humanize"
import type { TenantSettingsRecord } from "@/lib/types"
import { cn } from "@/lib/utils"

type ComplianceProfileId =
  | "standard"
  | "hipaa"
  | "pci_dss"
  | "gdpr"
  | "fedramp"
  | "minimal"

interface ProfileCatalogEntry {
  id: ComplianceProfileId
  name: string
  framework: string
  summary: string
  hotDays: number
  coldDays: number
  masking: string
  requiredFields: string[]
  requiredAlerts: string[]
  /** Shown as a warning on the card. */
  caution?: string
}

const PROFILE_CATALOG: readonly ProfileCatalogEntry[] = [
  {
    id: "standard",
    name: "Standard",
    framework: "SOC 2 Type II",
    summary: "The default baseline for production tenants.",
    hotDays: 365,
    coldDays: 365 * 7,
    masking: "Emails and user IDs hashed; IP addresses partly hidden",
    requiredFields: ["user_email", "user_id", "user_trust"],
    requiredAlerts: ["anomaly_auth_spike"],
  },
  {
    id: "hipaa",
    name: "HIPAA",
    framework: "HIPAA Security Rule",
    summary: "For health data. Responders can decrypt records during an investigation.",
    hotDays: 365,
    coldDays: 365 * 5,
    masking: "Emails, user IDs and resource IDs encrypted; IP addresses partly hidden",
    requiredFields: ["user_email", "user_id", "user_trust", "resource_id"],
    requiredAlerts: ["anomaly_bulk_access", "anomaly_off_hours", "anomaly_auth_spike"],
  },
  {
    id: "pci_dss",
    name: "PCI DSS",
    framework: "PCI DSS v4.0",
    summary: "For cardholder data.",
    hotDays: 365,
    coldDays: 365 * 3,
    masking: "Card numbers tokenized; emails and IDs hashed",
    requiredFields: ["user_email", "user_id", "user_trust"],
    requiredAlerts: ["anomaly_auth_spike", "anomaly_privilege_escalation"],
  },
  {
    id: "gdpr",
    name: "GDPR",
    framework: "GDPR / ePrivacy",
    summary: "For personal data of EU residents, with erasure on request.",
    hotDays: 180,
    coldDays: 365 * 2,
    masking: "Personal data encrypted per person, so it can be erased on request",
    requiredFields: ["user_email", "user_id", "user_trust", "resource_id"],
    requiredAlerts: ["anomaly_new_geo", "anomaly_auth_spike"],
  },
  {
    id: "fedramp",
    name: "FedRAMP Moderate",
    framework: "NIST SP 800-53",
    summary: "For US federal workloads.",
    hotDays: 365,
    coldDays: 365 * 2,
    masking: "Every field encrypted",
    requiredFields: ["user_email", "user_id", "user_trust", "resource_id"],
    requiredAlerts: [
      "anomaly_config_tamper",
      "anomaly_auth_spike",
      "anomaly_policy_change_storm",
    ],
  },
  {
    id: "minimal",
    name: "Minimal",
    framework: "No framework",
    summary: "For development and staging tenants.",
    hotDays: 90,
    coldDays: 90,
    masking: "No masking",
    requiredFields: [],
    requiredAlerts: [],
    caution: "Not for production: nothing is masked and no alerts are required.",
  },
]

const FIELD_LABELS: Record<string, string> = {
  user_email: "User email",
  user_id: "User ID",
  user_trust: "Trust level",
  resource_id: "Resource",
}

const ALERT_LABELS: Record<string, string> = {
  anomaly_auth_spike: "Unusual sign-in spike",
  anomaly_new_geo: "Sign-in from a new location",
  anomaly_off_hours: "Off-hours access",
  anomaly_bulk_access: "Bulk data access",
  anomaly_privilege_escalation: "Privilege escalation",
  anomaly_audit_dump: "Bulk activity-log export",
  anomaly_policy_change_storm: "Burst of policy changes",
  anomaly_config_tamper: "Configuration tampering",
}

function fieldLabel(f: string): string {
  return FIELD_LABELS[f] ?? sentenceCase(f)
}

function alertLabel(a: string): string {
  return ALERT_LABELS[a] ?? humanizeEventType(a.replace(/^anomaly_/, ""))
}

/** "365 days", "7 years" — whole multi-year windows read in years. */
function fmtDays(days: number): string {
  if (days > 365 && days % 365 === 0) return `${days / 365} years`
  return days === 1 ? "1 day" : `${days.toLocaleString()} days`
}

function retentionText(hot: number, cold: number): string {
  return `Searchable ${fmtDays(hot)}, then archived ${fmtDays(cold)}`
}

function listText(items: string[], label: (s: string) => string): string {
  return items.length === 0 ? "None" : items.map(label).join(", ")
}

function isProfileId(v: string | null | undefined): v is ComplianceProfileId {
  return PROFILE_CATALOG.some((p) => p.id === v)
}

/** What a card shows: the catalog entry, with effective values on the active card. */
interface ProfileFacts {
  retention: string
  masking: string
  requiredFields: string
  requiredAlerts: string
}

function catalogFacts(p: ProfileCatalogEntry): ProfileFacts {
  return {
    retention: retentionText(p.hotDays, p.coldDays),
    masking: p.masking,
    requiredFields: listText(p.requiredFields, fieldLabel),
    requiredAlerts: listText(p.requiredAlerts, alertLabel),
  }
}

function effectiveFacts(p: ProfileCatalogEntry, ts: TenantSettingsRecord): ProfileFacts {
  const hot = ts.effective_retention_hot_days ?? p.hotDays
  const cold = ts.effective_retention_cold_days ?? p.coldDays
  return {
    retention: retentionText(hot, cold),
    masking: p.masking,
    requiredFields: listText(ts.effective_required_audit_fields ?? p.requiredFields, fieldLabel),
    requiredAlerts: listText(ts.effective_required_alerts ?? p.requiredAlerts, alertLabel),
  }
}

function ProfileCard({
  profile,
  facts,
  active,
  canChange,
  degraded,
  disabled,
  onRequest,
}: {
  profile: ProfileCatalogEntry
  facts: ProfileFacts
  active: boolean
  canChange: boolean
  degraded: boolean
  disabled: boolean
  onRequest: () => void
}) {
  return (
    <div
      className={cn(
        "flex flex-col gap-4 rounded border bg-card p-4",
        active ? "border-[var(--status-info-border)]" : "border-border",
      )}
      data-testid={`compliance-profile-card-${profile.id}`}
      data-active={active || undefined}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="text-subhead font-semibold text-foreground">{profile.name}</div>
          <div className="text-meta text-fg-secondary">{profile.framework}</div>
        </div>
        {active && (
          <StatusBadge
            intent="info"
            label="Current profile"
            testId={`compliance-profile-card-${profile.id}-current`}
          />
        )}
      </div>
      <p className="text-body text-fg-secondary">{profile.summary}</p>

      <KeyValueList
        layout="stacked"
        items={[
          { label: "Retention", value: facts.retention },
          { label: "Masking", value: facts.masking },
          { label: "Required fields", value: facts.requiredFields },
          { label: "Required alerts", value: facts.requiredAlerts },
        ]}
        testId={`compliance-profile-card-${profile.id}-facts`}
      />

      {profile.caution && (
        <p className="flex items-start gap-1.5 text-meta text-[var(--status-warn-fg)]">
          <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
          {profile.caution}
        </p>
      )}
      {active && degraded && (
        <p
          className="flex items-start gap-1.5 text-meta text-[var(--status-warn-fg)]"
          data-testid="compliance-profile-degraded-note"
        >
          <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />
          Encrypted fields are currently redacted instead, so they can&apos;t be recovered later.
        </p>
      )}

      {!active && canChange && (
        <div className="mt-auto pt-1">
          <Button
            variant="outline"
            size="sm"
            onClick={onRequest}
            disabled={disabled}
            aria-label={`Request change to ${profile.name}`}
            data-testid={`compliance-profile-request-${profile.id}`}
          >
            Request change
          </Button>
        </div>
      )}
    </div>
  )
}

/** The tenant's current windows (effective values, so overrides count). */
interface CurrentRetention {
  hotDays: number
  coldDays: number
}

/**
 * True when the target profile keeps data for less time than the tenant does
 * now — the next retention run then archives and deletes data for good.
 */
function shortensRetention(from: CurrentRetention, to: ProfileCatalogEntry): boolean {
  return to.hotDays < from.hotDays || to.coldDays < from.coldDays
}

/** Plain-words purge warning for a shorter window (principle 9). */
function shorterRetentionText(from: CurrentRetention, to: ProfileCatalogEntry): string {
  const parts: string[] = []
  if (to.hotDays < from.hotDays) {
    parts.push(`events older than ${fmtDays(to.hotDays)} move to the archive and stop being searchable`)
  }
  const deletes = to.coldDays < from.coldDays
  if (deletes) {
    parts.push(`archive files older than ${fmtDays(to.coldDays)} are permanently deleted`)
  }
  return `Shorter retention: at the next retention run, ${parts.join(", and ")}.${deletes ? " This can't be undone." : ""}`
}

function changeConsequence(
  from: ProfileCatalogEntry,
  current: CurrentRetention,
  to: ProfileCatalogEntry,
): ReactNode[] {
  const lines: ReactNode[] = [
    <span key="state">
      Compliance profile: {from.name} →{" "}
      <span className="font-medium text-foreground">{to.name}</span>
    </span>,
  ]
  const fromRet = retentionText(from.hotDays, from.coldDays)
  const toRet = retentionText(to.hotDays, to.coldDays)
  if (fromRet !== toRet) lines.push(`Retention: ${toRet}.`)
  if (shortensRetention(current, to)) {
    lines.push(
      <span key="shorter" className="font-medium text-foreground" data-testid="compliance-profile-confirm-purge">
        {shorterRetentionText(current, to)}
      </span>,
    )
  }
  if (from.masking !== to.masking) lines.push(`Masking (new events): ${to.masking}.`)
  const toAlerts = listText(to.requiredAlerts, alertLabel)
  if (toAlerts !== listText(from.requiredAlerts, alertLabel)) {
    lines.push(`Required alerts: ${to.requiredAlerts.length === 0 ? "none" : toAlerts}.`)
  }
  if (to.caution) lines.push(to.caution)
  return lines
}

export default function TenantSettingsCompliancePage() {
  const { user, isAdmin, isLoading: authLoading } = useAuth()
  const tenantId = user?.tenant_id
  const qc = useQueryClient()
  const [target, setTarget] = useState<ComplianceProfileId | null>(null)

  const settingsQuery = useQuery<TenantSettingsRecord>({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId!),
    enabled: !authLoading && isAdmin && Boolean(tenantId),
    staleTime: 60_000,
  })
  const ts = settingsQuery.data

  const mutation = useGovernanceMutation({
    mutationFn: (next: ComplianceProfileId) =>
      // Send ONLY the profile — mixing critical + non-critical fields in one
      // PUT is rejected by the backend.
      api.tenantSettings.upsertGoverned(tenantId!, { compliance_profile: next }),
    onSuccess: (d) => {
      if (d.outcome === "applied_live") {
        void qc.invalidateQueries({ queryKey: ["tenant-settings", tenantId] })
        // The profile sets the audit retention windows, so the effective
        // hot/cold days shown on Plan & usage and Retention change too.
        void qc.invalidateQueries({ queryKey: ["retention", "status"] })
      }
    },
  })

  const activeId: ComplianceProfileId = isProfileId(ts?.effective_compliance_profile)
    ? ts.effective_compliance_profile
    : "standard"
  const active = PROFILE_CATALOG.find((p) => p.id === activeId) ?? PROFILE_CATALOG[0]
  const targetProfile = target ? PROFILE_CATALOG.find((p) => p.id === target) ?? null : null
  // Compare against what the tenant keeps NOW (effective values include
  // overrides), so a shorter target window is always called out.
  const currentRetention: CurrentRetention = {
    hotDays: ts?.effective_retention_hot_days ?? active.hotDays,
    coldDays: ts?.effective_retention_cold_days ?? active.coldDays,
  }
  const purges = targetProfile !== null && shortensRetention(currentRetention, targetProfile)
  // Fail closed: anything but an explicit `false` means the change queues.
  const queued = ts?.allow_self_approve_low_risk_shell_change_requires_approval !== false

  const description =
    "The profile sets how long audit events are kept, which fields are masked, and which fields and alerts are required."

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-settings-compliance">
      <PageHeader
        icon={ENTITY_ICONS.compliance}
        eyebrow="Tenant admin"
        title="Compliance profile"
        description={description}
        secondaryActions={
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={<Link href="/tenant/compliance" />}
            data-testid="tenant-settings-compliance-open"
          >
            Compliance dashboard
            <ArrowRight className="size-3.5" aria-hidden />
          </Button>
        }
        testId="compliance-settings-header"
      />

      {authLoading ? (
        <ProfileGridSkeleton />
      ) : !isAdmin ? (
        <EmptyState
          tone="locked"
          variant="panel"
          title="Admin access required"
          description="Only a tenant Owner or Admin can view and change the compliance profile. Ask a tenant owner to grant the Admin role."
          testId="compliance-settings-admin-only"
        />
      ) : settingsQuery.isError ? (
        <ErrorState
          title="Unable to load the compliance profile"
          description={
            settingsQuery.error instanceof Error ? settingsQuery.error.message : undefined
          }
          onRetry={() => void settingsQuery.refetch()}
        />
      ) : settingsQuery.isLoading || !ts ? (
        <ProfileGridSkeleton />
      ) : (
        <>
          <p className="text-body text-fg-secondary" data-testid="compliance-settings-approval-note">
            {queued
              ? "Changes are reviewed like policy changes: a second operator must approve before the new profile applies."
              : "Changes apply as soon as you confirm them."}
          </p>

          {mutation.queuedRevisionId && (
            <QueuedForApprovalBanner revisionId={mutation.queuedRevisionId} />
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2" data-testid="compliance-profile-cards">
            {PROFILE_CATALOG.map((p) => {
              const isActive = p.id === activeId
              return (
                <ProfileCard
                  key={p.id}
                  profile={p}
                  facts={isActive ? effectiveFacts(p, ts) : catalogFacts(p)}
                  active={isActive}
                  canChange={isAdmin}
                  degraded={ts.masking_mode_degraded === true}
                  disabled={mutation.isPending}
                  onRequest={() => setTarget(p.id)}
                />
              )
            })}
          </div>
        </>
      )}

      <ConfirmActionDialog
        open={targetProfile !== null}
        onOpenChange={(open) => {
          if (!open) setTarget(null)
        }}
        title={targetProfile ? `Switch to ${targetProfile.name}?` : "Change compliance profile?"}
        consequence={
          targetProfile ? changeConsequence(active, currentRetention, targetProfile) : []
        }
        confirmLabel={queued ? "Request change" : "Change profile"}
        // A shorter window deletes data at the next run, so it reads as danger.
        tone={purges ? "danger" : "warning"}
        applies={queued ? "queued" : "now"}
        requireReason={{
          // upsertGoverned has no reason field yet, so make no promise about
          // where the reason is recorded.
          placeholder: "Why are you changing the compliance profile?",
        }}
        pending={mutation.isPending}
        onConfirm={() => (target ? mutation.mutateAsync(target) : undefined)}
        testId="compliance-profile-confirm"
      />
    </div>
  )
}

function ProfileGridSkeleton() {
  return (
    <div
      className="grid grid-cols-1 gap-4 md:grid-cols-2"
      aria-busy="true"
      data-testid="compliance-profile-cards-loading"
    >
      {Array.from({ length: 4 }).map((_, i) => (
        <div key={i} className="space-y-3 rounded border border-border bg-card p-4">
          <Skeleton className="h-5 w-32" />
          <Skeleton className="h-3 w-48" />
          <Skeleton className="h-16 w-full" />
        </div>
      ))}
    </div>
  )
}
