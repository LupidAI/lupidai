"use client"

/**
 * Audit retention (UX-58 / UX-13 / UX-35, plan W6-T3).
 *
 * Layout: PageHeader (Refresh) → the lifecycle strip
 *   Searchable (365 days) → Archived (7 years) → Deleted
 * each stage leading with its duration and showing the count second → a row
 * pointing at the compliance profile, which is what sets the windows → a
 * collapsed "Technical details" card (archive location, config keys) → a
 * Danger zone holding "Run retention now".
 *
 * "Run now" is destructive: it archives events past the searchable window
 * and permanently deletes archive files past the archive window. It is never
 * a primary header action; it opens a ConfirmActionDialog whose consequence
 * uses the counts from the status query (Principle 9).
 *
 * The Searchable count is the tenant-wide total held in the searchable
 * store (all workspaces, the whole window). It is labelled as that, not as
 * "events you can search in Activity": Activity lists one project over a
 * short time range, so its total never matches this number (W6P-T2).
 *
 * The data-subject erasure counter is not reported by the status endpoint,
 * so that stage stays hidden until a real count exists instead of showing a
 * bare "—". Storage engines, compression formats and file paths stay out of
 * the primary copy (Principle 8) — they live in Technical details.
 */

import { useState } from "react"
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { ArrowRight, Play, RefreshCw, TriangleAlert, Wrench } from "lucide-react"

import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { PermissionGate } from "@/components/permission-gate"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { KeyValueList } from "@/components/ui/key-value-list"
import { Skeleton } from "@/components/ui/skeleton"
import { useAuth } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtDateTime } from "@/lib/format"
import type { RetentionStatus, TenantSettingsRecord } from "@/lib/types"

const COMPLIANCE_SETTINGS_HREF = "/tenant/settings/compliance"

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MiB`
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GiB`
}

/** "365 days", "7 years" — whole multi-year windows read in years. */
function fmtDays(days: number): string {
  if (days > 365 && days % 365 === 0) {
    const years = days / 365
    return `${years} years`
  }
  return days === 1 ? "1 day" : `${days.toLocaleString()} days`
}

function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`
}

interface LastRun {
  at: string
  hotToColdEvents: number
  hotToColdFiles: number
  coldDeletedFiles: number
  coldDeletedBytes: number
}

function StageArrow() {
  return (
    <div className="hidden items-center justify-center px-2 text-fg-tertiary md:flex" aria-hidden>
      <ArrowRight className="size-4" />
    </div>
  )
}

function Stage({
  name,
  duration,
  count,
  testId,
  bordered,
}: {
  name: string
  duration: string
  count: string
  testId: string
  bordered?: boolean
}) {
  return (
    <div
      className={
        bordered
          ? "space-y-1.5 border-t border-border p-5 md:border-t-0 md:border-l"
          : "space-y-1.5 p-5"
      }
      data-testid={testId}
    >
      <div className="text-meta font-medium text-fg-secondary">{name}</div>
      <div
        className="text-kpi font-semibold tabular-nums text-foreground"
        data-testid={`${testId}-duration`}
      >
        {duration}
      </div>
      <p className="text-meta text-fg-secondary tabular-nums" data-testid={`${testId}-count`}>
        {count}
      </p>
    </div>
  )
}

function PipelineSkeleton() {
  return (
    <div
      className="grid grid-cols-1 divide-y divide-border rounded border border-border bg-card md:grid-cols-3 md:divide-x md:divide-y-0"
      aria-busy="true"
      data-testid="retention-pipeline-loading"
    >
      {Array.from({ length: 3 }).map((_, i) => (
        <div key={i} className="space-y-2.5 p-5">
          <Skeleton className="h-3 w-24" />
          <Skeleton className="h-7 w-32" />
          <Skeleton className="h-3 w-40" />
        </div>
      ))}
    </div>
  )
}

function Pipeline({ data }: { data: RetentionStatus }) {
  const totalDays = data.effective_hot_days + data.effective_cold_days
  return (
    <SectionCard
      title="Audit data lifecycle"
      icon={ENTITY_ICONS.retention}
      meta={
        <span className="text-meta text-fg-secondary tabular-nums">
          Next automatic run {fmtDateTime(data.next_run_at)}
        </span>
      }
      testId="retention-pipeline"
      contentClassName="p-0"
    >
      <div className="grid grid-cols-1 md:grid-cols-[1fr_auto_1fr_auto_1fr]">
        <Stage
          name="Searchable"
          duration={fmtDays(data.effective_hot_days)}
          count={`${plural(data.hot_event_count, "event", "events")} in the searchable store, across the whole tenant`}
          testId="retention-hot-card"
        />
        <StageArrow />
        <Stage
          name="Archived"
          duration={fmtDays(data.effective_cold_days)}
          count={`${plural(data.cold_file_count, "archive file", "archive files")} · ${fmtBytes(data.cold_bytes_on_disk)}`}
          testId="retention-cold-card"
          bordered
        />
        <StageArrow />
        <Stage
          name="Deleted"
          duration={`After ${fmtDays(totalDays)}`}
          count="Removed permanently once the archive window ends"
          testId="retention-deleted-card"
          bordered
        />
      </div>
    </SectionCard>
  )
}

/**
 * Profile names as the compliance profile cards show them
 * (`/tenant/settings/compliance`). Keyed by the profile id, never the
 * backend's framework string, which carries its own parenthetical text.
 */
const PROFILE_NAMES: Record<string, string> = {
  standard: "Standard",
  hipaa: "HIPAA",
  pci_dss: "PCI DSS",
  gdpr: "GDPR",
  fedramp: "FedRAMP Moderate",
  minimal: "Minimal",
}

/** Unknown or missing ids give no name, so the row reads without one. */
function profileDisplayName(id: string | null | undefined): string | null {
  if (!id || !Object.hasOwn(PROFILE_NAMES, id)) return null
  return PROFILE_NAMES[id]
}

function ProfileRow({ profileLabel }: { profileLabel: string | null }) {
  return (
    <div
      className="flex flex-wrap items-center justify-between gap-3 rounded border border-border bg-card px-4 py-3"
      data-testid="retention-profile-row"
    >
      <p className="text-body text-fg-secondary">
        Retention windows are set by your compliance profile
        {profileLabel ? (
          <>
            {" "}
            (<span className="font-medium text-foreground">{profileLabel}</span>)
          </>
        ) : null}
        .
      </p>
      <Link
        href={COMPLIANCE_SETTINGS_HREF}
        className="inline-flex items-center gap-1 text-body font-medium text-primary hover:underline"
        data-testid="retention-change-profile-link"
      >
        Change profile
        <ArrowRight className="size-3.5" aria-hidden />
      </Link>
    </div>
  )
}

function TechnicalDetails({ data }: { data: RetentionStatus }) {
  return (
    <SectionCard
      title="Technical details"
      icon={Wrench}
      description="Where archived events are stored and which settings control it."
      collapsible
      defaultOpen={false}
      testId="retention-technical-details"
    >
      <KeyValueList
        layout="stacked"
        items={[
          {
            label: "Archive location",
            value: data.cold_dir,
            mono: true,
            copy: true,
            testId: "retention-cold-dir",
          },
          {
            label: "File layout",
            value: "<archive location>/<yyyy-mm>/<event_id>.jsonl.zst",
            mono: true,
          },
          {
            label: "Configured by",
            value: "tenant_settings override, else retention_cold_storage_dir",
            mono: true,
          },
          {
            label: "Searchable store",
            value: "ClickHouse audit_events",
            mono: true,
          },
        ]}
      />
    </SectionCard>
  )
}

function LastRunCard({ lastRun }: { lastRun: LastRun }) {
  return (
    <SectionCard
      title="Last manual run"
      meta={
        <span className="text-meta text-fg-secondary tabular-nums">{fmtDateTime(lastRun.at)}</span>
      }
      testId="retention-last-run-card"
    >
      <KeyValueList
        columns={2}
        layout="stacked"
        items={[
          { label: "Events archived", value: lastRun.hotToColdEvents.toLocaleString() },
          { label: "Archive files written", value: lastRun.hotToColdFiles.toLocaleString() },
          { label: "Archive files deleted", value: lastRun.coldDeletedFiles.toLocaleString() },
          { label: "Space freed", value: fmtBytes(lastRun.coldDeletedBytes) },
        ]}
      />
    </SectionCard>
  )
}

export default function RetentionPage() {
  const { user, isAdmin, isLoading: authLoading } = useAuth()
  const tenantId = user?.tenant_id
  const qc = useQueryClient()
  const [lastRun, setLastRun] = useState<LastRun | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["retention", "status"],
    queryFn: () => api.retention.status(),
    // Cheap endpoint; refresh every 30s so a scheduled tick in the
    // background shows up without a manual refresh.
    refetchInterval: 30_000,
    enabled: !authLoading,
  })

  // Same key + gating as the compliance pages, so the profile name is shared
  // from cache. Admin-only endpoint; operators just see the generic row.
  const settingsQuery = useQuery<TenantSettingsRecord>({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId!),
    enabled: !authLoading && isAdmin && Boolean(tenantId),
    staleTime: 60_000,
  })
  const profileLabel = profileDisplayName(settingsQuery.data?.effective_compliance_profile)

  const runNowMutation = useMutation({
    mutationFn: () => api.retention.runNow(),
    onSuccess: (outcome) => {
      setLastRun({
        at: new Date().toISOString(),
        hotToColdEvents: outcome.hot_to_cold_events,
        hotToColdFiles: outcome.hot_to_cold_files,
        coldDeletedFiles: outcome.cold_deleted_files,
        coldDeletedBytes: outcome.cold_deleted_bytes,
      })
      toast.success(
        `Retention run finished — ${plural(outcome.hot_to_cold_events, "event", "events")} archived, ${plural(outcome.cold_deleted_files, "archive file", "archive files")} deleted`,
      )
      void qc.invalidateQueries({ queryKey: ["retention", "status"] })
    },
  })

  if (authLoading) {
    return (
      <div className="flex flex-col gap-6" data-testid="retention-page-loading">
        <Skeleton className="h-12 w-72" />
        <PipelineSkeleton />
      </div>
    )
  }
  if (!user) return null

  const consequence = data
    ? [
        `Searchable events older than ${fmtDays(data.effective_hot_days)} move to the archive and stop appearing in Activity search (${plural(data.hot_event_count, "event is", "events are")} searchable now, across the whole tenant).`,
        `Archive files older than ${fmtDays(data.effective_cold_days)} are permanently deleted (${plural(data.cold_file_count, "archive file", "archive files")}, ${fmtBytes(data.cold_bytes_on_disk)} stored now). Deleted files can't be recovered.`,
        `This is the same run that happens automatically; the next one is ${fmtDateTime(data.next_run_at)}.`,
      ]
    : [
        "Searchable events past the searchable window move to the archive.",
        "Archive files past the archive window are permanently deleted and can't be recovered.",
      ]

  return (
    <div className="flex flex-col gap-6" data-testid="retention-page">
      <PageHeader
        icon={ENTITY_ICONS.retention}
        eyebrow="Tenant admin"
        title="Audit retention"
        description="How long audit events stay searchable, how long they are archived, and when they are deleted."
        secondaryActions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => refetch()}
            data-testid="retention-refresh-btn"
          >
            <RefreshCw className="size-4" aria-hidden />
            Refresh
          </Button>
        }
        testId="retention-header"
      />

      {isError && (
        <ErrorState
          title="Unable to load retention status"
          description={error instanceof Error ? error.message : String(error)}
          onRetry={() => refetch()}
        />
      )}

      {isLoading ? (
        <PipelineSkeleton />
      ) : data ? (
        <>
          <Pipeline data={data} />
          <ProfileRow profileLabel={profileLabel} />
          {lastRun && <LastRunCard lastRun={lastRun} />}
          <TechnicalDetails data={data} />
        </>
      ) : null}

      <PermissionGate minRole="admin">
        <SectionCard
          title="Danger zone"
          icon={TriangleAlert}
          testId="retention-danger-zone"
          className="border-[var(--status-danger-border)]"
        >
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0 max-w-prose space-y-1">
              <div className="text-body font-medium text-foreground">Run retention now</div>
              <p className="text-meta text-fg-secondary">
                Archives events past the searchable window and permanently deletes archive
                files past the archive window, without waiting for the next automatic run.
              </p>
            </div>
            <Button
              variant="destructive"
              size="sm"
              onClick={() => setConfirmOpen(true)}
              disabled={runNowMutation.isPending || isLoading}
              data-testid="retention-run-now-btn"
            >
              <Play className="size-4" aria-hidden />
              {runNowMutation.isPending ? "Running…" : "Run now"}
            </Button>
          </div>
        </SectionCard>
      </PermissionGate>

      <ConfirmActionDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title="Run retention now?"
        consequence={consequence}
        confirmLabel="Archive and delete now"
        tone="danger"
        applies="now"
        pending={runNowMutation.isPending}
        onConfirm={() => runNowMutation.mutateAsync()}
        testId="retention-run-now-confirm"
      />
    </div>
  )
}
