/**
 * Approval rules card (W4-T4, UX-43).
 *
 * The rules that decide how a revision becomes live were spread over three
 * unlinked places. This card reads all of them and links to where each is
 * edited:
 *
 *   - Tenant governance: two-person approval (SoD) and the single-operator
 *     self-approval switch for low-risk shell commands
 *     → /tenant/settings/governance
 *   - Project: the minimum role an approver must hold → project settings
 *   - Agent: how many CI push principals may push revisions
 *     → project settings / push principals
 *
 * Tenant settings are admin-only on the backend; the query opts out of the
 * page-level access-denied boundary so a non-admin sees "Admins can view"
 * inside the card instead of losing the whole revisions page.
 */

"use client"

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { ArrowUpRight, ShieldCheck } from "lucide-react"

import { api } from "@/lib/api"
import type { Project, TenantSettingsRecord } from "@/lib/types"
import { useAuth } from "@/hooks/use-auth"
import { humanizeRole } from "@/lib/humanize"
import { cn } from "@/lib/utils"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { SectionCard } from "@/components/section-card"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"

/**
 * Tenant governance switches, shared by the card and the page copy (the
 * "second approver" sentence shows only when two-person approval is on).
 * Same query key as the governance settings page so the cache is shared.
 */
export function useTenantGovernance() {
  const { user, isAdmin, isLoading: authLoading } = useAuth()
  const tenantId = user?.tenant_id
  const q = useQuery<TenantSettingsRecord>({
    queryKey: ["tenant-settings", tenantId],
    queryFn: () => api.tenantSettings.get(tenantId as string),
    enabled: Boolean(tenantId) && isAdmin,
    staleTime: 60_000,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const twoPerson = q.data?.require_two_person ?? null
  return {
    settings: q.data,
    /** `null` while unknown (loading, not admin, or inherit-default). */
    twoPerson,
    selfApproveLowRiskShell: q.data?.allow_self_approve_low_risk_shell ?? null,
    isLoading: authLoading || (isAdmin && Boolean(tenantId) && q.isLoading),
    isError: q.isError,
    canRead: isAdmin,
  }
}

export interface ApprovalRulesCardProps {
  /**
   * `agent_id` is the project's PRINCIPAL agent. The push-principals count
   * is taken from that agent on purpose: it is the agent the linked
   * `settings/push-principals` page lists and manages, so the number here
   * and the rows there always describe the same thing. On endpoint projects
   * the first *revision* agent is a device agent and would disagree with
   * the edit page.
   */
  project: Pick<Project, "approval_threshold_role" | "agent_id">
  basePath: string
  className?: string
}

function onOff(value: boolean | null | undefined): { label: string; intent: "ok" | "neutral" } {
  return value ? { label: "On", intent: "ok" } : { label: "Off", intent: "neutral" }
}

function RuleRow({
  label,
  value,
  hint,
  href,
  editLabel,
  testId,
}: {
  label: string
  value: React.ReactNode
  hint?: string
  href: string
  editLabel: string
  testId: string
}) {
  return (
    <li
      className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-2.5 first:pt-0 last:pb-0"
      data-testid={testId}
    >
      <div className="flex min-w-0 flex-col gap-0.5">
        <span className="text-body text-foreground">{label}</span>
        {hint && <span className="text-meta text-fg-secondary">{hint}</span>}
      </div>
      <div className="flex shrink-0 items-center gap-3">
        <span className="text-body text-foreground" data-testid={`${testId}-value`}>
          {value}
        </span>
        <Link
          href={href}
          className="inline-flex items-center gap-0.5 text-meta font-medium text-primary underline-offset-4 hover:underline"
          data-testid={`${testId}-edit`}
        >
          {editLabel}
          <ArrowUpRight className="size-3" aria-hidden />
        </Link>
      </div>
    </li>
  )
}

export function ApprovalRulesCard({ project, basePath, className }: ApprovalRulesCardProps) {
  const gov = useTenantGovernance()
  const agentId = project.agent_id

  const principalsQ = useQuery({
    queryKey: ["push-principals", agentId],
    queryFn: () => api.revisions.pushPrincipals.list(agentId as string),
    enabled: Boolean(agentId),
    staleTime: 30_000,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const activePrincipals =
    principalsQ.data?.principals.filter((p) => p.revoked_at == null).length ?? null

  const thresholdRole = project.approval_threshold_role
  const twoPerson = onOff(gov.twoPerson)
  const selfApprove = onOff(gov.selfApproveLowRiskShell)

  // The on/off sentences are only honest when the tenant switch was actually
  // read. A non-admin (query disabled) or a failed read gets neutral copy —
  // never "two-person approval is off" for a setting we don't know.
  const description = gov.isLoading
    ? "Checking who must sign off on a change…"
    : !gov.canRead || gov.isError
      ? "Who must sign off depends on tenant governance and the approver role below."
      : gov.twoPerson
        ? "Changes that widen access need a second approver before they go live. Tightening changes can apply directly."
        : "Changes apply once validated. Turn on two-person approval to require a second approver for changes that widen access."

  return (
    <SectionCard
      title="Approval rules"
      icon={ShieldCheck}
      description={description}
      testId="revisions-approval-rules"
      className={className}
      titleAs="h2"
    >
      <ul className="divide-y divide-border">
        {gov.isLoading ? (
          <li className="flex flex-col gap-2 py-1" data-testid="revisions-approval-rules-loading">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-3/4" />
          </li>
        ) : !gov.canRead ? (
          <li className="py-1 text-meta text-fg-secondary" data-testid="revisions-approval-rules-denied">
            Tenant-wide approval switches are visible to tenant admins. Ask an admin
            if you need to know whether two-person approval is on.
          </li>
        ) : gov.isError ? (
          <li className="py-1 text-meta text-fg-secondary" data-testid="revisions-approval-rules-error">
            Couldn&apos;t load the tenant approval switches.
          </li>
        ) : (
          <>
            <RuleRow
              label="Two-person approval"
              hint="A different operator must approve changes that widen access."
              value={<StatusBadge intent={twoPerson.intent} label={twoPerson.label} variant="dot" size="sm" />}
              href="/tenant/settings/governance"
              editLabel="Tenant governance"
              testId="revisions-approval-rule-two-person"
            />
            <RuleRow
              label="Self-approval for low-risk shell commands"
              hint="One operator can approve their own low-risk command allowances."
              value={<StatusBadge intent={selfApprove.intent} label={selfApprove.label} variant="dot" size="sm" />}
              href="/tenant/settings/governance"
              editLabel="Tenant governance"
              testId="revisions-approval-rule-self-approve"
            />
          </>
        )}
        <RuleRow
          label="Approver role"
          hint="Minimum role an approver must hold on this project."
          value={thresholdRole ? humanizeRole(thresholdRole) : "Any project admin"}
          href={`${basePath}/settings`}
          editLabel="Project settings"
          testId="revisions-approval-rule-threshold"
        />
        <RuleRow
          label="CI push principals"
          hint="Pipelines allowed to push revisions for the project's principal agent."
          value={
            !agentId
              ? "—"
              : principalsQ.isLoading
                ? "…"
                : principalsQ.isError || activePrincipals === null
                  ? "Unavailable"
                  : (
                    <span className={cn(activePrincipals === 0 && "text-[var(--status-warn-fg)]")}>
                      {activePrincipals === 0 ? "None configured" : `${activePrincipals} active`}
                    </span>
                  )
          }
          href={`${basePath}/settings/push-principals`}
          editLabel="Push principals"
          testId="revisions-approval-rule-push-principals"
        />
      </ul>
    </SectionCard>
  )
}
