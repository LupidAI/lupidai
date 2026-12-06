"use client"

/**
 * SDK project home.
 *
 * Lives behind the page at
 * `app/(dashboard)/workspaces/[ws]/projects/[p]/page.tsx`, which forks on
 * `project.kind` between this component and `EndpointProjectHome`.
 *
 * Project home overview layout (W3-T3):
 *
 *   ┌──────────────────────────────────────────────┐
 *   │ PageHeader (plane icon · name · kind badge · │
 *   │   agent status) — Add engine · Configure · ⋯ │
 *   ├──────────────────────────────────────────────┤
 *   │ StatTile × 5 (Blocked · 24h first)           │
 *   ├──────────────────────────────────────────────┤
 *   │ Left col              │ Right col            │
 *   │  AllowDenyChart       │  InlineHitlQueue     │
 *   │  AuditStreamCard      │  IntegrationsPreview │
 *   └──────────────────────────────────────────────┘
 *
 * Every stat, chart datapoint, and inline action is backed by a real API
 * call — see `useProjectStatsQuery`, `useBlocked24hQuery`, `AllowDenyChart`,
 * `AuditStreamCard`, and `InlineHitlQueue`. The single documented
 * approximation is `agentUsers7d`, which uses total event count as a proxy
 * until a backend unique-count endpoint lands.
 *
 * Suspend lives in the header's ⋯ menu behind `ConfirmActionDialog`
 * (`useProjectSuspendAction`, keeping the UX-18 mutation and test-ids);
 * while the agent is suspended the status badge and description turn red
 * and the menu offers Resume instead.
 */

import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Activity, Ban, Cpu, Scale, Settings, UserCheck, Users } from "lucide-react"
import Link from "next/link"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { ActionGate } from "@/components/action-gate"
import { AllowDenyChart } from "@/components/dashboard/allow-deny-chart"
import { AuditStreamCard } from "@/components/dashboard/audit-stream-card"
import { InlineHitlQueue } from "@/components/dashboard/inline-hitl-queue"
import { IntegrationsStatusPreview } from "@/components/dashboard/integrations-status-preview"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { AddEngineSheet } from "@/components/engine/add-engine-sheet"
import { PageHeader } from "@/components/page-header"
import { useProjectSuspendAction } from "@/components/project/project-suspend-action"
import { Button } from "@/components/ui/button"
import { StatTile } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { useBlocked24hQuery, blockedDeltaLabel } from "@/hooks/use-blocked-24h-query"
import { useProjectStatsQuery } from "@/hooks/use-project-stats-query"
import { api } from "@/lib/api"
import { PLANE_ICONS } from "@/lib/entity-icons"
import type { EffectiveAddonsResponse, Project } from "@/lib/types"

interface Props {
  project: Project
  workspaceId: string
  effectiveAddons: EffectiveAddonsResponse
}

export function AgentProjectHome({ project, workspaceId, effectiveAddons }: Props) {
  // `useProjectStatsQuery` is scope-aware so the underlying
  // `api.{sessions,audit,hitl}` calls pass the project-scoped path captures.
  const { data: stats, isLoading } = useProjectStatsQuery(
    workspaceId,
    project.project_id,
    project.agent_id,
  )
  const blockedQ = useBlocked24hQuery(workspaceId, project.project_id, project.agent_id)
  const wsBase = `/workspaces/${workspaceId}/projects/${project.project_id}`
  const scope = { kind: "project" as const, id: project.project_id }
  const [engineOpen, setEngineOpen] = useState(false)
  // Same key the agent page uses, so suspend/activate invalidation
  // (`["agents", ws, p]` prefix) refreshes this header too.
  const agentId = project.agent_id ?? ""
  const { data: agent } = useQuery({
    queryKey: ["agents", workspaceId, project.project_id, agentId],
    queryFn: () => api.agents.get(workspaceId, project.project_id, agentId),
    enabled: !!agentId,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const suspendAction = useProjectSuspendAction({ workspaceId, project, agent })
  const haltedStatus = suspendAction.haltedStatus

  const sessionsFoot = isLoading ? undefined : "Real-time"
  const policyFoot =
    stats?.allowRate !== undefined
      ? `${stats.allowRate}% allowed`
      : stats?.policyDecisions24h
        ? "Last 24h"
        : undefined
  const hitlFoot = stats?.hitlOldestAge ? `Oldest ${stats.hitlOldestAge}` : "Idle"
  const usersFoot = stats?.agentUsers7d ? "Activity events, last 7 days" : undefined

  const KindIcon = PLANE_ICONS.sdk

  return (
    <section
      className="flex flex-col gap-6"
      data-testid={`project-home-${project.slug}`}
      data-kind="agent"
    >
      <PageHeader
        testId="project-header"
        icon={KindIcon}
        title={<span data-testid="project-name">{project.name}</span>}
        status={
          <>
            <StatusBadge intent="neutral" icon={KindIcon} label="SDK agent" testId="project-kind-badge" />
            {haltedStatus ? (
              <StatusBadge
                intent="danger"
                label={haltedStatus === "suspended" ? "Suspended" : "Quarantined"}
                testId="project-agent-status"
              />
            ) : (
              <StatusBadge
                intent="ok"
                variant="dot"
                label="Operational"
                testId="project-agent-status"
              />
            )}
          </>
        }
        description={
          haltedStatus ? (
            <span
              role="status"
              className="text-status-danger-fg"
              data-testid="project-suspended-line"
            >
              {haltedStatus === "suspended"
                ? "Suspended: its tokens are revoked and every action is denied until you resume it."
                : "Quarantined: every action is denied. Reactivate it from the agent page once the incident is resolved."}
            </span>
          ) : (
            "Agent registered and ready."
          )
        }
        meta={
          // Z60 — Bare label only. Archetype is the creation-step preset
          // bundle picked in the wizard; it has no runtime effect. Do not
          // append qualifiers like "enforced", "active", or "gating" to this
          // badge — change the actual add-ons on the project's Add-ons page
          // instead.
          <span
            className="font-mono text-meta text-fg-secondary"
            title="Preset chosen when the project was created; it has no runtime effect"
            data-testid="project-archetype"
          >
            {project.archetype}
          </span>
        }
        secondaryActions={
          <ActionGate action="ProjectSettingsWrite" scope={scope} fallback="hide">
            <Button
              variant="outline"
              size="sm"
              data-testid="agent-project-add-engine-cta"
              onClick={() => setEngineOpen(true)}
            >
              <Cpu className="size-3.5" aria-hidden />
              Add engine
            </Button>
          </ActionGate>
        }
        primaryAction={
          <ActionGate action="ProjectSettingsWrite" scope={scope} fallback="hide">
            <Button
              variant="default"
              size="sm"
              data-testid="project-header-configure"
              nativeButton={false}
              render={<Link href={`${wsBase}/settings`} />}
            >
              <Settings className="size-3.5" aria-hidden />
              Configure agent
            </Button>
          </ActionGate>
        }
        overflowActions={suspendAction.overflowActions}
      />
      {suspendAction.dialog}

      {/* Principle 3: a zero is neutral grey; only HITL pending and Blocked
          take colour when non-zero. Volume counts stay neutral. */}
      <StatGrid>
        <StatTile
          icon={Ban}
          label="Blocked · 24h"
          value={blockedQ.data?.blocked ?? null}
          intent="auto"
          positiveIntent="danger"
          delta={blockedDeltaLabel(blockedQ.data) ?? undefined}
          loading={blockedQ.isLoading}
          href={`${wsBase}/audit?outcome=denied`}
          caption={blockedQ.data?.blocked === 0 ? "Nothing blocked" : undefined}
          testId="stat-card-blocked"
        />
        <StatTile
          icon={Activity}
          label="Live sessions"
          value={stats?.liveSessions ?? null}
          intent="neutral"
          loading={isLoading}
          caption={sessionsFoot}
          href={`${wsBase}/sessions`}
          testId="stat-card-sessions"
        />
        <StatTile
          icon={Scale}
          label="Policy decisions · 24h"
          value={stats?.policyDecisions24h ?? null}
          intent="neutral"
          loading={isLoading}
          caption={policyFoot}
          href={`${wsBase}/audit`}
          testId="stat-card-policy"
        />
        <StatTile
          icon={UserCheck}
          label="Pending approvals"
          value={stats?.hitlPending ?? null}
          intent="auto"
          loading={isLoading}
          caption={hitlFoot}
          href={`${wsBase}/hitl`}
          testId="stat-card-hitl"
        />
        <StatTile
          icon={Users}
          label="Events · 7d"
          value={stats?.agentUsers7d ?? null}
          intent="neutral"
          loading={isLoading}
          caption={usersFoot}
          href={`${wsBase}/audit?range=7d`}
          testId="stat-card-users"
        />
      </StatGrid>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_360px]">
        <div className="flex flex-col gap-4">
          <AllowDenyChart
            wsId={workspaceId}
            projectId={project.project_id}
            agentId={project.agent_id}
          />
          <AuditStreamCard
            projectId={project.project_id}
            workspaceId={workspaceId}
          />
        </div>
        <div className="flex flex-col gap-4">
          <InlineHitlQueue
            projectId={project.project_id}
            agentId={project.agent_id}
            workspaceId={workspaceId}
            effectiveAddons={effectiveAddons}
          />
          <IntegrationsStatusPreview
            projectId={project.project_id}
            workspaceId={workspaceId}
            effectiveAddons={effectiveAddons}
          />
        </div>
      </div>

      {/* VG-15-S6 — Add-engine sheet mounted from the project header CTA.
          Mints a single-scope engine install token and shows the one-line
          `agentum-pdp engine install …` command. Only reachable on
          Agent-kind projects (page.tsx forks EndpointProjectHome away). */}
      <AddEngineSheet
        open={engineOpen}
        onOpenChange={setEngineOpen}
        projectId={project.project_id}
        workspaceId={workspaceId}
      />
    </section>
  )
}
