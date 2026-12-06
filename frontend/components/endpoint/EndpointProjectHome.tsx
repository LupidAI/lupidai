"use client"

/**
 * Endpoint project landing page (W3-T3: signal before text).
 *
 * Rendered as the project home (`/workspaces/[ws]/projects/[p]`) when
 * `project.kind === "endpoint"`.
 *
 *   ┌──────────────────────────────────────────────┐
 *   │ PageHeader (plane icon · name · kind badge)  │
 *   │   Enroll device · Configure · ⋯ Suspend      │
 *   ├──────────────────────────────────────────────┤
 *   │ KPIs: Devices healthy · Blocked commands 24h │
 *   │       Pending approvals · Open alerts        │
 *   ├──────────────────────────────────────────────┤
 *   │ Agent picker · Posture · Observed commands   │
 *   ├──────────────────────────────────────────────┤
 *   │ EndpointDecisionsChart        │ Approvals    │
 *   │ EndpointCoveragePanel         │ Conversations│
 *   └──────────────────────────────────────────────┘
 *
 * Data: the Devices tile reuses the exact devices query the health tab and
 * the Devices list use (same key `["devices","list","project",p]` + same
 * `api.devices.list` call) so React Query dedupes; approvals and alerts
 * come from `useProjectBadgesQuery` (the nav-badge counters, which already
 * gate on add-ons + RBAC). Those counters zero-fill for the nav, so the
 * tiles read the hook's `known` / `countsLoading` / `denied` flags and show
 * "—" (with why) instead of a confident 0 when a count is not actually
 * known (FR-T5). Blocked commands come from the project audit timeline.
 *
 * Issue #27: the allow-vs-deny chart, the interception card, Recent
 * conversations and the Blocked tile all describe every device in the
 * project over the same 24 h. The chart reads the endpoint stream
 * (`EndpointDecisionsChart`: `decision_emitted` + `process_exec_blocked`),
 * not the cloud `policy_allow`/`policy_deny` stream devices never write to.
 * Its red total uses the same deny mapping as the cloud mirror that feeds the
 * Blocked tile (deny decisions + process-exec kills), so the two agree unless
 * a kind exceeds the chart's 500-row page, which the chart then labels as
 * truncated. The left
 * column's cards are `shrink-0`: they have `overflow-hidden`, so a flex
 * item's min-height resolves to 0 and the interception card used to be
 * squeezed until its tiles were clipped.
 *
 * Data-testids that remain stable for downstream e2e:
 *   - `project-home-<slug>`, `endpoint-project-home`
 *   - `endpoint-project-kind-badge`, `project-archetype`, `project-name`
 *   - `endpoint-project-enrol-cta`, `project-header-configure`
 *   - `project-header-suspend` (overflow menu item), `project-suspend-dialog`
 */

import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Ban, Laptop, Settings } from "lucide-react"
import Link from "next/link"

import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { ActionGate } from "@/components/action-gate"
import { InlineHitlQueue } from "@/components/dashboard/inline-hitl-queue"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { resolveDeviceState } from "@/components/devices/device-state-chip"
import { EndpointConversationsTimeline } from "@/components/endpoint-conversations-timeline"
import { EndpointCoveragePanel } from "@/components/endpoint-coverage-panel"
import { EndpointDecisionsChart } from "@/components/endpoint/endpoint-decisions-chart"
import { EndpointCommandsSection } from "@/components/endpoint/shell/endpoint-commands-section"
import { EnrollDeviceSheet } from "@/components/enroll-device-sheet"
import { PageHeader } from "@/components/page-header"
import { useProjectSuspendAction } from "@/components/project/project-suspend-action"
import { Button } from "@/components/ui/button"
import { StatTile, type StatIntent } from "@/components/ui/stat-tile"
import { StatusBadge } from "@/components/ui/status-badge"
import { useBlocked24hQuery, blockedDeltaLabel } from "@/hooks/use-blocked-24h-query"
import { useProjectBadgesQuery } from "@/hooks/use-project-badges-query"
import { api } from "@/lib/api"
import { ENTITY_ICONS, PLANE_ICONS } from "@/lib/entity-icons"
import type { Device, EffectiveAddonsResponse, Project } from "@/lib/types"

interface Props {
  project: Project
  workspaceId: string
  effectiveAddons: EffectiveAddonsResponse
}

const HITL_ADDON_ID = "addon.policy.hitl"
const ALERTS_ADDON_ID = "addon.detection.alerts"

/**
 * Add-on-off tiles: a dashed border marks the disabled state without
 * putting alpha on the caption text (§2 Principle 2 — the 12px
 * "Turn it on" link must keep full fg-tertiary contrast).
 */
const ADDON_OFF_TILE_CLASS = "border-dashed"

/**
 * Caption for an add-on-on count tile whose number is not known (§2
 * Principle 10): a denied view says what is missing and who can grant it;
 * a failed fetch says "Unavailable" (matching the workspace Home). Returns
 * `undefined` when the count is known. While loading the tile hides it.
 */
export function unknownCountCaption(
  known: boolean,
  denied: boolean,
  what: "approvals" | "alerts",
): string | undefined {
  if (known) return undefined
  if (denied) return `You can't view ${what} here · ask a project admin`
  return "Unavailable"
}

export interface DeviceHealth {
  total: number
  healthy: number
  silent: number
  offline: number
  /** §4 glossary: "Policy out of date". */
  stale: number
  /** §4 glossary: "Outdated engine". */
  drift: number
}

/** Healthy = online; every other state is counted so the caption can name it. Exported for tests. */
export function summarizeDeviceHealth(
  devices: ReadonlyArray<Device> | undefined,
  now: Date = new Date(),
): DeviceHealth {
  const out: DeviceHealth = { total: 0, healthy: 0, silent: 0, offline: 0, stale: 0, drift: 0 }
  for (const d of devices ?? []) {
    out.total += 1
    const state = resolveDeviceState(
      {
        lastHeartbeatAt: d.last_heartbeat_at,
        policyVersion: d.policy_version || null,
        policyAppliedAt: d.policy_applied_at ?? null,
        launcherVersion: d.launcher_version ?? null,
        workspaceLatestVersion: null,
        status: d.status,
      },
      now,
    )
    if (state === "online") out.healthy += 1
    else if (state === "silent") out.silent += 1
    else if (state === "offline") out.offline += 1
    else if (state === "stale") out.stale += 1
    else if (state === "drift") out.drift += 1
  }
  return out
}

/**
 * Caption under the Devices tile. Names every non-healthy state using the
 * §4 glossary terms so an amber tile always says why. Exported for tests.
 */
export function deviceHealthCaption(h: DeviceHealth): string {
  if (h.total === 0) return "No devices enrolled yet"
  if (h.healthy === h.total) return "All devices reporting"
  return [
    h.silent > 0 ? `${h.silent} silent` : null,
    h.offline > 0 ? `${h.offline} offline` : null,
    h.stale > 0 ? `${h.stale} policy out of date` : null,
    h.drift > 0 ? `${h.drift} outdated engine` : null,
  ]
    .filter(Boolean)
    .join(" · ")
}

/** Colour for the Devices tile: neutral when empty, ok when all healthy. */
export function deviceHealthIntent(h: DeviceHealth): StatIntent {
  if (h.total === 0) return "neutral"
  if (h.healthy === h.total) return "ok"
  if (h.healthy === 0) return "danger"
  return "warn"
}

export function EndpointProjectHome({ project, workspaceId, effectiveAddons }: Props) {
  const wsBase = `/workspaces/${workspaceId}/projects/${project.project_id}`
  const scope = { kind: "project" as const, id: project.project_id }
  const [enrolOpen, setEnrolOpen] = useState(false)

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

  // Exactly the devices query the health tab / Devices list use.
  const devicesQ = useQuery({
    queryKey: ["devices", "list", "project", project.project_id],
    queryFn: () =>
      api.devices.list({ workspace_id: workspaceId, project_id: project.project_id }),
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
  const health = summarizeDeviceHealth(devicesQ.data?.devices)

  const blockedQ = useBlocked24hQuery(workspaceId, project.project_id)
  const badges = useProjectBadgesQuery(workspaceId, project.project_id, { kind: "endpoint" })

  const hitlOn = effectiveAddons.addons?.[HITL_ADDON_ID]?.enabled === true
  const alertsOn = effectiveAddons.addons?.[ALERTS_ADDON_ID]?.enabled === true

  const haltedStatus = suspendAction.haltedStatus
  const KindIcon = PLANE_ICONS.endpoint

  return (
    <section
      className="flex flex-col gap-6"
      data-testid={`project-home-${project.slug}`}
      data-project-home="endpoint"
      data-project-id={project.project_id}
    >
      {/* Legacy testid retained for backwards compatibility with e2e
          specs that still locate the endpoint home via the older
          `endpoint-project-home` testid. */}
      <div
        data-testid="endpoint-project-home"
        data-project-id={project.project_id}
        className="flex flex-col gap-6"
      >
        <PageHeader
          testId="project-header"
          icon={KindIcon}
          title={<span data-testid="project-name">{project.name}</span>}
          status={
            <>
              <StatusBadge
                intent="neutral"
                icon={KindIcon}
                label="Endpoint"
                testId="endpoint-project-kind-badge"
              />
              {haltedStatus && (
                <StatusBadge
                  intent="danger"
                  label={haltedStatus === "suspended" ? "Suspended" : "Quarantined"}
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
                  ? "The declared agent is suspended: its tokens are revoked and every action is denied until you resume it."
                  : "The declared agent is quarantined: every action is denied. Reactivate it from the agent page once the incident is resolved."}
              </span>
            ) : (
              "Devices intercept locally and stream activity upstream."
            )
          }
          meta={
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
                data-testid="endpoint-project-enrol-cta"
                onClick={() => setEnrolOpen(true)}
              >
                <Laptop className="size-3.5" aria-hidden />
                Enroll device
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
                Configure
              </Button>
            </ActionGate>
          }
          overflowActions={suspendAction.overflowActions}
        />
        {suspendAction.dialog}

        {/* Principle 1: what's wrong / blocked / needs me, in the first viewport. */}
        <StatGrid testId="endpoint-kpis">
          <StatTile
            label="Devices healthy"
            icon={ENTITY_ICONS.device}
            value={devicesQ.isError ? null : `${health.healthy} / ${health.total}`}
            intent={deviceHealthIntent(health)}
            loading={devicesQ.isLoading}
            href={`${wsBase}/devices`}
            caption={deviceHealthCaption(health)}
            testId="endpoint-kpi-devices"
          />
          <StatTile
            label="Blocked commands · 24h"
            icon={Ban}
            value={blockedQ.data?.blocked ?? null}
            intent="auto"
            positiveIntent="danger"
            delta={blockedDeltaLabel(blockedQ.data) ?? undefined}
            loading={blockedQ.isLoading}
            href={`${wsBase}/audit?outcome=denied`}
            caption={blockedQ.data?.blocked === 0 ? "Nothing blocked" : undefined}
            testId="endpoint-kpi-blocked"
          />
          <StatTile
            label="Pending approvals"
            icon={ENTITY_ICONS.approval}
            value={hitlOn && badges.known.approvals ? badges.data.approvalsPending : null}
            intent="auto"
            positiveIntent={badges.data.approvalsOverdue ? "danger" : "warn"}
            loading={hitlOn && badges.countsLoading.approvals}
            href={hitlOn && !badges.denied.approvals ? `${wsBase}/hitl` : undefined}
            caption={
              hitlOn ? (
                unknownCountCaption(badges.known.approvals, badges.denied.approvals, "approvals") ??
                (badges.data.approvalsOverdue ? "Oldest is past half its timeout" : undefined)
              ) : (
                <>
                  Approvals add-on is off ·{" "}
                  <Link href={`${wsBase}/integrations`} className="underline underline-offset-2">
                    Turn it on
                  </Link>
                </>
              )
            }
            className={hitlOn ? undefined : ADDON_OFF_TILE_CLASS}
            testId="endpoint-kpi-approvals"
          />
          <StatTile
            label="Open alerts"
            icon={ENTITY_ICONS.alert}
            value={alertsOn && badges.known.alerts ? badges.data.alertsUnacked : null}
            intent="auto"
            positiveIntent="danger"
            loading={alertsOn && badges.countsLoading.alerts}
            href={alertsOn && !badges.denied.alerts ? `${wsBase}/alerts?status=open` : undefined}
            caption={
              alertsOn ? (
                unknownCountCaption(badges.known.alerts, badges.denied.alerts, "alerts")
              ) : (
                <>
                  Alerts add-on is off ·{" "}
                  <Link href={`${wsBase}/integrations`} className="underline underline-offset-2">
                    Turn it on
                  </Link>
                </>
              )
            }
            className={alertsOn ? undefined : ADDON_OFF_TILE_CLASS}
            testId="endpoint-kpi-alerts"
          />
        </StatGrid>

        {/* H-1: Posture + Observed commands are what an SRE operator comes
            here for — they go above interception health and recent
            conversations. */}
        <EndpointCommandsSection
          wsId={workspaceId}
          pId={project.project_id}
          projectAgentId={project.agent_id ?? null}
        />

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_360px]">
          <div className="flex flex-col gap-4" data-testid="endpoint-home-signal-column">
            <EndpointDecisionsChart
              wsId={workspaceId}
              projectId={project.project_id}
              className="shrink-0"
            />
            <EndpointCoveragePanel
              workspaceId={workspaceId}
              projectId={project.project_id}
              mode="card"
              className="shrink-0"
            />
          </div>
          <div className="flex flex-col gap-4">
            <InlineHitlQueue
              projectId={project.project_id}
              agentId={project.agent_id}
              workspaceId={workspaceId}
              effectiveAddons={effectiveAddons}
            />
            <EndpointConversationsTimeline
              workspaceId={workspaceId}
              projectId={project.project_id}
              limit={10}
            />
          </div>
        </div>

        {/* Project-scoped enrol sheet mounted from the home page header
            CTA. The Devices sidebar tab still links to the full devices
            list at `${wsBase}/devices`. */}
        <EnrollDeviceSheet
          open={enrolOpen}
          onOpenChange={setEnrolOpen}
          mode="sheet"
          projectId={project.project_id}
          workspaceId={workspaceId}
        />
      </div>
    </section>
  )
}
