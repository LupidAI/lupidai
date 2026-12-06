"use client"

/**
 * Workspace Posture details (UX overhaul W3-T1, item 6).
 *
 * Home carries the posture *signal* (the needs-attention tiles and the
 * compact trend); this page carries the details: a PageHeader, the stat
 * band + worst devices + critical alerts from `<PostureDashboard>` (its
 * project grid is dropped here because the observability page's projects
 * rail lists the same projects), and the full `<ObservabilityPage
 * scope="workspace">` with trend, incidents, signal and all events.
 *
 * `<PostureDashboard>` wraps its own `<ActionGate action="WorkspaceAuditRead">`.
 * Pulls `workspace_id` from `useWorkspaceContext()` — populated by the
 * workspace layout at `app/(dashboard)/workspaces/[ws]/layout.tsx`.
 */

import Link from "next/link"
import { Activity, ArrowLeft } from "lucide-react"

import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { Button } from "@/components/ui/button"
import { PostureDashboard } from "@/components/observability/posture-dashboard"
import { ObservabilityPage } from "@/components/observability/page/observability-page"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { ENTITY_ICONS } from "@/lib/entity-icons"

export default function WorkspacePosturePage() {
  const { workspace } = useWorkspaceContext()
  const workspaceId = workspace.workspace_id
  return (
    <div className="flex flex-col gap-6" data-testid="workspace-posture-page">
      <PageHeader
        icon={ENTITY_ICONS.posture}
        title="Posture details"
        description={`Alerts, device health and activity across every project in ${workspace.name}.`}
        testId="workspace-posture-header"
        secondaryActions={
          <Button
            variant="outline"
            render={<Link href={`/workspaces/${workspaceId}`} />}
            nativeButton={false}
            data-testid="workspace-posture-back-home"
          >
            <ArrowLeft aria-hidden />
            Home
          </Button>
        }
      />
      <PostureDashboard workspaceId={workspaceId} showProjects={false} />
      {/* W6-T9 — one card for the timeline: the SectionCard header names
          it, and the observability page fills the body edge to edge (its
          time-window strip, risk band, trend and tabs are bands of this
          card, separated by rules, never cards nested inside it). */}
      <SectionCard
        title="Trend and activity"
        icon={Activity}
        titleAs="h2"
        description="Decisions over time, incidents, signals and every event for the selected window."
        testId="workspace-posture-observability"
        className="gap-0 pb-0"
        headerClassName="pb-3"
        contentClassName="border-t border-border px-0"
      >
        <ObservabilityPage
          scope="workspace"
          workspaceId={workspaceId}
          eventsScope={{ kind: "workspace", workspaceId }}
        />
      </SectionCard>
    </div>
  )
}
