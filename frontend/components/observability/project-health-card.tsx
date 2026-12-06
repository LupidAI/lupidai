"use client"

/**
 * Per-project health card (UX overhaul W3-T1, item 8).
 *
 * One project in the workspace posture dashboard: name, open critical /
 * warning alert counts, silent-device count, the latest engine version
 * and an audit-anomaly flag. The whole card links to the project home.
 *
 * Colour means status (plan §2 principle 3): a count of 0 renders as a
 * neutral badge, and the severity colour only appears when the value is
 * non-zero. Silent devices > 0 is a warning. A project with no reported
 * engine version says so ("No version reported") instead of pretending it
 * has no devices, and the silent count is reconciled against the device
 * count ("2 of 5 silent") when the rollup ships `device_count`.
 */
import Link from "next/link"
import { AlertOctagon, AlertTriangle, WifiOff } from "lucide-react"

import type { ProjectHealthSummary } from "@/lib/types"
import { countIntent } from "@/lib/status"
import { StatusBadge } from "@/components/ui/status-badge"
import { cn } from "@/lib/utils"

export interface ProjectHealthCardProps {
  workspaceId: string
  project: ProjectHealthSummary
}

/** Silent count, capped at the device count when the rollup reports one. */
export function reconcileSilent(project: Pick<ProjectHealthSummary, "silent_devices" | "device_count">): {
  silent: number
  total: number | null
} {
  const total = typeof project.device_count === "number" ? Math.max(0, project.device_count) : null
  const raw = Math.max(0, project.silent_devices)
  return { silent: total === null ? raw : Math.min(raw, total), total }
}

export function ProjectHealthCard({ workspaceId, project }: ProjectHealthCardProps) {
  const { silent, total } = reconcileSilent(project)
  const silentLabel =
    total !== null && total > 0 ? `${silent} of ${total} silent` : `${silent} silent`

  return (
    <Link
      href={`/workspaces/${workspaceId}/projects/${project.project_id}`}
      data-testid={`project-health-card-${project.project_id}`}
      className={cn(
        "group flex flex-col gap-3 rounded-lg border border-border bg-card p-4 shadow-card",
        "transition-colors hover:bg-surface-2",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
      )}
    >
      <div className="flex items-baseline justify-between gap-2">
        <h3 className="truncate text-body font-semibold text-foreground">{project.name}</h3>
        {project.has_audit_anomaly && (
          <StatusBadge
            intent="danger"
            label="Audit anomaly"
            title="Audit chain break observed in the last 24h"
            testId={`project-health-card-${project.project_id}-audit-anomaly`}
          />
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge
          intent={countIntent(project.open_critical, "danger")}
          icon={project.open_critical > 0 ? AlertOctagon : null}
          label={`${project.open_critical} critical`}
          testId={`project-health-card-${project.project_id}-critical`}
        />
        <StatusBadge
          intent={countIntent(project.open_warning, "warn")}
          icon={project.open_warning > 0 ? AlertTriangle : null}
          label={`${project.open_warning} warning`}
          testId={`project-health-card-${project.project_id}-warning`}
        />
        <StatusBadge
          intent={countIntent(silent, "warn")}
          icon={silent > 0 ? WifiOff : null}
          label={silentLabel}
          testId={`project-health-card-${project.project_id}-silent`}
        />
      </div>

      <div className="flex items-center justify-between gap-2 text-meta">
        {project.latest_version ? (
          <span
            data-testid={`project-health-card-${project.project_id}-version`}
            className="inline-flex items-center rounded-sm border border-border bg-surface-2 px-1.5 py-px font-mono text-fg-secondary"
          >
            v{project.latest_version}
          </span>
        ) : (
          <span
            data-testid={`project-health-card-${project.project_id}-version`}
            className="text-fg-tertiary"
          >
            No version reported
          </span>
        )}
      </div>
    </Link>
  )
}
