/**
 * Small badge rendering a workspace's `status` field.
 *
 * Mirrors the palette used elsewhere in the dashboard (see `chip.tsx`).
 * Undefined status renders a neutral "Unknown" chip rather than nothing,
 * so the admin list always has something to show in the Status column.
 */
import { cn } from "@/lib/utils"
import type { Workspace } from "@/lib/types"

type Status = NonNullable<Workspace["status"]> | "unknown"

const TONE: Record<Status, { className: string; label: string }> = {
  healthy: {
    className: "bg-green-500/15 text-green-700 dark:text-green-300",
    label: "Healthy",
  },
  orphaned: {
    className: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
    label: "Orphaned",
  },
  soft_deleted: {
    className: "bg-red-500/15 text-red-700 dark:text-red-300",
    label: "Soft-deleted",
  },
  unknown: {
    className: "bg-muted text-muted-foreground",
    label: "Unknown",
  },
}

export function WorkspaceStatusBadge({
  status,
}: {
  status?: Workspace["status"]
}) {
  const key: Status = status ?? "unknown"
  const tone = TONE[key]
  return (
    <span
      className={cn(
        "inline-flex items-center rounded px-2 py-0.5 text-xs font-medium",
        tone.className,
      )}
      data-testid={`workspace-status-${key}`}
    >
      {tone.label}
    </span>
  )
}
