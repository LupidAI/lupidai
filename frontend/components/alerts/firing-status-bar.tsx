"use client"
/**
 * FiringStatusBar — lifecycle + assignment controls for the
 * firing-detail page.
 *
 * Wires the scoped lifecycle PATCH
 * (`PATCH /workspaces/:ws/projects/:p/alerts/:id`,
 * `api.alerts.transition`) so operators can move an alert through its
 * state machine (open → investigating → resolved / false_positive /
 * suppressed) and claim it for an operator (`assigned_to`).
 *
 * The assignment input seeds from the firing detail's `assigned_to` so
 * the operator sees the current assignee; submitting writes a new one.
 * Status is sourced from the firing detail and kept in sync on success
 * via query invalidation.
 *
 * Gated behind `ProjectAlertsAcknowledge` (same action the PATCH route
 * requires server-side) via the parent's `ActionGate` is not assumed —
 * the controls render for any viewer but the backend rejects writes
 * without the action, surfaced as a toast.
 */
import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type { AlertStatus, ProjectFiringDetail } from "@/lib/types"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"

const STATUS_OPTIONS: { value: AlertStatus; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "resolved", label: "Resolved" },
  { value: "false_positive", label: "False positive" },
  { value: "suppressed", label: "Suppressed" },
]

export interface FiringStatusBarProps {
  workspaceId: string
  projectId: string
  firingId: string
  firing: ProjectFiringDetail
}

export function FiringStatusBar({
  workspaceId,
  projectId,
  firingId,
  firing,
}: FiringStatusBarProps) {
  const qc = useQueryClient()
  const [assignee, setAssignee] = useState(firing.assigned_to ?? "")

  const invalidate = () => {
    qc.invalidateQueries({
      queryKey: ["project", projectId, "alerts", firingId],
    })
    qc.invalidateQueries({ queryKey: ["project", projectId, "alerts"] })
  }

  const statusMut = useMutation({
    mutationFn: (status: AlertStatus) =>
      api.alerts.transition(workspaceId, projectId, firingId, { status }),
    onSuccess: (_data, status) => {
      const label =
        STATUS_OPTIONS.find((o) => o.value === status)?.label ?? status
      toast.success(`Status set to ${label}`)
      invalidate()
    },
    onError: (err: unknown) =>
      toast.error(err instanceof Error ? err.message : "Status change failed"),
  })

  const assignMut = useMutation({
    mutationFn: (assigned_to: string) =>
      api.alerts.transition(workspaceId, projectId, firingId, { assigned_to }),
    onSuccess: (_data, assigned_to) => {
      toast.success(
        assigned_to.trim() ? `Assigned to ${assigned_to.trim()}` : "Assignment cleared",
      )
      invalidate()
    },
    onError: (err: unknown) =>
      toast.error(err instanceof Error ? err.message : "Assignment failed"),
  })

  const pending = statusMut.isPending || assignMut.isPending

  return (
    <div
      data-testid="firing-status-bar"
      className="flex flex-wrap items-end gap-4 rounded-md border border-border bg-card px-4 py-3"
    >
      <div className="flex flex-col gap-1">
        <label
          htmlFor="firing-status-select"
          className="text-xs uppercase tracking-wide text-muted-foreground"
        >
          Status
        </label>
        <Select
          value={firing.status}
          onValueChange={(v) => statusMut.mutate(v as AlertStatus)}
          disabled={pending}
        >
          <SelectTrigger
            id="firing-status-select"
            data-testid="firing-status-select"
            className="w-44"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {STATUS_OPTIONS.map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <form
        className="flex flex-col gap-1"
        onSubmit={(e) => {
          e.preventDefault()
          assignMut.mutate(assignee)
        }}
      >
        <label
          htmlFor="firing-assign-input"
          className="text-xs uppercase tracking-wide text-muted-foreground"
        >
          Assign to (email)
        </label>
        <div className="flex items-center gap-2">
          <Input
            id="firing-assign-input"
            data-testid="firing-assign-input"
            type="text"
            inputMode="email"
            placeholder="operator@example.com"
            value={assignee}
            onChange={(e) => setAssignee(e.target.value)}
            className="w-56"
            disabled={pending}
          />
          <Button
            type="submit"
            size="sm"
            variant="outline"
            data-testid="firing-assign-submit"
            disabled={pending}
          >
            Assign
          </Button>
        </div>
      </form>
    </div>
  )
}
