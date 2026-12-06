"use client"
/**
 * FleetRenameForm — inline rename form colocated with the fleet detail page.
 *
 * Phase 3 Task 3.4. Submits `PATCH /workspaces/:ws/projects/:p/fleets/:id`
 * via `api.fleets.rename` and on success invalidates BOTH the fleet detail
 * key (`["fleet", ws, p, id]`) and the fleet list key
 * (`["fleets", ws, p]`) used by `DevicesGroupedList` so the renamed fleet
 * header refreshes everywhere.
 *
 * UX overhaul (W3-T8): the form no longer sits in its own card. The fleet
 * page opens it inline under the PageHeader from a pencil button and closes
 * it again through `onDone` (after a successful rename) or `onCancel`.
 *
 * Errors:
 *   - 409 (duplicate name in project) is detected by string-matching
 *     "already exists" — the only backend-emitted body for that status
 *     (`crates/agentum-api/src/routes/fleets.rs:425`). We surface a
 *     dedicated inline error so the operator knows the conflict isn't
 *     a transport problem.
 *   - Any other error is rendered as the message text returned by `req`.
 *
 * Pessimistic UX: the submit button is disabled while the mutation is
 * in flight; the input value remains the operator's typed text. No
 * optimistic update — fleet names are low-frequency edits.
 */
import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"

export interface FleetRenameFormProps {
  workspaceId: string
  projectId: string
  fleetId: string
  currentName: string
  /** When false (operator lacks `ProjectDevicesWrite`), the form renders
   * read-only — input and button are disabled and no submit handler runs. */
  disabled?: boolean
  /** Called after a successful rename (the page uses it to close the form). */
  onDone?: () => void
  /** When set, a Cancel button is rendered that calls it. */
  onCancel?: () => void
}

export function FleetRenameForm({
  workspaceId,
  projectId,
  fleetId,
  currentName,
  disabled = false,
  onDone,
  onCancel,
}: FleetRenameFormProps) {
  const [name, setName] = useState(currentName)
  const [error, setError] = useState<string | null>(null)
  const qc = useQueryClient()

  const renameMutation = useMutation({
    mutationFn: (next: string) =>
      api.fleets.rename(workspaceId, projectId, fleetId, next),
    onSuccess: async () => {
      setError(null)
      await Promise.all([
        qc.invalidateQueries({
          queryKey: ["fleet", workspaceId, projectId, fleetId],
        }),
        qc.invalidateQueries({
          queryKey: ["fleets", workspaceId, projectId],
        }),
      ])
      onDone?.()
    },
    onError: (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err)
      // Backend emits "fleet name already exists in project" for the
      // unique-constraint 409 (`routes/fleets.rs:425`). We don't have
      // the raw status code on the thrown `Error`, so detect by
      // substring. Anything else falls through to the raw message.
      if (msg.toLowerCase().includes("already exists")) {
        setError("A fleet with that name already exists.")
      } else {
        setError(msg)
      }
    },
  })

  function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (disabled) return
    const trimmed = name.trim()
    if (!trimmed) {
      setError("Name is required.")
      return
    }
    if (trimmed === currentName) {
      setError(null)
      onDone?.()
      return
    }
    setError(null)
    renameMutation.mutate(trimmed)
  }

  const pending = renameMutation.isPending
  const isDirty = name.trim() !== currentName && name.trim().length > 0

  return (
    <form
      onSubmit={onSubmit}
      data-testid="fleet-rename-form"
      className="flex flex-col gap-2"
    >
      <Label htmlFor="fleet-rename-input" className="text-meta text-fg-secondary">
        Fleet name
      </Label>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          id="fleet-rename-input"
          data-testid="fleet-rename-input"
          value={name}
          onChange={(e) => setName(e.target.value)}
          disabled={disabled || pending}
          maxLength={128}
          autoFocus
          aria-invalid={error != null}
          aria-describedby={error ? "fleet-rename-error" : undefined}
          className="max-w-md"
        />
        <Button
          type="submit"
          data-testid="fleet-rename-submit"
          disabled={disabled || pending || !isDirty}
          variant="default"
        >
          {pending ? "Saving…" : "Rename"}
        </Button>
        {onCancel && (
          <Button
            type="button"
            data-testid="fleet-rename-cancel"
            variant="ghost"
            disabled={pending}
            onClick={onCancel}
          >
            Cancel
          </Button>
        )}
      </div>
      {disabled && (
        <p className="text-meta text-fg-tertiary">
          You need the project&apos;s device-write permission to rename this
          fleet. A project admin can grant it.
        </p>
      )}
      {error && (
        <p
          id="fleet-rename-error"
          data-testid="fleet-rename-error"
          role="alert"
          className="text-meta text-status-danger-fg"
        >
          {error}
        </p>
      )}
    </form>
  )
}
