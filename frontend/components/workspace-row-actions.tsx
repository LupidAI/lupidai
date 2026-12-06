"use client"

/**
 * Row actions for the tenant workspaces admin table.
 *
 * Renders the "Break glass" trigger gated on the operator's effective
 * `TenantWorkspaceBreakGlass` action authority. Also renders an "Enter"
 * link for paths where the caller is a member of the workspace (dead
 * code on `/tenant/workspaces` because that page uses `include: "all"`
 * which omits `my_role`; preserved for component reuse on member-scoped
 * pages).
 */

import { useState } from "react"
import Link from "next/link"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { KeyIcon, Trash2, RotateCcw } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { ActionGate } from "@/components/action-gate"
import { BreakGlassModal } from "@/components/break-glass-modal"
import { api } from "@/lib/api"
import type { Workspace } from "@/lib/types"

export interface WorkspaceRowActionsProps {
  ws: Workspace
  /** Caller's tenant_id (UUID). Required for the `TenantWorkspaceBreakGlass`
   * scope check. Pass `session?.user?.tenant_id ?? ""` from the calling page;
   * an empty string causes `<ActionGate>` to deny and the button to hide
   * until the NextAuth session hydrates. */
  tenantId: string
}

export function WorkspaceRowActions({ ws, tenantId }: WorkspaceRowActionsProps) {
  const [bgOpen, setBgOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const qc = useQueryClient()
  // `my_role` is omitted on the admin path (`include=all`); always-false on
  // `/tenant/workspaces`. Kept for reuse where `include: "member"` is used.
  const isMember = !!ws.my_role
  const cascading = ws.cascade_tenant_admins
  // PASS2-FE-02 Item 2 — surface the (previously dead) delete/restore API.
  // A soft-deleted workspace shows a Restore affordance; a live one shows
  // Delete. The admin list (`include=all`) emits `status`; treat absent as
  // live. `deleted_at` is the member-path corroborating signal.
  const isDeleted = ws.status === "soft_deleted" || !!ws.deleted_at

  const invalidate = () =>
    qc.invalidateQueries({ queryKey: ["workspaces", "list", "all"] })

  const deleteMut = useMutation({
    mutationFn: () => api.workspaces.delete(ws.workspace_id),
    onSuccess: () => {
      toast.success(`Workspace "${ws.name}" scheduled for deletion`)
      setDeleteOpen(false)
      invalidate()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const restoreMut = useMutation({
    mutationFn: () => api.workspaces.restore(ws.workspace_id),
    onSuccess: () => {
      toast.success(`Workspace "${ws.name}" restored`)
      invalidate()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <div
      className="flex gap-2 items-center"
      data-testid={`workspace-row-actions-${ws.slug}`}
    >
      {isMember && (
        <Link href={`/workspaces/${ws.workspace_id}`}>
          <Button variant="outline" size="sm">
            Enter
          </Button>
        </Link>
      )}
      {!isMember && !cascading && (
        <ActionGate
          action="TenantWorkspaceBreakGlass"
          scope={{ kind: "tenant", id: tenantId }}
          fallback="hide"
        >
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setBgOpen(true)}
            data-testid={`break-glass-trigger-${ws.slug}`}
          >
            <KeyIcon className="h-4 w-4 mr-1" />
            Break glass
          </Button>
        </ActionGate>
      )}
      {isDeleted ? (
        <ActionGate
          action="TenantWorkspaceRestore"
          scope={{ kind: "tenant", id: tenantId }}
          fallback="hide"
        >
          <Button
            variant="ghost"
            size="sm"
            onClick={() => restoreMut.mutate()}
            disabled={restoreMut.isPending}
            data-testid={`workspace-restore-trigger-${ws.slug}`}
          >
            <RotateCcw className="h-4 w-4 mr-1" />
            {restoreMut.isPending ? "Restoring…" : "Restore"}
          </Button>
        </ActionGate>
      ) : (
        <ActionGate
          action="TenantWorkspaceDelete"
          scope={{ kind: "tenant", id: tenantId }}
          fallback="hide"
        >
          <Button
            variant="ghost"
            size="sm"
            className="text-destructive hover:text-destructive"
            onClick={() => setDeleteOpen(true)}
            data-testid={`workspace-delete-trigger-${ws.slug}`}
          >
            <Trash2 className="h-4 w-4 mr-1" />
            Delete
          </Button>
        </ActionGate>
      )}
      <BreakGlassModal
        open={bgOpen}
        onClose={() => setBgOpen(false)}
        workspace={ws}
      />
      <AlertDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          if (!open && !deleteMut.isPending) setDeleteOpen(false)
        }}
      >
        <AlertDialogContent data-testid={`workspace-delete-dialog-${ws.slug}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete workspace &ldquo;{ws.name}&rdquo;?</AlertDialogTitle>
            <AlertDialogDescription>
              This soft-deletes the workspace and its{" "}
              {ws.project_count} project{ws.project_count === 1 ? "" : "s"}. It
              can be restored until the hard-purge deadline, after which the data
              is permanently removed.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleteMut.isPending}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              data-testid={`workspace-delete-confirm-${ws.slug}`}
              disabled={deleteMut.isPending}
              onClick={(e) => {
                e.preventDefault()
                deleteMut.mutate()
              }}
            >
              {deleteMut.isPending ? "Deleting…" : "Delete workspace"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
