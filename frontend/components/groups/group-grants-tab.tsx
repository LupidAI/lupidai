"use client"

/**
 * Group grants tab.
 *
 * Lists grants currently held by a group. The list endpoint emits a
 * server-resolved `scope_name` (via JOIN to workspaces.name /
 * projects.name) — the POST create response does NOT, so after a
 * successful create we just invalidate the list query and let it
 * re-fetch.
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { ConfirmRemoveDialog } from "@/components/confirm-remove-dialog"
import { GrantRoleDialog } from "@/components/groups/grant-role-dialog"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { api } from "@/lib/api"

interface Props {
  groupId: string
  /** Tenant-scope manage gate resolved by the group-detail page. */
  canManage?: boolean
}

export function GroupGrantsTab({ groupId, canManage = true }: Props) {
  const queryClient = useQueryClient()
  const [grantDialogOpen, setGrantDialogOpen] = useState(false)
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ["groups", groupId, "grants"],
    queryFn: () => api.tenant.groups.grants.list(groupId),
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ["groups", groupId, "grants"] })
    // Group grants directly mutate the Cedar grant ladder for every
    // member of this group; flush the live action cache (prefix-form,
    // all scope permutations).
    queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
  }

  const removeM = useMutation({
    mutationFn: (grantId: string) => api.tenant.groups.grants.delete(groupId, grantId),
    onSuccess: () => {
      invalidate()
      toast.success("Grant removed")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Remove failed"),
  })

  const grants = data?.grants ?? []

  return (
    <TooltipProvider>
    <section data-testid="group-grants-tab" className="flex flex-col gap-4 py-4">
      <header className="flex items-center justify-between">
        <h3 className="text-sm font-medium" data-testid="group-grants-heading">
          Grants ({grants.length})
        </h3>
        {canManage ? (
          <Button
            onClick={() => setGrantDialogOpen(true)}
            data-testid="group-grants-create-button"
          >
            + Grant role
          </Button>
        ) : (
          <Tooltip>
            <TooltipTrigger
              render={
                <span className="inline-block">
                  <Button disabled data-testid="group-grants-create-button">
                    + Grant role
                  </Button>
                </span>
              }
            />
            <TooltipContent>
              Your role does not allow managing group grants.
            </TooltipContent>
          </Tooltip>
        )}
      </header>

      <table className="w-full" data-testid="group-grants-table">
        <thead>
          <tr className="text-xs uppercase text-muted-foreground">
            <th className="text-left py-2">Role</th>
            <th className="text-left py-2">Scope</th>
            <th className="text-left py-2">Granted by</th>
            <th className="text-left py-2">Granted at</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {isLoading && (
            <tr>
              <td
                colSpan={5}
                className="py-4 text-muted-foreground"
                data-testid="group-grants-loading"
              >
                Loading…
              </td>
            </tr>
          )}
          {!isLoading && grants.length === 0 && (
            <tr>
              <td
                colSpan={5}
                className="py-4 text-muted-foreground"
                data-testid="group-grants-empty"
              >
                No grants yet.
              </td>
            </tr>
          )}
          {grants.map((g) => (
            <tr
              key={g.grant_id}
              data-testid={`group-grant-row-${g.grant_id}`}
            >
              <td className="py-2">{g.role}</td>
              <td>
                <span data-testid={`group-grant-scope-${g.grant_id}`}>
                  {g.scope_name}
                </span>
                <span className="text-muted-foreground text-xs ml-1">
                  ({g.scope_kind})
                </span>
              </td>
              <td className="text-muted-foreground text-sm">
                {g.granted_by_email}
              </td>
              <td className="text-muted-foreground text-sm">
                {new Date(g.granted_at).toLocaleDateString()}
              </td>
              <td className="text-right">
                {canManage ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setConfirmRemoveId(g.grant_id)}
                    data-testid={`group-grant-remove-${g.grant_id}`}
                  >
                    Remove
                  </Button>
                ) : (
                  <Tooltip>
                    <TooltipTrigger
                      render={
                        <span className="inline-block">
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled
                            data-testid={`group-grant-remove-${g.grant_id}`}
                          >
                            Remove
                          </Button>
                        </span>
                      }
                    />
                    <TooltipContent>
                      Your role does not allow managing group grants.
                    </TooltipContent>
                  </Tooltip>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <GrantRoleDialog
        groupId={groupId}
        open={grantDialogOpen}
        onClose={() => setGrantDialogOpen(false)}
        onCreated={invalidate}
      />

      <ConfirmRemoveDialog
        target={confirmRemoveId}
        title="Remove grant"
        body={
          confirmRemoveId
            ? "Remove this grant? Group members lose the role at this scope."
            : ""
        }
        onClose={() => setConfirmRemoveId(null)}
        onConfirm={() => {
          if (confirmRemoveId) removeM.mutate(confirmRemoveId)
          setConfirmRemoveId(null)
        }}
      />
    </section>
    </TooltipProvider>
  )
}
