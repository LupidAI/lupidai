"use client"

/**
 * Group settings tab.
 *
 * Edit group `name` / `description`, plus Delete. The backend enforces
 * "cannot delete a group with active grants", rejecting with a
 * `group_has_grants` error message. On a successful delete the page
 * navigates back to `/tenant/groups`.
 */

import { useEffect, useState } from "react"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { ConfirmRemoveDialog } from "@/components/confirm-remove-dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { api } from "@/lib/api"

interface Props {
  groupId: string
  /**
   * RBAC gates resolved by the group-detail page via `useEffectiveActions`
   * at tenant scope. Default `true` keeps the prior always-enabled
   * behaviour for callers that have not wired live actions yet.
   */
  canManage?: boolean
  canDelete?: boolean
}

export function GroupSettingsTab({
  groupId,
  canManage = true,
  canDelete = true,
}: Props) {
  const router = useRouter()
  const queryClient = useQueryClient()
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ["groups", groupId],
    queryFn: () => api.tenant.groups.get(groupId),
  })

  // Hydrate the form once the group loads. Subsequent re-fetches do not
  // overwrite in-progress edits. ESLint config downgrades the
  // set-state-in-effect rule to a warning for exactly this query-data
  // sync pattern (see eslint.config.mjs).
  useEffect(() => {
    if (data && name === "" && description === "") {
      setName(data.name)
      setDescription(data.description ?? "")
    }
  }, [data, name, description])

  const updateM = useMutation({
    mutationFn: () =>
      api.tenant.groups.update(groupId, {
        name: name.trim(),
        description: description.trim() || undefined,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["groups", groupId] })
      queryClient.invalidateQueries({ queryKey: ["groups"] })
      toast.success("Group updated")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Update failed"),
  })

  const deleteM = useMutation({
    mutationFn: () => api.tenant.groups.delete(groupId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["groups"] })
      toast.success("Group deleted")
      router.push("/tenant/groups")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Delete failed"),
  })

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!name.trim()) return
    updateM.mutate()
  }

  return (
    <TooltipProvider>
    <section
      data-testid="group-settings-tab"
      className="flex flex-col gap-6 py-4 max-w-xl"
    >
      <form
        onSubmit={handleSubmit}
        className="flex flex-col gap-4"
        data-testid="group-settings-form"
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="group-settings-name">Name</Label>
          <Input
            id="group-settings-name"
            required
            disabled={isLoading}
            value={name}
            onChange={(e) => setName(e.target.value)}
            data-testid="group-settings-name"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="group-settings-description">Description</Label>
          <Textarea
            id="group-settings-description"
            disabled={isLoading}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            data-testid="group-settings-description"
          />
        </div>
        <div>
          {canManage ? (
            <Button
              type="submit"
              disabled={updateM.isPending || isLoading}
              data-testid="group-settings-save"
            >
              Save changes
            </Button>
          ) : (
            <Tooltip>
              <TooltipTrigger
                render={
                  <span className="inline-block">
                    <Button
                      type="submit"
                      disabled
                      data-testid="group-settings-save"
                    >
                      Save changes
                    </Button>
                  </span>
                }
              />
              <TooltipContent>
                Your role does not allow editing groups.
              </TooltipContent>
            </Tooltip>
          )}
        </div>
      </form>

      <div className="border-t pt-6 flex flex-col gap-2">
        <h4 className="text-sm font-medium text-destructive">Danger zone</h4>
        <p className="text-sm text-muted-foreground">
          Deleting a group removes all members and grants. Group members
          lose any roles inherited through this group.
        </p>
        <div>
          {canDelete ? (
            <Button
              variant="destructive"
              onClick={() => setConfirmDelete(groupId)}
              data-testid="group-settings-delete"
            >
              Delete group
            </Button>
          ) : (
            <Tooltip>
              <TooltipTrigger
                render={
                  <span className="inline-block">
                    <Button
                      variant="destructive"
                      disabled
                      data-testid="group-settings-delete"
                    >
                      Delete group
                    </Button>
                  </span>
                }
              />
              <TooltipContent>
                Your role does not allow deleting groups.
              </TooltipContent>
            </Tooltip>
          )}
        </div>
      </div>

      <ConfirmRemoveDialog
        target={confirmDelete}
        title="Delete group"
        body="Are you sure? Members lose any grants made through this group."
        confirmLabel="Delete"
        onClose={() => setConfirmDelete(null)}
        onConfirm={() => {
          deleteM.mutate()
          setConfirmDelete(null)
        }}
      />
    </section>
    </TooltipProvider>
  )
}
