"use client"

/**
 * Group members tab.
 *
 * Mounted by `app/(dashboard)/tenant/groups/[id]/page.tsx`. The shape
 * on the wire is `{ operator_email, added_at }` — flat list, no role
 * (role is grant-scoped, not member-scoped).
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ConfirmRemoveDialog } from "@/components/confirm-remove-dialog"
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

export function GroupMembersTab({ groupId, canManage = true }: Props) {
  const queryClient = useQueryClient()
  const [email, setEmail] = useState("")
  const [confirmRemove, setConfirmRemove] = useState<string | null>(null)

  const { data, isLoading } = useQuery({
    queryKey: ["groups", groupId, "members"],
    queryFn: () => api.tenant.groups.members.list(groupId),
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ["groups", groupId, "members"] })
    // Adding/removing a group member changes that operator's grant
    // ladder; if the current operator is the one being mutated
    // (self-service flow or admin acting on themselves), `<ActionGate>`
    // must re-evaluate. Cheap prefix flush.
    queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
  }

  const addM = useMutation({
    mutationFn: (operatorEmail: string) =>
      api.tenant.groups.members.add(groupId, operatorEmail),
    onSuccess: () => {
      invalidate()
      toast.success("Member added")
      setEmail("")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Add failed"),
  })

  const removeM = useMutation({
    mutationFn: (operatorEmail: string) =>
      api.tenant.groups.members.remove(groupId, operatorEmail),
    onSuccess: () => {
      invalidate()
      toast.success("Member removed")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Remove failed"),
  })

  const handleAdd = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const trimmed = email.trim()
    if (!trimmed) return
    addM.mutate(trimmed)
  }

  const members = data?.members ?? []

  return (
    <TooltipProvider>
    <section data-testid="group-members-tab" className="flex flex-col gap-4 py-4">
      <form
        onSubmit={handleAdd}
        className="flex items-end gap-2"
        data-testid="group-members-add-form"
      >
        <div className="flex flex-col gap-1.5 flex-1 max-w-md">
          <Label htmlFor="group-members-add-email">Add operator</Label>
          <Input
            id="group-members-add-email"
            type="email"
            required
            placeholder="operator@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={!canManage}
            data-testid="group-members-add-email"
          />
        </div>
        {canManage ? (
          <Button
            type="submit"
            disabled={addM.isPending}
            data-testid="group-members-add-submit"
          >
            Add
          </Button>
        ) : (
          <Tooltip>
            <TooltipTrigger
              render={
                <span className="inline-block">
                  <Button type="submit" disabled data-testid="group-members-add-submit">
                    Add
                  </Button>
                </span>
              }
            />
            <TooltipContent>
              Your role does not allow managing group members.
            </TooltipContent>
          </Tooltip>
        )}
      </form>

      <table className="w-full" data-testid="group-members-table">
        <thead>
          <tr className="text-xs uppercase text-muted-foreground">
            <th className="text-left py-2">Operator</th>
            <th className="text-left py-2">Added</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {isLoading && (
            <tr>
              <td
                colSpan={3}
                className="py-4 text-muted-foreground"
                data-testid="group-members-loading"
              >
                Loading…
              </td>
            </tr>
          )}
          {!isLoading && members.length === 0 && (
            <tr>
              <td
                colSpan={3}
                className="py-4 text-muted-foreground"
                data-testid="group-members-empty"
              >
                No members yet.
              </td>
            </tr>
          )}
          {members.map((m) => (
            <tr
              key={m.operator_email}
              data-testid={`group-member-row-${m.operator_email}`}
            >
              <td className="py-2">{m.operator_email}</td>
              <td className="text-muted-foreground text-sm">
                {new Date(m.added_at).toLocaleDateString()}
              </td>
              <td className="text-right">
                {canManage ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setConfirmRemove(m.operator_email)}
                    data-testid={`group-member-remove-${m.operator_email}`}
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
                            data-testid={`group-member-remove-${m.operator_email}`}
                          >
                            Remove
                          </Button>
                        </span>
                      }
                    />
                    <TooltipContent>
                      Your role does not allow managing group members.
                    </TooltipContent>
                  </Tooltip>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <ConfirmRemoveDialog
        target={confirmRemove}
        title="Remove from group"
        body={
          confirmRemove
            ? `Remove ${confirmRemove} from this group? They will lose any grants inherited through this group.`
            : ""
        }
        onClose={() => setConfirmRemove(null)}
        onConfirm={() => {
          if (confirmRemove) removeM.mutate(confirmRemove)
          setConfirmRemove(null)
        }}
      />
    </section>
    </TooltipProvider>
  )
}
