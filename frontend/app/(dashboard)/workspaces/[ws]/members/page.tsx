"use client"

/**
 * Workspace members admin (UX-52).
 *
 * Wires the shared `<MemberAdminTable>` to `api.workspaces.members.*`. The
 * member list carries direct + group rows (with `group_id`/`group_name`);
 * the access endpoint adds the tenant-cascade rows, shown as muted
 * "Inherited" rows (`mergeAccessRows`).
 *
 * The cascade is explained once — the (i) next to the table's Source
 * header, only while cascade is on. Members ↔ Access provenance switching
 * is the layout's sub-tabs (no inner switcher).
 *
 * Last-owner detection: `req<T>()` collapses the 409 body
 * `{ error: "last_owner", message: "..." }` into `Error.message`. We
 * substring-match on `"last_owner"` (or "last owner") — there is no
 * `.code` field on the Error.
 */

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import {
  MemberAdminTable,
  mergeAccessRows,
  type MemberRowVM,
} from "@/components/member-admin-table"
import { WorkspaceMembersBulkInviteDialog } from "@/components/workspace-members-bulk-invite-dialog"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useAuth } from "@/hooks/use-auth"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { api } from "@/lib/api"

const WORKSPACE_ROLES = [
  "WorkspaceOwner",
  "WorkspaceAdmin",
  "WorkspaceEditor",
  "WorkspaceViewer",
] as const

export default function WorkspaceMembersPage() {
  const { workspace } = useWorkspaceContext()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const wsId = workspace.workspace_id
  const [bulkOpen, setBulkOpen] = useState(false)

  const { actions } = useEffectiveActions({ kind: "workspace", id: wsId })
  const canInvite = actions?.has("WorkspaceMemberInvite") ?? false
  const canChangeRole = actions?.has("WorkspaceMemberRoleAssign") ?? false
  const canRemove = actions?.has("WorkspaceMemberRemove") ?? false

  // Same key as the top-bar crumb, so this is a cache hit.
  const tenantId = user?.tenant_id
  const tenantQ = useQuery({
    queryKey: ["tenant", tenantId],
    queryFn: () => api.tenant.get(tenantId as string),
    enabled: !!tenantId,
    staleTime: 60 * 60 * 1000,
  })
  const tenantName = tenantQ.data?.name ?? ""

  const { data, isLoading } = useQuery({
    queryKey: ["workspaces", wsId, "members"],
    queryFn: () => api.workspaces.members.list(wsId),
  })

  const accessQ = useQuery({
    queryKey: ["workspaces", wsId, "access"],
    queryFn: () => api.workspaces.access.list(wsId),
    staleTime: 30_000,
  })

  const invalidate = () => {
    queryClient.invalidateQueries({
      queryKey: ["workspaces", wsId, "members"],
    })
    // Member invites / role changes / removes shift the operator-facing
    // action set at this workspace scope (and cascade down to projects).
    // Prefix-form invalidation flushes every cached `(scope.kind, scope.id)`
    // slot in one call.
    queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
  }

  const inviteM = useMutation({
    mutationFn: (args: { email: string; role: string }) =>
      api.workspaces.members.invite(wsId, {
        operator_email: args.email,
        role: args.role,
      }),
    onSuccess: () => {
      invalidate()
      toast.success("Member invited")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Invite failed"),
  })

  const changeRoleM = useMutation({
    mutationFn: (args: { email: string; role: string }) =>
      api.workspaces.members.update(wsId, args.email, { role: args.role }),
    onSuccess: () => {
      invalidate()
      toast.success("Role updated")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Role change failed"),
  })

  const removeM = useMutation({
    mutationFn: (email: string) => api.workspaces.members.remove(wsId, email),
    onSuccess: () => {
      invalidate()
      toast.success("Member removed")
    },
    onError: (e) => {
      const msg = e instanceof Error ? e.message : ""
      if (msg.includes("last_owner") || msg.toLowerCase().includes("last owner")) {
        toast.error(
          "Cannot remove the last owner. Make another member an owner first.",
        )
      } else {
        toast.error(msg || "Remove failed")
      }
    },
  })

  // The member list's provenance verbatim, plus the tenant-cascade rows
  // from the access endpoint as "Inherited".
  const memberRows: MemberRowVM[] = (data?.members ?? []).map((m) => ({
    operator_email: m.operator_email,
    role: m.role,
    granted_at: m.granted_at,
    source: m.source ?? "direct",
    group_id: m.group_id,
    group_name: m.group_name,
  }))
  const rows = mergeAccessRows(memberRows, accessQ.data?.rows ?? [], {
    includeGroupRows: false,
    inheritedFrom: () => ({ kind: "tenant", name: tenantName }),
  })

  return (
    <>
      <MemberAdminTable
        members={rows}
        roles={WORKSPACE_ROLES}
        scopeLabel="workspace"
        description="People with a role on this workspace. Owners and admins also manage every project in it."
        cascadeInfo={
          workspace.cascade_tenant_admins ? (
            <>
              <strong className="font-medium text-foreground">
                Inherited
              </strong>{" "}
              access comes from the tenant: tenant admins get Admin here and
              the tenant auditor gets read-only access, because tenant
              cascade is on for this workspace. You can turn it off in
              workspace settings.
            </>
          ) : undefined
        }
        cascadeInfoHref={`/workspaces/${wsId}/settings`}
        cascadeInfoHrefLabel="Workspace settings"
        callerEmail={user?.email}
        onInvite={(email, role) => inviteM.mutate({ email, role })}
        onChangeRole={(email, role) =>
          changeRoleM.mutateAsync({ email, role })
        }
        onRemove={(email) => removeM.mutate(email)}
        onBulkInvite={() => setBulkOpen(true)}
        bulkInviteTestId="workspace-members-bulk-invite-button"
        isLoading={isLoading}
        canInvite={canInvite}
        canChangeRole={canChangeRole}
        canRemove={canRemove}
      />

      <WorkspaceMembersBulkInviteDialog
        open={bulkOpen}
        onClose={() => setBulkOpen(false)}
        workspaceId={wsId}
        roles={WORKSPACE_ROLES}
      />
    </>
  )
}
