"use client"

/**
 * Project members admin (UX-52).
 *
 * Mirrors the workspace-members page (`[ws]/members/page.tsx`) but scoped
 * to a project. The project member list only carries direct grants; the
 * access endpoint adds group rows and the cascade rows (workspace owners
 * and admins → Project admin; tenant roles when the workspace cascades
 * them), shown as muted "Inherited" rows via `mergeAccessRows`.
 *
 * The cascade is explained once — the (i) next to the Source header. No
 * last-owner check here: there is no last-admin protection at the project
 * scope (workspace owners can always recover). Generic error toast covers
 * any backend rejection.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import {
  MemberAdminTable,
  mergeAccessRows,
  type InheritedFrom,
  type MemberRowVM,
} from "@/components/member-admin-table"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useAuth } from "@/hooks/use-auth"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { api } from "@/lib/api"

const PROJECT_ROLES = [
  "ProjectAdmin",
  "ProjectEditor",
  "ProjectViewer",
] as const

export default function ProjectMembersPage() {
  const { project } = useProjectContext()
  const { workspace } = useWorkspaceContext()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const wsId = project.workspace_id
  const pId = project.project_id

  const { actions } = useEffectiveActions({ kind: "project", id: pId })
  const canInvite = actions?.has("ProjectMemberInvite") ?? false
  const canChangeRole = actions?.has("ProjectMemberRoleAssign") ?? false
  const canRemove = actions?.has("ProjectMemberRemove") ?? false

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
    queryKey: ["projects", wsId, pId, "members"],
    queryFn: () => api.projects.members.list(wsId, pId),
  })

  const accessQ = useQuery({
    queryKey: ["projects", wsId, pId, "access"],
    queryFn: () => api.projects.access.list(wsId, pId),
    staleTime: 30_000,
  })

  const invalidate = () => {
    queryClient.invalidateQueries({
      queryKey: ["projects", wsId, pId, "members"],
    })
    // Project member mutations change the operator-facing action set at
    // this project scope. Prefix-form invalidation flushes every cached
    // `(scope.kind, scope.id)` slot.
    queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
  }

  const inviteM = useMutation({
    mutationFn: (args: { email: string; role: string }) =>
      api.projects.members.invite(wsId, pId, {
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
      api.projects.members.update(wsId, pId, args.email, { role: args.role }),
    onSuccess: () => {
      invalidate()
      toast.success("Role updated")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Role change failed"),
  })

  const removeM = useMutation({
    mutationFn: (email: string) => api.projects.members.remove(wsId, pId, email),
    onSuccess: () => {
      invalidate()
      toast.success("Member removed")
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Remove failed"),
  })

  // Direct rows from the project-members response, plus the access
  // endpoint's group and cascade rows.
  const directRows: MemberRowVM[] = (data?.members ?? []).map((m) => ({
    operator_email: m.operator_email,
    role: m.role,
    granted_at: m.granted_at,
    source: "direct" as const,
  }))

  // Cascade rows carry a project role when they come from the workspace
  // (Owner/Admin → Project admin) and a tenant role when the workspace
  // cascades tenant roles.
  const inheritedFrom = (row: { role: string }): InheritedFrom =>
    row.role.startsWith("Project")
      ? { kind: "workspace", name: workspace.name }
      : { kind: "tenant", name: tenantName }

  const rows = mergeAccessRows(directRows, accessQ.data?.rows ?? [], {
    includeGroupRows: true,
    inheritedFrom,
  })

  return (
    <MemberAdminTable
      members={rows}
      roles={PROJECT_ROLES}
      scopeLabel="project"
      description="People with a role on this project."
      cascadeInfo={
        <>
          <strong className="font-medium text-foreground">Inherited</strong>{" "}
          access comes from the workspace: its owners and admins (and the
          editor who created this project) are Project admins here
          automatically.
          {workspace.cascade_tenant_admins
            ? " Tenant roles also apply, because tenant cascade is on for the workspace."
            : ""}
        </>
      }
      cascadeInfoHref={`/workspaces/${wsId}/members`}
      cascadeInfoHrefLabel="Workspace members"
      callerEmail={user?.email}
      onInvite={(email, role) => inviteM.mutate({ email, role })}
      onChangeRole={(email, role) => changeRoleM.mutateAsync({ email, role })}
      onRemove={(email) => removeM.mutate(email)}
      isLoading={isLoading}
      canInvite={canInvite}
      canChangeRole={canChangeRole}
      canRemove={canRemove}
    />
  )
}
