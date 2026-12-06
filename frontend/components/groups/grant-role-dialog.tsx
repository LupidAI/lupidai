"use client"

/**
 * Grant role at scope dialog.
 *
 * Two-step form:
 *   1. scope_kind picker (workspace / project) + scope dropdown.
 *      v1: workspace scope only — `api.workspaces.list({ include: "member" })`
 *      populates the dropdown. Project scope is wired but its dropdown shows
 *      a "Coming soon" hint because the cross-workspace project picker is
 *      deferred.
 *   2. role dropdown — scope-dependent.
 *
 * Tenant-plane roles (`TenantSuperAdmin`, `TenantAuditor`) are
 * intentionally absent: groups CANNOT hold tenant-plane roles ("UI
 * prevents; backend rejects with 422 forbidden_role_for_group").
 *
 * `onCreated()` is invoked after a successful POST so the parent can
 * re-fetch the grants list (the POST response does NOT include the
 * resolved `scope_name`).
 */

import { useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { api } from "@/lib/api"

const WORKSPACE_ROLES = [
  "WorkspaceOwner",
  "WorkspaceAdmin",
  "WorkspaceEditor",
  "WorkspaceViewer",
] as const

const PROJECT_ROLES = [
  "ProjectAdmin",
  "ProjectEditor",
  "ProjectViewer",
] as const

type ScopeKind = "workspace" | "project"

interface Props {
  groupId: string
  open: boolean
  onClose: () => void
  /** Called after a successful POST so the parent re-fetches the list. */
  onCreated: () => void
}

export function GrantRoleDialog({ groupId, open, onClose, onCreated }: Props) {
  const [scopeKind, setScopeKind] = useState<ScopeKind>("workspace")
  const [scopeId, setScopeId] = useState<string>("")
  const [role, setRole] = useState<string>(WORKSPACE_ROLES[0])

  // Only fetch when open to avoid unnecessary requests.
  const { data: workspacesData } = useQuery({
    queryKey: ["workspaces", { include: "member" }],
    queryFn: () => api.workspaces.list({ include: "member" }),
    enabled: open && scopeKind === "workspace",
  })

  const roles = scopeKind === "workspace" ? WORKSPACE_ROLES : PROJECT_ROLES

  const createM = useMutation({
    mutationFn: () =>
      api.tenant.groups.grants.create(groupId, {
        scope_kind: scopeKind,
        scope_id: scopeId,
        role,
      }),
    onSuccess: () => {
      toast.success("Role granted")
      reset()
      onCreated()
      onClose()
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Grant failed"),
  })

  const reset = () => {
    setScopeKind("workspace")
    setScopeId("")
    setRole(WORKSPACE_ROLES[0])
  }

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      reset()
      onClose()
    }
  }

  const handleScopeKindChange = (next: ScopeKind) => {
    setScopeKind(next)
    setScopeId("")
    setRole(next === "workspace" ? WORKSPACE_ROLES[0] : PROJECT_ROLES[0])
  }

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!scopeId || !role) return
    createM.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent data-testid="grant-role-dialog">
        <DialogHeader>
          <DialogTitle>Grant role at scope</DialogTitle>
          <DialogDescription>
            Members of this group inherit the selected role at the chosen
            scope.
          </DialogDescription>
        </DialogHeader>
        <form
          onSubmit={handleSubmit}
          className="flex flex-col gap-4"
          data-testid="grant-role-form"
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="grant-role-scope-kind">Scope kind</Label>
            <Select
              value={scopeKind}
              onValueChange={(v) => {
                if (v === "workspace" || v === "project") {
                  handleScopeKindChange(v)
                }
              }}
            >
              <SelectTrigger
                id="grant-role-scope-kind"
                data-testid="grant-role-scope-kind"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="workspace">Workspace</SelectItem>
                <SelectItem value="project">Project</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {scopeKind === "workspace" ? (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="grant-role-workspace">Workspace</Label>
              <Select
                value={scopeId}
                onValueChange={(v) => v && setScopeId(v)}
              >
                <SelectTrigger
                  id="grant-role-workspace"
                  data-testid="grant-role-scope-id"
                >
                  <SelectValue placeholder="Select a workspace…" />
                </SelectTrigger>
                <SelectContent>
                  {(workspacesData?.workspaces ?? []).map((w) => (
                    <SelectItem key={w.workspace_id} value={w.workspace_id}>
                      {w.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <div
              className="flex flex-col gap-1.5"
              data-testid="grant-role-project-scope-hint"
            >
              <Label htmlFor="grant-role-project">Project</Label>
              <Input
                id="grant-role-project"
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                placeholder="Project ID (cross-workspace picker coming soon)"
                data-testid="grant-role-scope-id"
              />
              <p className="text-xs text-muted-foreground">
                A cross-workspace project picker ships in a follow-up. For
                now, paste the project ID directly.
              </p>
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="grant-role-role">Role</Label>
            <Select
              value={role}
              onValueChange={(v) => v && setRole(v)}
            >
              <SelectTrigger
                id="grant-role-role"
                data-testid="grant-role-role"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {roles.map((r) => (
                  <SelectItem key={r} value={r}>
                    {r}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => handleOpenChange(false)}
              data-testid="grant-role-cancel"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={createM.isPending || !scopeId}
              data-testid="grant-role-submit"
            >
              Grant
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
