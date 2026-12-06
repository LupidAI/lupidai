"use client"

/**
 * Tenant group detail page.
 *
 * PageHeader (eyebrow link back to Groups, group name, description, meta
 * "N members · M grants") with Delete in the ⋯ overflow behind a typed
 * confirmation, then the Members / Grants / Settings tabs. Each tab is a
 * separate client component under `components/groups/`; rename and
 * description edits stay in the Settings tab (UX-62, W6-T2).
 *
 * The header reads the same query keys the tabs use
 * (`["groups", id]`, `["groups", id, "members"|"grants"]`), so the counts
 * share one cache entry per resource and refresh when a tab mutates.
 */

import { use, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useSession } from "next-auth/react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronLeft, Trash2 } from "lucide-react"
import { toast } from "sonner"

import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { ErrorState } from "@/components/error-state"
import { GroupGrantsTab } from "@/components/groups/group-grants-tab"
import { GroupMembersTab } from "@/components/groups/group-members-tab"
import { GroupSettingsTab } from "@/components/groups/group-settings-tab"
import { PageHeader } from "@/components/page-header"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/tabs"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

export default function GroupDetailPage({
  params,
}: {
  params: Promise<{ id: string }>
}) {
  const { id } = use(params)
  const router = useRouter()
  const queryClient = useQueryClient()
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id ?? ""
  const { actions } = useEffectiveActions({ kind: "tenant", id: tenantId })
  const canManage = actions?.has("TenantGroupCreate") ?? false
  const canDelete = actions?.has("TenantGroupDelete") ?? false
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false)

  const groupQ = useQuery({
    queryKey: ["groups", id],
    queryFn: () => api.tenant.groups.get(id),
  })
  const membersQ = useQuery({
    queryKey: ["groups", id, "members"],
    queryFn: () => api.tenant.groups.members.list(id),
  })
  const grantsQ = useQuery({
    queryKey: ["groups", id, "grants"],
    queryFn: () => api.tenant.groups.grants.list(id),
  })

  const deleteM = useMutation({
    mutationFn: () => api.tenant.groups.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["groups"] })
      // Deleting a group drops every role inherited through it.
      queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
      toast.success("Group deleted")
      router.push("/tenant/groups")
    },
  })

  const group = groupQ.data
  const memberCount = membersQ.data?.members.length
  const grantCount = grantsQ.data?.grants.length

  const metaParts: string[] = []
  if (memberCount !== undefined) metaParts.push(plural(memberCount, "member", "members"))
  if (grantCount !== undefined) metaParts.push(plural(grantCount, "grant", "grants"))

  const deleteConsequence: string[] = [
    "Removes the group and everyone's membership in it.",
    "Members lose any roles they had only through this group.",
  ]
  if (grantCount && grantCount > 0) {
    deleteConsequence.push(
      `This group still has ${plural(grantCount, "grant", "grants")}. Remove them on the Grants tab first — deletion is refused while grants exist.`,
    )
  }

  return (
    <div data-testid="group-detail-page" className="flex flex-col gap-6">
      <PageHeader
        icon={ENTITY_ICONS.group}
        testId="group-detail-header"
        eyebrow={
          <Link
            href="/tenant/groups"
            className="inline-flex items-center gap-0.5 hover:text-foreground transition-colors"
            data-testid="group-detail-back"
          >
            <ChevronLeft className="size-3" aria-hidden />
            Groups
          </Link>
        }
        title={
          group ? (
            <span data-testid="group-detail-title">{group.name}</span>
          ) : groupQ.isLoading ? (
            <Skeleton className="h-7 w-48" data-testid="group-detail-title-loading" />
          ) : (
            "Group"
          )
        }
        description={group?.description || undefined}
        meta={
          metaParts.length > 0 ? (
            <span data-testid="group-detail-meta">{metaParts.join(" · ")}</span>
          ) : undefined
        }
        overflowLabel="Group actions"
        overflowActions={
          group
            ? [
                {
                  label: "Delete group",
                  icon: Trash2,
                  destructive: true,
                  disabled: !canDelete,
                  onSelect: () => setConfirmDeleteOpen(true),
                  testId: "group-detail-delete",
                },
              ]
            : undefined
        }
      />

      {groupQ.isError ? (
        <ErrorState
          title="Couldn't load this group"
          description="It may have been deleted, or the server didn't answer. Retry, or go back to Groups."
          details={groupQ.error}
          onRetry={() => groupQ.refetch()}
          testId="group-detail-error"
        />
      ) : (
        <Tabs defaultValue="members">
          <TabsList>
            <TabsTrigger value="members" data-testid="group-tab-members">
              Members
            </TabsTrigger>
            <TabsTrigger value="grants" data-testid="group-tab-grants">
              Grants
            </TabsTrigger>
            <TabsTrigger value="settings" data-testid="group-tab-settings">
              Settings
            </TabsTrigger>
          </TabsList>
          <TabsContent value="members">
            <GroupMembersTab groupId={id} canManage={canManage} />
          </TabsContent>
          <TabsContent value="grants">
            <GroupGrantsTab groupId={id} canManage={canManage} />
          </TabsContent>
          <TabsContent value="settings">
            <GroupSettingsTab
              groupId={id}
              canManage={canManage}
              canDelete={canDelete}
            />
          </TabsContent>
        </Tabs>
      )}

      {group && (
        <ConfirmActionDialog
          open={confirmDeleteOpen}
          onOpenChange={setConfirmDeleteOpen}
          title={`Delete ${group.name}?`}
          consequence={deleteConsequence}
          confirmLabel="Delete group"
          tone="danger"
          typedConfirm={group.name}
          applies="now"
          pending={deleteM.isPending}
          onConfirm={() => deleteM.mutateAsync()}
          testId="group-delete-dialog"
        />
      )}
    </div>
  )
}
