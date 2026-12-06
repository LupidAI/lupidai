"use client"

/**
 * Tenant groups list page.
 *
 * PageHeader + a Table of tenant groups (headers hidden at 0 rows — the
 * EmptyState explains what a group is for and offers "Create group"), with
 * a create dialog that POSTs
 * `{ name, description }` and navigates to the new group's detail page
 * on success. Backed by the shipped tenant-groups API
 * (`api.tenant.groups.list` / `.create` → `/tenant/groups`, CRUD in
 * `crates/agentum-api/src/routes/groups.rs`).
 */

import { useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { Plus } from "lucide-react"

import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { Button, buttonVariants } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { cn } from "@/lib/utils"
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
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"

export default function TenantGroupsPage() {
  const router = useRouter()
  const queryClient = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["groups"],
    queryFn: () => api.tenant.groups.list(),
  })

  const createM = useMutation({
    mutationFn: () =>
      api.tenant.groups.create({
        name: name.trim(),
        description: description.trim() || undefined,
      }),
    onSuccess: (g) => {
      queryClient.invalidateQueries({ queryKey: ["groups"] })
      // Group creation can shift cascade grants on every scope this
      // operator touches; flush the live action cache so `<ActionGate>`
      // re-evaluates.
      queryClient.invalidateQueries({ queryKey: ["me", "effective-actions"] })
      toast.success("Group created")
      setCreateOpen(false)
      setName("")
      setDescription("")
      router.push(`/tenant/groups/${g.group_id}`)
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Create failed"),
  })

  const handleCreateOpenChange = (next: boolean) => {
    if (!next) {
      setName("")
      setDescription("")
    }
    setCreateOpen(next)
  }

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!name.trim()) return
    createM.mutate()
  }

  const groups = data?.groups ?? []
  const openCreate = () => setCreateOpen(true)

  return (
    <div
      className="flex flex-col gap-6"
      data-testid="groups-list-page"
    >
      <PageHeader
        icon={ENTITY_ICONS.group}
        title="Groups"
        description="Bundle teammates and grant them a role on workspaces or projects in one step."
        testId="groups-header"
        primaryAction={
          groups.length > 0 || isLoading || isError ? (
            <Button onClick={openCreate} data-testid="groups-create-button">
              <Plus className="size-3.5" aria-hidden />
              Create group
            </Button>
          ) : undefined
        }
      />

      {isLoading ? (
        <div className="flex flex-col gap-2" data-testid="groups-list-loading" aria-busy="true">
          {[0, 1, 2].map((i) => (
            <Skeleton key={i} className="h-11 w-full" />
          ))}
        </div>
      ) : isError ? (
        <ErrorState
          title="Couldn't load groups"
          details={error}
          onRetry={() => refetch()}
          testId="groups-list-error"
        />
      ) : groups.length === 0 ? (
        <EmptyState
          variant="page"
          icon={ENTITY_ICONS.group}
          title="No groups yet"
          description="Grant a role to several teammates at once. For example: give the SRE team Operator on every endpoint project."
          primaryAction={{
            label: "Create group",
            icon: Plus,
            onClick: openCreate,
            testId: "groups-create-button",
          }}
          testId="groups-list-empty"
        />
      ) : (
        <Table data-testid="groups-list-table">
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Description</TableHead>
              <TableHead>Created by</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="w-px" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {groups.map((g) => (
              <TableRow key={g.group_id} data-testid={`group-row-${g.group_id}`}>
                <TableCell className="font-medium">
                  <Link
                    href={`/tenant/groups/${g.group_id}`}
                    className="text-foreground hover:underline underline-offset-4"
                  >
                    {g.name}
                  </Link>
                </TableCell>
                <TableCell className="text-fg-secondary max-w-md truncate">
                  {g.description || <span className="text-fg-tertiary">—</span>}
                </TableCell>
                <TableCell className="text-fg-secondary">
                  {g.created_by_email}
                </TableCell>
                <TableCell className="text-fg-secondary tabular-nums">
                  {new Date(g.created_at).toLocaleDateString()}
                </TableCell>
                <TableCell className="text-right">
                  <Link
                    href={`/tenant/groups/${g.group_id}`}
                    className={cn(buttonVariants({ variant: "ghost", size: "sm" }))}
                    data-testid={`group-open-${g.group_id}`}
                  >
                    Open
                  </Link>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      <Dialog open={createOpen} onOpenChange={handleCreateOpenChange}>
        <DialogContent data-testid="groups-create-dialog">
          <DialogHeader>
            <DialogTitle>Create group</DialogTitle>
            <DialogDescription>
              After creating it, add teammates and grant the group a role
              on workspaces or projects.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={handleSubmit}
            className="flex flex-col gap-4"
            data-testid="groups-create-form"
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="groups-create-name">Name</Label>
              <Input
                id="groups-create-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. SRE team"
                data-testid="groups-create-name"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="groups-create-description">
                Description (optional)
              </Label>
              <Textarea
                id="groups-create-description"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What this group is for…"
                data-testid="groups-create-description"
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => handleCreateOpenChange(false)}
                data-testid="groups-create-cancel"
              >
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={createM.isPending}
                data-testid="groups-create-submit"
              >
                Create
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}
