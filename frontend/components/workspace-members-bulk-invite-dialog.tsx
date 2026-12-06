"use client"

/**
 * Bulk-invite dialog for workspace members.
 *
 * Paste a list of operator emails (comma / space / semicolon / newline
 * separated), pick ONE role, and invite them all. There is NO backend bulk
 * endpoint — this loops the existing single-invite POST
 * (`api.workspaces.members.invite`) over the parsed list via
 * `Promise.allSettled`, so a partial failure (e.g. one operator not in the
 * tenant) does not abort the rest. Per-email success/failure is reported,
 * then the members query is invalidated so the table reflects the new rows.
 *
 * Lives alongside the single-invite flow (`<InviteMemberDialog/>` via
 * `<MemberAdminTable/>`); this is the "many at once" affordance.
 */

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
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
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"

type Props = {
  open: boolean
  onClose: () => void
  workspaceId: string
  /** Role options for this scope. */
  roles: readonly string[]
}

/** Split on commas, semicolons, and any whitespace (incl. newlines); drop empties + dups. */
function parseEmails(raw: string): string[] {
  const seen = new Set<string>()
  for (const token of raw.split(/[\s,;]+/)) {
    const email = token.trim()
    if (email) seen.add(email)
  }
  return [...seen]
}

export function WorkspaceMembersBulkInviteDialog({
  open,
  onClose,
  workspaceId,
  roles,
}: Props) {
  const queryClient = useQueryClient()
  const [emailsRaw, setEmailsRaw] = useState("")
  const [role, setRole] = useState<string>(roles[0] ?? "")

  const emails = useMemo(() => parseEmails(emailsRaw), [emailsRaw])

  const reset = () => {
    setEmailsRaw("")
    setRole(roles[0] ?? "")
  }

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      reset()
      onClose()
    }
  }

  const bulkInvite = useMutation({
    mutationFn: async () => {
      const results = await Promise.allSettled(
        emails.map((email) =>
          api.workspaces.members.invite(workspaceId, {
            operator_email: email,
            role,
          }),
        ),
      )
      const succeeded: string[] = []
      const failed: Array<{ email: string; reason: string }> = []
      results.forEach((res, i) => {
        const email = emails[i]
        if (res.status === "fulfilled") {
          succeeded.push(email)
        } else {
          const reason =
            res.reason instanceof Error ? res.reason.message : "invite failed"
          failed.push({ email, reason })
        }
      })
      return { succeeded, failed }
    },
    onSuccess: ({ succeeded, failed }) => {
      // Refresh the table regardless — some rows may have landed.
      queryClient.invalidateQueries({
        queryKey: ["workspaces", workspaceId, "members"],
      })

      if (succeeded.length > 0) {
        toast.success(
          `Invited ${succeeded.length} ${succeeded.length === 1 ? "operator" : "operators"}.`,
        )
      }
      if (failed.length > 0) {
        toast.error(
          `${failed.length} failed: ${failed
            .map((f) => `${f.email} (${f.reason})`)
            .join("; ")}`,
        )
      }
      if (failed.length === 0) {
        handleOpenChange(false)
      }
    },
    onError: (e) =>
      toast.error(e instanceof Error ? e.message : "Bulk invite failed"),
  })

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent data-testid="workspace-bulk-invite-dialog">
        <DialogHeader>
          <DialogTitle>Bulk invite members</DialogTitle>
          <DialogDescription>
            Paste operator emails (comma, space, or newline separated). Each is
            invited with the role below via a separate request; partial
            failures are reported per-email.
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="bulk-invite-emails">Operator emails</Label>
            <Textarea
              id="bulk-invite-emails"
              rows={6}
              placeholder={"alice@example.com\nbob@example.com, carol@example.com"}
              value={emailsRaw}
              onChange={(e) => setEmailsRaw(e.target.value)}
              data-testid="workspace-bulk-invite-emails"
            />
            <p className="text-sm text-muted-foreground">
              Will invite {emails.length}{" "}
              {emails.length === 1 ? "operator" : "operators"}.
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="bulk-invite-role">Role</Label>
            <Select value={role} onValueChange={(v) => v && setRole(v)}>
              <SelectTrigger
                id="bulk-invite-role"
                data-testid="workspace-bulk-invite-role"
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
        </div>
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => handleOpenChange(false)}
            data-testid="workspace-bulk-invite-cancel"
          >
            Cancel
          </Button>
          <Button
            type="button"
            disabled={emails.length === 0 || !role || bulkInvite.isPending}
            onClick={() => bulkInvite.mutate()}
            data-testid="workspace-bulk-invite-submit"
          >
            Invite {emails.length}{" "}
            {emails.length === 1 ? "operator" : "operators"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
