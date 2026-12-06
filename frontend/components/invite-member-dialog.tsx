"use client"

/**
 * Invite-member dialog.
 *
 * Email + role form. Used by both the workspace and project member admin
 * pages via `<MemberAdminTable>`. v1 uses plain HTML5 `<input type="email">`
 * validation; server-side validation remains the source of truth.
 */

import { useState } from "react"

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

type Props = {
  open: boolean
  onClose: () => void
  roles: readonly string[]
  onInvite: (email: string, role: string) => void
}

export function InviteMemberDialog({ open, onClose, roles, onInvite }: Props) {
  const [email, setEmail] = useState("")
  const [role, setRole] = useState<string>(roles[0] ?? "")

  // Reset local form state whenever the dialog re-opens.
  const handleOpenChange = (next: boolean) => {
    if (!next) {
      setEmail("")
      setRole(roles[0] ?? "")
      onClose()
    }
  }

  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!email || !role) return
    onInvite(email.trim(), role)
    setEmail("")
    setRole(roles[0] ?? "")
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent data-testid="invite-member-dialog">
        <DialogHeader>
          <DialogTitle>Invite member</DialogTitle>
          <DialogDescription>
            The operator must already exist in this tenant. Cross-tenant invites
            are not supported.
          </DialogDescription>
        </DialogHeader>
        <form
          onSubmit={handleSubmit}
          className="flex flex-col gap-4"
          data-testid="invite-member-form"
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="invite-member-email">Operator email</Label>
            <Input
              id="invite-member-email"
              type="email"
              required
              autoComplete="off"
              placeholder="operator@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              data-testid="invite-member-email"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="invite-member-role">Role</Label>
            <Select
              value={role}
              onValueChange={(v) => v && setRole(v)}
            >
              <SelectTrigger
                id="invite-member-role"
                data-testid="invite-member-role"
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
              data-testid="invite-member-cancel"
            >
              Cancel
            </Button>
            <Button type="submit" data-testid="invite-member-submit">
              Invite
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
