"use client"

/**
 * Single-row component for one push principal.
 *
 * Used by the active and revoked lists on the push-principals settings
 * page. The Revoke button is hidden when `principal.revoked_at != null`
 * (revoked rows are immutable). Revoke confirmation is handled by an
 * AlertDialog in the parent page so that the modal state lives next to
 * the mutation hook — this component only emits the user's revoke intent.
 */

import { Trash2 } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import type { PushPrincipal } from "@/lib/types"

interface PrincipalCardProps {
  principal: PushPrincipal
  /** `true` when the operator's role allows revoking principals. */
  canRevoke: boolean
  /** Fired when the operator clicks Revoke; parent shows the confirm modal. */
  onRevoke: (principal: PushPrincipal) => void
}

function fmtTs(iso: string | null | undefined): string {
  if (!iso) return "—"
  try {
    const d = new Date(iso)
    return d.toLocaleString()
  } catch {
    return iso
  }
}

export function PrincipalCard({ principal, canRevoke, onRevoke }: PrincipalCardProps) {
  const isRevoked = principal.revoked_at != null
  const rowTestId = `push-principal-row-${encodeURIComponent(principal.oidc_iss)}-${encodeURIComponent(
    principal.oidc_sub_pattern,
  )}`

  return (
    <tr
      data-testid={rowTestId}
      data-revoked={isRevoked ? "true" : "false"}
      className="border-b border-border last:border-b-0"
    >
      <td className="px-3 py-2 align-top text-body font-mono text-fg-secondary">
        {principal.oidc_iss}
      </td>
      <td className="px-3 py-2 align-top text-body font-mono text-fg-secondary break-all">
        {principal.oidc_sub_pattern}
      </td>
      <td className="px-3 py-2 align-top text-body text-fg-secondary">
        {principal.description ?? (
          <span className="text-muted-foreground">—</span>
        )}
      </td>
      <td className="px-3 py-2 align-top text-meta text-muted-foreground">
        {principal.created_by}
      </td>
      <td className="px-3 py-2 align-top text-meta text-muted-foreground whitespace-nowrap">
        {fmtTs(principal.created_at)}
      </td>
      {isRevoked && (
        <td className="px-3 py-2 align-top text-meta text-muted-foreground whitespace-nowrap">
          {fmtTs(principal.revoked_at)}
        </td>
      )}
      {!isRevoked && (
        <td className="px-3 py-2 align-top text-right">
          {canRevoke ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => onRevoke(principal)}
              data-testid={`push-principal-revoke-${encodeURIComponent(principal.oidc_iss)}-${encodeURIComponent(
                principal.oidc_sub_pattern,
              )}`}
              aria-label={`Revoke ${principal.oidc_sub_pattern}`}
            >
              <Trash2 className="h-4 w-4" />
              <span className="ml-1">Revoke</span>
            </Button>
          ) : (
            <Tooltip>
              <TooltipTrigger
                render={(props) => (
                  <span
                    {...props}
                    className="inline-flex"
                    data-testid={`push-principal-revoke-disabled-${encodeURIComponent(principal.oidc_iss)}-${encodeURIComponent(
                      principal.oidc_sub_pattern,
                    )}`}
                  >
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled
                      aria-label="Revoke disabled"
                    >
                      <Trash2 className="h-4 w-4" />
                      <span className="ml-1">Revoke</span>
                    </Button>
                  </span>
                )}
              />
              <TooltipContent>
                Requires ProjectAdmin role to manage push principals
              </TooltipContent>
            </Tooltip>
          )}
        </td>
      )}
    </tr>
  )
}
