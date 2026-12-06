"use client"

import { signOut } from "next-auth/react"
import { ShieldAlert } from "lucide-react"
import { Button } from "@/components/ui/button"

/**
 * GR-14F holding page for sessions with no tenant claim. proxy.ts redirects
 * every non-API navigation here while the session is unprovisioned; API calls
 * get a structured 403 instead. The session itself stays valid so the user
 * can sign out (or sign back in after an admin assigns their tenant).
 *
 * Dev escape hatch: set LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK=true in
 * frontend/.env.local to restore the pre-GR-14F system-tenant coercion for an
 * unprovisioned bootstrap Zitadel admin. Dev-only; never enable in production.
 *
 * Lives OUTSIDE the (dashboard) route group so the dashboard shell does not
 * fire authenticated queries that would now 403. `signOut` from
 * next-auth/react POSTs to /api/auth/signout, which is public via
 * PUBLIC_PREFIXES — no SessionProvider required.
 */
export default function UnprovisionedPage() {
  return (
    <div
      className="flex min-h-screen flex-col items-center justify-center gap-4 p-12 text-center"
      data-testid="unprovisioned-screen"
    >
      <ShieldAlert className="h-12 w-12 text-muted-foreground" aria-hidden />
      <h1 className="text-xl font-semibold">Account not provisioned</h1>
      <p className="text-muted-foreground max-w-md">
        Your account has no tenant assigned, so the console cannot show any
        data. Ask an administrator to assign your tenant (the
        <code className="mx-1">agentum_tenant_id</code> metadata key in
        Zitadel), then sign out and back in.
      </p>
      <Button
        onClick={() => signOut({ callbackUrl: "/login" })}
        data-testid="unprovisioned-signout"
      >
        Sign out
      </Button>
    </div>
  )
}
