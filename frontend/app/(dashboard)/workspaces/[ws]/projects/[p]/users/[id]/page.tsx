"use client"

/**
 * /users/[id] — thin route per U01b "Resolved decisions §3". Renders the
 * UserDrawer's content full-screen for deep-linking. A richer profile
 * layout (cross-agent view, per-user cohort chart) is parked as a v1.1
 * follow-up once usage patterns are observable.
 */

import { use } from "react"
import { PageOpener } from "@/components/page-opener"
import { UserDrawer } from "@/components/users/user-drawer"

interface PageProps {
  params: Promise<{ id: string; ws: string; p: string }>
}

export default function UserDetailPage({ params }: PageProps) {
  const { id, ws, p } = use(params)

  return (
    <div className="space-y-4">
      <PageOpener
        eyebrow={["FLEET", "USERS"]}
        title="User detail"
        description="Canonical identity, IP history, and recent sessions."
      />
      <div
        className="bg-card border border-border rounded-md p-4"
        data-testid="user-detail-page"
      >
        <UserDrawer wsId={ws} pId={p} agentUserId={id} mode="page" />
      </div>
    </div>
  )
}
