"use client"

/**
 * `/agents` — "where are my agents?" (UX-29, W2-T7).
 *
 * The agent inventory is workspace-scoped (`/workspaces/[ws]/agents`), so
 * this top-level URL (the palette's "Agents", old bookmarks) forwards to the
 * last-visited workspace's Agents page, or to the workspace picker when no
 * workspace has been visited yet. It used to be a `next.config` redirect to
 * `/workspaces`, which dropped the operator on the picker every time.
 *
 * Client component on purpose: the last workspace is read with
 * `readLastWorkspaceClient()` (cookie, then localStorage). The page
 * skeleton keeps the chrome steady for the one frame before the redirect.
 *
 * `/agents/[id]` (the agent deep-link resolver) is a separate route and is
 * not affected.
 */

import { useEffect } from "react"
import { useRouter } from "next/navigation"

import { PageSkeleton } from "@/components/page-skeleton"
import { readLastWorkspaceClient } from "@/lib/nav/last-workspace"

export default function AgentsRedirectPage() {
  const router = useRouter()

  useEffect(() => {
    const ws = readLastWorkspaceClient()
    router.replace(ws ? `/workspaces/${ws}/agents` : "/workspaces")
  }, [router])

  return <PageSkeleton testId="agents-redirect" />
}
