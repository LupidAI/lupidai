/**
 * Legacy revision diff route (UX-43 / W4-T5).
 *
 * The diff now lives on the revision detail page as the "Diff" tab
 * (`/revisions/[id]?tab=diff`), so one page answers "what changes / who
 * must act / is it safe". This route stays only so old links and
 * bookmarks keep working: it is a client redirect to the tab.
 */
"use client"

import { use, useEffect } from "react"
import { useRouter } from "next/navigation"

import { PageSkeleton } from "@/components/page-skeleton"

interface PageProps {
  params: Promise<{ ws: string; p: string; id: string }>
}

export default function RevisionDiffRedirectPage({ params }: PageProps) {
  const { ws, p, id } = use(params)
  const router = useRouter()

  useEffect(() => {
    router.replace(
      `/workspaces/${ws}/projects/${p}/revisions/${id}?tab=diff`,
    )
  }, [router, ws, p, id])

  return (
    <div data-testid="revision-diff-redirect">
      <PageSkeleton variant="content" />
    </div>
  )
}
