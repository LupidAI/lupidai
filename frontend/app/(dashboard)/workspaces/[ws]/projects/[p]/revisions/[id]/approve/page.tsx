/**
 * Legacy revision approve route (UX-43 / W4-T5).
 *
 * The signing ceremony now lives on the revision detail page as the
 * "Signature" tab (`/revisions/[id]?tab=sign`). This route stays only so
 * old links (e.g. the workspace Approvals queue) keep working: it is a
 * client redirect to the tab.
 */
"use client"

import { use, useEffect } from "react"
import { useRouter } from "next/navigation"

import { PageSkeleton } from "@/components/page-skeleton"

interface PageProps {
  params: Promise<{ ws: string; p: string; id: string }>
}

export default function RevisionApproveRedirectPage({ params }: PageProps) {
  const { ws, p, id } = use(params)
  const router = useRouter()

  useEffect(() => {
    router.replace(
      `/workspaces/${ws}/projects/${p}/revisions/${id}?tab=sign`,
    )
  }, [router, ws, p, id])

  return (
    <div data-testid="revision-approve-redirect">
      <PageSkeleton variant="content" />
    </div>
  )
}
