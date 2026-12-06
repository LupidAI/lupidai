"use client"

/**
 * Legacy project addons page.
 *
 * Folded into the project-nested `/workspaces/{ws}/projects/{p}/integrations`
 * page — integrations are project-only, and the global `/integrations` URL
 * was deleted. This file redirects so the legacy `/addons` URL keeps working
 * for one release.
 */

import { useEffect } from "react"
import { useParams, useRouter } from "next/navigation"

export default function ProjectAddonsPage() {
  const params = useParams<{ ws: string; p: string }>()
  const router = useRouter()
  const wsId = params?.ws
  const pId = params?.p

  useEffect(() => {
    if (!wsId || !pId) return
    router.replace(`/workspaces/${wsId}/projects/${pId}/integrations`)
  }, [router, wsId, pId])

  if (!wsId || !pId) return null
  return (
    <div
      className="flex items-center justify-center text-sm text-muted-foreground"
      data-testid="redirect-to-marketplace"
    >
      Redirecting to Integrations…
    </div>
  )
}
