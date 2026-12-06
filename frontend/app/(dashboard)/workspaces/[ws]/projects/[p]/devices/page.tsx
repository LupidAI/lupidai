"use client"

/**
 * `/devices` for endpoint-kind projects (UX-40, W3-T7).
 *
 * The project layout (`../layout.tsx`) is a Client Component that
 * server-fetches the `Project` record and exposes it via
 * `useProjectContext()`. We re-check `project.kind` here so a stale
 * sidebar link from an SDK project doesn't render an empty devices
 * surface against a launcher backend that will 400 on every call.
 *
 * Everything on the page — header, health band, engine-settings summary +
 * sheet, the grouped list and the enroll sheet — lives in `<DevicesList>`,
 * which owns the shared device query. It reads `?state=` / `?enroll=`
 * through `useSearchParams`, hence the Suspense boundary (Next.js 16
 * client-page rule).
 */

import { Suspense } from "react"
import { notFound } from "next/navigation"

import { DevicesList } from "@/components/devices/devices-list"
import { PageSkeleton } from "@/components/page-skeleton"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"

export default function ProjectDevicesPage() {
  const { project } = useProjectContext()
  const { workspace } = useWorkspaceContext()

  if (project.kind !== "endpoint") {
    notFound()
  }

  return (
    <Suspense fallback={<PageSkeleton variant="content" />}>
      <DevicesList
        workspaceId={workspace.workspace_id}
        projectId={project.project_id}
      />
    </Suspense>
  )
}
