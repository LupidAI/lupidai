"use client"

/**
 * Project Add-ons page (UX-51). The route keeps its `/integrations` path so
 * bookmarks and the nav's `project-tab-integrations` hook keep working; the
 * page itself is titled "Add-ons". Wraps `<IntegrationsMarketplace>` so the
 * body lives in a component that can be unit-tested in isolation.
 */

import { useProjectContext } from "@/contexts/project-context"
import { IntegrationsMarketplace } from "@/components/integrations/marketplace"

export default function ProjectIntegrationsPage() {
  const { project } = useProjectContext()
  return (
    <div data-testid="project-integrations-page">
      <IntegrationsMarketplace projectId={project.project_id} />
    </div>
  )
}
