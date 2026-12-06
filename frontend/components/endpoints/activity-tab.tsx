"use client"
/**
 * Endpoints › Activity tab (R12c, issue #4 item 2): the shared
 * <EventExplorer> forced to the endpoint plane for this project — every
 * endpoint event kind plus central's device lifecycle events
 * (`device_enrolled`, `device_silent`, …), filtered on the server. Device
 * events carry no agent id, so this view is never narrowed by agent.
 */
import { EventExplorer } from "@/components/events/event-explorer"
import type { EndpointsScope } from "@/components/endpoints/endpoints-shell"

interface ActivityTabProps {
  scope: EndpointsScope
  routeBase: string
}

export function ActivityTab({ scope }: ActivityTabProps): React.JSX.Element {
  return (
    <EventExplorer
      scope={{ kind: "project", workspaceId: scope.workspaceId, projectId: scope.projectId }}
      forcedFilters={{ planes: ["endpoint"] }}
      title="Endpoint activity"
      testId="endpoints-activity"
    />
  )
}
