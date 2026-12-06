/**
 * Legacy endpoints scope type.
 *
 * The three-tab `<EndpointsShell>` (Health / Activity / Individual) was
 * folded into the Devices page in the UX overhaul (UX-22, W3-T7):
 * `/endpoints` now redirects to `…/devices`, the health band lives in
 * `components/endpoints/health-tab.tsx` (`<DeviceHealthBand>`), and the
 * per-device list is `<DevicesList>`. Only the scope type survives here
 * because `activity-tab.tsx` still imports it; delete both together.
 */
export type EndpointsScope = {
  kind: "project"
  workspaceId: string
  projectId: string
  agentId: string | undefined
}
