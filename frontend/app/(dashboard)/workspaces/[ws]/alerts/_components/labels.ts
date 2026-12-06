/**
 * R95-3 — shared human labels for the workspace alerts page.
 */

/** "1 alert" / "2 alerts" — the UI says Alerts, never "firings" (glossary). */
export function alertsLabel(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? "alert" : "alerts"}`;
}

/** "1 device" / "2 devices" — enrolled devices in a project. */
export function devicesLabel(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? "device" : "devices"}`;
}

/** Server sentinel for firings with no rule binding (system / legacy rows). */
export const UNKNOWN_RULE = "__unknown_rule__";
/** Server sentinel for workspace-scope firings (no project binding). */
export const WORKSPACE_SCOPE = "__workspace__";

/**
 * Human label for a heatmap axis value. Project ids resolve through
 * `projectNames`; sentinels get plain-language text; anything else falls
 * back to a short id so a raw 36-char UUID never fills the row header.
 */
export function heatmapAxisLabel(
  value: string,
  projectNames: Record<string, string> = {},
): string {
  if (value === UNKNOWN_RULE) return "No rule";
  if (value === WORKSPACE_SCOPE) return "Workspace scope";
  const name = projectNames[value];
  if (name) return name;
  return /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(value) ? `${value.slice(0, 8)}…` : value;
}

/** `project_id` from a `GET /workspaces/:ws/firings/:id` body, if bound. */
export function firingProjectId(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  const pid = (body as Record<string, unknown>).project_id;
  return typeof pid === "string" && pid.length > 0 ? pid : null;
}

/**
 * Href for a recent-firings row. The workspace alerts list does not carry
 * `project_id`, so unbound rows go through the
 * `/workspaces/:ws/alerts/:id` resolver page, which looks the firing up and
 * redirects to the project-scoped detail page.
 */
export function firingHref(ws: string, alertId: string, projectId?: string | null): string {
  const w = encodeURIComponent(ws);
  const a = encodeURIComponent(alertId);
  return projectId
    ? `/workspaces/${w}/projects/${encodeURIComponent(projectId)}/alerts/${a}`
    : `/workspaces/${w}/alerts/${a}`;
}
