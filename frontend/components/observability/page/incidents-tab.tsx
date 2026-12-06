"use client";

/**
 * IncidentsTab (Task 2.1) — observability page tab body that lists
 * incident clusters (rolled-up firings) for the current scope. Each
 * row renders timestamp · severity dot · endpoint · agent · event
 * count + a sequence summary line; clicking the row hands the id
 * back to the parent for side-panel opening.
 *
 * Backend route extension (`group_by=incident` returning `{incidents,
 * count}`) is tracked under R41. The component ships against the
 * documented shape ahead of the wire-up.
 *
 * Until R41 lands there is no `GET /alerts` route at all in
 * `crates/agentum-api` (alerts are listed under
 * `/workspaces/:ws/alerts` and `/workspaces/:ws/projects/:p/alerts`, neither
 * of which accepts `group_by`), so the request 404s on every Home / posture
 * load and Chrome logs a console error regardless of how the JS handles it.
 * The query is therefore gated behind `NEXT_PUBLIC_INCIDENT_GROUPING=1`;
 * when unset the tab renders a quiet "not available yet" line and makes no
 * request. Flip the flag once the backend ships.
 */

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import type { Incident } from "@/lib/types";

/** True once the R41 backend route exists on this deployment. Read at render
 *  time (not module scope) so tests can toggle it with `vi.stubEnv`. */
export function isIncidentGroupingEnabled(): boolean {
  return process.env.NEXT_PUBLIC_INCIDENT_GROUPING === "1";
}

interface Props {
  workspaceId: string;
  projectId: string | null;
  filters: {
    since: string;
    until?: string | null;
    fleet: string[];
    endpoint: string[];
    kind: string[];
  };
  onIncidentClick: (id: string) => void;
}

export function IncidentsTab({
  workspaceId,
  projectId,
  filters,
  onIncidentClick,
}: Props) {
  const enabled = isIncidentGroupingEnabled();
  const { data, isLoading } = useQuery({
    enabled,
    queryKey: ["incidents", workspaceId, projectId, filters],
    queryFn: () =>
      api.alerts.listIncidents({
        workspace_id: workspaceId,
        project_id: projectId ?? undefined,
        since: filters.since,
        until: filters.until ?? undefined,
        fleet: filters.fleet,
        endpoint: filters.endpoint,
        kind: filters.kind,
      }),
    refetchInterval: 30_000,
    retry: false,
  });

  if (!enabled) {
    return (
      <p
        className="p-4 text-sm text-muted-foreground"
        data-testid="incidents-unavailable"
      >
        Incident grouping isn&apos;t available yet.
      </p>
    );
  }

  if (isLoading) {
    return (
      <p className="p-4 text-sm text-muted-foreground">Loading incidents…</p>
    );
  }

  const incidents: Incident[] = data?.incidents ?? [];
  if (incidents.length === 0) {
    return (
      <p className="p-4 text-sm text-muted-foreground">
        No incidents in this window.
      </p>
    );
  }

  return (
    <ul className="divide-y divide-border font-mono text-xs">
      {incidents.map((i) => (
        <li key={i.id}>
          <button
            type="button"
            data-testid={`incident-row-${i.id}`}
            onClick={() => onIncidentClick(i.id)}
            className="w-full px-3 py-2 text-left hover:bg-muted/40"
          >
            <div className="flex items-center gap-2">
              <SeverityDot s={i.severity} />
              <span>{new Date(i.ts).toLocaleTimeString()}</span>
              <span className="font-sans">{i.endpoint}</span>
              <span className="text-muted-foreground">
                · {i.agent} · {i.event_count} events
              </span>
            </div>
            <div className="pl-5 text-muted-foreground">{i.sequence}</div>
          </button>
        </li>
      ))}
    </ul>
  );
}

function SeverityDot({ s }: { s: string }) {
  const c =
    s === "critical" || s === "high"
      ? "bg-red-500"
      : s === "medium" || s === "low"
        ? "bg-yellow-500"
        : s === "hitl"
          ? "bg-blue-500"
          : "bg-green-500";
  return <span className={`inline-block h-2 w-2 rounded-full ${c}`} />;
}
