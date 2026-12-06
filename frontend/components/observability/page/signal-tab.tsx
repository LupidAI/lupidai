"use client";

/**
 * SignalTab (Task 2.2) — observability page tab body that lists "signal"
 * audit events (deny / anomaly / HITL / state-change) reverse-
 * chronologically for the current scope. Clicking a row hands the
 * `(event_id, firing_id?)` pair back to the parent for side-panel
 * opening or detail navigation.
 *
 * Data: `api.signalEvents()` which:
 *   - workspace-scoped path: `GET /workspaces/:ws/audit/events?signal=true&…`
 *     (server-side filter on the workspace_audit route — see Task 2.2
 *     backend addition in `crates/agentum-api/src/routes/workspace_audit.rs`)
 *   - project-scoped path: same client call, server-side filter is a
 *     stop-gap (the helper post-filters client-side); the workspace
 *     route is the load-bearing one for the observability page.
 *
 * Reshape lives in `lib/api.ts::signalEvents` + `projectEventToSignal`
 * so SignalTab does not depend on the raw `AuditEvent` shape.
 */

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import type { SignalEvent } from "@/lib/types";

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
  onEventClick: (id: string, firingId: string | null) => void;
}

export function SignalTab({
  workspaceId,
  projectId,
  filters,
  onEventClick,
}: Props) {
  const { data, isLoading } = useQuery({
    queryKey: ["signal", workspaceId, projectId, filters],
    queryFn: () =>
      api.signalEvents({
        workspace_id: workspaceId,
        project_id: projectId,
        since: filters.since,
        until: filters.until,
        fleet: filters.fleet,
        endpoint: filters.endpoint,
        kind: filters.kind,
      }),
    refetchInterval: 30_000,
    retry: false,
  });

  if (isLoading) {
    return <p className="p-4 text-sm text-muted-foreground">Loading…</p>;
  }

  const items: SignalEvent[] = data?.items ?? [];
  if (items.length === 0) {
    return (
      <p className="p-4 text-sm text-muted-foreground">
        No signal events in this window.
      </p>
    );
  }

  return (
    <ul className="divide-y divide-border font-mono text-xs">
      {items.map((e) => (
        <li key={e.id}>
          <button
            type="button"
            data-testid={`signal-row-${e.id}`}
            onClick={() => onEventClick(e.id, e.firing_id)}
            className="w-full px-3 py-2 text-left hover:bg-muted/40"
          >
            <span className="text-muted-foreground">
              {new Date(e.ts).toLocaleTimeString()}
            </span>{" "}
            <span className={kindColor(e.kind)}>● {e.kind}</span>{" "}
            <span>{e.endpoint}</span>{" "}
            <span>· {e.summary}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function kindColor(k: SignalEvent["kind"]): string {
  switch (k) {
    case "deny":
      return "text-red-400";
    case "anom":
      return "text-yellow-400";
    case "hitl":
      return "text-blue-400";
    default:
      return "text-green-400";
  }
}
