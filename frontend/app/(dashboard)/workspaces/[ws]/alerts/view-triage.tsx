"use client";

/**
 * Workspace alerts — Triage view (UX overhaul W6-T7).
 *
 * A severity-sorted queue of every alert in the window, with inline
 * Acknowledge / Snooze 1h / Resolve. Each entry is the shared
 * `AlertListRow` (scope="workspace") — the same row the project alerts page
 * uses — with the triage actions alongside.
 *
 * Data wiring:
 *   - `useWorkspaceAlerts({ limit: 200 })` — the whole window.
 *   - POST `/api/v1/firings/:id/{ack|snooze|resolve}` via one `useMutation`
 *     (variant carried as `kind`). On success the workspace alerts list is
 *     invalidated so the row transitions on the next refetch.
 *
 * Narrowing is shared with the Overview (`narrowAlertRows` in
 * `view-overview.tsx`) because `useWorkspaceAlerts` returns `unknown` while
 * the wire shapes stabilise.
 *
 * The scope row is a partial filter: only "Whole workspace" is wired to
 * `setScope` (it is the only kind without an id). The project / fleet /
 * device chips are indicators — they light up when the URL already targets
 * that kind; picking a specific entity happens from the Overview heatmap or
 * hierarchy strip.
 */

import { useMemo } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BellOff, CheckCheck, Eye } from "lucide-react";
import { toast } from "sonner";

import { AlertListRow } from "@/components/alerts/alert-list-row";
import type { AlertsSeverityFilter } from "@/components/alerts/alerts-toolbar";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { severityRank } from "@/lib/status";
import { cn } from "@/lib/utils";

import type { AlertsUrlState } from "./_hooks/useAlertsUrlState";
import { useWorkspaceAlerts } from "./_hooks/useWorkspaceAlerts";
import {
  AlertRowsSkeleton,
  FilteredByRbacBanner,
  getFilteredByRbac,
  matchesSeverity,
  narrowAlertRows,
  toListRowAlert,
  useWorkspaceProjectNames,
  workspaceRowLinks,
} from "./view-overview";

const CHIP_KINDS = [
  { kind: "workspace", label: "Whole workspace" },
  { kind: "project", label: "Project" },
  { kind: "fleet", label: "Fleet" },
  { kind: "endpoint", label: "Device" },
] as const;

// ─── Mutation handler ────────────────────────────────────────────────────────

type TriageActionKind = "ack" | "snooze" | "resolve";

const ACTION_DONE: Record<TriageActionKind, string> = {
  ack: "Alert acknowledged",
  snooze: "Alert snoozed for 1 hour",
  resolve: "Alert resolved",
};

async function triageAction(
  firing: string,
  action: TriageActionKind,
): Promise<unknown> {
  const res = await fetch(`/api/v1/firings/${firing}/${action}`, {
    method: "POST",
  });
  if (!res.ok) {
    throw new Error(`Couldn't update the alert (${res.status})`);
  }
  return res.json();
}

// ─── View ────────────────────────────────────────────────────────────────────

export function ViewTriage({
  ws,
  url,
  severity = "all",
}: {
  ws: string;
  url: AlertsUrlState;
  /** Toolbar severity filter. */
  severity?: AlertsSeverityFilter;
}) {
  const alertsQ = useWorkspaceAlerts({
    ws,
    scope: url.scope,
    window: url.window,
    limit: 200,
  });
  const qc = useQueryClient();
  const projectNames = useWorkspaceProjectNames(ws);

  const action = useMutation({
    mutationFn: ({
      firing,
      kind,
    }: {
      firing: string;
      kind: TriageActionKind;
    }) => triageAction(firing, kind),
    onSuccess: (_data, vars) => {
      toast.success(ACTION_DONE[vars.kind]);
      return qc.invalidateQueries({ queryKey: ["alerts", "workspace", ws] });
    },
    onError: (err: unknown) =>
      toast.error(err instanceof Error ? err.message : "Couldn't update the alert"),
  });

  const sorted = useMemo(
    () =>
      narrowAlertRows(alertsQ.data)
        .filter((r) => matchesSeverity(r, severity))
        .sort((a, b) => severityRank(b.severity) - severityRank(a.severity)),
    [alertsQ.data, severity],
  );

  const pendingId = action.isPending ? action.variables?.firing : undefined;

  return (
    <div className="space-y-3" data-testid="triage">
      {/* Scope indicator chips */}
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Scope">
        <span className="font-sans text-meta text-fg-tertiary">Scope</span>
        {CHIP_KINDS.map(({ kind, label }) => {
          const active = url.scope.kind === kind;
          return (
            <button
              key={kind}
              type="button"
              data-testid={`chip-${kind}`}
              data-active={active || undefined}
              aria-pressed={active}
              title={
                kind === "workspace" || active
                  ? undefined
                  : "Pick a project, fleet or device from the Overview heatmap or hierarchy strip"
              }
              className={cn(
                "h-6 rounded-full border px-2.5 font-sans text-meta font-medium transition-colors",
                active
                  ? "border-primary/40 bg-primary/10 text-primary"
                  : "border-border text-fg-secondary hover:text-foreground",
              )}
              onClick={() => {
                // Only the workspace chip is wired to setScope; the other
                // kinds need an entity id which the user picks elsewhere
                // (overview heatmap / scope strip).
                if (kind === "workspace") {
                  url.setScope({ kind: "workspace" });
                }
              }}
            >
              {label}
            </button>
          );
        })}
      </div>

      <FilteredByRbacBanner visible={getFilteredByRbac(alertsQ.data)} />

      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-card">
        {alertsQ.isLoading ? (
          <AlertRowsSkeleton rows={4} />
        ) : sorted.length === 0 ? (
          <EmptyState
            variant="panel"
            tone="success"
            title="Nothing to triage"
            description={
              severity === "all"
                ? "No alerts in this window need attention."
                : "No alerts at this severity. Clear the severity filter to see the rest."
            }
            testId="triage-empty"
          />
        ) : (
          <div className="divide-y divide-border/60">
            {sorted.map((a) => {
              const busy = pendingId === a.alert_id;
              return (
                <div
                  key={a.alert_id}
                  data-testid={`triage-row-${a.alert_id}`}
                  className="flex flex-col gap-1 pr-4 md:flex-row md:items-center"
                >
                  <AlertListRow
                    alert={toListRowAlert(a)}
                    scope="workspace"
                    className="min-w-0 flex-1"
                    {...workspaceRowLinks(ws, a, projectNames)}
                  />
                  <div className="flex shrink-0 items-center gap-1.5 pb-2.5 pl-4 md:pb-0 md:pl-0">
                    <Button
                      variant="outline"
                      size="xs"
                      data-testid={`ack-${a.alert_id}`}
                      disabled={busy}
                      onClick={() => action.mutate({ firing: a.alert_id, kind: "ack" })}
                    >
                      <Eye aria-hidden />
                      Acknowledge
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      data-testid={`snooze-${a.alert_id}`}
                      disabled={busy}
                      onClick={() => action.mutate({ firing: a.alert_id, kind: "snooze" })}
                    >
                      <BellOff aria-hidden />
                      Snooze 1h
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      data-testid={`resolve-${a.alert_id}`}
                      disabled={busy}
                      onClick={() => action.mutate({ firing: a.alert_id, kind: "resolve" })}
                    >
                      <CheckCheck aria-hidden />
                      Resolve
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
