"use client";

/**
 * Workspace alerts — All alerts view (UX overhaul W6-T7).
 *
 * A flat, sortable list of every alert in the selected window, plus a CSV
 * export link (disabled, with a tooltip, while the list is empty). Each entry is the shared `AlertListRow` (scope="workspace"),
 * so the workspace and project lists read the same way.
 *
 * Sort is client-side over the rows already loaded via `useWorkspaceAlerts`
 * (up to `limit: 200` rows in one request — same as Triage). Three modes:
 * severity (critical first), rule (lexicographic) and newest (default).
 *
 * The CSV link points at the BFF, which proxies to
 * `GET /api/v1/workspaces/:ws/alerts`. The backend handler does not yet
 * honour `?format=csv` (follow-up on `routes/workspace_alerts.rs`), so the
 * link falls back to a JSON download until it does; the frontend is wired so
 * the follow-up only needs to flip the response body.
 */

import { useMemo, useState } from "react";
import { ArrowDownWideNarrow, Download } from "lucide-react";

import { AlertListRow } from "@/components/alerts/alert-list-row";
import type { AlertsSeverityFilter } from "@/components/alerts/alerts-toolbar";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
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

type SortKey = "severity" | "fired" | "rule";

const SORTS: ReadonlyArray<{ key: SortKey; label: string }> = [
  { key: "fired", label: "Newest" },
  { key: "severity", label: "Severity" },
  { key: "rule", label: "Rule" },
];

export function ViewAll({
  ws,
  url,
  severity = "all",
}: {
  ws: string;
  url: AlertsUrlState;
  /** Toolbar severity filter. */
  severity?: AlertsSeverityFilter;
}) {
  const [sort, setSort] = useState<SortKey>("fired");
  const q = useWorkspaceAlerts({
    ws,
    scope: url.scope,
    window: url.window,
    limit: 200,
  });
  const projectNames = useWorkspaceProjectNames(ws);

  const allRows = useMemo(() => narrowAlertRows(q.data), [q.data]);
  const rows = useMemo(() => {
    const filtered = allRows.filter((r) => matchesSeverity(r, severity));
    return filtered.sort((a, b) => {
      switch (sort) {
        case "severity":
          return severityRank(b.severity) - severityRank(a.severity);
        case "rule":
          return a.rule_id.localeCompare(b.rule_id);
        default:
          return (b.last_seen_at || b.first_seen_at).localeCompare(a.last_seen_at || a.first_seen_at);
      }
    });
  }, [allRows, severity, sort]);

  const csvHref = `/api/v1/workspaces/${ws}/alerts?format=csv&window=${url.window}`;
  // Nothing to export while loading or when the window is empty (W6P-T1).
  // The export covers the whole window (it ignores the severity filter), so
  // it keys off the unfiltered rows.
  const exportDisabled = q.isLoading || allRows.length === 0;

  return (
    <div className="space-y-3" data-testid="all">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2" role="group" aria-label="Sort alerts">
          <ArrowDownWideNarrow className="size-3.5 text-fg-tertiary" aria-hidden />
          <span className="font-sans text-meta text-fg-tertiary">Sort by</span>
          <div className="inline-flex rounded-md bg-muted p-0.5">
            {SORTS.map((s) => (
              <button
                key={s.key}
                type="button"
                data-testid={`sort-${s.key}`}
                aria-pressed={sort === s.key}
                onClick={() => setSort(s.key)}
                className={cn(
                  "rounded-[5px] px-2 py-0.5 font-sans text-meta font-medium transition-colors",
                  sort === s.key
                    ? "bg-background text-foreground shadow-xs"
                    : "text-fg-secondary hover:text-foreground",
                )}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
        {exportDisabled ? (
          <Tooltip>
            {/* span wrapper — disabled buttons don't fire pointer events. */}
            <TooltipTrigger render={<span className="inline-flex" tabIndex={0} />}>
              <Button variant="outline" size="sm" data-testid="csv-export" disabled>
                <Download aria-hidden />
                Export CSV
              </Button>
            </TooltipTrigger>
            <TooltipContent>
              {q.isLoading ? "Loading alerts…" : "No alerts in this window to export"}
            </TooltipContent>
          </Tooltip>
        ) : (
          <Button
            variant="outline"
            size="sm"
            data-testid="csv-export"
            nativeButton={false}
            render={<a href={csvHref} />}
          >
            <Download aria-hidden />
            Export CSV
          </Button>
        )}
      </div>

      <FilteredByRbacBanner visible={getFilteredByRbac(q.data)} />

      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-card">
        {q.isLoading ? (
          <AlertRowsSkeleton rows={5} />
        ) : rows.length === 0 ? (
          <EmptyState
            variant="panel"
            tone="success"
            title="No alerts in this window"
            description={
              severity === "all"
                ? "Try a wider window to see older alerts."
                : "No alerts at this severity. Clear the severity filter to see the rest."
            }
            testId="all-empty"
          />
        ) : (
          <div className="divide-y divide-border/60">
            {rows.map((r) => (
              <AlertListRow
                key={r.alert_id}
                alert={toListRowAlert(r)}
                scope="workspace"
                testId={`all-row-${r.alert_id}`}
                {...workspaceRowLinks(ws, r, projectNames)}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
