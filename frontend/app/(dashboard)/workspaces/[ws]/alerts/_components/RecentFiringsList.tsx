"use client";

/**
 * RecentFiringsList — Task 7.4.
 *
 * Renders up to 5 most recent alert firings as severity-coloured rows. Each
 * row is a `<Link>` that navigates to the per-alert detail view; project-
 * scoped alerts route through `/projects/<id>/alerts/<aid>`, workspace-
 * scoped / unbound alerts (no project_id — the live list route never sends
 * it) route through the `/workspaces/<ws>/alerts/<aid>` resolver page, which
 * looks the firing up and redirects to the project page (R95-3).
 *
 * The scope is rendered via `ScopeBreadcrumb` (Task 7.2) — passing an empty
 * workspace token so the breadcrumb only shows the project/endpoint pills
 * (or the italic "— workspace scope" hint when both are absent).
 */

import Link from "next/link";

import { firingHref } from "./labels";
import { ScopeBreadcrumb } from "./ScopeBreadcrumb";

export interface AlertRow {
  alert_id: string;
  severity: string;
  title: string;
  rule_id: string;
  project_id: string;
  device_id: string;
  first_seen_at: string;
}

const SEV_BG: Record<string, string> = {
  critical: "border-red-500 bg-red-50",
  high: "border-orange-500",
  medium: "border-amber-500",
  low: "border-green-500",
};

const SEV_BADGE: Record<string, string> = {
  critical: "bg-red-600",
  high: "bg-orange-600",
  medium: "bg-amber-600",
  low: "bg-green-600",
};

function timeAgo(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime();
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function RecentFiringsList({
  ws,
  alerts,
  loading,
}: {
  ws: string;
  alerts: AlertRow[] | undefined;
  loading: boolean;
}) {
  if (loading || !alerts) {
    return <div className="text-sm text-muted-foreground">Loading…</div>;
  }
  if (alerts.length === 0) {
    return (
      <div className="rounded-lg border p-6 text-center text-sm italic text-muted-foreground">
        No firings in this window. Workspace is healthy.
      </div>
    );
  }
  return (
    <div className="space-y-1">
      {alerts.slice(0, 5).map((a) => {
        const href = firingHref(ws, a.alert_id, a.project_id);
        return (
          <Link
            key={a.alert_id}
            href={href}
            data-testid={`firing-row-${a.alert_id}`}
            className={`flex items-center gap-2 px-3 py-2 rounded border-l-2 ${SEV_BG[a.severity] ?? ""}`}
          >
            <span
              className={`text-meta text-white px-1.5 rounded ${SEV_BADGE[a.severity] ?? "bg-gray-600"}`}
            >
              {a.severity.toUpperCase()}
            </span>
            <span className="font-semibold text-sm">
              {a.title || a.rule_id}
            </span>
            <ScopeBreadcrumb
              workspace=""
              project={a.project_id || undefined}
              endpoint={a.device_id || undefined}
            />
            <span className="ml-auto text-xs text-muted-foreground">
              {timeAgo(a.first_seen_at)}
            </span>
          </Link>
        );
      })}
    </div>
  );
}
