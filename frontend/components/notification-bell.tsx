"use client";

import { useCallback, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { Bell } from "lucide-react";

import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { scopeIdsFromPath } from "@/hooks/use-active-scope";
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary";
import { useAlertsStream } from "@/hooks/use-alerts-stream";
import { useScopeActions } from "@/hooks/use-workspace-badges-query";
import { api } from "@/lib/api";
import { humanizeAction } from "@/lib/humanize";
import { cn, formatDistanceToNow } from "@/lib/utils";
import type { Alert, AlertSeverity, HitlRequest } from "@/lib/types";

// Severity → dot colour. Mirrors the alerts console palette.
function severityDotClass(severity: AlertSeverity): string {
  switch (severity) {
    case "critical":
      return "bg-rose-500";
    case "warning":
      return "bg-amber-400";
    default:
      return "bg-sky-500";
  }
}

/**
 * Pending tool-call approvals for a workspace — the SAME query key + fn the
 * workspace Approvals page (`/workspaces/[ws]/approvals`) uses, so the top-bar
 * pill, the bell's Approvals section and the page itself always agree and
 * TanStack dedupes the fetch. `null` workspace → disabled (tenant scope).
 */
export function usePendingApprovals(workspaceId: string | null) {
  const wsId = workspaceId ?? "";
  // Ask only where the operator may read approvals (the same gate as the
  // workspace badges). Ungated, this shell query 403s for a workspace the
  // operator can see but not read, and an unmarked shell 403 blanks the page
  // with the access-denied panel.
  const actions = useScopeActions("workspace", wsId || null);
  const query = useQuery({
    queryKey: ["approvals-hitl", wsId],
    queryFn: () => api.workspaces.hitl.list(wsId),
    enabled: Boolean(wsId) && (actions?.has("WorkspaceHitlView") ?? false),
    // A widget, not page data: a 403 must not take over the page (R18). Every
    // observer of this shared key except the Approvals page itself is local.
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });
  const pending = useMemo<HitlRequest[]>(() => {
    const requests = query.data?.requests ?? [];
    return requests
      .filter((r) => r.status === "pending")
      .slice()
      .sort((a, b) => a.created_at.localeCompare(b.created_at));
  }, [query.data]);
  return { pending, count: pending.length, isLoading: query.isLoading };
}

const BELL_APPROVALS_LIMIT = 3;

/**
 * NotificationBell — inline top-bar affordance (lives in `AppTopBar`'s right
 * cluster, UX-24) surfacing the workspace's unacked alert count, with the
 * oldest pending approvals listed above the alerts.
 *
 * It REUSES the exact query the shell already runs
 * (`["alerts-recent-workspace", wsId]` → `api.workspaces.alerts.list(wsId,
 * { limit: 5 })`); TanStack Query dedupes by key, so this adds no second fetch.
 * `useAlertsStream` cache-busts that query so the badge + list update live.
 *
 * Badge scope: ALERTS only (unacked_count). Approvals have their own amber
 * pill in the top bar and are NOT folded into the bell badge.
 */
export function NotificationBell() {
  const pathname = usePathname() || "/";
  const { workspaceId, projectId } = useMemo(
    () => scopeIdsFromPath(pathname),
    [pathname],
  );

  // Controlled: the bell lives in the persistent dashboard layout, so an
  // uncontrolled popover would stay open across client-side navigation. State
  // is "the pathname it was opened on"; every link row closes it explicitly.
  // On a route change we reset that state DURING RENDER (React's "adjust
  // state when a prop changes" pattern — no effect, so no set-state-in-effect
  // lint). Merely deriving `open` from it is not enough: a stale `openedAt`
  // would make the dropdown reopen on its own after A→B→A (browser back).
  const [openedAt, setOpenedAt] = useState<string | null>(null);
  if (openedAt !== null && openedAt !== pathname) {
    setOpenedAt(null);
  }
  const open = openedAt !== null && openedAt === pathname;
  const setOpen = useCallback(
    (next: boolean) => setOpenedAt(next ? pathname : null),
    [pathname],
  );
  const close = useCallback(() => setOpenedAt(null), []);

  // Same query key + fn the shell uses — deduped, not double-fetched.
  const { data } = useQuery({
    queryKey: ["alerts-recent-workspace", workspaceId],
    queryFn: () => api.workspaces.alerts.list(workspaceId!, { limit: 5 }),
    enabled: workspaceId != null,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });

  // Live cache-bust. Needs a project scope for the (unused-here) project-list
  // invalidation; when not on a project route we skip opening the stream.
  useAlertsStream({
    workspaceId: workspaceId ?? "",
    projectId: projectId ?? "",
    enabled: workspaceId != null && projectId != null,
  });

  const { pending: pendingApprovals, count: approvalsCount } =
    usePendingApprovals(workspaceId);
  const oldestApprovals = pendingApprovals.slice(0, BELL_APPROVALS_LIMIT);

  // Agent names for the approvals rows (principle 7: names, not IDs). Only
  // fetched while there is something to label; falls back to a short id.
  const { data: agentsData } = useQuery({
    queryKey: ["workspace-agents-index", workspaceId],
    queryFn: () => api.workspaces.agents.list(workspaceId!, { limit: 200 }),
    enabled: workspaceId != null && oldestApprovals.length > 0,
    staleTime: 60_000,
  });
  const agentNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const a of agentsData?.agents ?? []) map.set(a.agent_id, a.name);
    return map;
  }, [agentsData]);
  const agentLabel = (agentId: string): string =>
    agentNames.get(agentId) ?? `Agent ${agentId.slice(0, 8)}`;

  const unacked = data?.unacked_count ?? 0;
  const recent: Alert[] = data?.alerts ?? [];
  const badgeLabel = unacked > 99 ? "99+" : String(unacked);

  const alertsHref = workspaceId ? `/workspaces/${workspaceId}/alerts` : null;
  const approvalsHref = workspaceId
    ? `/workspaces/${workspaceId}/approvals`
    : null;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        data-testid="notification-bell"
        aria-label={
          unacked > 0
            ? `Notifications — ${unacked} unresolved alert${unacked !== 1 ? "s" : ""}`
            : "Notifications"
        }
        className={cn(
          "relative flex size-8 shrink-0 items-center justify-center rounded-md",
          "text-fg-tertiary transition-colors duration-150",
          "hover:bg-accent hover:text-foreground",
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
        )}
      >
        <Bell className="size-[18px]" strokeWidth={1.75} />
        {unacked > 0 && (
          <span
            data-testid="notification-bell-badge"
            className="absolute -right-0.5 -top-0.5 inline-flex min-w-[16px] items-center justify-center rounded-full bg-rose-500 px-1 text-eyebrow font-semibold leading-[16px] text-white tabular-nums ring-2 ring-background"
          >
            {badgeLabel}
          </span>
        )}
      </PopoverTrigger>

      <PopoverContent
        data-testid="notification-dropdown"
        align="end"
        sideOffset={6}
        className="w-80 gap-0 p-0"
      >
        {approvalsHref && oldestApprovals.length > 0 && (
          <>
            <div
              className="flex items-center justify-between px-3.5 py-2.5"
              data-testid="notification-approvals-section"
            >
              <span className="text-body font-medium text-foreground">
                Approvals
              </span>
              <span className="text-meta text-muted-foreground tabular-nums">
                {approvalsCount} waiting
              </span>
            </div>
            <ul className="py-1">
              {oldestApprovals.map((req) => (
                <li key={req.request_id}>
                  <Link
                    href={approvalsHref}
                    data-testid="notification-approval-item"
                    onClick={close}
                    className="flex items-start gap-2.5 px-3.5 py-2.5 transition-colors duration-150 hover:bg-accent"
                  >
                    {/* Same status-warn token as the top-bar Approvals pill. */}
                    <span
                      aria-hidden
                      className="mt-1.5 size-1.5 shrink-0 rounded-full bg-status-warn-fg"
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-body text-foreground">
                        {agentLabel(req.agent_id)}
                      </span>
                      <span className="mt-0.5 block truncate text-meta text-muted-foreground">
                        {humanizeAction(req.action)} ·{" "}
                        {formatDistanceToNow(req.created_at)}
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
            <Link
              href={approvalsHref}
              onClick={close}
              className="block px-3.5 py-2 text-center text-body font-medium text-primary transition-colors duration-150 hover:bg-accent"
            >
              View all approvals
            </Link>
            <div className="h-px bg-foreground/[0.08]" />
          </>
        )}

        <div className="flex items-center justify-between px-3.5 py-2.5">
          <span className="text-body font-medium text-foreground">Alerts</span>
          {unacked > 0 && (
            <span className="text-meta text-muted-foreground tabular-nums">
              {unacked} unresolved
            </span>
          )}
        </div>

        <div className="h-px bg-foreground/[0.08]" />

        {recent.length === 0 ? (
          <p className="px-3.5 py-6 text-center text-body text-muted-foreground">
            No unresolved alerts
          </p>
        ) : (
          <ul className="max-h-80 overflow-y-auto py-1">
            {recent.map((alert) => {
              const itemHref = alertsHref
                ? `${alertsHref}?firing=${encodeURIComponent(alert.alert_id)}`
                : "#";
              return (
                <li key={alert.alert_id}>
                  <Link
                    href={itemHref}
                    data-testid="notification-item"
                    onClick={close}
                    className="flex items-start gap-2.5 px-3.5 py-2.5 transition-colors duration-150 hover:bg-accent"
                  >
                    <span
                      aria-hidden
                      className={cn(
                        "mt-1.5 size-1.5 shrink-0 rounded-full",
                        severityDotClass(alert.severity),
                      )}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-body text-foreground">
                        {alert.title}
                      </span>
                      <span className="mt-0.5 block text-meta text-muted-foreground">
                        {formatDistanceToNow(alert.ts)}
                      </span>
                    </span>
                  </Link>
                </li>
              );
            })}
          </ul>
        )}

        {alertsHref && (
          <>
            <div className="h-px bg-foreground/[0.08]" />
            <Link
              href={alertsHref}
              onClick={close}
              className="block px-3.5 py-2.5 text-center text-body font-medium text-primary transition-colors duration-150 hover:bg-accent"
            >
              View all alerts
            </Link>
          </>
        )}
      </PopoverContent>
    </Popover>
  );
}
