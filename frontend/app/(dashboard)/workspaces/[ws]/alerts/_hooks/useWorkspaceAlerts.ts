"use client";

/**
 * Task 7.1 — workspace-scoped alerts list query.
 *
 * Powers the All/Triage tabs on the workspace alerts page. The query key
 * is namespaced on `ws` so cross-workspace caches never collide; an
 * optional scope (project / fleet / endpoint) is serialised into the key
 * verbatim so changing the scope produces a fresh cache slot rather than
 * mutating an existing one.
 */

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

import type { Scope, Window } from "./useAlertsUrlState";

/** Encode a {@link Scope} for the backend `?scope=` query param. */
function scopeToParam(s: Scope): string | undefined {
  return s.kind === "workspace" ? undefined : `${s.kind}:${s.id}`;
}

export interface UseWorkspaceAlertsArgs {
  ws: string;
  scope: Scope;
  window: Window;
  limit?: number;
}

export function useWorkspaceAlerts(args: UseWorkspaceAlertsArgs) {
  const { ws, scope, window, limit = 50 } = args;
  const scopeParam = scopeToParam(scope);
  return useQuery({
    queryKey: ["alerts", "workspace", ws, { scope: scopeParam, window, limit }],
    queryFn: () =>
      api.workspaceAlerts.list(ws, { scope: scopeParam, window, limit }),
    staleTime: 15_000,
  });
}
