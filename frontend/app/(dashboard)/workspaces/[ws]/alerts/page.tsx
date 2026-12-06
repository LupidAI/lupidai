"use client";

/**
 * Workspace alerts (UX overhaul W6-T7).
 *
 *   PageHeader  "Alerts" + Overview | Triage | All alerts
 *   AlertsToolbar scope="workspace"  (window + severity — the same toolbar
 *                                     the project alerts page uses)
 *   the active view
 *
 * The view and window live in the URL via `useAlertsUrlState`; the severity
 * filter is the `?severity=` param, read and written here.
 */

import { useCallback } from "react";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";

import {
  AlertsToolbar,
  isAlertsSeverityFilter,
  type AlertsSeverityFilter,
} from "@/components/alerts/alerts-toolbar";
import { PageHeader } from "@/components/page-header";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useWorkspaceContext } from "@/contexts/workspace-context";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import { normalizeSeverity } from "@/lib/status";

import { useAlertsUrlState, type ViewMode } from "./_hooks/useAlertsUrlState";
import { ViewOverview } from "./view-overview";
import { ViewTriage } from "./view-triage";
import { ViewAll } from "./view-all";

const VIEW_MODES: ReadonlyArray<{ id: ViewMode; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "triage", label: "Triage" },
  { id: "all", label: "All alerts" },
];

function isViewMode(value: string): value is ViewMode {
  return VIEW_MODES.some((m) => m.id === value);
}

/** `?severity=` → filter; accepts legacy vocabularies (warn → high, …). */
function parseSeverity(raw: string | null): AlertsSeverityFilter {
  if (!raw) return "all";
  if (isAlertsSeverityFilter(raw)) return raw;
  return normalizeSeverity(raw) ?? "all";
}

export default function WorkspaceAlertsPage() {
  const params = useParams<{ ws: string }>();
  const ws = params?.ws ?? "";
  const url = useAlertsUrlState();
  const { workspace } = useWorkspaceContext();

  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const severity = parseSeverity(searchParams.get("severity"));
  const setSeverity = useCallback(
    (next: AlertsSeverityFilter) => {
      const qs = new URLSearchParams(searchParams.toString());
      if (next === "all") qs.delete("severity");
      else qs.set("severity", next);
      const q = qs.toString();
      router.replace(q ? `${pathname}?${q}` : pathname);
    },
    [router, pathname, searchParams],
  );

  return (
    <div className="flex flex-col gap-4" data-testid="workspace-alerts-page">
      <PageHeader
        icon={ENTITY_ICONS.alert}
        title="Alerts"
        description="Alerts across every project in this workspace — triage here or open one for the full story."
        testId="workspace-alerts-header"
        tabs={
          <Tabs
            value={url.view}
            onValueChange={(v) => {
              const next = String(v);
              if (isViewMode(next)) url.setView(next);
            }}
          >
            <TabsList data-testid="alerts-view-mode-toggle" aria-label="Alerts view">
              {VIEW_MODES.map((m) => (
                <TabsTrigger key={m.id} value={m.id} data-testid={`alerts-view-${m.id}`}>
                  {m.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        }
      />

      {/* `alerts-window-picker` is kept as the wrapper id for existing
          selectors; the window control is the toolbar's first group. */}
      <div data-testid="alerts-window-picker">
        <AlertsToolbar
          scope="workspace"
          window={url.window}
          onWindowChange={url.setWindow}
          severity={severity}
          onSeverityChange={setSeverity}
        />
      </div>

      <div className="min-h-[400px]">
        {url.view === "overview" && (
          <ViewOverview ws={ws} url={url} severity={severity} workspaceName={workspace.name} />
        )}
        {url.view === "triage" && <ViewTriage ws={ws} url={url} severity={severity} />}
        {url.view === "all" && <ViewAll ws={ws} url={url} severity={severity} />}
      </div>
    </div>
  );
}
