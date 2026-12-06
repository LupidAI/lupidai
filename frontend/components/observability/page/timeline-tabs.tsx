"use client";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { RiskSelf } from "@/lib/types";
import { ShieldHealthTab } from "./tabs/shield-health-tab";
import type { Tab } from "./use-observability-state";

type Scope = "tenant" | "workspace" | "project" | "fleet";

interface Props {
  tab: Tab;
  onTabChange: (tab: Tab) => void;
  incidentsContent: React.ReactNode;
  signalContent: React.ReactNode;
  allContent: React.ReactNode;
  counts: { incidents: number; signal: number; all: number };
  /**
   * Scope-aware tab set:
   *   - tenant → only Device health (no workspaceId for incidents/signal/all).
   *   - workspace / project / fleet → Device health + Incidents/Signal/All.
   *   - project → also exposes an Agents placeholder tab.
   * Defaults to `workspace` for backwards-compat with pre-Task-4.2 callers.
   */
  scope?: Scope;
  riskSelf?: RiskSelf;
  workspaceId?: string;
  projectId?: string;
  fleetId?: string;
}

export function TimelineTabs({
  tab,
  onTabChange,
  incidentsContent,
  signalContent,
  allContent,
  counts,
  scope = "workspace",
  riskSelf,
}: Props) {
  const showTimeline = scope !== "tenant";
  const showAgents = scope === "project";

  return (
    <Tabs
      value={tab}
      onValueChange={(v) => onTabChange(v as Tab)}
      className="flex h-full flex-col"
    >
      <TabsList className="border-b border-border bg-transparent justify-start gap-1 px-2">
        <TabsTrigger value="shield" data-testid="tab-trigger-shield">
          Device health
        </TabsTrigger>
        {showTimeline && (
          <>
            <TabsTrigger value="incidents" data-testid="tab-trigger-incidents">
              Incidents{" "}
              <span className="ml-1 text-muted-foreground">
                ({counts.incidents})
              </span>
            </TabsTrigger>
            <TabsTrigger value="signal" data-testid="tab-trigger-signal">
              Signal{" "}
              <span className="ml-1 text-muted-foreground">
                ({counts.signal})
              </span>
            </TabsTrigger>
            <TabsTrigger value="all" data-testid="tab-trigger-all">
              All events{" "}
              <span className="ml-1 text-muted-foreground">({counts.all})</span>
            </TabsTrigger>
          </>
        )}
        {showAgents && (
          <TabsTrigger value="agents" data-testid="tab-trigger-agents">
            Agents
          </TabsTrigger>
        )}
      </TabsList>
      <TabsContent value="shield" className="flex-1 overflow-y-auto">
        {riskSelf ? <ShieldHealthTab self={riskSelf} /> : null}
      </TabsContent>
      {showTimeline && (
        <>
          <TabsContent value="incidents" className="flex-1 overflow-y-auto">
            {incidentsContent}
          </TabsContent>
          <TabsContent value="signal" className="flex-1 overflow-y-auto">
            {signalContent}
          </TabsContent>
          <TabsContent value="all" className="flex-1 overflow-y-auto">
            {allContent}
          </TabsContent>
        </>
      )}
      {showAgents && (
        <TabsContent value="agents" className="flex-1 overflow-y-auto">
          <div data-testid="agents-tab-placeholder">Agents (coming soon)</div>
        </TabsContent>
      )}
    </Tabs>
  );
}
