/**
 * R95-3 — workspace alerts page fixes:
 *   - recent-firing rows link to a real route (resolver page → project page)
 *   - the resolver redirects via `GET /workspaces/:ws/firings/:id`
 *   - heatmap sentinel / project-id labels are human
 *   - "1 alert" pluralisation; legacy risk envelope never shows "0 alerts"
 */
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

const replace = vi.fn();
vi.mock("next/navigation", () => ({
  useParams: () => ({ ws: "ws-1", firing_id: "al-1" }),
  useRouter: () => ({ replace, push: vi.fn() }),
}));
const firingDetail = vi.fn();
vi.mock("@/lib/api", () => ({
  api: {
    workspaceAlerts: { firingDetail: (...a: unknown[]) => firingDetail(...a) },
  },
}));

import ResolverPage from "../[firing_id]/page";
import {
  firingHref,
  alertsLabel,
  devicesLabel,
  heatmapAxisLabel,
} from "../_components/labels";
import { HeatmapPanel } from "../_components/HeatmapPanel";
import { RecentFiringsList } from "../_components/RecentFiringsList";
import { ScopeStrip } from "../_components/ScopeStrip";
import { TimelinePanel } from "../_components/TimelinePanel";

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

beforeEach(() => {
  replace.mockReset();
  firingDetail.mockReset();
});

describe("R95-3 firing links", () => {
  it("rows without project_id link to the workspace resolver route", () => {
    render(
      <RecentFiringsList
        ws="ws-1"
        loading={false}
        alerts={[
          {
            alert_id: "al-1",
            severity: "high",
            title: "Blocked curl",
            rule_id: "",
            project_id: "",
            device_id: "",
            first_seen_at: new Date().toISOString(),
          },
        ]}
      />,
    );
    expect(screen.getByTestId("firing-row-al-1")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/alerts/al-1",
    );
    expect(firingHref("ws-1", "al-1", "p-9")).toBe("/workspaces/ws-1/projects/p-9/alerts/al-1");
  });

  it("resolver redirects to the project firing page when the firing has a project", async () => {
    firingDetail.mockResolvedValue({ alert_id: "al-1", project_id: "p-9" });
    wrap(<ResolverPage />);
    await waitFor(() =>
      expect(replace).toHaveBeenCalledWith("/workspaces/ws-1/projects/p-9/alerts/al-1"),
    );
    expect(firingDetail).toHaveBeenCalledWith("ws-1", "al-1");
  });

  it("resolver shows a fallback (not a 404) for an unbound firing", async () => {
    firingDetail.mockResolvedValue({ alert_id: "al-1", project_id: null });
    wrap(<ResolverPage />);
    expect(await screen.findByTestId("firing-resolver-fallback")).toHaveTextContent(
      "Workspace-scope alert",
    );
    expect(replace).not.toHaveBeenCalled();
  });
});

describe("R95-3 labels", () => {
  it("pluralises counts (labels helper + timeline total in alerts)", () => {
    expect(alertsLabel(1)).toBe("1 alert");
    expect(alertsLabel(2)).toBe("2 alerts");
    expect(devicesLabel(1)).toBe("1 device");
    expect(devicesLabel(2)).toBe("2 devices");
    render(
      <TimelinePanel
        loading={false}
        data={{
          window: "24h",
          bucket: "hour",
          prev_period_ratio: null,
          buckets: [{ bucket_start: "2026-10-11T00:00:00Z", critical: 0, high: 1, medium: 0, low: 0 }],
        }}
      />,
    );
    expect(screen.getByText("1 alert")).toBeInTheDocument();
  });

  it("heatmap shows friendly labels for __unknown_rule__ and project ids", () => {
    const pid = "5f0c2a1e-1111-4222-8333-944455556666";
    expect(heatmapAxisLabel("__unknown_rule__")).toBe("No rule");
    render(
      <HeatmapPanel
        loading={false}
        dim="a"
        onDimChange={() => {}}
        onCellClick={() => {}}
        projectNames={{ [pid]: "ec2-endpoint" }}
        data={{
          dim: "projects-rules",
          window: "7d",
          cells: [{ x: "__unknown_rule__", y: pid, count: 1 }],
          meta: { filtered_by_rbac: false, x_axis_total: 1, y_axis_total: 1 },
        }}
      />,
    );
    expect(screen.getByText("No rule")).toBeInTheDocument();
    expect(screen.getByText("ec2-endpoint")).toBeInTheDocument();
    expect(screen.queryByText("__unknown_rule__")).toBeNull();
    expect(screen.queryByText(pid)).toBeNull();
  });

  it("scope strip hides an unknown (null) alert count instead of showing 0", () => {
    wrap(
      <ScopeStrip
        ws="ws-1"
        onSelect={() => {}}
        data={{
          workspace: { name: "Default", risk_score: 0, band: "low", firings: null },
          projects: [],
          fleets: [],
        }}
      />,
    );
    expect(screen.getByTestId("scope-tile-workspace")).not.toHaveTextContent(/firings?/);
    expect(screen.getByTestId("scope-tile-workspace")).not.toHaveTextContent(/\d+ alerts?/);
  });
});
