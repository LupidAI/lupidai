/**
 * Task 7.5 — ViewOverview composition tests.
 *
 * Mocks `globalThis.fetch` (mirrors the established convention in
 * `hooks.test.ts` from Task 7.1 and `frontend/lib/__tests__/
 * api-posture-series.test.ts`; the repo does not bundle `nock` as a
 * frontend dev-dep even though the plan text suggests it).
 *
 * Each test seeds the four upstream endpoints the view fans out to:
 *   - GET /api/v1/workspaces/:ws/risk      (hierarchy tiles)
 *   - GET /api/v1/workspaces/:ws/alerts    (recent firings list)
 *   - GET /api/v1/workspaces/:ws/alerts/heatmap
 *   - GET /api/v1/workspaces/:ws/alerts/timeline
 *
 * The risk-hierarchy fixture uses the future `{ workspace, projects,
 * fleets }` shape — that's what the backend will land once the
 * follow-up ticket extends `GET /workspaces/:ws/risk`. Until then the
 * production hook degrades gracefully to band-only tiles via the
 * `adaptRiskHierarchy` legacy-shape path.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, type ReactNode } from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ViewOverview } from "../view-overview";
import type { AlertsUrlState } from "../_hooks/useAlertsUrlState";

// jsdom does not ship EventSource. ViewOverview now subscribes to a
// workspace alerts SSE stream via `useWorkspaceAlertsStream` (a thin
// wrapper over the canonical `useSseStream`, which listens via
// `addEventListener`); without this stub the constructor would throw
// "EventSource is not defined" on mount.
class FakeEventSource {
  static CLOSED = 2;
  onopen: (() => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  readyState = 0;
  closed = false;
  constructor(public url: string) {}
  addEventListener(): void {}
  close(): void {
    this.closed = true;
  }
}
vi.stubGlobal(
  "EventSource",
  FakeEventSource as unknown as typeof EventSource,
);

// ─── next/navigation mock (Link uses it under the hood) ───────────────────────
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/alerts",
  useSearchParams: () => new URLSearchParams(),
  useParams: () => ({ ws: "ws-1" }),
}));

// ─── Wrapper + fixtures ───────────────────────────────────────────────────────

function makeWrapper() {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
    },
  });
  return function Wrapper({ children }: { children: ReactNode }) {
    return createElement(QueryClientProvider, { client: qc }, children);
  };
}

function makeUrlState(overrides?: Partial<AlertsUrlState>): AlertsUrlState {
  return {
    view: "overview",
    window: "7d",
    heatmap: "a",
    scope: { kind: "workspace" },
    setView: vi.fn(),
    setWindow: vi.fn(),
    setHeatmap: vi.fn(),
    setScope: vi.fn(),
    ...overrides,
  };
}

interface FakeBody {
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
}

function ok(body: unknown): FakeBody {
  return { ok: true, status: 200, json: () => Promise.resolve(body) };
}

const RISK_HIERARCHY = {
  workspace: {
    name: "Engineering",
    risk_score: 87,
    band: "high",
    firings: 14,
    delta: 12,
  },
  projects: [
    {
      id: "p1",
      name: "prod-api",
      risk_score: 72,
      band: "medium",
      firings: 8,
      endpoints: 4,
    },
  ],
  fleets: [
    {
      id: "f1",
      name: "eu-laptops",
      risk_score: 91,
      band: "high",
      firings: 4,
      healthy: 18,
      total: 22,
    },
  ],
};

const ALERTS_LIST_ONE = {
  alerts: [
    {
      alert_id: "a1",
      severity: "high",
      title: "Cedar deny rate > 50/min",
      rule_id: "r1",
      project_id: "p1",
      device_id: "",
      first_seen_at: new Date(Date.now() - 60_000).toISOString(),
    },
  ],
  next_cursor: null,
  meta: { filtered_by_rbac: false, total_after_filter: 1 },
};

const ALERTS_LIST_EMPTY = {
  alerts: [],
  next_cursor: null,
  meta: { filtered_by_rbac: false, total_after_filter: 0 },
};

const HEATMAP_EMPTY = {
  dim: "projects-rules",
  window: "7d",
  cells: [],
  meta: { filtered_by_rbac: false, x_axis_total: 0, y_axis_total: 0 },
};

const HEATMAP_ONE_CELL = {
  dim: "projects-rules",
  window: "7d",
  cells: [{ x: "rule-cedar-deny", y: "p1", count: 12 }],
  meta: { filtered_by_rbac: false, x_axis_total: 1, y_axis_total: 1 },
};

const TIMELINE_EMPTY = {
  window: "7d",
  bucket: "day",
  buckets: [],
  prev_period_ratio: null,
};

/**
 * Route a fetched URL to one of the four canned bodies. The hook layer
 * appends a query string to the alerts/heatmap/timeline endpoints so we
 * match on `pathname` only.
 */
function routeFetch(url: string, bodies: {
  risk: unknown;
  alerts: unknown;
  heatmap: unknown;
  timeline: unknown;
}): FakeBody {
  if (url.includes("/risk")) return ok(bodies.risk);
  if (url.includes("/alerts/heatmap")) return ok(bodies.heatmap);
  if (url.includes("/alerts/timeline")) return ok(bodies.timeline);
  if (url.includes("/alerts")) return ok(bodies.alerts);
  return ok({});
}

let fetchSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
    (input) =>
      Promise.resolve(
        routeFetch(typeof input === "string" ? input : String(input), {
          risk: RISK_HIERARCHY,
          alerts: ALERTS_LIST_ONE,
          heatmap: HEATMAP_EMPTY,
          timeline: TIMELINE_EMPTY,
        }) as unknown as Response,
      ),
  );
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── Tests ────────────────────────────────────────────────────────────────────

describe("ViewOverview", () => {
  it("renders ScopeStrip, HeatmapPanel, TimelinePanel, and RecentFiringsList", async () => {
    render(<ViewOverview ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    // Workspace tile populated from the hierarchy response.
    await waitFor(() =>
      expect(screen.getByText("Engineering")).toBeInTheDocument(),
    );

    // Project tile from the children list.
    expect(screen.getByText("prod-api")).toBeInTheDocument();
    expect(screen.getByTestId("scope-tile-project-p1")).toBeInTheDocument();

    // Fleet tile.
    expect(screen.getByText("eu-laptops")).toBeInTheDocument();

    // Heatmap tabs are present (component always mounts; loading state is OK).
    expect(screen.getByTestId("heatmap-tab-a")).toBeInTheDocument();

    // Recent firings — at least one row from the seeded list.
    await waitFor(() =>
      expect(screen.getByTestId("firing-row-a1")).toBeInTheDocument(),
    );

    // "View all in Triage queue" link.
    const triageLink = screen.getByTestId("view-triage-link");
    expect(triageLink).toBeInTheDocument();
    expect(triageLink.getAttribute("href")).toBe("?view=triage&window=7d");
  });

  it("renders the empty-state copy when no firings are returned", async () => {
    // Override the default mock to return zero firings.
    fetchSpy.mockImplementation((input: unknown) =>
      Promise.resolve(
        routeFetch(typeof input === "string" ? input : String(input), {
          risk: RISK_HIERARCHY,
          alerts: ALERTS_LIST_EMPTY,
          heatmap: HEATMAP_EMPTY,
          timeline: TIMELINE_EMPTY,
        }) as unknown as Response,
      ),
    );

    render(<ViewOverview ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await waitFor(() =>
      expect(
        screen.getByTestId("recent-alerts-empty"),
      ).toBeInTheDocument(),
    );

    expect(screen.getByTestId("recent-alerts-empty")).toHaveTextContent(
      "No alerts in this window",
    );
    // The active-count header reflects total_after_filter=0.
    expect(screen.getByText(/0 active/i)).toBeInTheDocument();
  });

  it("renders the RBAC redaction banner when meta.filtered_by_rbac is true (Task 12.2)", async () => {
    fetchSpy.mockImplementation((input: unknown) =>
      Promise.resolve(
        routeFetch(typeof input === "string" ? input : String(input), {
          risk: RISK_HIERARCHY,
          alerts: {
            alerts: [],
            next_cursor: null,
            meta: { filtered_by_rbac: true, total_after_filter: 0 },
          },
          heatmap: HEATMAP_EMPTY,
          timeline: TIMELINE_EMPTY,
        }) as unknown as Response,
      ),
    );

    render(<ViewOverview ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    await waitFor(() =>
      expect(screen.getByTestId("rbac-redaction-banner")).toBeInTheDocument(),
    );
  });

  it("does not render the RBAC redaction banner when meta.filtered_by_rbac is false (Task 12.2)", async () => {
    // Default fetchSpy already returns ALERTS_LIST_ONE with filtered_by_rbac=false.
    render(<ViewOverview ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });

    // Wait for the page to settle (firing row arrives), then assert banner is absent.
    await waitFor(() =>
      expect(screen.getByTestId("firing-row-a1")).toBeInTheDocument(),
    );
    expect(
      screen.queryByTestId("rbac-redaction-banner"),
    ).not.toBeInTheDocument();
  });

  it("calls setScope({ kind: 'project', id }) when a heatmap cell with a project y-key is clicked on dim a", async () => {
    const setScope = vi.fn();
    fetchSpy.mockImplementation((input: unknown) =>
      Promise.resolve(
        routeFetch(typeof input === "string" ? input : String(input), {
          risk: RISK_HIERARCHY,
          alerts: ALERTS_LIST_EMPTY,
          heatmap: HEATMAP_ONE_CELL,
          timeline: TIMELINE_EMPTY,
        }) as unknown as Response,
      ),
    );

    render(
      <ViewOverview ws="ws-1" url={makeUrlState({ setScope })} />,
      { wrapper: makeWrapper() },
    );

    // Wait for the heatmap to render its cells (rather than its loading state).
    const cell = await screen.findByTestId("heatmap-cell-p1-rule-cedar-deny");
    fireEvent.click(cell);

    expect(setScope).toHaveBeenCalledWith({ kind: "project", id: "p1" });
  });

  it("renders recent alerts with the shared AlertListRow and a project column", async () => {
    render(<ViewOverview ws="ws-1" url={makeUrlState()} />, {
      wrapper: makeWrapper(),
    });
    const row = await screen.findByTestId("firing-row-a1");
    // Shared row: severity StatusBadge + a title link to the alert detail.
    expect(row).toHaveTextContent("High");
    expect(row.querySelector("a[href='/workspaces/ws-1/projects/p1/alerts/a1']")).not.toBeNull();
    expect(row.querySelector("[data-testid='alert-row-project']")).not.toBeNull();
    // No "firing" in the visible copy.
    expect(screen.getByTestId("recent-alerts")).not.toHaveTextContent(/firings?/i);
  });

  it("filters recent alerts by the toolbar severity", async () => {
    render(<ViewOverview ws="ws-1" url={makeUrlState()} severity="critical" />, {
      wrapper: makeWrapper(),
    });
    expect(await screen.findByTestId("recent-alerts-empty")).toHaveTextContent(
      "No alerts at this severity",
    );
    expect(screen.queryByTestId("firing-row-a1")).toBeNull();
  });

  it("names the workspace tile from the workspace context when the risk envelope has no name", async () => {
    fetchSpy.mockImplementation((input: unknown) =>
      Promise.resolve(
        routeFetch(typeof input === "string" ? input : String(input), {
          // Legacy `{ self, children }` envelope — carries no workspace name.
          risk: { self: { band: "ok" }, children: [] },
          alerts: ALERTS_LIST_EMPTY,
          heatmap: HEATMAP_EMPTY,
          timeline: TIMELINE_EMPTY,
        }) as unknown as Response,
      ),
    );
    render(<ViewOverview ws="ws-1" url={makeUrlState()} workspaceName="Engineering" />, {
      wrapper: makeWrapper(),
    });
    const tile = await screen.findByTestId("scope-tile-workspace");
    expect(tile).toHaveTextContent("Engineering");
    expect(tile).not.toHaveTextContent("ws-1");
  });
});
