/**
 * ObservabilityPage — Task 3.1 test.
 *
 * Composes FilterChipStrip + TrendChart + TimelineTabs + ProjectsRail
 * + FleetsEndpointsRail + IncidentPanel + EndpointPanel against the
 * useObservabilityState URL-state hook.
 *
 * This single integration test mocks three endpoints (posture-series,
 * workspace posture rollup, alerts/firings ?group_by=incident) and
 * asserts the trend, timeline, and rail render and that the seeded
 * endpoint name (`alice`) appears in the FleetsEndpointsRail.
 *
 * vitest-only: no Jest globals, no nock. Per the standing plan
 * corrections we use `vi.spyOn(globalThis, 'fetch').mockImplementation()`
 * with URL pattern-matching and `vi.mock("next/navigation", …)` for the
 * App Router primitives.
 */
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ReactNode } from "react";

// Recharts uses ResizeObserver internally; jsdom doesn't ship it.
global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

// ─── next/navigation mock ─────────────────────────────────────────────────────
// The hook reads useSearchParams / useRouter / usePathname; we stub them so
// useObservabilityState works without a real Next.js runtime.

const replaceMock = vi.fn();
let searchParams = new URLSearchParams();
vi.mock("next/navigation", () => ({
  useSearchParams: () => searchParams,
  useRouter: () => ({ replace: replaceMock }),
  usePathname: () => "/workspaces/ws-1/projects/p-1",
}));

import { ObservabilityPage } from "@/components/observability/page/observability-page";

function wrap(node: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>;
}

// JSON Response helper.
function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  searchParams = new URLSearchParams();
  replaceMock.mockReset();
  window.localStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ObservabilityPage @ project scope", () => {
  it("renders trend, timeline, and rail with project-scope data", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(((
      input: RequestInfo | URL,
    ) => {
      const url = typeof input === "string" ? input : input.toString();

      // Posture time-series.
      if (url.includes("/posture/series")) {
        return Promise.resolve(
          json({
            bucket_seconds: 1800,
            buckets: [
              {
                ts: "2026-06-05T13:00:00Z",
                deny: 1,
                anom: 0,
                hitl: 0,
                ok: 10,
              },
            ],
          }),
        );
      }

      // Workspace posture rollup (rails).
      if (url.match(/\/workspaces\/[^/]+\/posture(?:\?|$)/)) {
        return Promise.resolve(
          json({
            stat_band: {
              open_alerts_by_severity: {},
              audit_anomalies_24h: 0,
              silent_devices: 0,
            },
            hot_firings: [],
            projects: [],
            devices_health: [
              {
                device_id: "alice",
                project_id: "p-1",
                fleet_id: null,
                deny_rate_24h: 0,
                heartbeat_lag_minutes: 0,
                posture_state: "healthy",
                firing_count_24h: 0,
              },
            ],
            fleets: [],
          }),
        );
      }

      // Incidents tab — alerts list with group_by=incident.
      if (url.includes("/alerts") && url.includes("group_by=incident")) {
        return Promise.resolve(json({ incidents: [], count: 0 }));
      }

      // Default empty 200 for unrelated polls.
      return Promise.resolve(json({}));
    }) as typeof fetch);

    render(
      wrap(
        <ObservabilityPage
          scope="project"
          workspaceId="ws-1"
          projectId="p-1"
        />,
      ),
    );

    expect(
      await screen.findByTestId("observability-trend"),
    ).toBeInTheDocument();
    expect(
      await screen.findByTestId("observability-timeline"),
    ).toBeInTheDocument();
    expect(
      await screen.findByTestId("observability-rail"),
    ).toBeInTheDocument();

    // The seeded device's name surfaces in FleetsEndpointsRail.
    expect(await screen.findByText("alice")).toBeInTheDocument();
  });
});
