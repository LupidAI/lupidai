/**
 * ObservabilityPage scope-union extension — Task 3.1.
 *
 * Asserts that the `scope` union now accepts `"tenant"` and `"fleet"` and that
 * each scope mounts the matching rail stub. The pre-existing workspace /
 * project rendering stays untouched and is covered by other tests.
 *
 * The `@/lib/api` mock mirrors the breadth of
 * `observability-page-risk-header.test.tsx` — every namespace the page (and
 * its nested timeline tabs) touches is stubbed so no network is required.
 */
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { ReactNode } from "react";

// Recharts uses ResizeObserver internally; jsdom doesn't ship it.
global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

// ─── next/navigation mock ─────────────────────────────────────────────────────

const replaceMock = vi.fn();
let searchParams = new URLSearchParams();
vi.mock("next/navigation", () => ({
  useSearchParams: () => searchParams,
  useRouter: () => ({ replace: replaceMock }),
  usePathname: () => "/observability",
}));

// ─── @/lib/api mock ───────────────────────────────────────────────────────────

function minimalSelf() {
  return {
    band: "ok" as const,
    breakdown: {
      shield: { band: "ok" as const, counts: {} },
      alerts: { band: "ok" as const, counts: {} },
      anomaly: { band: "ok" as const, counts: {} },
      hitl: { band: "ok" as const, counts: {} },
    },
    band_changed_at: null,
    sparkline_24h: [],
  };
}

vi.mock("@/lib/api", () => ({
  api: {
    observability: {
      risk: {
        tenant: vi.fn(async () => ({
          self: minimalSelf(),
          children: [
            {
              id: "ws-1",
              name: "prod-alpha",
              kind: "workspace" as const,
              band: "high" as const,
              breakdown: {
                shield: { band: "ok" as const, counts: {} },
                alerts: { band: "high" as const, counts: {} },
                anomaly: { band: "ok" as const, counts: {} },
                hitl: { band: "ok" as const, counts: {} },
              },
              band_changed_at: null,
            },
          ],
        })),
        workspace: vi.fn(async () => ({
          self: minimalSelf(),
          children: [],
        })),
        project: vi.fn(async () => ({
          self: minimalSelf(),
          children: [],
        })),
        fleet: vi.fn(async () => ({
          self: minimalSelf(),
          children: [
            {
              id: "dev-1",
              name: "laptop-spear-1",
              kind: "device" as const,
              band: "medium" as const,
              breakdown: {
                shield: { band: "ok" as const, counts: {} },
                alerts: { band: "medium" as const, counts: {} },
                anomaly: { band: "ok" as const, counts: {} },
                hitl: { band: "ok" as const, counts: {} },
              },
              band_changed_at: null,
            },
          ],
        })),
      },
    },
    posture: {
      series: vi.fn(async () => ({ bucket_seconds: 1800, buckets: [] })),
    },
    workspaces: {
      getPosture: vi.fn(async () => ({
        stat_band: {
          open_alerts_by_severity: {},
          audit_anomalies_24h: 0,
          silent_devices: 0,
        },
        hot_firings: [],
        projects: [],
        devices_health: [],
        fleets: [],
      })),
    },
    alerts: {
      list: vi.fn(async () => ({ incidents: [], count: 0, firings: [] })),
      listFirings: vi.fn(async () => ({ firings: [], count: 0 })),
    },
    activity: {
      list: vi.fn(async () => ({ events: [], next_cursor: null })),
    },
  },
}));

import { ObservabilityPage } from "@/components/observability/page/observability-page";

function wrap(node: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>;
}

beforeEach(() => {
  searchParams = new URLSearchParams();
  replaceMock.mockReset();
  window.localStorage.clear();
});

describe("ObservabilityPage scope extensions", () => {
  it('accepts scope="tenant" and renders WorkspacesRail', async () => {
    render(wrap(<ObservabilityPage scope="tenant" />));
    expect(await screen.findByTestId("workspaces-rail")).toBeInTheDocument();
  });

  it('accepts scope="fleet" and renders DevicesRail', async () => {
    render(
      wrap(
        <ObservabilityPage
          scope="fleet"
          workspaceId="ws-1"
          projectId="p-1"
          fleetId="f-1"
        />,
      ),
    );
    expect(await screen.findByTestId("devices-rail")).toBeInTheDocument();
  });
});
