/**
 * ObservabilityPage RiskHeader integration — Task 2.3.
 *
 * Regression test that asserts the Phase 2 RiskHeader (Task 2.2) is mounted
 * inside the ObservabilityPage at workspace scope and renders the band pill
 * derived from `api.observability.risk.workspace`.
 *
 * Mirrors the mock + provider pattern of `observability-page.test.tsx`:
 *   - `vi.mock("next/navigation", …)` to stub the App Router primitives the
 *     `useObservabilityState` hook reads.
 *   - `vi.mock("@/lib/api", …)` to short-circuit every namespace the
 *     ObservabilityPage touches (posture, workspaces, alerts, observability,
 *     endpoint activity) so no network is required.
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
  usePathname: () => "/workspaces/ws-xyz",
}));

// ─── @/lib/api mock ───────────────────────────────────────────────────────────
// Keep every namespace the page (and its nested timeline tabs) touch stubbed —
// otherwise the tab queries throw and the test surface gets noisy.

vi.mock("@/lib/api", () => ({
  api: {
    observability: {
      risk: {
        tenant: vi.fn(async () => ({ self: null, children: [] })),
        workspace: vi.fn(async () => ({
          self: {
            band: "high",
            breakdown: {
              shield: { band: "ok", counts: {} },
              alerts: { band: "high", counts: { critical_count: 0, high_count: 3 } },
              anomaly: { band: "ok", counts: {} },
              hitl: { band: "ok", counts: {} },
            },
            band_changed_at: null,
            sparkline_24h: [],
          },
          children: [],
        })),
        project: vi.fn(async () => ({ self: null, children: [] })),
        fleet: vi.fn(async () => ({ self: null, children: [] })),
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

describe("ObservabilityPage RiskHeader integration", () => {
  it("renders the RiskHeader above the TrendChart at workspace scope", async () => {
    render(
      wrap(<ObservabilityPage scope="workspace" workspaceId="ws-xyz" />),
    );
    expect(await screen.findByTestId("risk-header")).toBeInTheDocument();
    expect(screen.getByTestId("risk-band-pill")).toHaveTextContent(/HIGH/i);
  });

  it("renders the risk lede as a band of the page, not a nested card, and lets the trend take its natural height (W6-T9)", async () => {
    render(
      wrap(<ObservabilityPage scope="workspace" workspaceId="ws-xyz" />),
    );
    const header = await screen.findByTestId("risk-header");
    const band = screen.getByTestId("observability-risk");
    expect(header.parentElement).toBe(band);
    // The wrapper strips RiskHeader's own card chrome.
    expect(band.className).toContain("[&>[data-testid=risk-header]]:border-0");
    expect(band.className).toContain("[&>[data-testid=risk-header]]:shadow-none");
    // No fixed-height slice for the trend: a fixed 30% let the brush spill
    // over the tab strip below.
    const trend = screen.getByTestId("observability-trend");
    expect(trend.className).not.toMatch(/h-\[30%\]/);
    expect(trend.className).toContain("shrink-0");
  });
});
