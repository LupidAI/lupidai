/**
 * ObservabilityPage `compact` mode (workspace Home) — W3P-T1.
 *
 * Locks the review fix: the compact trend chart must NOT receive
 * `onRangeSelect`. Recharts' Brush fires onChange on every drag tick, so
 * routing from it navigated Home → posture mid-drag, and the posture
 * FilterChipStrip has no since/until chip to reveal that hidden range.
 * Band clicks still route to `/posture?kind=…`, which *is* a visible chip.
 */
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ReactNode } from "react";

global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const pushMock = vi.fn();
const replaceMock = vi.fn();
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(),
  useRouter: () => ({ push: pushMock, replace: replaceMock }),
  usePathname: () => "/workspaces/ws-1",
}));

// Capture the props the page hands to TrendChart instead of rendering
// Recharts (jsdom gives ResponsiveContainer no width anyway).
type TrendProps = {
  onBandClick: (b: { kind: string | null; ts: string }) => void;
  onRangeSelect?: (r: { since: string; until: string }) => void;
};
let lastTrendProps: TrendProps | null = null;
vi.mock("@/components/observability/page/trend-chart", () => ({
  TrendChart: (props: TrendProps) => {
    lastTrendProps = props;
    return <div data-testid="trend-chart-stub" />;
  },
}));

import { ObservabilityPage } from "@/components/observability/page/observability-page";

function wrap(node: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>;
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

beforeEach(() => {
  lastTrendProps = null;
  pushMock.mockReset();
  replaceMock.mockReset();
  vi.spyOn(globalThis, "fetch").mockImplementation((() =>
    Promise.resolve(json({ buckets: [] }))) as typeof fetch);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ObservabilityPage compact (Home)", () => {
  it("gives the trend chart a band-click handler but no brush range handler", async () => {
    render(
      wrap(<ObservabilityPage scope="workspace" workspaceId="ws-1" compact />),
    );
    expect(screen.getByTestId("observability-compact")).toBeInTheDocument();
    await waitFor(() => expect(lastTrendProps).not.toBeNull());

    const props = lastTrendProps as unknown as TrendProps;
    expect(props.onRangeSelect).toBeUndefined();
    expect(typeof props.onBandClick).toBe("function");
  });

  it("routes a band click to the posture page with a visible `kind` chip param", async () => {
    render(
      wrap(<ObservabilityPage scope="workspace" workspaceId="ws-1" compact />),
    );
    await waitFor(() => expect(lastTrendProps).not.toBeNull());
    const props = lastTrendProps as unknown as TrendProps;

    props.onBandClick({ kind: "deny", ts: "2026-06-05T14:00:00Z" });
    expect(pushMock).toHaveBeenCalledWith("/workspaces/ws-1/posture?kind=deny");

    // A band click with no series (click on empty chart area) is a no-op.
    pushMock.mockReset();
    props.onBandClick({ kind: null, ts: "2026-06-05T14:00:00Z" });
    expect(pushMock).not.toHaveBeenCalled();
  });

  // Issue #27 — the Home Trend card ended with a stray "Incident grouping
  // isn't available yet." line under the chart.
  it("renders no incidents line under the chart when incident grouping is off", async () => {
    vi.stubEnv("NEXT_PUBLIC_INCIDENT_GROUPING", "");
    try {
      render(
        wrap(<ObservabilityPage scope="workspace" workspaceId="ws-1" compact />),
      );
      await waitFor(() => expect(lastTrendProps).not.toBeNull());
      expect(screen.queryByTestId("observability-timeline")).toBeNull();
      expect(screen.queryByTestId("incidents-unavailable")).toBeNull();
      expect(screen.queryByText(/incident grouping/i)).toBeNull();
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("keeps the incidents list under the chart when incident grouping is on", async () => {
    vi.stubEnv("NEXT_PUBLIC_INCIDENT_GROUPING", "1");
    try {
      render(
        wrap(<ObservabilityPage scope="workspace" workspaceId="ws-1" compact />),
      );
      expect(await screen.findByTestId("observability-timeline")).toBeInTheDocument();
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
