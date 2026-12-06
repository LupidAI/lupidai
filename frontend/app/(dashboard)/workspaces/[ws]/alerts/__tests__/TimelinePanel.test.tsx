/**
 * TimelinePanel — Task 7.4 tests.
 *
 * Covers:
 *   1. Renders the total firings count from summed bucket severities.
 *   2. Shows the loading placeholder when `loading=true`.
 *   3. Handles an empty bucket list (total = 0 firings).
 */
import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";

import {
  TimelinePanel,
  type TimelineData,
} from "../_components/TimelinePanel";

describe("TimelinePanel", () => {
  it("renders bucket totals", () => {
    const data: TimelineData = {
      window: "7d",
      bucket: "day",
      buckets: [
        { bucket_start: "2026-06-01", critical: 0, high: 1, medium: 2, low: 0 },
        { bucket_start: "2026-06-02", critical: 3, high: 0, medium: 0, low: 1 },
      ],
      prev_period_ratio: null,
    };
    render(<TimelinePanel data={data} loading={false} />);
    expect(screen.getByText(/7 alerts/)).toBeInTheDocument();
  });

  it("shows loading state when loading=true", () => {
    render(<TimelinePanel data={undefined} loading />);
    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  it("renders zero alerts on an empty bucket list", () => {
    const data: TimelineData = {
      window: "24h",
      bucket: "hour",
      buckets: [],
      prev_period_ratio: null,
    };
    render(<TimelinePanel data={data} loading={false} />);
    expect(screen.getByText(/0 alerts/)).toBeInTheDocument();
    expect(screen.getByTestId("timeline-empty")).toHaveTextContent("No alerts in this window");
  });

  it("legend follows the one severity scale — Low is neutral, never green", () => {
    const data: TimelineData = {
      window: "7d",
      bucket: "day",
      buckets: [{ bucket_start: "2026-06-01", critical: 1, high: 1, medium: 1, low: 1 }],
      prev_period_ratio: null,
    };
    render(<TimelinePanel data={data} loading={false} />);
    for (const label of ["Critical", "High", "Medium", "Low"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    // The abbreviated "Med" label is gone.
    expect(screen.queryByText("Med")).toBeNull();
    const lowSwatch = screen.getByTestId("timeline-legend-low").querySelector("span");
    expect(lowSwatch?.className).toContain("status-neutral");
    expect(lowSwatch?.className).not.toMatch(/green|emerald|status-ok/);
  });
});
