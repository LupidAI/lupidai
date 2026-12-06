/**
 * HeatmapPanel — Task 7.3 tests.
 *
 * Covers:
 *   1. Renders cells from the sparse grid as a table.
 *   2. Clicking a tab fires onDimChange with the new dim id.
 *   3. Clicking a cell fires onCellClick with { x, y }.
 *   4. The "__workspace__" y-key renders as the italic "Workspace scope" label.
 *   5. An empty window renders the "No alerts in this window" EmptyState.
 */
import { render, screen, fireEvent } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";

import {
  HeatmapPanel,
  type HeatmapData,
} from "../_components/HeatmapPanel";

const data: HeatmapData = {
  dim: "projects-rules",
  window: "7d",
  cells: [
    { x: "rule-cedar-deny", y: "prod-api", count: 12 },
    { x: "rule-dlp-cc", y: "prod-api", count: 3 },
    { x: "rule-cedar-deny", y: "analytics", count: 1 },
  ],
  meta: { filtered_by_rbac: false, x_axis_total: 2, y_axis_total: 2 },
};

describe("HeatmapPanel", () => {
  it("renders cells as a grid", () => {
    render(
      <HeatmapPanel
        data={data}
        loading={false}
        dim="a"
        onDimChange={() => {}}
        onCellClick={() => {}}
      />,
    );
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(
      screen.getByTestId("heatmap-cell-prod-api-rule-cedar-deny"),
    ).toBeInTheDocument();
  });

  it("tab click switches dim", () => {
    const onDimChange = vi.fn();
    render(
      <HeatmapPanel
        data={data}
        loading={false}
        dim="a"
        onDimChange={onDimChange}
        onCellClick={() => {}}
      />,
    );
    fireEvent.click(screen.getByTestId("heatmap-tab-b"));
    expect(onDimChange).toHaveBeenCalledWith("b");
  });

  it("cell click fires onCellClick with x and y", () => {
    const onCellClick = vi.fn();
    render(
      <HeatmapPanel
        data={data}
        loading={false}
        dim="a"
        onDimChange={() => {}}
        onCellClick={onCellClick}
      />,
    );
    fireEvent.click(
      screen.getByTestId("heatmap-cell-prod-api-rule-cedar-deny"),
    );
    expect(onCellClick).toHaveBeenCalledWith({
      x: "rule-cedar-deny",
      y: "prod-api",
    });
  });

  it("renders '__workspace__' y-key as italic ws-scope label", () => {
    const wsData: HeatmapData = {
      dim: "time-projects",
      window: "7d",
      cells: [{ x: "2026-06-07T00:00:00Z", y: "__workspace__", count: 5 }],
      meta: { filtered_by_rbac: false, x_axis_total: 1, y_axis_total: 1 },
    };
    render(
      <HeatmapPanel
        data={wsData}
        loading={false}
        dim="c"
        onDimChange={() => {}}
        onCellClick={() => {}}
      />,
    );
    expect(screen.getByText("Workspace scope")).toBeInTheDocument();
    expect(screen.queryByText("__workspace__")).not.toBeInTheDocument();
  });

  it("shows the loading state when loading=true", () => {
    render(
      <HeatmapPanel
        data={undefined}
        loading
        dim="a"
        onDimChange={() => {}}
        onCellClick={() => {}}
      />,
    );
    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  it("renders an EmptyState (not a blank card) when the window has no alerts", () => {
    render(
      <HeatmapPanel
        data={{ ...data, cells: [] }}
        loading={false}
        dim="a"
        onDimChange={() => {}}
        onCellClick={() => {}}
      />,
    );
    expect(screen.getByTestId("heatmap-empty")).toHaveTextContent("No alerts in this window");
    expect(screen.getByTestId("heatmap-tab-a")).toHaveAttribute("aria-selected", "true");
  });

  it("says the heatmap failed to load on error", () => {
    render(
      <HeatmapPanel
        data={undefined}
        loading={false}
        error
        dim="a"
        onDimChange={() => {}}
        onCellClick={() => {}}
      />,
    );
    expect(screen.getByTestId("heatmap-empty")).toHaveTextContent("Couldn't load the heatmap");
  });
});
