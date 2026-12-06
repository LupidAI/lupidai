/**
 * ScopeStrip — Task 7.2 tests + W6P-T1 copy / colour / device-count fixes.
 *
 * Covers:
 *   1. Renders the workspace tile + top-3 projects + top-1 fleet.
 *   2. Clicking a tile fires onSelect with the matching scope.
 *   3. W6P-T1: "alerts" copy (never "firings"), no all-caps, Low is neutral
 *      (never green), and a project's device count comes from the Devices
 *      list (endpoint projects only; omitted while unknown).
 */
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { beforeEach, describe, it, expect, vi } from "vitest";

const projectsList = vi.fn();
const devicesList = vi.fn();
vi.mock("@/lib/api", () => ({
  api: {
    projects: { list: (...a: unknown[]) => projectsList(...a) },
    devices: { list: (...a: unknown[]) => devicesList(...a) },
  },
}));

import { ScopeStrip, type ScopeStripData } from "../_components/ScopeStrip";

function wrap(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

const fakeData: ScopeStripData = {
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
    {
      id: "p2",
      name: "analytics",
      risk_score: 34,
      band: "low",
      firings: 2,
      endpoints: 12,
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

beforeEach(() => {
  projectsList.mockReset();
  devicesList.mockReset();
  projectsList.mockResolvedValue({
    projects: [
      { project_id: "p1", name: "prod-api", kind: "agent" },
      { project_id: "p2", name: "analytics", kind: "endpoint" },
    ],
  });
  devicesList.mockResolvedValue({ devices: [{ device_id: "d1" }, { device_id: "d2" }] });
});

describe("ScopeStrip", () => {
  it("renders workspace + top-N projects + top-N fleets", () => {
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    expect(screen.getByText("Engineering")).toBeInTheDocument();
    expect(screen.getByText("prod-api")).toBeInTheDocument();
    expect(screen.getByText("eu-laptops")).toBeInTheDocument();
  });

  it("clicking a project tile fires onSelect with project scope", () => {
    const onSelect = vi.fn();
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={onSelect} />);
    fireEvent.click(screen.getByTestId("scope-tile-project-p1"));
    expect(onSelect).toHaveBeenCalledWith({ kind: "project", id: "p1" });
  });

  it("clicking the workspace tile fires onSelect with workspace scope", () => {
    const onSelect = vi.fn();
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={onSelect} />);
    fireEvent.click(screen.getByTestId("scope-tile-workspace"));
    expect(onSelect).toHaveBeenCalledWith({ kind: "workspace" });
  });

  it("clicking a fleet tile fires onSelect with fleet scope", () => {
    const onSelect = vi.fn();
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={onSelect} />);
    fireEvent.click(screen.getByTestId("scope-tile-fleet-f1"));
    expect(onSelect).toHaveBeenCalledWith({ kind: "fleet", id: "f1" });
  });
});

describe("ScopeStrip — W6P-T1", () => {
  it("says alerts, never firings", () => {
    const { container } = wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    expect(container).not.toHaveTextContent(/firings?/i);
    expect(screen.getByTestId("scope-tile-workspace")).toHaveTextContent("14 alerts");
    expect(screen.getByTestId("scope-tile-project-p1")).toHaveTextContent("8 alerts");
    expect(screen.getByTestId("scope-tile-fleet-f1")).toHaveTextContent("4 alerts");
  });

  it("uses no all-caps styling and sentence-case band labels", () => {
    const { container } = wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    expect(container.querySelector(".uppercase")).toBeNull();
    const bands = screen.getAllByTestId("scope-tile-band").map((b) => b.textContent);
    expect(bands).toEqual(["High", "Medium", "Low", "High"]);
  });

  it("renders the Low band neutral, never green", () => {
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    const tile = screen.getByTestId("scope-tile-project-p2");
    const html = tile.outerHTML;
    expect(html).not.toMatch(/green|emerald|status-ok/);
    const band = tile.querySelector('[data-testid="scope-tile-band"]');
    expect(band?.getAttribute("data-band")).toBe("low");
    expect(band?.innerHTML).toMatch(/status-neutral/);
  });

  it("shows the enrolled-device count from the Devices list for endpoint projects only", async () => {
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    await waitFor(() =>
      expect(screen.getByTestId("scope-tile-project-p2")).toHaveTextContent("2 alerts · 2 devices"),
    );
    expect(devicesList).toHaveBeenCalledTimes(1);
    expect(devicesList).toHaveBeenCalledWith({ workspace_id: "ws-1", project_id: "p2" });
    // Agent project: no device figure at all (not the envelope's zero-fill).
    expect(screen.getByTestId("scope-tile-project-p1")).not.toHaveTextContent(/devices?|endpoints?/);
  });

  it("omits the device count while unknown or when the Devices list fails", async () => {
    devicesList.mockRejectedValue(new Error("403"));
    wrap(<ScopeStrip ws="ws-1" data={fakeData} onSelect={() => {}} />);
    await waitFor(() => expect(devicesList).toHaveBeenCalled());
    // Give the rejected query a tick to settle.
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.getByTestId("scope-tile-project-p2")).not.toHaveTextContent(/devices?|endpoints?/);
    expect(screen.getByTestId("scope-tile-project-p2")).toHaveTextContent("2 alerts");
  });

  it("hides a zero-filled 0/0 fleet health figure", () => {
    wrap(
      <ScopeStrip
        ws="ws-1"
        onSelect={() => {}}
        data={{
          ...fakeData,
          fleets: [{ id: "f2", name: "lab", risk_score: 0, band: "low", firings: null, healthy: 0, total: 0 }],
        }}
      />,
    );
    expect(screen.getByTestId("scope-tile-fleet-f2")).not.toHaveTextContent(/healthy/);
  });
});
