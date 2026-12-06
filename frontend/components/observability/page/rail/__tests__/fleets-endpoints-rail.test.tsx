/**
 * FleetsEndpointsRail — Task 1.8 tests.
 *
 * Covers:
 *   1. Renders fleets + Individual section with correct counts and device names.
 *   2. Clicking a device emits onEndpointClick(deviceId).
 */
import { render, screen, fireEvent } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";
import { FleetsEndpointsRail } from "@/components/observability/page/rail/fleets-endpoints-rail";

const data = {
  fleets: [
    { id: "etl-workers", name: "etl-workers", device_ids: ["worker-3", "worker-4"] },
  ],
  devices_health: [
    { id: "worker-3", name: "worker-3", shield_health: "denied" },
    { id: "worker-4", name: "worker-4", shield_health: "ok" },
    { id: "alice-laptop", name: "alice-laptop", shield_health: "ok" }, // not in any fleet
  ],
};

describe("FleetsEndpointsRail", () => {
  it("renders fleets and an Individual section with correct counts and device names", () => {
    render(
      <FleetsEndpointsRail
        data={data}
        onEndpointClick={vi.fn()}
        onFleetClick={vi.fn()}
      />,
    );
    expect(screen.getByText("📦 etl-workers (2)")).toBeInTheDocument();
    expect(screen.getByText("Individual (1)")).toBeInTheDocument();
    expect(screen.getByText("worker-3")).toBeInTheDocument();
    expect(screen.getByText("alice-laptop")).toBeInTheDocument();
  });

  it("clicks an endpoint and emits onEndpointClick with the device id", () => {
    const onEndpointClick = vi.fn();
    render(
      <FleetsEndpointsRail
        data={data}
        onEndpointClick={onEndpointClick}
        onFleetClick={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByText("worker-3"));
    expect(onEndpointClick).toHaveBeenCalledWith("worker-3");
  });
});
