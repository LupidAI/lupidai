import { render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";

import {
  DeviceStateChip,
  resolveDeviceState,
  type DeviceSnapshot,
  type DeviceState,
} from "@/components/devices/device-state-chip";

// A fixed "now" so heartbeat / policy math is deterministic.
const NOW = new Date("2026-06-01T12:00:00.000Z");

function minutesAgo(n: number): string {
  return new Date(NOW.getTime() - n * 60_000).toISOString();
}

function hoursAgo(n: number): string {
  return new Date(NOW.getTime() - n * 60 * 60_000).toISOString();
}

function snapshot(overrides: Partial<DeviceSnapshot> = {}): DeviceSnapshot {
  return {
    lastHeartbeatAt: null,
    policyVersion: null,
    policyAppliedAt: null,
    launcherVersion: null,
    workspaceLatestVersion: null,
    ...overrides,
  };
}

describe("DeviceStateChip", () => {
  it("renders ONLINE when heartbeat is within 5 minutes", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(2),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toBeInTheDocument();
    expect(chip).toHaveAttribute("data-state", "online");
    expect(chip).toHaveTextContent("ONLINE");
  });

  it("renders SILENT when lastHeartbeatAt is null", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: null,
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "silent");
    expect(chip).toHaveTextContent("SILENT");
  });

  it("renders SILENT when lastHeartbeatAt is older than 30 minutes", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(45),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(60),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "silent");
    expect(chip).toHaveTextContent("SILENT");
  });

  it("D-4: renders OFFLINE when the last heartbeat is older than 24 hours", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: hoursAgo(72),
          policyVersion: "v17",
          launcherVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );
    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "offline");
    expect(chip).toHaveTextContent("OFFLINE");
    expect(chip).toHaveAttribute(
      "title",
      "Device is offline — no heartbeat for more than 24 hours",
    );
  });

  it("D-4: renders OFFLINE when the server marks the device disconnected", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(45),
          policyVersion: "v17",
          status: "disconnected",
        })}
        now={NOW}
      />,
    );
    expect(screen.getByTestId("device-state-chip")).toHaveAttribute("data-state", "offline");
  });

  it("D-4: a device heartbeating within 24 hours is SILENT, not OFFLINE", () => {
    expect(
      resolveDeviceState(snapshot({ lastHeartbeatAt: hoursAgo(23), policyVersion: "v17" }), NOW),
    ).toBe("silent");
  });

  it("renders STALE when heartbeat fresh but policyAppliedAt > 24h ago", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(2),
          policyVersion: "v17",
          policyAppliedAt: hoursAgo(25),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "stale");
    expect(chip).toHaveTextContent("STALE");
  });

  it("renders STALE when heartbeat fresh but policyAppliedAt is null", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(2),
          policyVersion: null,
          policyAppliedAt: null,
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "stale");
    expect(chip).toHaveTextContent("STALE");
  });

  it("N20: renders ONLINE when policyAppliedAt is null but the device reports a policy version", () => {
    // Backend serialises `policy_applied_at: null` for every device today
    // (device.rs:1024 TODO) — a device heartbeating "just now" with
    // `policy_version: "v0"` must NOT be flagged STALE.
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(0),
          policyVersion: "v0",
          policyAppliedAt: null,
          launcherVersion: "2.0.0",
          workspaceLatestVersion: "2.0.0",
        })}
        now={NOW}
      />,
    );
    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "online");
    expect(chip).toHaveTextContent("ONLINE");
  });

  it("N20: still SILENT when heartbeat is old even if a policy version is reported", () => {
    expect(
      resolveDeviceState(
        snapshot({ lastHeartbeatAt: minutesAgo(31), policyVersion: "v0" }),
        NOW,
      ),
    ).toBe("silent");
  });

  it("renders DRIFT when launcher is 2 minor versions behind workspace newest", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(30),
          launcherVersion: "1.2.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "drift");
    expect(chip).toHaveTextContent("DRIFT");
  });

  it("does NOT render DRIFT when only 1 minor version behind", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(30),
          launcherVersion: "1.3.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "online");
    expect(chip).toHaveTextContent("ONLINE");
  });

  it("priority: heartbeat null + policy null + version drift → silent", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: null,
          policyVersion: null,
          policyAppliedAt: null,
          launcherVersion: "1.0.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "silent");
    expect(chip).toHaveTextContent("SILENT");
  });

  it("priority: heartbeat fresh + policy 25h ago + 3 minor versions behind → stale", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(2),
          policyVersion: "v3",
          policyAppliedAt: hoursAgo(25),
          launcherVersion: "1.1.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "stale");
    expect(chip).toHaveTextContent("STALE");
  });

  it("unparseable launcher version does not render drift; falls through to online", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(30),
          launcherVersion: "unknown",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "online");
    expect(chip).toHaveTextContent("ONLINE");
  });

  it("edge case: both lastHeartbeatAt and workspaceLatestVersion null → silent", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: null,
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: null,
        })}
        now={NOW}
      />,
    );

    const chip = screen.getByTestId("device-state-chip");
    expect(chip).toHaveAttribute("data-state", "silent");
  });

  it("always renders data-testid='device-state-chip'", () => {
    render(
      <DeviceStateChip
        snapshot={snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        })}
        now={NOW}
      />,
    );

    expect(screen.getByTestId("device-state-chip")).toBeInTheDocument();
  });

  describe("title attribute (a11y)", () => {
    const cases: ReadonlyArray<{
      state: DeviceState;
      title: string;
      snap: DeviceSnapshot;
    }> = [
      {
        state: "online",
        title: "Device is online — heartbeat within 5 minutes",
        snap: snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        }),
      },
      {
        state: "silent",
        title: "Device hasn't sent a heartbeat in 30+ minutes",
        snap: snapshot({
          lastHeartbeatAt: null,
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(10),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        }),
      },
      {
        state: "stale",
        title: "Device hasn't applied a policy in 24+ hours (or reports none)",
        snap: snapshot({
          lastHeartbeatAt: minutesAgo(2),
          policyVersion: "v17",
          policyAppliedAt: hoursAgo(25),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        }),
      },
      {
        state: "drift",
        title:
          "Device is running a launcher version that's 2+ minor versions behind",
        snap: snapshot({
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v17",
          policyAppliedAt: minutesAgo(30),
          launcherVersion: "1.2.0",
          workspaceLatestVersion: "1.4.0",
        }),
      },
    ];

    it.each(cases)(
      "renders title='$title' when state is '$state'",
      ({ state, title, snap }) => {
        render(<DeviceStateChip snapshot={snap} now={NOW} />);
        const chip = screen.getByTestId("device-state-chip");
        expect(chip).toHaveAttribute("data-state", state);
        expect(chip).toHaveAttribute("title", title);
      },
    );
  });
});

describe("resolveDeviceState", () => {
  it("returns 'online' for fresh heartbeat + fresh policy + same launcher version", () => {
    expect(
      resolveDeviceState(
        {
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v1",
          policyAppliedAt: minutesAgo(5),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        },
        NOW,
      ),
    ).toBe("online");
  });

  it("returns 'silent' for null heartbeat", () => {
    expect(
      resolveDeviceState(
        {
          lastHeartbeatAt: null,
          policyVersion: "v1",
          policyAppliedAt: minutesAgo(5),
          launcherVersion: "1.4.0",
          workspaceLatestVersion: "1.4.0",
        },
        NOW,
      ),
    ).toBe("silent");
  });

  it("returns 'stale' priority over 'drift'", () => {
    expect(
      resolveDeviceState(
        {
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v1",
          policyAppliedAt: hoursAgo(25),
          launcherVersion: "1.1.0",
          workspaceLatestVersion: "1.4.0",
        },
        NOW,
      ),
    ).toBe("stale");
  });

  it("returns 'drift' when only drift triggers", () => {
    expect(
      resolveDeviceState(
        {
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v1",
          policyAppliedAt: minutesAgo(5),
          launcherVersion: "1.2.0",
          workspaceLatestVersion: "1.4.0",
        },
        NOW,
      ),
    ).toBe("drift");
  });

  it("skips drift check when versions are unparseable", () => {
    expect(
      resolveDeviceState(
        {
          lastHeartbeatAt: minutesAgo(1),
          policyVersion: "v1",
          policyAppliedAt: minutesAgo(5),
          launcherVersion: "garbage",
          workspaceLatestVersion: "also-garbage",
        },
        NOW,
      ),
    ).toBe("online");
  });
});
