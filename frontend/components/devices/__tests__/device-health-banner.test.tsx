/**
 * DeviceHealthBanner — one reconciled status line (UX-23, W3-T8).
 *
 * The banner renders nothing when state === "healthy" and renders ONE
 * state-specific alert for "host_offline", "shield_broken" and
 * "shield_quiet" that folds heartbeat + policy fetch + last event into a
 * single consistent sentence with a next step.
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, test, vi } from "vitest";

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

import {
  DeviceHealthBanner,
  isDeviceOriginatedEvent,
  lastDeviceOriginatedEventAt,
  reconcileStatus,
} from "../device-health-banner";
import type { DeviceEnforcement, ShieldHealth } from "@/lib/types";

const NOW = Date.now();
const minsAgo = (m: number) => new Date(NOW - m * 60_000).toISOString();

const baseHealth: ShieldHealth = {
  state: "healthy",
  computed_at: "2026-06-05T00:00:00Z",
  last_heartbeat_at: "2026-06-05T00:00:00Z",
  last_segment_at: "2026-06-05T00:00:00Z",
  programs_attached: true,
  heartbeat_interval_seconds: 60,
};

function enforcement(over: Partial<DeviceEnforcement> = {}): DeviceEnforcement {
  return {
    agent_id: "agent-1",
    agent_name: "device:host-1",
    governance_posture: "enforce",
    has_policy: true,
    policy_hash: "a".repeat(64),
    bundle_fetched_at: minsAgo(39),
    bundle_policy_hash: "a".repeat(64),
    fetched_current: true,
    live_revision: null,
    ...over,
  };
}

describe("DeviceHealthBanner", () => {
  test("renders nothing when healthy", () => {
    const { container } = render(<DeviceHealthBanner health={baseHealth} />);
    expect(container).toBeEmptyDOMElement();
  });

  test("renders host-offline copy when state is host_offline", () => {
    render(<DeviceHealthBanner health={{ ...baseHealth, state: "host_offline" }} />);
    expect(screen.getByText(/No heartbeat for/i)).toBeInTheDocument();
  });

  test("host-offline copy is a plain duration, not '…in 2d ago' (D-5)", () => {
    const twoDaysAgo = new Date(Date.now() - 2 * 86_400_000 - 60_000).toISOString();
    render(
      <DeviceHealthBanner
        health={{ ...baseHealth, state: "host_offline", last_heartbeat_at: twoDaysAgo }}
      />,
    );
    const banner = screen.getByTestId("device-health-banner-host-offline");
    expect(banner).toHaveTextContent("No heartbeat for 2 days.");
    expect(banner.textContent).not.toMatch(/ago/);
  });

  test("host-offline copy handles a device that never reported", () => {
    render(
      <DeviceHealthBanner
        health={{ ...baseHealth, state: "host_offline", last_heartbeat_at: null }}
      />,
    );
    expect(screen.getByTestId("device-health-banner-host-offline")).toHaveTextContent(
      "No heartbeat received yet.",
    );
  });

  test("UX-23: heartbeat=null + recent policy fetch reads as ONE story, not a contradiction", () => {
    render(
      <DeviceHealthBanner
        health={{
          ...baseHealth,
          state: "host_offline",
          last_heartbeat_at: null,
          last_segment_at: minsAgo(5),
        }}
        enforcement={enforcement({ bundle_fetched_at: minsAgo(39) })}
        reenrollHref="/workspaces/ws/projects/p/devices"
        now={NOW}
      />,
    );
    const banner = screen.getByTestId("device-health-banner-host-offline");
    expect(banner).toHaveTextContent(
      "No heartbeat received yet. Policy was fetched 39 min ago and traffic is still arriving, so the host is reachable but the shield daemon isn't reporting.",
    );
    // One next step, with the command and the re-enroll link.
    expect(banner).toHaveTextContent("agentum-shield status");
    expect(screen.getByTestId("device-health-reenroll")).toHaveAttribute(
      "href",
      "/workspaces/ws/projects/p/devices",
    );
    // Only one alert on the page: the banner is the single status voice.
    expect(screen.getAllByRole("alert")).toHaveLength(1);
  });

  test("UX-23: last_segment_at=null + recent lastEventAt counts as traffic (no 'no traffic' claim)", () => {
    const status = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: null, last_segment_at: null },
      null,
      NOW,
      minsAgo(3),
    );
    expect(status?.headline).toBe("No heartbeat received yet.");
    expect(status?.context).toBe(
      "Traffic is still arriving, so the host is reachable but the shield daemon isn't reporting.",
    );
    expect(status?.context).not.toMatch(/no traffic/);
    expect(status?.nextStep).toMatch(/check the daemon/i);
  });

  test("uses the newer of last_segment_at and lastEventAt", () => {
    const status = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: minsAgo(3 * 60), last_segment_at: minsAgo(6 * 60) },
      null,
      NOW,
      minsAgo(2 * 60),
    );
    expect(status?.context).toBe("The last event arrived 2 hr ago. Activity below may be out of date.");
  });

  test("drops the event clause entirely when neither timestamp is known", () => {
    const status = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: minsAgo(90), last_segment_at: null },
      enforcement({ bundle_fetched_at: minsAgo(5 * 60) }),
      NOW,
      null,
    );
    expect(status?.context).toBe("Policy was fetched 5 hr ago. Activity below may be out of date.");
    expect(status?.context).not.toMatch(/no traffic/);
    const bare = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: minsAgo(90), last_segment_at: null },
      null,
      NOW,
    );
    expect(bare?.context).toBe("Activity below may be out of date.");
  });

  test("host-offline with a stale fetch and no traffic suggests re-enrolling", () => {
    const status = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: minsAgo(3 * 60), last_segment_at: minsAgo(4 * 60) },
      enforcement({ bundle_fetched_at: minsAgo(5 * 60) }),
      NOW,
    );
    expect(status?.tone).toBe("warn");
    expect(status?.headline).toBe("No heartbeat for 3 hours.");
    expect(status?.context).toMatch(/Policy was fetched 5 hr ago; the last event arrived 4 hr ago\. Activity below may be out of date\./);
    expect(status?.nextStep).toMatch(/re-enroll/i);
  });

  test("renders shield-broken copy when programs detached", () => {
    render(
      <DeviceHealthBanner
        health={{ ...baseHealth, state: "shield_broken", programs_attached: false }}
      />,
    );
    expect(screen.getByText(/Enforcement is disabled/i)).toBeInTheDocument();
    expect(screen.getByTestId("device-health-banner-shield-broken")).toHaveAttribute(
      "data-tone",
      "danger",
    );
  });

  test("renders shield-quiet copy when state is shield_quiet", () => {
    render(<DeviceHealthBanner health={{ ...baseHealth, state: "shield_quiet" }} />);
    expect(screen.getByText(/shipped no events/i)).toBeInTheDocument();
    expect(screen.getByTestId("device-health-banner-shield-quiet")).toHaveAttribute(
      "data-tone",
      "neutral",
    );
  });

  test("reconcileStatus returns null for healthy", () => {
    expect(reconcileStatus(baseHealth, enforcement(), NOW)).toBeNull();
  });
});

describe("lastDeviceOriginatedEventAt (W3P-T6)", () => {
  const row = (ts: string, event_type: string) => ({ ts, event_type });

  test("skips central-generated device lifecycle rows and returns the device's own newest event", () => {
    expect(
      lastDeviceOriginatedEventAt([
        row("2026-06-05T10:00:00Z", "device_silent"),
        row("2026-06-05T09:00:00Z", "device_recovered"),
        row("2026-06-05T05:00:00Z", "endpoint_identity_unresolved"),
        row("2026-06-05T04:00:00Z", "process_exec"),
      ]),
    ).toBe("2026-06-05T05:00:00Z");
  });

  test("returns null when the page is empty or only holds central rows", () => {
    expect(lastDeviceOriginatedEventAt(undefined)).toBeNull();
    expect(lastDeviceOriginatedEventAt([])).toBeNull();
    expect(
      lastDeviceOriginatedEventAt([
        row("2026-06-05T10:00:00Z", "device_silent"),
        row("2026-06-05T09:00:00Z", "alert_fired"),
      ]),
    ).toBeNull();
  });

  test("isDeviceOriginatedEvent classifies the vocabulary", () => {
    for (const t of ["device_enrolled", "device_silent", "device_policy_stale", "device_version_drift", "alert_fired"]) {
      expect(isDeviceOriginatedEvent(t)).toBe(false);
    }
    for (const t of ["endpoint_identity_unresolved", "endpoint_agent_first_sight", "process_exec", "shield_state"]) {
      expect(isDeviceOriginatedEvent(t)).toBe(true);
    }
  });

  test("a device_silent row newer than the device's last event does not read as 'traffic is still arriving'", () => {
    const lastEventAt = lastDeviceOriginatedEventAt([
      row(minsAgo(2), "device_silent"),
      row(minsAgo(5 * 60), "endpoint_identity_unresolved"),
    ]);
    const status = reconcileStatus(
      { ...baseHealth, state: "host_offline", last_heartbeat_at: null, last_segment_at: null },
      null,
      NOW,
      lastEventAt,
    );
    expect(status?.context).toMatch(/the last event arrived 5 hr ago/i);
    expect(status?.context).not.toMatch(/traffic is still arriving/);
  });
});
