/**
 * Task 10.1 — useWorkspaceAlertsStream tests.
 *
 * jsdom does NOT ship `EventSource`, so we stub a minimal class that
 * records each constructed instance and exposes an `addEventListener`
 * plus `onerror` setter the test can invoke directly. As of DATA-5 the
 * hook delegates to the canonical `useSseStream`, which listens via
 * `addEventListener("message", ...)` and reconnects on a CLOSED
 * `onerror` — the mock mirrors that contract (readyState === CLOSED).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook, act } from "@testing-library/react";

import { useWorkspaceAlertsStream } from "../_hooks/useAlertsStream";

type Listener = (event: Event) => void;

class FakeES {
  static CLOSED = 2;
  static instances: FakeES[] = [];
  onerror: ((e: Event) => void) | null = null;
  onopen: (() => void) | null = null;
  // 2 === EventSource.CLOSED — the reconnect path keys off this.
  readyState = 2;
  closed = false;
  private listeners = new Map<string, Set<Listener>>();
  constructor(public url: string) {
    FakeES.instances.push(this);
  }
  addEventListener(type: string, cb: Listener): void {
    const set = this.listeners.get(type) ?? new Set<Listener>();
    set.add(cb);
    this.listeners.set(type, set);
  }
  emitMessage(data: string): void {
    const event = new MessageEvent("message", { data });
    for (const cb of this.listeners.get("message") ?? []) cb(event);
  }
  close(): void {
    this.closed = true;
  }
}

afterEach(() => {
  FakeES.instances = [];
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("useWorkspaceAlertsStream", () => {
  it("opens stream and forwards messages", () => {
    vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);

    const messages: unknown[] = [];
    renderHook(() =>
      useWorkspaceAlertsStream("ws-1", (m) => messages.push(m)),
    );

    const es = FakeES.instances[0];
    expect(es).toBeDefined();
    expect(es.url).toBe("/api/v1/workspaces/ws-1/alerts/stream");

    act(() => {
      es.emitMessage(JSON.stringify({ alert_id: "a1" }));
    });

    expect(messages).toEqual([{ alert_id: "a1" }]);
  });

  it("reconnects on error via setTimeout", () => {
    vi.useFakeTimers();
    vi.stubGlobal("EventSource", FakeES as unknown as typeof EventSource);

    renderHook(() => useWorkspaceAlertsStream("ws-1", () => {}));

    const first = FakeES.instances.at(-1);
    expect(first).toBeDefined();

    act(() => {
      first!.onerror?.({} as Event);
    });

    // After 2 s a new EventSource instance should be constructed.
    act(() => {
      vi.advanceTimersByTime(2_100);
    });

    expect(FakeES.instances.length).toBeGreaterThan(1);
  });
});
