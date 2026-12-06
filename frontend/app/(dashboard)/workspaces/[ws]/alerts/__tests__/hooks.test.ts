/**
 * Task 7.1 — TanStack Query hooks for the workspace alerts page.
 *
 * Mocks `globalThis.fetch` (mirrors the established convention in
 * `frontend/lib/__tests__/api-posture-series.test.ts`; the repo does
 * not bundle `nock` as a frontend dev-dep even though the rules file
 * mentions it). Each test inspects the URL the hook drives the api
 * client into so we lock the wire shape (scope encoding, heatmap dim
 * translation, timeline bucket defaults) the moment a refactor would
 * silently change it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createElement, type ReactNode } from "react";
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { useWorkspaceAlerts } from "../_hooks/useWorkspaceAlerts";
import { useAlertsHeatmap } from "../_hooks/useAlertsHeatmap";
import { useAlertsTimeline } from "../_hooks/useAlertsTimeline";
import type { Scope } from "../_hooks/useAlertsUrlState";

// ─── fetch stub helpers ────────────────────────────────────────────────────────

type FakeResponse = {
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
};

function ok(body: unknown): FakeResponse {
  return { ok: true, status: 200, json: () => Promise.resolve(body) };
}

let fetchSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(
    () => Promise.resolve(ok({ firings: [] }) as Response),
  );
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ─── wrapper ──────────────────────────────────────────────────────────────────

function makeWrapper() {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
    },
  });
  return function Wrapper({ children }: { children: ReactNode }) {
    return createElement(QueryClientProvider, { client: qc }, children);
  };
}

// ─── tests ────────────────────────────────────────────────────────────────────

describe("useWorkspaceAlerts", () => {
  it("resolves isSuccess and surfaces the returned firings array", async () => {
    fetchSpy.mockResolvedValueOnce(
      ok({ firings: [{ id: "firing-1" }, { id: "firing-2" }] }) as Response,
    );

    const { result } = renderHook(
      () =>
        useWorkspaceAlerts({
          ws: "ws-1",
          scope: { kind: "workspace" },
          window: "7d",
        }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    expect(fetchSpy).toHaveBeenCalledOnce();
    const data = result.current.data as { firings: Array<{ id: string }> };
    expect(data.firings).toHaveLength(2);
    expect(data.firings[0].id).toBe("firing-1");
  });

  it("omits scope from the URL when scope.kind === 'workspace'", async () => {
    const { result } = renderHook(
      () =>
        useWorkspaceAlerts({
          ws: "ws-1",
          scope: { kind: "workspace" },
          window: "7d",
        }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("/api/v1/workspaces/ws-1/alerts");
    expect(url).toContain("window=7d");
    expect(url).toContain("limit=50");
    expect(url).not.toContain("scope=");
  });

  it("includes the scope filter when scope.kind !== 'workspace'", async () => {
    const scope: Scope = { kind: "project", id: "proj-42" };

    const { result } = renderHook(
      () =>
        useWorkspaceAlerts({
          ws: "ws-1",
          scope,
          window: "24h",
          limit: 25,
        }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("/api/v1/workspaces/ws-1/alerts");
    // URLSearchParams encodes ":" as "%3A"
    expect(url).toMatch(/scope=project%3Aproj-42/);
    expect(url).toContain("window=24h");
    expect(url).toContain("limit=25");
  });
});

describe("useAlertsHeatmap", () => {
  it("maps dim 'a' to the server dim 'projects-rules'", async () => {
    const { result } = renderHook(
      () => useAlertsHeatmap({ ws: "ws-1", dim: "a", window: "7d" }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("/api/v1/workspaces/ws-1/alerts/heatmap");
    expect(url).toContain("dim=projects-rules");
    expect(url).toContain("window=7d");
  });

  it("maps dim 'b' to 'endpoints-rules' and 'c' to 'time-projects'", async () => {
    const wrapper = makeWrapper();

    const { result: rB } = renderHook(
      () => useAlertsHeatmap({ ws: "ws-1", dim: "b", window: "24h" }),
      { wrapper },
    );
    await waitFor(() => expect(rB.current.isSuccess).toBe(true));
    const [urlB] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(urlB).toContain("dim=endpoints-rules");

    fetchSpy.mockClear();

    const { result: rC } = renderHook(
      () => useAlertsHeatmap({ ws: "ws-1", dim: "c", window: "30d" }),
      { wrapper },
    );
    await waitFor(() => expect(rC.current.isSuccess).toBe(true));
    const [urlC] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(urlC).toContain("dim=time-projects");
  });
});

describe("useAlertsTimeline", () => {
  it("defaults bucket to 'hour' when window is '24h'", async () => {
    const { result } = renderHook(
      () => useAlertsTimeline({ ws: "ws-1", window: "24h" }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("/api/v1/workspaces/ws-1/alerts/timeline");
    expect(url).toContain("window=24h");
    expect(url).toContain("bucket=hour");
  });

  it("defaults bucket to 'day' when window is '7d'", async () => {
    const { result } = renderHook(
      () => useAlertsTimeline({ ws: "ws-1", window: "7d" }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("window=7d");
    expect(url).toContain("bucket=day");
  });

  it("honours an explicit bucket override", async () => {
    const { result } = renderHook(
      () => useAlertsTimeline({ ws: "ws-1", window: "24h", bucket: "day" }),
      { wrapper: makeWrapper() },
    );

    await waitFor(() => expect(result.current.isSuccess).toBe(true));

    const [url] = fetchSpy.mock.calls[0] as [string, ...unknown[]];
    expect(url).toContain("window=24h");
    expect(url).toContain("bucket=day");
  });
});
