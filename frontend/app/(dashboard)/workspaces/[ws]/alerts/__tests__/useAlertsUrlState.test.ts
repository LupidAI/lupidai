/**
 * useAlertsUrlState — Task 6.1 tests.
 *
 * Covers:
 *   1. Defaults when URL is empty (view=overview, window=7d, heatmap=a, scope=workspace).
 *   2. URL parsing for ?scope=project:<id>.
 *   3. router.replace() is called with the new query when setView() is invoked.
 */
import { renderHook, act } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";

// ─── Mocks ──────────────────────────────────────────────────────────────────
const replaceMock = vi.fn();
let searchParams = new URLSearchParams();

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: replaceMock }),
  usePathname: () => "/workspaces/ws-1/alerts",
  // Factory closure dereferences `searchParams` at call-time, so reassigning
  // the module-level binding between tests works.
  useSearchParams: () => searchParams,
}));

// Import AFTER mock registration (vitest hoists vi.mock to top).
import { useAlertsUrlState } from "../_hooks/useAlertsUrlState";

beforeEach(() => {
  searchParams = new URLSearchParams();
  replaceMock.mockReset();
});

describe("useAlertsUrlState", () => {
  it("returns defaults when URL is empty", () => {
    const { result } = renderHook(() => useAlertsUrlState());
    expect(result.current.view).toBe("overview");
    expect(result.current.window).toBe("7d");
    expect(result.current.heatmap).toBe("a");
    expect(result.current.scope).toEqual({ kind: "workspace" });
  });

  it("parses ?scope=project:prod-api into a project scope", () => {
    searchParams = new URLSearchParams("scope=project:prod-api");
    const { result } = renderHook(() => useAlertsUrlState());
    expect(result.current.scope).toEqual({ kind: "project", id: "prod-api" });
  });

  it("writes URL on setView", () => {
    const { result } = renderHook(() => useAlertsUrlState());
    act(() => {
      result.current.setView("triage");
    });
    expect(replaceMock).toHaveBeenCalledOnce();
    const url: string = replaceMock.mock.calls[0][0];
    expect(url).toContain("view=triage");
  });
});
