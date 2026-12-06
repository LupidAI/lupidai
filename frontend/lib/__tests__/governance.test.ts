import { describe, it, expect } from "vitest";

import { queuedRevisionId, isQueuedForApproval } from "@/lib/governance";

describe("queuedRevisionId (Foundation B)", () => {
  it("detects the flat 202 envelope", () => {
    expect(
      queuedRevisionId({
        outcome: "queued_awaiting_approval",
        revision_id: "4d8736f0-51d5-4d87-bbd8-bf563cb336b3",
      }),
    ).toBe("4d8736f0-51d5-4d87-bbd8-bf563cb336b3");
  });

  it("detects the nested {revision:{…}} envelope (promote/PUT shape)", () => {
    expect(
      queuedRevisionId({
        declared_tools: ["get_weather"],
        revision: {
          outcome: "queued_awaiting_approval",
          revision_id: "adb4ef72-0a0d-44ae-98e0-01827b84c244",
        },
      }),
    ).toBe("adb4ef72-0a0d-44ae-98e0-01827b84c244");
    expect(isQueuedForApproval({ revision: { outcome: "queued_awaiting_approval", revision_id: "x1" } })).toBe(true);
  });

  it("returns null for an applied-live write (must NOT show the banner)", () => {
    expect(
      queuedRevisionId({ outcome: "applied_live", revision_id: "abc" }),
    ).toBeNull();
    expect(isQueuedForApproval({ outcome: "applied_live", revision_id: "abc" })).toBe(false);
  });

  it("returns null for non-envelope payloads", () => {
    expect(queuedRevisionId(null)).toBeNull();
    expect(queuedRevisionId(undefined)).toBeNull();
    expect(queuedRevisionId("nope")).toBeNull();
    expect(queuedRevisionId({ agent_id: "x" })).toBeNull();
    // queued outcome but missing revision_id → not actionable, null
    expect(queuedRevisionId({ outcome: "queued_awaiting_approval" })).toBeNull();
  });
});
