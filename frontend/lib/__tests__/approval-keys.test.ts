/**
 * W2P-T6 — approval-key fetch helpers: a 404 from `/approval-keys/current`
 * is the expected "no key" state; every other failure must still throw so a
 * 403/500 never reads as "Approval key missing".
 */
import { beforeEach, describe, expect, it, vi } from "vitest"

import { ApiStatusError } from "@/lib/errors"
import type { ApprovalKey } from "@/lib/types"

const currentMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: { approvalKeys: { current: (id: string) => currentMock(id) } },
}))

import { fetchCurrentApprovalKeyOrNull, hasActiveApprovalKey } from "@/lib/approval-keys"

function key(status: ApprovalKey["status"]): ApprovalKey {
  return {
    key_id: `k-${status}`,
    tenant_id: "t1",
    public_key_hex: "00",
    kms_key_id: "kms",
    status,
    created_at: "2026-01-01T00:00:00Z",
    rotated_at: null,
    revoked_at: null,
  }
}

beforeEach(() => {
  currentMock.mockReset()
})

describe("fetchCurrentApprovalKeyOrNull", () => {
  it("returns the key when one is active", async () => {
    const k = { key_id: "k", public_key_hex: "00", fingerprint_hex: "ff", created_at: "x", attestation_class: "client_attested" }
    currentMock.mockResolvedValue(k)
    await expect(fetchCurrentApprovalKeyOrNull("t1")).resolves.toEqual(k)
    expect(currentMock).toHaveBeenCalledWith("t1")
  })

  it("maps a 404 to null (no active key)", async () => {
    currentMock.mockRejectedValue(new ApiStatusError("no_active_approval_key", 404, null))
    await expect(fetchCurrentApprovalKeyOrNull("t1")).resolves.toBeNull()
  })

  it("rethrows any other failure", async () => {
    const err = new ApiStatusError("Request failed (500)", 500, null)
    currentMock.mockRejectedValue(err)
    await expect(fetchCurrentApprovalKeyOrNull("t1")).rejects.toBe(err)
  })

  it("rethrows a plain network error", async () => {
    currentMock.mockRejectedValue(new Error("Request timed out after 30000ms"))
    await expect(fetchCurrentApprovalKeyOrNull("t1")).rejects.toThrow("timed out")
  })
})

describe("hasActiveApprovalKey", () => {
  it("is true only when some key has status active", () => {
    expect(hasActiveApprovalKey(undefined)).toBe(false)
    expect(hasActiveApprovalKey([])).toBe(false)
    expect(hasActiveApprovalKey([key("rotated"), key("revoked")])).toBe(false)
    expect(hasActiveApprovalKey([key("rotated"), key("active")])).toBe(true)
  })
})
