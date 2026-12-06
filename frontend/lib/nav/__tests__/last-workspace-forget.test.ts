/**
 * W2P-T5 — forgetting a stale last-visited workspace.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest"

import {
  LAST_WS_COOKIE,
  forgetWorkspace,
  isLastWorkspace,
  readLastWorkspaceClient,
  rememberWorkspace,
} from "../last-workspace"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const OTHER = "11111111-1111-4111-8111-111111111111"

function clearCookie() {
  document.cookie = `${LAST_WS_COOKIE}=; Max-Age=0; Path=/`
}

describe("forgetWorkspace / isLastWorkspace", () => {
  beforeEach(() => {
    clearCookie()
    localStorage.clear()
  })
  afterEach(() => {
    clearCookie()
    localStorage.clear()
  })

  it("isLastWorkspace matches the remembered id, case-insensitively", () => {
    expect(isLastWorkspace(WS)).toBe(false)
    rememberWorkspace(WS)
    expect(isLastWorkspace(WS)).toBe(true)
    expect(isLastWorkspace(WS.toUpperCase())).toBe(true)
    expect(isLastWorkspace(OTHER)).toBe(false)
    expect(isLastWorkspace("not-a-uuid")).toBe(false)
  })

  it("clears both the cookie and the localStorage mirror", () => {
    rememberWorkspace(WS)
    forgetWorkspace(WS.toUpperCase())
    expect(document.cookie).not.toContain(`${LAST_WS_COOKIE}=${WS}`)
    expect(localStorage.getItem(LAST_WS_COOKIE)).toBeNull()
    expect(readLastWorkspaceClient()).toBeNull()
    expect(isLastWorkspace(WS)).toBe(false)
  })

  it("never clobbers a different remembered workspace", () => {
    rememberWorkspace(OTHER)
    forgetWorkspace(WS)
    expect(readLastWorkspaceClient()).toBe(OTHER)
    expect(localStorage.getItem(LAST_WS_COOKIE)).toBe(OTHER)
  })

  it("ignores a malformed id", () => {
    rememberWorkspace(WS)
    forgetWorkspace("../tenant")
    expect(readLastWorkspaceClient()).toBe(WS)
  })

  it("survives a throwing localStorage", () => {
    rememberWorkspace(WS)
    const original = Storage.prototype.getItem
    Storage.prototype.getItem = () => {
      throw new Error("blocked")
    }
    try {
      expect(() => forgetWorkspace(WS)).not.toThrow()
    } finally {
      Storage.prototype.getItem = original
    }
    expect(document.cookie).not.toContain(`${LAST_WS_COOKIE}=${WS}`)
  })
})
