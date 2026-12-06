import { afterEach, beforeEach, describe, expect, it } from "vitest"

import {
  LAST_WS_COOKIE,
  isWorkspaceId,
  parseLastWorkspace,
  readLastWorkspaceClient,
  rememberWorkspace,
} from "../last-workspace"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"

function clearCookie() {
  document.cookie = `${LAST_WS_COOKIE}=; Max-Age=0; Path=/`
}

describe("last-workspace", () => {
  beforeEach(() => {
    clearCookie()
    localStorage.clear()
  })
  afterEach(() => {
    clearCookie()
    localStorage.clear()
  })

  it("uses the lupid_last_ws cookie name", () => {
    expect(LAST_WS_COOKIE).toBe("lupid_last_ws")
  })

  it("remembers a workspace in the cookie and localStorage", () => {
    rememberWorkspace(WS)
    expect(document.cookie).toContain(`${LAST_WS_COOKIE}=${WS}`)
    expect(localStorage.getItem(LAST_WS_COOKIE)).toBe(WS)
    expect(readLastWorkspaceClient()).toBe(WS)
  })

  it("falls back to localStorage when the cookie is gone", () => {
    rememberWorkspace(WS)
    clearCookie()
    expect(readLastWorkspaceClient()).toBe(WS)
  })

  it("ignores non-UUID ids on write and read", () => {
    rememberWorkspace("new")
    expect(readLastWorkspaceClient()).toBeNull()
    document.cookie = `${LAST_WS_COOKIE}=${encodeURIComponent("//evil.example")}; Path=/`
    expect(readLastWorkspaceClient()).toBeNull()
  })

  it("parseLastWorkspace validates server-side cookie values", () => {
    expect(parseLastWorkspace(WS)).toBe(WS)
    expect(parseLastWorkspace(WS.toUpperCase())).toBe(WS)
    expect(parseLastWorkspace(undefined)).toBeNull()
    expect(parseLastWorkspace("")).toBeNull()
    expect(parseLastWorkspace("%E0%A4%A")).toBeNull()
    expect(parseLastWorkspace("../tenant")).toBeNull()
    expect(isWorkspaceId(WS)).toBe(true)
    expect(isWorkspaceId(42)).toBe(false)
  })

  it("survives a throwing localStorage", () => {
    const original = Storage.prototype.setItem
    Storage.prototype.setItem = () => {
      throw new Error("blocked")
    }
    try {
      expect(() => rememberWorkspace(WS)).not.toThrow()
      expect(readLastWorkspaceClient()).toBe(WS)
    } finally {
      Storage.prototype.setItem = original
    }
  })
})
