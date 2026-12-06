/**
 * M3 — the device / engine install commands must point `--gateway` at the
 * central Rust API (NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL), NEVER at the
 * dashboard origin (`window.location.origin`).
 */
import { afterEach, describe, expect, it, vi } from "vitest"

import {
  PUBLIC_API_URL_PLACEHOLDER,
  isPublicApiUrlPlaceholder,
  publicApiUrl,
  resolvePublicApiUrl,
} from "@/lib/public-api-url"
import { composeCommand } from "@/components/enroll-device-sheet"
import { composeEngineCommand } from "@/components/engine/add-engine-sheet"

afterEach(() => {
  vi.unstubAllEnvs()
})

describe("resolvePublicApiUrl", () => {
  it("returns the placeholder when unset / blank / not http(s)", () => {
    expect(resolvePublicApiUrl(undefined)).toBe(PUBLIC_API_URL_PLACEHOLDER)
    expect(resolvePublicApiUrl("")).toBe(PUBLIC_API_URL_PLACEHOLDER)
    expect(resolvePublicApiUrl("   ")).toBe(PUBLIC_API_URL_PLACEHOLDER)
    expect(resolvePublicApiUrl("api.example.com:7071")).toBe(PUBLIC_API_URL_PLACEHOLDER)
  })

  it("normalises trailing slashes and an accidental /api/v1 suffix", () => {
    expect(resolvePublicApiUrl("https://api.acme.io:7071")).toBe("https://api.acme.io:7071")
    expect(resolvePublicApiUrl("https://api.acme.io:7071/")).toBe("https://api.acme.io:7071")
    expect(resolvePublicApiUrl("https://api.acme.io/api/v1/")).toBe("https://api.acme.io")
    expect(resolvePublicApiUrl(" http://10.0.0.5:7071 ")).toBe("http://10.0.0.5:7071")
  })

  it("isPublicApiUrlPlaceholder discriminates", () => {
    expect(isPublicApiUrlPlaceholder(PUBLIC_API_URL_PLACEHOLDER)).toBe(true)
    expect(isPublicApiUrlPlaceholder("https://api.acme.io")).toBe(false)
  })
})

describe("publicApiUrl — never the dashboard origin", () => {
  it("falls back to the placeholder, not window.location.origin, when unconfigured", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "")
    // Even with a legacy NEXT_PUBLIC_API_BASE pointing at the dashboard.
    vi.stubEnv("NEXT_PUBLIC_API_BASE", "http://localhost:3000")
    const url = publicApiUrl()
    expect(url).toBe(PUBLIC_API_URL_PLACEHOLDER)
    expect(url).not.toBe(window.location.origin)
  })

  it("uses NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL when set", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://api.acme.io:7071")
    expect(publicApiUrl()).toBe("https://api.acme.io:7071")
  })
})

describe("install commands", () => {
  it("daemon (Linux) command is the ONE token-only install command on the API URL", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://api.acme.io:7071")
    const cmd = composeCommand("daemon", "linux", "ak_test", "proj-1")
    expect(cmd).toMatch(/^curl -fsSL https:\/\/api\.acme\.io:7071\/engine\/install\.sh \| sudo sh -s -- --token 'lpe1\./)
    expect(cmd).toContain(".ak_test'")
    // R10: no ids, no api-key flag, no secret.
    expect(cmd).not.toMatch(/--project-id|--workspace-id|--api-key|SERVICE_SECRET/)
    expect(cmd).not.toContain(window.location.origin)
  })

  it("daemon (Linux) command uses the server's lpe1 token when given", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://console-guess.example")
    const server = "lpe1.aHR0cHM6Ly9hcGkuY29ycA.agk_x"
    const cmd = composeCommand("daemon", "linux", "agk_x", "p", undefined, server)
    expect(cmd).toBe(`curl -fsSL https://api.corp/engine/install.sh | sudo sh -s -- --token '${server}'`)
  })

  it("per-app wrapper command uses the same API URL", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://api.acme.io:7071")
    const cmd = composeCommand("wrapper", "linux", "ak_test", "proj-1")
    expect(cmd).toContain("agentum-shield run")
    expect(cmd).toContain("--gateway https://api.acme.io:7071")
  })

  it("unconfigured → placeholder in both daemon and wrapper commands, never the dashboard origin", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "")
    const daemon = composeCommand("daemon", "linux", "ak_test")
    expect(daemon).toContain(`${PUBLIC_API_URL_PLACEHOLDER}/engine/install.sh`)
    expect(daemon).not.toContain(window.location.origin)
    const wrapper = composeCommand("wrapper", "linux", "ak_test")
    expect(wrapper).toContain(`--gateway ${PUBLIC_API_URL_PLACEHOLDER}`)
    expect(wrapper).not.toContain(window.location.origin)
  })

  it("engine command defaults --gateway to the public API URL", () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL", "https://api.acme.io:7071")
    const cmd = composeEngineCommand({ token: "engk_x", projectId: "p", workspaceId: "w" })
    expect(cmd).toContain("--gateway https://api.acme.io:7071")
  })
})
