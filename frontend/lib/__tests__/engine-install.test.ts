import { describe, expect, it } from "vitest"

import {
  encodeEnrolToken,
  engineInstallCommand,
  enrolTokenGateway,
  resolveEnrolToken,
} from "@/lib/engine-install"

describe("engine-install (R10)", () => {
  it("round-trips the gateway through an lpe1 token (matches the Rust encoder)", () => {
    const t = encodeEnrolToken("https://central.example/", "agk_abc")
    // Same bytes agentum_core::enrol_token::encode produces.
    expect(t).toBe("lpe1.aHR0cHM6Ly9jZW50cmFsLmV4YW1wbGU.agk_abc")
    expect(enrolTokenGateway(t)).toBe("https://central.example")
  })

  it("rejects bare keys and malformed tokens", () => {
    expect(enrolTokenGateway("agk_bare")).toBeNull()
    expect(enrolTokenGateway("lpe1.only")).toBeNull()
    expect(enrolTokenGateway("lpe1..key")).toBeNull()
    expect(enrolTokenGateway(`lpe1.${btoa("ftp://x")}.k`)).toBeNull()
  })

  it("prefers the server token, else builds one from the console URL", () => {
    const server = encodeEnrolToken("https://api.corp", "k1")
    expect(resolveEnrolToken(server, "k1", "https://console-guess")).toBe(server)
    expect(resolveEnrolToken(null, "k1", "https://api.corp")).toBe(server)
    expect(resolveEnrolToken("garbage", "k1", "https://api.corp")).toBe(server)
  })

  it("renders ONE command with only the token — no ids, no api key flag", () => {
    const cmd = engineInstallCommand(encodeEnrolToken("https://api.corp", "agk_x"))
    expect(cmd).toBe(
      "curl -fsSL https://api.corp/engine/install.sh | sudo sh -s -- --token 'lpe1.aHR0cHM6Ly9hcGkuY29ycA.agk_x'",
    )
    expect(cmd).not.toMatch(/--project-id|--workspace-id|--api-key|SERVICE_SECRET/)
  })

  it("adds --insecure-http only for a plain-http (lab) central", () => {
    const cmd = engineInstallCommand(encodeEnrolToken("http://10.0.2.2:17071", "k"))
    expect(cmd).toContain("http://10.0.2.2:17071/engine/install.sh")
    expect(cmd.endsWith("--insecure-http")).toBe(true)
  })
})
