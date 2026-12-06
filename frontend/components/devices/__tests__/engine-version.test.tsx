import { describe, expect, it } from "vitest"
import { render, screen } from "@testing-library/react"

import { EngineVersion } from "@/components/devices/engine-version"
import { normaliseVersionInput } from "@/components/devices/engine-policy-card"
import type { Device } from "@/lib/types"

const base: Device = {
  device_id: "d1",
  machine_hostname: "h",
  platform: "linux",
  installed_agents: [],
  status: "active",
  enrolled_at: "2026-11-01T00:00:00Z",
  last_heartbeat_at: null,
  policy_version: "v",
}

describe("EngineVersion (R10)", () => {
  it("shows the reported version and an update badge", () => {
    render(
      <EngineVersion
        device={{
          ...base,
          engine_version: "2.1.0",
          engine_build_id: "abcdef1234567890",
          engine_update_available: true,
          engine_target_version: "2.2.0",
        }}
      />,
    )
    expect(screen.getByTestId("engine-version-d1")).toHaveTextContent("2.1.0")
    expect(screen.getByTestId("engine-update-d1")).toHaveTextContent("Update to 2.2.0")
  })

  it("below-minimum wins over update-available", () => {
    render(
      <EngineVersion
        device={{
          ...base,
          engine_version: "1.0.0",
          engine_update_available: true,
          engine_below_minimum: true,
          engine_min_version: "2.0.0",
          engine_target_version: "2.2.0",
        }}
      />,
    )
    expect(screen.getByTestId("engine-below-min-d1")).toHaveTextContent("Below minimum 2.0.0")
    expect(screen.queryByTestId("engine-update-d1")).toBeNull()
  })

  it("falls back to the enrol-time launcher version, no badge", () => {
    render(<EngineVersion device={{ ...base, launcher_version: "2.0.0" }} />)
    expect(screen.getByTestId("engine-version-d1")).toHaveTextContent("2.0.0")
    expect(screen.queryByTestId("engine-update-d1")).toBeNull()
  })
})

describe("normaliseVersionInput", () => {
  it("accepts versions, blanks and rejects garbage", () => {
    expect(normaliseVersionInput(" 2.1.0 ")).toEqual({ value: "2.1.0" })
    expect(normaliseVersionInput("2.1.0-rc.1+g1a2b")).toEqual({ value: "2.1.0-rc.1+g1a2b" })
    expect(normaliseVersionInput("")).toEqual({ value: null })
    expect(normaliseVersionInput("latest").error).toBeTruthy()
  })
})
