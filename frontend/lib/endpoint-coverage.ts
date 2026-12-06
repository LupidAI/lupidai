import type { EndpointDurableEvent } from "@/lib/types"

export interface CoverageBucket {
  intercepted: number
  passthrough: number
  gap: number
}

export interface DeviceCoverage extends CoverageBucket {
  device_id: string
}

const INTERCEPTED_KINDS = new Set([
  "prompt_captured",
  "tool_call_observed",
  "tool_result_observed",
  "decision_emitted",
  "arg_redaction",
  "prompt_dlp_finding",
  "request_received",
])

const PASSTHROUGH_KINDS = new Set([
  "tls_passthrough_allowed",
  "tls_passthrough_denied",
  "unintercepted_flow",
])

const GAP_KINDS = new Set([
  "audit_gap",
])

function bucketOf(kind: string): keyof CoverageBucket | null {
  if (INTERCEPTED_KINDS.has(kind)) return "intercepted"
  if (PASSTHROUGH_KINDS.has(kind)) return "passthrough"
  if (GAP_KINDS.has(kind)) return "gap"
  return null
}

export function coverageOf(events: EndpointDurableEvent[]): CoverageBucket {
  const out: CoverageBucket = { intercepted: 0, passthrough: 0, gap: 0 }
  for (const e of events) {
    const k = e.payload?.type ?? e.kind
    const b = bucketOf(k)
    if (b) out[b]++
  }
  return out
}

export function coverageByDevice(events: EndpointDurableEvent[]): DeviceCoverage[] {
  const map = new Map<string, CoverageBucket>()
  for (const e of events) {
    const k = e.payload?.type ?? e.kind
    const b = bucketOf(k)
    if (!b) continue
    const cur = map.get(e.device_id) ?? { intercepted: 0, passthrough: 0, gap: 0 }
    cur[b]++
    map.set(e.device_id, cur)
  }
  return Array.from(map.entries())
    .map(([device_id, c]) => ({ device_id, ...c }))
    .sort((a, b) =>
      (b.intercepted + b.passthrough + b.gap) -
      (a.intercepted + a.passthrough + a.gap)
    )
}

export function interceptionRate(c: CoverageBucket): number {
  const total = c.intercepted + c.passthrough + c.gap
  return total === 0 ? 0 : c.intercepted / total
}
