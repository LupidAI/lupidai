// Short-code formatter for event kinds. Mirrors the SDK alerts page's
// `TypeCode` atom — gives a fixed-width mono code per event kind that
// dense lists can rely on for visual scanning.

const ENDPOINT_KIND_CODE: Record<string, string> = {
  prompt_dlp_finding:      "DLP",
  tls_passthrough_denied:  "TLSP",
  unintercepted_flow:      "FLOW",
  process_exec_blocked:    "EXEC",
  audit_gap:               "GAP",
  decision_emitted:        "DECN",
  prompt_captured:         "PRMT",
  tool_call_emitted:       "TOOL",
  mcp_request_emitted:     "MCP",
}

export function kindCode(kind: string): string {
  return ENDPOINT_KIND_CODE[kind] ?? kind.replace(/_/g, "").slice(0, 4).toUpperCase()
}

export function TypeCode({ kind, width = "3rem" }: { kind: string; width?: string }) {
  return (
    <span
      className="text-body font-mono tracking-mono shrink-0 select-none tabular-nums text-muted-foreground"
      style={{ width }}
    >
      {kindCode(kind)}
    </span>
  )
}
