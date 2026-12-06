"use client"

import { isPublicApiUrlPlaceholder, publicApiUrl } from "@/lib/public-api-url"

/**
 * M3 — explains `--gateway`. When no public API URL is configured
 * (`NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL`), the command carries a placeholder
 * and this hint says so loudly instead of implying the dashboard origin works.
 */
export function GatewayHint({ subject }: { subject: "daemon" | "engine" }) {
  const placeholder = isPublicApiUrlPlaceholder(publicApiUrl())
  if (placeholder) {
    return (
      <p
        data-testid="gateway-url-placeholder-hint"
        className="text-meta text-[color:var(--audit-outcome-flag)] leading-relaxed"
      >
        Replace <code className="font-mono">--gateway</code> with your Agentum API URL
        (the central API, default port 7071, not this dashboard). Set{" "}
        <code className="font-mono">NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL</code> at build
        time to pre-fill it.
      </p>
    )
  }
  return (
    <p
      data-testid="gateway-url-hint"
      className="text-meta text-fg-secondary leading-relaxed"
    >
      <code className="font-mono text-fg-secondary">--gateway</code> is the Agentum API
      URL. Edit it if your {subject} reaches the API under a different hostname.
    </p>
  )
}
