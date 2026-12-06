"use client"

/**
 * Recent conversations timeline (endpoint plane).
 *
 * Mounts on:
 *   - `EndpointProjectHome` — "Recent conversations" slot, limit 10
 *   - device detail drawer (future) — same component scoped via `deviceId`
 *
 * Wraps `lib/endpoint-conversations.ts::groupConversations`. Reads from
 * the same `useProjectEndpointEvents` hook the coverage panel uses, so
 * the React Query cache serves a single fetch across the tree.
 *
 * Row tap target is `null` (non-interactive, `cursor: default`). The audit
 * page does NOT currently filter by `conversation_id`, so wiring rows to
 * `/audit/events?conversation_id=` would land on a no-op view. The tap
 * target moves to the conversation detail surface once that ships; this
 * component leaves the row shape ready for that wiring (the
 * `conversation_id` is already in the data model).
 */

import { useMemo } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { Activity, AlertTriangle, ShieldAlert, Database } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { groupConversations, type Conversation } from "@/lib/endpoint-conversations"
import { useProjectEndpointEvents } from "@/lib/hooks/use-project-endpoint-events"
import type { EndpointPromptCapturedPayload } from "@/lib/types"

export interface EndpointConversationsTimelineProps {
  workspaceId: string
  projectId: string
  /** Filter to a single device — used in the device detail drawer. */
  deviceId?: string
  /** Default 10; clamped to [1, 50]. */
  limit?: number
}

function formatTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return "—"
  return d.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
}

/**
 * H-2: pull a short preview of the first user prompt in the conversation so
 * nine otherwise-identical rows ("c26c0b80-…") read as distinct and give an
 * operator a reason to open one.
 */
function firstPromptSnippet(c: Conversation): string | null {
  for (const e of c.events) {
    if (e.payload?.type !== "prompt_captured") continue
    const payload = e.payload as EndpointPromptCapturedPayload
    const msg = payload.messages.find((m) => m.role === "user") ?? payload.messages[0]
    if (msg?.content) {
      const text = msg.content.trim()
      return text.length > 90 ? `${text.slice(0, 90)}…` : text
    }
  }
  return null
}

function ConversationRow({
  c,
  hostname,
  auditHref,
}: {
  c: Conversation
  /** H-2: resolved device hostname — falls back to the UUID only when unknown. */
  hostname: string | null
  /** H-2: project audit, pre-filtered to this device via the server-side search (AUD-2). */
  auditHref: string
}) {
  const piiTop = c.pii_kinds.slice(0, 3)
  const piiOverflow = c.pii_kinds.length - piiTop.length
  const snippet = firstPromptSnippet(c)
  return (
    <li
      data-conversation-id={c.conversation_id}
      className="border-t border-border first:border-t-0"
    >
      <Link
        href={auditHref}
        data-testid={`endpoint-conversation-row-${c.conversation_id}`}
        className="flex flex-col gap-1 px-3 py-2 transition-colors hover:bg-accent/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
      >
      <div className="flex items-center gap-2 text-meta">
        <span className="font-mono tabular-nums text-fg-secondary">
          {formatTime(c.started_at)}
        </span>
        <span
          className="font-medium text-fg-secondary truncate"
          data-testid={`endpoint-conversation-row-${c.conversation_id}-device`}
          title={c.device_id}
        >
          {hostname || c.device_id || "(unknown device)"}
        </span>
        {c.model ? (
          <span className="rounded-sm bg-muted/40 px-1.5 py-0.5 font-mono text-meta text-fg-secondary">
            {c.model}
          </span>
        ) : null}
      </div>
      {snippet ? (
        <p className="truncate text-meta text-fg-secondary italic">
          &ldquo;{snippet}&rdquo;
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2 text-meta text-fg-secondary">
        <span className="inline-flex items-center gap-1">
          <Activity className="size-3" aria-hidden />
          <span className="tabular-nums">{c.prompt_count}</span>{" "}
          {c.prompt_count === 1 ? "prompt" : "prompts"}
        </span>
        <span aria-hidden>·</span>
        <span className="tabular-nums">
          {c.tool_call_count} {c.tool_call_count === 1 ? "tool" : "tools"}
        </span>
        <span aria-hidden>·</span>
        <span className="tabular-nums">{c.decision_count} decisions</span>
        {c.deny_count > 0 ? (
          <span
            data-testid={`endpoint-conversation-row-${c.conversation_id}-deny`}
            className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-meta font-semibold text-rose-500"
          >
            <ShieldAlert className="size-3" aria-hidden />
            {c.deny_count} deny
          </span>
        ) : null}
        {piiTop.length > 0 ? (
          <span className="inline-flex flex-wrap items-center gap-1">
            <Database
              className="size-3 text-amber-500"
              aria-hidden
              data-testid={`endpoint-conversation-row-${c.conversation_id}-pii`}
            />
            {piiTop.map((p) => (
              <span
                key={p}
                className="rounded-sm bg-amber-500/15 px-1.5 py-0.5 font-mono text-meta text-amber-700 dark:text-amber-300"
              >
                {p}
              </span>
            ))}
            {piiOverflow > 0 ? (
              <span className="rounded-sm bg-muted/40 px-1.5 py-0.5 font-mono text-meta text-fg-secondary">
                +{piiOverflow} more
              </span>
            ) : null}
          </span>
        ) : null}
      </div>
      </Link>
    </li>
  )
}

export function EndpointConversationsTimeline({
  workspaceId,
  projectId,
  deviceId,
  limit = 10,
}: EndpointConversationsTimelineProps) {
  const clampedLimit = Math.max(1, Math.min(50, limit))
  const { data: events = [], isLoading, isError, error } =
    useProjectEndpointEvents({ workspaceId, projectId })

  // H-2: resolve device_id -> hostname for the row label. Scoped +
  // cached independently of the events poll; devices churn far less
  // often than audit events so this gets its own staleTime.
  const devicesQ = useQuery({
    queryKey: ["devices", workspaceId, projectId, "hostnames"],
    queryFn: () => api.devices.list({ workspace_id: workspaceId, project_id: projectId }),
    staleTime: 60_000,
    retry: false,
  })
  const hostnameByDevice = useMemo(() => {
    const m = new Map<string, string>()
    for (const d of devicesQ.data?.devices ?? []) {
      if (d.machine_hostname) m.set(d.device_id, d.machine_hostname)
    }
    return m
  }, [devicesQ.data])

  const filtered = useMemo(
    () => (deviceId ? events.filter((e) => e.device_id === deviceId) : events),
    [events, deviceId],
  )
  const { conversations } = useMemo(
    () => groupConversations(filtered),
    [filtered],
  )
  const visible = conversations.slice(0, clampedLimit)

  if (isLoading) {
    return (
      <div
        data-testid="endpoint-conversations-loading"
        className="rounded-lg border border-border/30 bg-card px-4 py-3.5 animate-pulse"
        aria-busy="true"
      >
        <div className="h-3 w-40 bg-muted/40 rounded mb-3" />
        <div className="h-2 w-full bg-muted/30 rounded mb-1.5" />
        <div className="h-2 w-3/4 bg-muted/30 rounded" />
      </div>
    )
  }

  if (isError) {
    return (
      <div
        data-testid="endpoint-conversations-error"
        className="rounded-lg border border-rose-500/30 bg-rose-500/[0.07] px-4 py-3.5"
      >
        <div className="flex items-center gap-2">
          <AlertTriangle className="size-4 text-rose-500" aria-hidden />
          <span className="text-sm font-semibold text-rose-500">
            Conversations unavailable
          </span>
        </div>
        <p className="mt-1 text-meta text-rose-500/80 break-words">
          {error instanceof Error ? error.message : "unknown error"}
        </p>
      </div>
    )
  }

  if (visible.length === 0) {
    return (
      <div
        data-testid="endpoint-conversations-empty"
        className="rounded-lg border border-dashed border-border bg-muted/15 px-4 py-6 text-center"
      >
        <Activity
          className="mx-auto size-4 text-fg-tertiary"
          aria-hidden
        />
        <p className="mt-2 text-meta text-fg-secondary">
          No recent conversations
          {deviceId ? " for this device" : ""} in the last 24 hours.
        </p>
      </div>
    )
  }

  return (
    <div
      data-testid="endpoint-conversations-timeline"
      className="rounded-lg border border-border bg-card overflow-hidden"
    >
      <div className="px-4 py-2.5 border-b border-border bg-muted/15">
        {/* Issue #27 / §2 P2: sentence-case card title, no uppercase. */}
        <span
          className="text-subhead font-semibold text-foreground"
          data-testid="endpoint-conversations-title"
        >
          Recent conversations · 24h
        </span>
        <span className="ml-2 text-meta text-fg-secondary tabular-nums">
          {visible.length}
          {conversations.length > clampedLimit ? ` of ${conversations.length}` : ""}
        </span>
      </div>
      <ul className={cn("divide-y divide-border/40")}>
        {visible.map((c) => (
          <ConversationRow
            key={c.conversation_id}
            c={c}
            hostname={hostnameByDevice.get(c.device_id) ?? null}
            auditHref={`/workspaces/${workspaceId}/projects/${projectId}/audit?q=${encodeURIComponent(c.device_id)}`}
          />
        ))}
      </ul>
    </div>
  )
}
