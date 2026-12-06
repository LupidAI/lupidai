import type { EndpointDurableEvent } from "@/lib/types"

const CONVERSATION_GAP_MS = 30_000

const CONVERSATION_KINDS = new Set([
  "prompt_captured",
  "tool_call_observed",
  "tool_result_observed",
  "decision_emitted",
  "arg_redaction",
  "prompt_dlp_finding",
  "request_received",
])

export interface Conversation {
  conversation_id: string
  device_id: string
  agent_id: string
  started_at: string
  ended_at: string
  events: EndpointDurableEvent[]
  prompt_count: number
  tool_call_count: number
  decision_count: number
  deny_count: number
  pii_kinds: string[]
  model: string | null
}

export interface ConversationGroupResult {
  conversations: Conversation[]
  loose: EndpointDurableEvent[]
}

function isConversational(kind: string): boolean {
  return CONVERSATION_KINDS.has(kind)
}

export function groupConversations(
  events: EndpointDurableEvent[]
): ConversationGroupResult {
  const convo: EndpointDurableEvent[] = []
  const loose: EndpointDurableEvent[] = []
  for (const e of events) {
    const k = e.payload?.type ?? e.kind
    if (isConversational(k)) convo.push(e)
    else loose.push(e)
  }

  const sorted = [...convo].sort(
    (a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at)
  )

  const byKey = new Map<string, EndpointDurableEvent[]>()
  for (const e of sorted) {
    const key = `${e.device_id}::${e.agent_id}`
    const list = byKey.get(key)
    if (!list) byKey.set(key, [e])
    else list.push(e)
  }

  const conversations: Conversation[] = []
  for (const [key, list] of byKey.entries()) {
    let bucket: EndpointDurableEvent[] = []
    for (const e of list) {
      if (bucket.length === 0) {
        bucket.push(e)
        continue
      }
      const last = bucket[bucket.length - 1]
      const dt = Date.parse(e.occurred_at) - Date.parse(last.occurred_at)
      if (dt <= CONVERSATION_GAP_MS) {
        bucket.push(e)
      } else {
        conversations.push(makeConversation(key, bucket))
        bucket = [e]
      }
    }
    if (bucket.length) conversations.push(makeConversation(key, bucket))
  }

  conversations.sort(
    (a, b) => Date.parse(b.started_at) - Date.parse(a.started_at)
  )
  return { conversations, loose }
}

function makeConversation(
  key: string,
  events: EndpointDurableEvent[]
): Conversation {
  const [device_id, agent_id] = key.split("::")
  const piiSet = new Set<string>()
  let prompt_count = 0
  let tool_call_count = 0
  let decision_count = 0
  let deny_count = 0
  let model: string | null = null
  for (const e of events) {
    const k = e.payload?.type ?? e.kind
    if (k === "prompt_captured") {
      prompt_count++
      const p = e.payload as { model?: string | null; messages?: { pii_kinds?: string[] }[] }
      if (p?.model && !model) model = p.model
      for (const m of p?.messages ?? []) {
        for (const pi of m.pii_kinds ?? []) piiSet.add(pi)
      }
    } else if (k === "tool_call_observed") {
      tool_call_count++
    } else if (k === "decision_emitted") {
      decision_count++
      const p = e.payload as { decision?: string }
      if (p?.decision === "deny") deny_count++
    }
    for (const pi of e.pii_kinds ?? []) piiSet.add(pi)
  }
  return {
    conversation_id: `${device_id}::${events[0].event_id}`,
    device_id,
    agent_id,
    started_at: events[0].occurred_at,
    ended_at: events[events.length - 1].occurred_at,
    events,
    prompt_count,
    tool_call_count,
    decision_count,
    deny_count,
    pii_kinds: Array.from(piiSet).sort(),
    model,
  }
}
