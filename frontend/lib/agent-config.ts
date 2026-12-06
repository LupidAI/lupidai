// ── Shared agent configuration ────────────────────────────────────────────────
// Single source of truth for status colors, framework badges, trust levels,
// and framework list. Consumed by agents/page.tsx, agents/[id]/page.tsx,
// register-agent-dialog.tsx, and edit-agent-sheet.tsx.

export const STATE_CFG = {
  active:         { text: "text-emerald-500", dot: "bg-emerald-500", label: "Active",         pulse: true,  avatar: "bg-emerald-500/[0.18] text-emerald-500", badge: "bg-emerald-500/[0.12] text-emerald-600 dark:text-emerald-400 border border-emerald-500/30", bar: "bg-emerald-500" },
  suspended:      { text: "text-amber-500",   dot: "bg-amber-500",   label: "Suspended",      pulse: false, avatar: "bg-amber-500/[0.18]   text-amber-500",   badge: "bg-amber-500/[0.12]   text-amber-600   dark:text-amber-400   border border-amber-500/30",   bar: "bg-amber-500"   },
  quarantined:    { text: "text-rose-500",    dot: "bg-rose-500",    label: "Quarantined",    pulse: false, avatar: "bg-rose-500/[0.18]    text-rose-500",    badge: "bg-rose-500/[0.12]    text-rose-600    dark:text-rose-400    border border-rose-500/30",    bar: "bg-rose-500"    },
  decommissioned: { text: "text-zinc-500",    dot: "bg-zinc-600",    label: "Decommissioned", pulse: false, avatar: "bg-zinc-500/[0.06]    text-zinc-500/40", badge: "bg-zinc-500/[0.08]    text-zinc-500    dark:text-zinc-400    border border-zinc-500/20",    bar: "bg-zinc-600"    },
  provisioning:   { text: "text-sky-500",     dot: "bg-sky-500",     label: "Provisioning",   pulse: false, avatar: "bg-sky-500/[0.18]     text-sky-500",     badge: "bg-sky-500/[0.12]     text-sky-600     dark:text-sky-400     border border-sky-500/30",     bar: "bg-sky-500"     },
  inactive:       { text: "text-zinc-400",    dot: "bg-zinc-400",    label: "Inactive",       pulse: false, avatar: "bg-zinc-400/[0.12]    text-zinc-400",    badge: "bg-zinc-400/[0.08]    text-zinc-500    dark:text-zinc-400    border border-zinc-400/20",    bar: "bg-zinc-400"    },
} as const

export type StateKey = keyof typeof STATE_CFG

export const STATUS_KEYS: StateKey[] = ["quarantined", "suspended", "active", "provisioning", "decommissioned"]
export const STATUS_SORT: Record<string, number> = { quarantined: 0, suspended: 1, active: 2, provisioning: 3, decommissioned: 4 }

export const FW_COLORS: Record<string, { bg: string; text: string }> = {
  langchain:  { bg: "bg-emerald-500/[0.14] border border-emerald-500/25", text: "text-emerald-600 dark:text-emerald-400" },
  langgraph:  { bg: "bg-teal-500/[0.14]    border border-teal-500/25",    text: "text-teal-600    dark:text-teal-400"    },
  autogen:    { bg: "bg-violet-500/[0.14]  border border-violet-500/25",  text: "text-violet-600  dark:text-violet-400"  },
  crewai:     { bg: "bg-orange-500/[0.14]  border border-orange-500/25",  text: "text-orange-600  dark:text-orange-400"  },
  openai:     { bg: "bg-blue-500/[0.14]    border border-blue-500/25",    text: "text-blue-600    dark:text-blue-400"    },
  anthropic:  { bg: "bg-amber-500/[0.14]   border border-amber-500/25",   text: "text-amber-600   dark:text-amber-400"   },
  llamaindex: { bg: "bg-pink-500/[0.14]    border border-pink-500/25",    text: "text-pink-600    dark:text-pink-400"    },
  haystack:   { bg: "bg-cyan-500/[0.14]    border border-cyan-500/25",    text: "text-cyan-600    dark:text-cyan-400"    },
}

export function fwStyle(fw: string) {
  const key = fw.toLowerCase().replace(/[-_\s.]/g, "")
  return FW_COLORS[key] ?? { bg: "bg-muted/[0.14] border border-border/25", text: "text-foreground/70" }
}

export const TRUST_BADGE: Record<string, string> = {
  high:   "bg-emerald-500/[0.10] text-emerald-600 dark:text-emerald-400 border border-emerald-500/25",
  medium: "bg-sky-500/[0.10]     text-sky-600     dark:text-sky-400     border border-sky-500/25",
  low:    "bg-amber-500/[0.10]   text-amber-600   dark:text-amber-400   border border-amber-500/25",
}

export const FRAMEWORKS = [
  { id: "langchain",  label: "LangChain" },
  { id: "langgraph",  label: "LangGraph" },
  { id: "autogen",    label: "AutoGen" },
  { id: "crewai",     label: "CrewAI" },
  { id: "openai",     label: "OpenAI" },
  { id: "anthropic",  label: "Anthropic" },
  { id: "llamaindex", label: "LlamaIndex" },
  { id: "haystack",   label: "Haystack" },
  { id: "custom",     label: "Custom" },
] as const
