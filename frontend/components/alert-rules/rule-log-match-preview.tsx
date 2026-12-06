"use client"

/**
 * Live "matches current logs" preview.
 *
 * Advisory, non-blocking panel for the rule builder. When the draft
 * predicate is valid it (debounced) makes ONE server-authoritative
 * call — `POST /alert-rules/preview` — which evaluates the predicate
 * against the most recent N audit events server-side and returns the
 * authoritative `{matched,total,window,samples}`.
 *
 * History: this used to pull `audit.list` then fan each event out
 * one-by-one through `POST /alert-rules/test`, swallowing per-call
 * errors with `.catch(()=>false)`. Under rate-limiting that silently
 * undercounted matches — wrong numbers in a security product. The
 * fan-out, the batching, and the swallow are GONE: one call, an honest
 * error state on failure, never a silent/partial/zero count.
 *
 * Server state is TanStack Query only — keyed on a stable hash of the
 * draft so a stale run is dropped the instant the predicate changes
 * (React Query cancels the in-flight queryFn via its AbortSignal).
 */

import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Loader2, Zap } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type {
  AlertRulePreviewResponse,
  UpsertAlertRuleRequest,
} from "@/lib/types"

const RECENT_LIMIT = 50
const DEBOUNCE_MS = 600

/**
 * Stable, order-insensitive-enough hash of the draft request. Only the
 * fields that affect predicate evaluation participate so cosmetic edits
 * (rule name, action template) don't churn the preview.
 */
function draftHash(req: UpsertAlertRuleRequest): string {
  return JSON.stringify({
    p: req.match_predicate,
    m: req.metric,
    a: req.metric_arg ?? null,
    g: req.group_by ?? null,
    w: req.window_secs,
    t: req.threshold,
  })
}

/** Deep-link a sample into the audit explorer scoped to the window. */
function auditHref(
  agentId: string | null,
  window: AlertRulePreviewResponse["window"],
): string {
  const params = new URLSearchParams()
  if (agentId) params.set("agent", agentId)
  if (window) {
    params.set("from", window.from)
    params.set("to", window.to)
  }
  const q = params.toString()
  return q ? `/audit?${q}` : "/audit"
}

interface Props {
  /**
   * The current builder draft, or `null` when the draft is invalid /
   * incomplete (the panel then renders the disabled state).
   */
  draft: UpsertAlertRuleRequest | null
}

export function RuleLogMatchPreview({ draft }: Props) {
  // Debounce the draft so we don't hit the server on every keystroke.
  const [debounced, setDebounced] = useState<UpsertAlertRuleRequest | null>(
    draft,
  )
  const draftKey = draft ? draftHash(draft) : null

  useEffect(() => {
    if (!draft) {
      setDebounced(null)
      return
    }
    const t = setTimeout(() => setDebounced(draft), DEBOUNCE_MS)
    return () => clearTimeout(t)
    // Intentional: re-arm on the eval-relevant content hash, not object
    // identity. `draft` is a fresh object every render (memoised on
    // buildRequest); depending on it would debounce-thrash.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draftKey])

  const debouncedKey = debounced ? draftHash(debounced) : null

  const { data, isFetching, isError, error } =
    useQuery<AlertRulePreviewResponse>({
      queryKey: ["alert-rule-log-preview", debouncedKey],
      enabled: debounced != null,
      staleTime: 30_000,
      retry: false,
      queryFn: async ({ signal }) => {
        // `enabled: debounced != null` guarantees `debounced` is set
        // whenever this runs; narrow explicitly rather than a bare cast.
        if (debounced == null) {
          throw new Error("preview disabled: no valid draft")
        }
        const rule: UpsertAlertRuleRequest = debounced
        return api.alertRules.preview(
          { rule, limit: RECENT_LIMIT },
          signal,
        )
      },
    })

  const samples = useMemo(() => data?.samples ?? [], [data])

  return (
    <section
      data-testid="rule-log-preview"
      className="flex flex-col gap-3 rounded-md border border-border bg-card p-4"
    >
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold flex items-center gap-2">
          <Zap className="size-4 text-amber-500" />
          Live preview vs. recent logs
        </h2>
        {isFetching && (
          <span
            data-testid="rule-log-preview-loading"
            className="flex items-center gap-1.5 text-xs text-muted-foreground"
          >
            <Loader2 className="size-3.5 animate-spin" />
            evaluating recent events…
          </span>
        )}
      </div>

      <p className="text-xs text-muted-foreground">
        How many of the last {RECENT_LIMIT} real audit events this draft
        would match (server-evaluated, advisory).
      </p>

      {draft == null && (
        <p
          data-testid="rule-log-preview-disabled"
          className="text-xs text-muted-foreground"
        >
          Fix the draft predicate to preview matches against recent logs.
        </p>
      )}

      {draft != null && isError && (
        <p
          data-testid="rule-log-preview-error"
          className="text-xs text-rose-600 dark:text-rose-400"
        >
          Couldn&apos;t evaluate against recent logs —{" "}
          {(error as Error)?.message ?? "request failed"}
        </p>
      )}

      {draft != null && !isError && data != null && (
        <>
          {data.total === 0 ? (
            <p
              data-testid="rule-log-preview-empty"
              className="text-xs text-muted-foreground"
            >
              No recent audit events to evaluate against.
            </p>
          ) : (
            <>
              <div
                data-testid="rule-log-preview-count"
                className={cn(
                  "rounded-md border px-3 py-2 text-sm font-medium",
                  data.matched > 0
                    ? "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                    : "border-border bg-muted/30 text-muted-foreground",
                )}
              >
                ⚡ {data.matched} of {data.total} recent events match this
                predicate
              </div>
              {/* The preview scans the most-recent N events, NOT the
                  rule's metric window — it shows whether the predicate
                  matches, not whether the rule would fire. */}
              <p className="px-0.5 text-meta leading-snug text-fg-tertiary">
                Predicate match over the most recent events — not your
                rule&apos;s
                {draft?.window_secs
                  ? ` ${Math.max(1, Math.round(draft.window_secs / 60))}m`
                  : ""}{" "}
                metric window. Use Backtest to see if it would actually
                fire.
              </p>

              {samples.length > 0 && (
                <ul
                  data-testid="rule-log-preview-samples"
                  className="flex flex-col gap-1 text-xs font-mono text-muted-foreground"
                >
                  {samples.map((s) => (
                    <li key={s.event_id}>
                      <a
                        data-testid={`rule-log-preview-sample-${s.event_id}`}
                        href={auditHref(s.agent_id, data.window)}
                        className="flex flex-wrap gap-x-3 gap-y-0.5 hover:text-foreground hover:underline"
                      >
                        <span>
                          {new Date(s.ts).toLocaleTimeString()}
                        </span>
                        <span className="text-foreground">
                          {s.event_type}
                        </span>
                        <span>{s.agent_id || "—"}</span>
                        <span>{s.tool || "—"}</span>
                      </a>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </>
      )}

      {draft != null && !isError && data == null && !isFetching && (
        <p
          data-testid="rule-log-preview-pending"
          className="text-xs text-muted-foreground"
        >
          Edit the predicate to evaluate it against recent logs.
        </p>
      )}
    </section>
  )
}
