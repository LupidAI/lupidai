"use client"

/**
 * Command catalog browser for the Policies → Shell commands tab (Task H3,
 * backed by H2 `GET /api/v1/shell-catalog`).
 *
 * Grouped by binary, each command (or `bin verb`) shows its effective tier
 * (+ "customized" when a tenant override applies), the catalog rationale, the
 * accepted example form and the parser's flag rules (refused flags, required
 * flags, no-argument commands). Never-allowed (hard-floor) commands stay
 * visible but locked. Only Admin+ can tick commands to stage them; everyone
 * else browses read-only.
 */

import { useMemo, useState, type ReactNode } from "react"
import { useQuery } from "@tanstack/react-query"
import { Check, Lock, Search } from "lucide-react"

import { api } from "@/lib/api"
import { humanAction, type CatalogEntry, type ShellCatalog } from "@/lib/shell-commands"
import { Eyebrow, TierBadge } from "./shell-ui"

export const SHELL_CATALOG_QUERY_KEY = ["shell-catalog", "default"] as const

/** Catalog search placeholder (exported for the fit test). */
export const CATALOG_SEARCH_PLACEHOLDER = "Search commands, e.g. kubectl get"

/** Shared catalog query (Tab, raw-editor warnings). ETag revalidation lives in the api client. */
export function useShellCatalog(enabled = true) {
  return useQuery({
    queryKey: SHELL_CATALOG_QUERY_KEY,
    queryFn: () => api.shellCatalog.list(),
    enabled,
    staleTime: 60_000,
    retry: false,
  })
}

const LOCKED_COPY = "Never allowed — can run arbitrary programs"

/**
 * A single flag token, rendered so the browser never wraps mid-token (P-7):
 * CSS line-breaking treats the hyphen in e.g. `--relinquish-var` as a soft
 * break opportunity, which is how a flag list ends up wrapping as
 * `--` / `relinquish-var`. `whitespace-nowrap` on each token (not the whole
 * list) keeps a flag intact while still letting the list wrap between
 * tokens.
 */
function FlagChips({ flags }: { flags: string[] }) {
  return (
    <span className="inline-flex flex-wrap gap-x-1.5 gap-y-0.5 align-top">
      {flags.map(f => (
        <code key={f} className="whitespace-nowrap">
          {f}
        </code>
      ))}
    </span>
  )
}

/**
 * Two or more verbs of the same bin that refuse the IDENTICAL set of flags
 * (e.g. kubectl's config/credential/endpoint-override flags, which apply the
 * same way to every verb). Returns that shared set, or `null` when there is
 * nothing to collapse (fewer than two entries, or the sets differ).
 */
function commonDeniedFlags(entries: CatalogEntry[]): string[] | null {
  if (entries.length < 2) return null
  const [first, ...rest] = entries
  if (first.denied_flags.length === 0) return null
  const key = [...first.denied_flags].sort().join("\u0000")
  for (const e of rest) {
    if (e.denied_flags.length === 0) return null
    if ([...e.denied_flags].sort().join("\u0000") !== key) return null
  }
  return first.denied_flags
}

function FlagNotes({ e, hideDenied }: { e: CatalogEntry; hideDenied?: boolean }) {
  const items: { key: string; node: ReactNode }[] = []
  for (const r of e.required_flags) {
    items.push({
      key: `req-${r.any_of.join("|")}`,
      node: (
        <>
          Must include <FlagChips flags={r.any_of} />
          {r.why ? ` (${r.why})` : ""}
        </>
      ),
    })
  }
  if (!hideDenied && e.denied_flags.length > 0) {
    items.push({ key: "denied", node: <>Refused flags: <FlagChips flags={e.denied_flags} /></> })
  }
  if (e.refuses_arguments) items.push({ key: "noargs", node: "Takes no arguments" })
  if (!e.catalogued)
    items.push({ key: "uncat", node: "Not in the catalog — the parser does not check its flags" })
  if (items.length === 0) return null
  return (
    <ul className="space-y-0.5 text-meta text-muted-foreground" data-testid={`shell-catalog-flags-${e.action}`}>
      {items.map(it => (
        <li key={it.key} className="font-mono">
          {it.node}
        </li>
      ))}
    </ul>
  )
}

export function CatalogBrowser({
  catalog,
  isLoading,
  error,
  canStage,
  staged,
  allowedNow,
  onToggle,
}: {
  catalog: ShellCatalog | undefined
  isLoading: boolean
  error: unknown
  canStage: boolean
  staged: Set<string>
  allowedNow: Set<string>
  onToggle: (e: CatalogEntry) => void
}) {
  const [q, setQ] = useState("")

  const groups = useMemo(() => {
    const needle = q.trim().toLowerCase()
    const m = new Map<string, CatalogEntry[]>()
    for (const e of catalog?.entries ?? []) {
      const hay = `${e.bin} ${e.verb ?? ""} ${e.action} ${e.rationale ?? ""}`.toLowerCase()
      if (needle && !hay.includes(needle)) continue
      const list = m.get(e.bin) ?? []
      list.push(e)
      m.set(e.bin, list)
    }
    return [...m.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([bin, list]) => ({
        bin,
        entries: list.sort((a, b) => (a.verb ?? "").localeCompare(b.verb ?? "")),
      }))
  }, [catalog, q])

  return (
    <section className="space-y-2" aria-labelledby="shell-catalog-title" data-testid="shell-catalog-browser">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <Eyebrow>
          <span id="shell-catalog-title">Command catalog</span>
        </Eyebrow>
        {catalog && (
          <span className="text-meta text-muted-foreground" data-testid="shell-catalog-version">
            catalog {catalog.catalog_version}
          </span>
        )}
      </div>

      {isLoading ? (
        <div className="h-24 animate-pulse bg-muted/40" data-testid="shell-catalog-loading" aria-busy="true" />
      ) : error || !catalog ? (
        <p
          role="alert"
          className="border border-dashed px-3 py-2 text-meta"
          style={{ borderColor: "var(--audit-outcome-flag)" }}
          data-testid="shell-catalog-error"
        >
          Couldn&apos;t load the command catalog, so risk checks are unavailable here. Use &ldquo;Test a command&rdquo;
          below to look commands up.
        </p>
      ) : (
        <>
          <label className="relative flex items-center gap-2 border border-border px-2 py-1 focus-within:outline focus-within:outline-2 focus-within:outline-ring">
            <Search className="size-3.5 text-muted-foreground" aria-hidden />
            <span className="sr-only">Search commands</span>
            <input
              id="shell-catalog-search"
              name="shell-catalog-search"
              value={q}
              onChange={ev => setQ(ev.target.value)}
              // W6-T10: short enough for the ~300px side panel at 1440px
              // (the old "(journalctl, kubectl get, logs…)" list was cut off).
              placeholder={CATALOG_SEARCH_PLACEHOLDER}
              data-testid="shell-catalog-search"
              className="min-w-0 flex-1 bg-transparent text-body outline-none"
            />
          </label>
          {groups.length === 0 ? (
            <p className="text-meta text-muted-foreground" data-testid="shell-catalog-no-match">
              No catalog command matches. Commands outside the catalog are treated as High risk.
            </p>
          ) : (
            // UX-20: `relative` makes this scroller the containing block for
            // the `sr-only` (position:absolute) text inside every row. Without
            // it those spans resolve against the page's <main> and stretch its
            // scroll height by the list's full unclipped height (~15,000px).
            <div className="relative max-h-[420px] divide-y divide-border/40 overflow-y-auto border border-border/50">
              {groups.map(g => {
                const sharedDenied = commonDeniedFlags(g.entries)
                // W5P-T7: a one-command group used to print the bin twice —
                // `ash` as the group header and again as the row label
                // (`ash  High`). The header only earns its place when it
                // groups two or more commands; a lone row carries the name.
                const showHeader = g.entries.length > 1
                return (
                <div key={g.bin} className="px-3 py-2" data-testid={`shell-catalog-bin-${g.bin}`}>
                  {showHeader && (
                    <p className="font-mono text-body font-semibold" data-testid={`shell-catalog-bin-header-${g.bin}`}>
                      {g.bin}
                    </p>
                  )}
                  {sharedDenied && (
                    <p
                      className="mt-0.5 font-mono text-meta text-muted-foreground"
                      data-testid={`shell-catalog-shared-denied-${g.bin}`}
                    >
                      Refused for every {g.bin} sub-command: <FlagChips flags={sharedDenied} />
                    </p>
                  )}
                  <ul className={showHeader ? "mt-1 space-y-1.5" : "space-y-1.5"}>
                    {g.entries.map(e => {
                      const allowed = allowedNow.has(e.action)
                      const id = `shell-catalog-cb-${e.action.replace(/[^a-zA-Z0-9_-]/g, "_")}`
                      return (
                        <li key={e.action} className="flex items-start gap-2">
                          <span className="mt-0.5 flex w-4 shrink-0 justify-center">
                            {allowed ? (
                              <Check className="size-3.5" style={{ color: "var(--audit-outcome-allow)" }} aria-label="Already allowed" />
                            ) : e.hard_floor ? (
                              canStage ? (
                                <input
                                  id={id}
                                  type="checkbox"
                                  disabled
                                  aria-describedby={`${id}-locked`}
                                  data-testid={`shell-catalog-item-${e.action}`}
                                  className="size-3.5 cursor-not-allowed opacity-40"
                                />
                              ) : (
                                <Lock className="size-3.5 text-muted-foreground" aria-hidden />
                              )
                            ) : canStage ? (
                              <input
                                id={id}
                                type="checkbox"
                                checked={staged.has(e.action)}
                                onChange={() => onToggle(e)}
                                data-testid={`shell-catalog-item-${e.action}`}
                                className="size-3.5 accent-[var(--primary)]"
                              />
                            ) : null}
                          </span>
                          <div className="min-w-0 flex-1 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <label
                                htmlFor={id}
                                className={showHeader ? "font-mono text-body" : "font-mono text-body font-semibold"}
                                data-testid={`shell-catalog-label-${e.action}`}
                              >
                                {humanAction(e.action)}
                                {/* Under a `git` header, the verb-less `git`
                                    entry would read as a bare repeat of the
                                    header — say what it covers instead. */}
                                {showHeader && !e.verb && (
                                  <>
                                    {" "}
                                    <span className="font-sans text-meta font-normal text-muted-foreground">
                                      with no sub-command
                                    </span>
                                  </>
                                )}
                              </label>
                              <TierBadge tier={e.tier} customized={e.tier_source === "override"} />
                              {allowed && <span className="text-meta text-muted-foreground">allowed</span>}
                            </div>
                            {e.hard_floor && (
                              <p
                                id={`${id}-locked`}
                                className="flex items-center gap-1 text-meta"
                                style={{ color: "var(--audit-outcome-deny)" }}
                                data-testid={`shell-catalog-locked-${e.action}`}
                              >
                                <Lock className="size-3" aria-hidden /> {LOCKED_COPY}
                              </p>
                            )}
                            {e.rationale && <p className="text-meta text-muted-foreground">{e.rationale}</p>}
                            {e.example_command && (
                              <p className="text-meta text-muted-foreground">
                                runs as <code className="font-mono text-foreground/80">{e.example_command}</code>
                              </p>
                            )}
                            <FlagNotes e={e} hideDenied={!!sharedDenied} />
                          </div>
                        </li>
                      )
                    })}
                  </ul>
                </div>
                )
              })}
            </div>
          )}
        </>
      )}
    </section>
  )
}
