/**
 * Revision diff panel.
 *
 * Renders the side-by-side YAML + Cedar diff for a revision against its
 * parent.
 *
 * Wire contract: `GET /api/v1/revisions/:id/diff` returns
 * `{ from_revision_id, to_revision_id, diff_class, blocks[], summary }`.
 * Block-level `classification` is narrowed to
 * `widened | narrowed | neutral`; the revision-level `diff_class` can
 * still emit `inconclusive` / `noop` and is rendered on the summary row.
 *
 * The no-op short-circuit (hash-equal re-push) ships a single
 * `manifest:noop` neutral block; we surface a friendly "No changes"
 * empty card in that case rather than rendering the placeholder block.
 */
"use client"

import { useProjectAgentNames } from "@/hooks/use-project-agent-names"
import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useRouter } from "next/navigation"
import { ArrowLeft, ChevronRight, Fingerprint, AlertTriangle, RefreshCcw } from "lucide-react"

import { api } from "@/lib/api"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import {
  AgentNamesProvider,
  CedarSemanticSummary,
  UnifiedCedarDiff,
} from "@/components/revisions/cedar-semantic-summary"
import type {
  RevisionDiffBlock,
  RevisionDiffClass,
  RevisionDiffResponse,
  Revision,
} from "@/lib/types"

interface RevisionDiffPanelProps {
  wsId: string
  projectId: string
  revisionId: string
  /**
   * W4-T5: rendered inside the revision detail page's "Diff" tab. Drops the
   * standalone page header (title + back/sign buttons — the detail page owns
   * those) and the outer horizontal padding so the blocks align with the
   * page gutter.
   */
  embedded?: boolean
}

// ── Class → palette mapping ─────────────────────────────────────────────────
// Tailwind utility names; globals.css lines 183-243 remap rose/emerald
// families onto the palette (red-oxide / verdigris).
const CLASS_STYLES: Record<
  RevisionDiffClass,
  {
    label: string
    swatch: string
    chipOn: string
    chipOff: string
    /**
     * Tailwind classes for the "+ after" column header label. Mirrors
     * design `.diff-col-lab.new.<cls>` — colour the AFTER label by
     * classification so a glance tells you whether the after-side
     * narrowed or widened.
     */
    afterLabel: string
    /**
     * GitHub-style background tint applied to the `+ AFTER` CODE PANEL
     * (not the column header strip). Mirrors design `.diff-side-new.<cls>`:
     *   widened  → 6% red over surface
     *   narrowed → 6% green over surface
     *   neutral  → plain surface
     *
     * Using extra-subtle alpha in dark mode because dark surfaces saturate
     * differently than the design's cream surface; the goal is the same
     * "glance and see widened-vs-narrowed" cue, not literal hex parity.
     */
    afterPanel: string
  }
> = {
  widened: {
    label: "widened",
    swatch: "bg-rose-500",
    chipOn:
      "bg-rose-50 text-rose-700 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/30",
    chipOff: "text-muted-foreground ring-1 ring-border",
    afterLabel: "text-rose-700 dark:text-rose-300",
    afterPanel: "bg-rose-50 dark:bg-rose-950/30",
  },
  narrowed: {
    label: "narrowed",
    swatch: "bg-emerald-500",
    chipOn:
      "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30",
    chipOff: "text-muted-foreground ring-1 ring-border",
    afterLabel: "text-emerald-700 dark:text-emerald-300",
    afterPanel: "bg-emerald-50 dark:bg-emerald-950/30",
  },
  neutral: {
    label: "neutral",
    swatch: "bg-muted-foreground/50",
    chipOn: "bg-muted text-foreground ring-1 ring-border",
    chipOff: "text-muted-foreground ring-1 ring-border",
    afterLabel: "text-muted-foreground",
    afterPanel: "bg-background dark:bg-background",
  },
}

/**
 * Design `.diff-side-old`: rose tint on the BEFORE code panel regardless
 * of classification (before is always the removed/displaced side, so it
 * carries the red sigil universally). Pulled out as a constant because
 * it's not classification-dependent.
 */
const BEFORE_PANEL_BG = "bg-rose-50 dark:bg-rose-950/30"

// ── Helpers ─────────────────────────────────────────────────────────────────
function isKnownClass(s: string): s is RevisionDiffClass {
  return s === "widened" || s === "narrowed" || s === "neutral"
}

/** Narrow the wire's open `classification: string` to the FE union. */
function normalizeBlock(b: RevisionDiffBlock): RevisionDiffBlock & {
  classification: RevisionDiffClass
} {
  return {
    ...b,
    classification: isKnownClass(b.classification)
      ? b.classification
      : "neutral",
  }
}

/** A no-op diff ships a single sentinel block (`id === "manifest:noop"`). */
function isNoopBlocks(blocks: RevisionDiffBlock[]): boolean {
  return blocks.length === 1 && blocks[0].id === "manifest:noop"
}

/**
 * R-4 — a non-CEDAR (`kind === "YAML"`) block's before/after is the raw
 * internal manifest stanza (`lupid_internal: diff_payload: …`). The
 * semantic summary above already renders the humanized line (e.g.
 * "Posture: Observe → Enforce"); default this to collapsed so the raw
 * internals are available on request, not shoved in every operator's face.
 */
function RawDiffGrid({
  before,
  after,
  style,
}: {
  before: string
  after: string
  style: (typeof CLASS_STYLES)[RevisionDiffClass]
}) {
  const [open, setOpen] = useState(false)
  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-1.5 px-3 py-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors"
        aria-expanded={open}
      >
        <ChevronRight
          className={cn("h-3 w-3 transition-transform", open && "rotate-90")}
        />
        {open ? "Hide raw" : "Show raw"}
      </button>
      {open && (
        <div className="grid grid-cols-2 divide-x divide-border border-t border-border">
          <div>
            {/*
             * "− before" column label — red-tinted per design
             * (.diff-col-lab.old uses var(--red)). 10px uppercase
             * mono for the code-tag aesthetic.
             */}
            <div className="text-meta font-mono font-semibold text-rose-700 dark:text-rose-300 px-3 py-2 border-b border-border bg-muted/30">
              − before
            </div>
            {/*
             * GitHub-style code panel tint — design
             * `.diff-side-old` puts a rose tint on the BEFORE
             * panel regardless of classification (before is
             * always the removed/displaced side).
             */}
            <pre
              className={cn(
                "px-3 py-2 text-xs font-mono whitespace-pre-wrap text-foreground min-h-[2rem]",
                BEFORE_PANEL_BG,
              )}
            >
              {before}
            </pre>
          </div>
          <div>
            {/*
             * "+ after" column label — classification-tinted per
             * design (.diff-col-lab.new.<cls>). Lets a reviewer
             * see at a glance whether the after-side tightens
             * (green) or relaxes (red) the rule.
             */}
            <div
              className={cn(
                "text-meta font-mono font-semibold px-3 py-2 border-b border-border bg-muted/30",
                style.afterLabel,
              )}
            >
              + after
            </div>
            {/*
             * GitHub-style code panel tint — design
             * `.diff-side-new.<cls>` colours the AFTER panel by
             * classification (green for narrowed, red for widened,
             * plain surface for neutral).
             */}
            <pre
              className={cn(
                "px-3 py-2 text-xs font-mono whitespace-pre-wrap text-foreground min-h-[2rem]",
                style.afterPanel,
              )}
            >
              {after}
            </pre>
          </div>
        </div>
      )}
    </div>
  )
}

// ── Main panel ──────────────────────────────────────────────────────────────
export function RevisionDiffPanel({
  wsId,
  projectId,
  revisionId,
  embedded = false,
}: RevisionDiffPanelProps) {
  const router = useRouter()
  const detailHref = `/workspaces/${wsId}/projects/${projectId}/revisions/${revisionId}`
  // Horizontal gutter: the standalone route pads itself; the embedded tab
  // inherits the page gutter.
  const px = embedded ? "px-0" : "px-6"
  const agentNames = useProjectAgentNames(wsId, projectId)

  const revisionQ = useQuery<Revision>({
    queryKey: ["revision", wsId, projectId, revisionId],
    queryFn: () => api.revisions.get(wsId, projectId, revisionId),
    staleTime: 30_000,
  })

  // Genesis revisions have no parent to diff against — the backend would
  // 404 with "has no parent_revision_id". Skip the diff fetch and render
  // the genesis empty-state below instead.
  // Task I: CedarPolicy revisions are reviewed against the live policy, not
  // the parent, so they always have a diff.
  const isGenesis =
    revisionQ.data != null &&
    revisionQ.data.parent_revision_id == null &&
    revisionQ.data.access_change == null

  const diffQ = useQuery<RevisionDiffResponse>({
    queryKey: ["revision-diff", wsId, projectId, revisionId],
    queryFn: () => api.revisions.diff(wsId, projectId, revisionId),
    staleTime: 30_000,
    enabled: revisionQ.data != null && !isGenesis,
  })

  // ── Filter state. Default all three ON.
  const [on, setOn] = useState<Record<RevisionDiffClass, boolean>>({
    widened: true,
    narrowed: true,
    neutral: true,
  })

  function toggle(cls: RevisionDiffClass): void {
    setOn((prev) => ({ ...prev, [cls]: !prev[cls] }))
  }

  function resetFilters(): void {
    setOn({ widened: true, narrowed: true, neutral: true })
  }

  // ── Header (rendered in every state) ──────────────────────────────────────
  const rev = revisionQ.data
  const header = embedded ? null : (
    <div className="border-b border-border px-6 py-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs uppercase tracking-wide text-muted-foreground mb-1">
            {rev ? (
              <>
                Revision #<span className="font-mono">{rev.seq}</span> ·{" "}
                <span className="font-mono">
                  {rev.revision_id.slice(0, 8)}
                </span>
              </>
            ) : (
              <>Revision</>
            )}
          </div>
          <h1 className="text-2xl font-semibold text-foreground">
            Revision diff
          </h1>
          {rev?.title ? (
            <p className="mt-1 text-sm text-muted-foreground">{rev.title}</p>
          ) : null}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => router.push(detailHref)}
            data-testid="back-to-revision"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to revision
          </Button>
          {rev?.state === "awaiting_approval" ? (
            <Button
              size="sm"
              onClick={() => router.push(`${detailHref}?tab=sign`)}
              data-testid="sign-and-approve"
            >
              <Fingerprint className="h-3.5 w-3.5" />
              Sign &amp; approve
            </Button>
          ) : null}
        </div>
      </div>
    </div>
  )

  // ── Genesis revision ──────────────────────────────────────────────────────
  // First revision for this agent — there's no parent to diff against.
  // Render an explanatory empty state rather than calling /diff (which
  // would 404 with "has no parent_revision_id").
  if (isGenesis) {
    return (
      <div className="flex flex-col">
        {header}
        <div className={cn(px, "py-6")}>
          <Card data-testid="diff-genesis-card">
            <CardContent className="py-10 text-center">
              <p className="text-sm font-medium text-foreground">
                Genesis revision
              </p>
              <p className="mt-2 text-sm text-muted-foreground">
                This is the first revision for this agent — there&rsquo;s no
                prior revision to diff against. Subsequent revisions will
                show a diff here.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    )
  }

  // ── Loading state ─────────────────────────────────────────────────────────
  if (revisionQ.isLoading || diffQ.isLoading) {
    return (
      <div className="flex flex-col">
        {header}
        <div className={cn("space-y-4 py-6", px)}>
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-48 w-full" />
          <Skeleton className="h-48 w-full" />
          <Skeleton className="h-48 w-full" />
        </div>
      </div>
    )
  }

  // ── Error state ───────────────────────────────────────────────────────────
  if (revisionQ.isError || diffQ.isError || !diffQ.data) {
    const message =
      (diffQ.error instanceof Error ? diffQ.error.message : null) ||
      (revisionQ.error instanceof Error ? revisionQ.error.message : null) ||
      "Could not load diff"
    return (
      <div className="flex flex-col">
        {header}
        <div className={cn(px, "py-6")}>
          <Card data-testid="diff-error-card">
            <CardContent className="flex flex-col items-start gap-3 py-6">
              <div className="flex items-center gap-2 text-foreground">
                <AlertTriangle className="h-4 w-4 text-rose-600 dark:text-rose-400" />
                <span className="text-sm font-medium">
                  Could not load diff
                </span>
              </div>
              <p className="text-sm text-muted-foreground">{message}</p>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  void revisionQ.refetch()
                  void diffQ.refetch()
                }}
              >
                <RefreshCcw className="h-3.5 w-3.5" />
                Retry
              </Button>
            </CardContent>
          </Card>
        </div>
      </div>
    )
  }

  const diff = diffQ.data
  const rawBlocks: RevisionDiffBlock[] = Array.isArray(diff.blocks)
    ? diff.blocks
    : []

  // ── No-op revision ────────────────────────────────────────────────────────
  // Hash-equal re-push: backend ships a single `manifest:noop` block.
  // Surface as a friendlier empty card rather than rendering the sentinel.
  if (!diff.semantic && (diff.diff_class === "noop" || isNoopBlocks(rawBlocks))) {
    return (
      <div className="flex flex-col">
        {header}
        <div className={cn(px, "py-6")}>
          <Card data-testid="diff-noop-card">
            <CardContent className="py-10 text-center">
              <p className="text-sm text-muted-foreground">
                No changes — this revision is identical to the live one.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    )
  }

  const blocks = rawBlocks.map(normalizeBlock)
  const summary = diff.summary ?? {
    widened: blocks.filter((b) => b.classification === "widened").length,
    narrowed: blocks.filter((b) => b.classification === "narrowed").length,
    neutral: blocks.filter((b) => b.classification === "neutral").length,
  }
  const total = summary.widened + summary.narrowed + summary.neutral
  const visible = blocks.filter((b) => on[b.classification])
  const allFiltered = visible.length === 0

  return (
    <div className="flex flex-col">
      {header}

      {/* Summary header.
          R-4: the per-class (widened/narrowed/neutral) breakdown used to
          render TWICE — once as a static line here, again on the filter
          chips below. The chips already carry their own counts AND stay
          interactive, so this is the single source of truth now. */}
      <div className={cn("border-b border-border py-3 flex items-center gap-4 flex-wrap", px)}>
        <span className="text-sm text-foreground" data-testid="diff-total-changes">
          <span className="font-mono font-medium">{total}</span>{" "}
          change{total === 1 ? "" : "s"}
        </span>
        <span className="flex-1" />
        <div className="flex items-center gap-2">
          {(["widened", "narrowed", "neutral"] as const).map((cls) => {
            const style = CLASS_STYLES[cls]
            const enabled = on[cls]
            return (
              <button
                key={cls}
                type="button"
                onClick={() => toggle(cls)}
                aria-pressed={enabled}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs transition-colors",
                  enabled ? style.chipOn : style.chipOff,
                )}
                data-testid={`filter-chip-${cls}`}
              >
                <span
                  className={cn("inline-block h-2 w-2 rounded-sm", style.swatch)}
                />
                {style.label}
                <span className="font-mono text-meta opacity-70">
                  {summary[cls]}
                </span>
              </button>
            )
          })}
        </div>
      </div>

      {/* Task I: plain-language semantic summary FIRST. */}
      {diff.semantic && (
        <div className={cn("border-b border-border py-5", px)}>
          <AgentNamesProvider names={agentNames}>
            <CedarSemanticSummary
              semantic={diff.semantic}
              baseline={diff.baseline}
              liveChangedSinceSubmit={diff.live_changed_since_submit}
            />
          </AgentNamesProvider>
        </div>
      )}

      {/* Diff block list. */}
      <div className={cn("py-6 space-y-4", px)}>
        {allFiltered ? (
          <Card>
            <CardContent className="py-10 text-center flex flex-col items-center gap-3">
              <p className="text-sm text-muted-foreground">
                No blocks match the selected classes.
              </p>
              <Button variant="ghost" size="sm" onClick={resetFilters}>
                Reset filters
              </Button>
            </CardContent>
          </Card>
        ) : (
          visible.map((block) => {
            const style = CLASS_STYLES[block.classification]
            const before = block.before ?? ""
            const after = block.after ?? ""
            return (
              <Card
                key={block.id}
                className="overflow-hidden"
                data-testid={`diff-block-${block.id}`}
              >
                <div className="flex items-center gap-3 px-4 py-2.5 border-b border-border bg-muted/30">
                  {/*
                   * Kind chip — mirrors design's .diff-kind (10px uppercase
                   * mono with letter-spacing) instead of the heavier shadcn
                   * Badge so it reads as a code-side tag rather than a
                   * status badge.
                   */}
                  <span className="font-mono text-meta font-semibold px-1.5 py-0.5 rounded bg-background text-muted-foreground border border-border">
                    {block.kind}
                  </span>
                  <span className="font-medium text-foreground text-sm">
                    {block.title}
                  </span>
                  {block.path ? (
                    <span className="text-xs font-mono text-muted-foreground truncate">
                      {block.path}
                    </span>
                  ) : null}
                  <span className="flex-1" />
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium",
                      style.chipOn,
                    )}
                  >
                    <span
                      className={cn(
                        "inline-block h-2 w-2 rounded-sm",
                        style.swatch,
                      )}
                    />
                    {style.label}
                  </span>
                </div>
                {block.kind === "CEDAR" ? (
                  <UnifiedCedarDiff
                    text={block.unified}
                    before={block.before}
                    after={block.after}
                  />
                ) : (
                  <RawDiffGrid before={before} after={after} style={style} />
                )}
              </Card>
            )
          })
        )}
      </div>
    </div>
  )
}
