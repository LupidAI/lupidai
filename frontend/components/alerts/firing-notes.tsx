"use client"
/**
 * FiringNotes — Notes tab body on the firing detail page.
 *
 * EV-FE-FIRING-DETAIL (A.5) → EV-BE-FIRING-NOTES (A.3).
 *
 * Behaviour:
 *   - Read mode renders the markdown payload via `react-markdown` 9.x
 *     (EV-FE-MD-RENDER follow-up). react-markdown ≥9 is safe-by-default:
 *     raw HTML is treated as text, no XSS sink. We deliberately do NOT
 *     load `rehype-raw`. The only remark plugin we allow is `remark-gfm`
 *     if a future change needs tables/strikethrough — none today.
 *   - Edit mode toggles a `<Textarea>` with a 16 KiB client guard
 *     mirroring the server's 413 boundary. Cancel reverts to the last
 *     persisted value.
 *   - Save calls PUT, optimistically updates the query cache (notes
 *     query + parent firing detail), and invalidates both on settle.
 *   - Empty save (notes_md === "") clears the server side, matching the
 *     A.3 contract — the server stores NULL in that case.
 *   - The Edit/Save controls are wrapped in <ActionGate> with the
 *     existing `ProjectAlertsAcknowledge` Cedar action (consistent with
 *     A.4's row-level write gate).
 */
import { useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import ReactMarkdown, { type Components } from "react-markdown"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type { FiringNotes as FiringNotesShape } from "@/lib/types"
import { fmtRelative } from "@/lib/format"
import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import { Textarea } from "@/components/ui/textarea"

const NOTES_MAX_BYTES = 16 * 1024

/** Byte-length using TextEncoder; UTF-8 multi-byte chars matter for the
 *  16 KiB server cap, so don't use String.length. */
function byteLength(s: string): number {
  return new TextEncoder().encode(s).length
}

/**
 * Tailwind-only markdown styling map. We don't ship
 * `@tailwindcss/typography` (no `prose` plugin in `frontend/`), so each
 * block element gets a class explicitly. Matches the dashboard's
 * Notion/Linear aesthetic: tight headings, muted lists, subtle code.
 */
const MARKDOWN_COMPONENTS: Components = {
  h1: ({ children }) => (
    <h1 className="mt-4 mb-2 text-base font-semibold text-foreground first:mt-0">
      {children}
    </h1>
  ),
  h2: ({ children }) => (
    <h2 className="mt-4 mb-2 text-sm font-semibold text-foreground first:mt-0">
      {children}
    </h2>
  ),
  h3: ({ children }) => (
    <h3 className="mt-3 mb-1.5 text-sm font-medium text-foreground first:mt-0">
      {children}
    </h3>
  ),
  p: ({ children }) => (
    <p className="my-2 text-sm leading-relaxed text-foreground first:mt-0 last:mb-0">
      {children}
    </p>
  ),
  ul: ({ children }) => (
    <ul className="my-2 ml-5 list-disc space-y-1 text-sm text-foreground">
      {children}
    </ul>
  ),
  ol: ({ children }) => (
    <ol className="my-2 ml-5 list-decimal space-y-1 text-sm text-foreground">
      {children}
    </ol>
  ),
  li: ({ children }) => <li className="leading-relaxed">{children}</li>,
  strong: ({ children }) => (
    <strong className="font-semibold text-foreground">{children}</strong>
  ),
  em: ({ children }) => <em className="italic">{children}</em>,
  code: ({ children }) => (
    <code className="rounded bg-muted/60 px-1 py-0.5 font-mono text-xs text-foreground">
      {children}
    </code>
  ),
  pre: ({ children }) => (
    <pre className="my-2 overflow-x-auto rounded-md border border-border bg-muted/40 p-2 font-mono text-xs text-foreground">
      {children}
    </pre>
  ),
  a: ({ children, href }) => (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="text-primary underline-offset-2 hover:underline"
    >
      {children}
    </a>
  ),
  blockquote: ({ children }) => (
    <blockquote className="my-2 border-l-2 border-border pl-3 text-sm text-muted-foreground">
      {children}
    </blockquote>
  ),
}

export interface FiringNotesProps {
  workspaceId: string
  projectId: string
  firingId: string
  /** Seed value from the parent FiringDetail query. */
  initialNotes: FiringNotesShape
}

export function FiringNotes({
  workspaceId,
  projectId,
  firingId,
  initialNotes,
}: FiringNotesProps) {
  const qc = useQueryClient()
  const queryKey = useMemo(
    () => ["project", projectId, "firing", firingId, "notes"] as const,
    [projectId, firingId],
  )
  const firingDetailKey = useMemo(
    () => ["project", projectId, "alerts", firingId] as const,
    [projectId, firingId],
  )

  const { data: notes } = useQuery<FiringNotesShape>({
    queryKey,
    queryFn: () =>
      api.alerts.getProjectFiringNotes(workspaceId, projectId, firingId),
    initialData: initialNotes,
  })

  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<string>(initialNotes.notes_md ?? "")

  // When `notes` updates from cache (e.g. another tab saved while we're
  // viewing read mode), keep `draft` in sync so cancel → edit shows the
  // current value rather than a stale copy.
  useEffect(() => {
    if (!editing) {
      setDraft(notes?.notes_md ?? "")
    }
  }, [editing, notes?.notes_md])

  const draftBytes = byteLength(draft)
  const overLimit = draftBytes > NOTES_MAX_BYTES

  const save = useMutation<FiringNotesShape, Error, string, { prev?: FiringNotesShape }>({
    mutationFn: (next: string) =>
      api.alerts.putProjectFiringNotes(workspaceId, projectId, firingId, {
        notes_md: next,
      }),
    onMutate: async (next) => {
      await qc.cancelQueries({ queryKey })
      const prev = qc.getQueryData<FiringNotesShape>(queryKey)
      // Optimistic update: empty string clears notes_md on the server
      // (stored as NULL), so reflect that in the local cache immediately.
      const nowIso = new Date().toISOString()
      qc.setQueryData<FiringNotesShape>(queryKey, {
        notes_md: next === "" ? null : next,
        notes_updated_at: prev?.notes_updated_at ?? nowIso,
        notes_updated_by: prev?.notes_updated_by ?? null,
      })
      return { prev }
    },
    onError: (err, _next, ctx) => {
      if (ctx?.prev) qc.setQueryData(queryKey, ctx.prev)
      const msg = err instanceof Error ? err.message : "Failed to save notes"
      toast.error(msg)
    },
    onSuccess: (server) => {
      // Adopt the authoritative server payload so the cache reflects the
      // server's view (e.g. empty notes are stored as NULL — A.3 semantics).
      qc.setQueryData<FiringNotesShape>(queryKey, server)
      toast.success("Notes saved")
      setEditing(false)
    },
    onSettled: () => {
      // Invalidate without forcing an immediate refetch — the notes query
      // is already up-to-date via `setQueryData` in onSuccess. Marking it
      // stale ensures the next focus/refetch boundary picks up changes
      // made elsewhere. The parent firing-detail query also needs to be
      // refreshed so its embedded `notes_updated_at` reflects the write.
      qc.invalidateQueries({ queryKey, refetchType: "none" })
      qc.invalidateQueries({ queryKey: firingDetailKey })
    },
  })

  const startEditing = () => {
    setDraft(notes?.notes_md ?? "")
    setEditing(true)
  }

  const cancelEditing = () => {
    setDraft(notes?.notes_md ?? "")
    setEditing(false)
  }

  const submit = () => {
    if (overLimit) return
    save.mutate(draft)
  }

  if (!editing) {
    return (
      <div data-testid="firing-notes" className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <p data-testid="firing-notes-meta" className="text-xs text-muted-foreground">
            {notes?.notes_updated_at && notes?.notes_updated_by ? (
              <>
                Last updated by{" "}
                <span className="font-medium text-foreground">
                  {notes.notes_updated_by}
                </span>{" "}
                {fmtRelative(notes.notes_updated_at)}
              </>
            ) : (
              "No notes yet."
            )}
          </p>
          <ActionGate
            action="ProjectAlertsAcknowledge"
            scope={{ kind: "project", id: projectId }}
            fallback="hide"
          >
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={startEditing}
              data-testid="firing-notes-edit"
            >
              Edit
            </Button>
          </ActionGate>
        </div>
        <div
          data-testid="firing-notes-body"
          className="min-h-[120px] rounded-md border border-border bg-muted/20 p-3 text-sm text-foreground"
        >
          {notes?.notes_md && notes.notes_md.trim().length > 0 ? (
            // react-markdown ≥9 is safe by default: raw HTML is rendered
            // as text (no rehype-raw, no raw-HTML escape hatch). No
            // remark plugins are wired today; add `remark-gfm` only if a
            // future change needs tables / task-lists / strikethrough.
            <ReactMarkdown components={MARKDOWN_COMPONENTS}>
              {notes.notes_md}
            </ReactMarkdown>
          ) : (
            <span className="text-muted-foreground">—</span>
          )}
        </div>
      </div>
    )
  }

  return (
    <div data-testid="firing-notes-editor" className="flex flex-col gap-3">
      <Textarea
        data-testid="firing-notes-textarea"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        rows={12}
        aria-invalid={overLimit ? true : undefined}
        placeholder="Postmortem notes (markdown)"
      />
      <div className="flex items-center justify-between gap-2 text-xs">
        <span
          data-testid="firing-notes-bytes"
          className={overLimit ? "text-red-600 dark:text-red-400" : "text-muted-foreground"}
        >
          {overLimit
            ? "Notes too long (max 16KB)"
            : `${draftBytes.toLocaleString()} / ${NOTES_MAX_BYTES.toLocaleString()} bytes`}
        </span>
        <div className="flex gap-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={cancelEditing}
            disabled={save.isPending}
            data-testid="firing-notes-cancel"
          >
            Cancel
          </Button>
          <ActionGate
            action="ProjectAlertsAcknowledge"
            scope={{ kind: "project", id: projectId }}
            fallback="hide"
          >
            <Button
              type="button"
              variant="default"
              size="sm"
              onClick={submit}
              disabled={overLimit || save.isPending}
              data-testid="firing-notes-save"
            >
              {save.isPending ? "Saving…" : "Save"}
            </Button>
          </ActionGate>
        </div>
      </div>
    </div>
  )
}
