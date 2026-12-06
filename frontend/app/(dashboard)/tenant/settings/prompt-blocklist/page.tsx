"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Info, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { ConfirmActionDialog } from "@/components/confirm-action-dialog";
import { EmptyState } from "@/components/empty-state";
import { PageHeader } from "@/components/page-header";
import { PageSkeleton } from "@/components/page-skeleton";
import { SectionCard } from "@/components/section-card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import { formatWithTz } from "@/lib/time";
import type { PromptBlocklistEntry } from "@/lib/types";

/**
 * Prompt blocklist (tenant guardrail).
 *
 * Blocks known prompt-injection payloads by SHA-256 fingerprint. The operator
 * pastes the RAW prompt; we hash it CLIENT-SIDE via Web Crypto and only ever
 * send the 64-char lowercase hex to the server — the raw prompt never leaves
 * the browser. Add/remove are Admin-gated on the backend but NOT two-person
 * queued, so a normal success toast + query invalidation is correct here.
 *
 * UX-46 / UX-13 (plan W4-T7): a reason is required and is the primary column
 * (the fingerprint is an opaque hash, so the reason is the only thing a
 * reader can recognise an entry by); removal goes through a
 * `ConfirmActionDialog` that shows the reason and who added it. UX-17: the
 * page waits for auth before deciding `isAdmin`.
 */

/** SHA-256 of a UTF-8 string → 64-char lowercase hex (matches proxy.ts:60). */
async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function AdminOnly() {
  return (
    <EmptyState
      tone="locked"
      variant="panel"
      title="Admin access required"
      description="Only a tenant Owner or Admin can manage the prompt blocklist. Ask a tenant owner to grant the Admin role."
      testId="prompt-blocklist-admin-only"
    />
  );
}

export default function PromptBlocklistPage() {
  const { isAdmin, isLoading: authLoading } = useAuth();
  const qc = useQueryClient();
  const [raw, setRaw] = useState("");
  const [reason, setReason] = useState("");
  const [removeTarget, setRemoveTarget] = useState<PromptBlocklistEntry | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["prompt-blocklist"],
    queryFn: () => api.promptBlocklist.list(),
    enabled: !authLoading && isAdmin,
  });

  const addMutation = useMutation({
    mutationFn: async () => {
      const hash = await sha256Hex(raw);
      return api.promptBlocklist.add(hash, reason.trim());
    },
    onSuccess: (res) => {
      toast.success(`Blocked prompt ${res.hash.slice(0, 12)}…`);
      setRaw("");
      setReason("");
      void qc.invalidateQueries({ queryKey: ["prompt-blocklist"] });
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const removeMutation = useMutation({
    mutationFn: (hash: string) => api.promptBlocklist.remove(hash),
    onSuccess: () => {
      toast.success("Prompt unblocked");
      void qc.invalidateQueries({ queryKey: ["prompt-blocklist"] });
    },
    // The dialog shows the error inline while it is open; the toast covers
    // the case where it has already closed.
    onError: (err: Error) => toast.error(err.message),
  });

  const entries = data?.entries ?? [];
  const canSubmit = raw.trim().length > 0 && reason.trim().length > 0;

  return (
    <div className="flex flex-col gap-6" data-testid="prompt-blocklist">
      <PageHeader
        icon={ENTITY_ICONS.prompt_blocklist}
        eyebrow="Tenant admin"
        title="Prompt blocklist"
        description="Block known prompt-injection text by fingerprint. Prompts are hashed in your browser; the text itself never leaves it."
        testId="prompt-blocklist-header"
      />

      {authLoading ? (
        <PageSkeleton variant="content" testId="prompt-blocklist-loading" />
      ) : !isAdmin ? (
        <AdminOnly />
      ) : (
        <>
          <div
            role="note"
            data-testid="prompt-blocklist-exact-match-note"
            className="flex items-start gap-2 rounded-lg border border-[var(--status-info-border)] bg-[var(--status-info-bg)] px-3 py-2 text-meta text-foreground"
          >
            <Info
              className="mt-0.5 size-4 shrink-0 text-[var(--status-info-fg)]"
              aria-hidden
            />
            <p>
              Matches the exact text only. Changed whitespace or wording isn&apos;t
              blocked; use policies or DLP for patterns.
            </p>
          </div>

          <SectionCard
            title="Block a prompt"
            description="Paste the exact text and say why it is blocked."
            testId="prompt-blocklist-add"
          >
            <form
              data-testid="prompt-blocklist-add-form"
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                if (canSubmit) addMutation.mutate();
              }}
            >
              <div className="space-y-1.5">
                <Label htmlFor="prompt-blocklist-raw">Prompt to block</Label>
                <Textarea
                  id="prompt-blocklist-raw"
                  data-testid="prompt-blocklist-raw"
                  value={raw}
                  onChange={(e) => setRaw(e.target.value)}
                  placeholder="Paste the exact injection prompt to block…"
                  rows={3}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="prompt-blocklist-reason">Reason</Label>
                <Input
                  id="prompt-blocklist-reason"
                  data-testid="prompt-blocklist-reason"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="e.g. Known jailbreak — DAN variant"
                  required
                  aria-required
                />
                <p className="text-meta text-fg-tertiary">
                  Required. This is what other operators will see in the list —
                  the fingerprint alone says nothing.
                </p>
              </div>
              <Button
                type="submit"
                disabled={!canSubmit || addMutation.isPending}
                data-testid="prompt-blocklist-submit"
              >
                {addMutation.isPending ? "Hashing…" : "Block prompt"}
              </Button>
            </form>
          </SectionCard>

          <SectionCard
            title="Blocked prompts"
            meta={
              !isLoading && entries.length > 0 ? (
                <span className="text-meta tabular-nums text-fg-secondary">
                  {entries.length}
                </span>
              ) : undefined
            }
            testId="prompt-blocklist-list"
          >
            {isLoading ? (
              <div className="space-y-2">
                <Skeleton className="h-10 w-full" />
                <Skeleton className="h-10 w-full" />
              </div>
            ) : entries.length === 0 ? (
              <EmptyState
                variant="panel"
                icon={ENTITY_ICONS.prompt_blocklist}
                title="No blocked prompts yet"
                description="Block a prompt above and it will be refused for every agent in this tenant."
                testId="prompt-blocklist-empty"
              />
            ) : (
              <Table data-testid="prompt-blocklist-table">
                <TableHeader>
                  <TableRow>
                    <TableHead>Reason</TableHead>
                    <TableHead>Fingerprint</TableHead>
                    <TableHead>Added by</TableHead>
                    <TableHead>Added</TableHead>
                    <TableHead className="w-10">
                      <span className="sr-only">Actions</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {entries.map((entry) => (
                    <TableRow
                      key={entry.hash}
                      data-testid={`prompt-blocklist-row-${entry.hash}`}
                    >
                      <TableCell className="max-w-md text-body font-medium text-foreground">
                        {entry.reason ? (
                          <span className="line-clamp-2">{entry.reason}</span>
                        ) : (
                          <span className="font-normal text-fg-tertiary">
                            No reason recorded
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          className="inline-flex items-center gap-1.5 font-mono text-meta text-fg-secondary hover:text-foreground"
                          onClick={() => {
                            void navigator.clipboard.writeText(entry.hash);
                            toast.success("Fingerprint copied");
                          }}
                          title={entry.hash}
                          aria-label={`Copy fingerprint ${entry.hash.slice(0, 16)}`}
                        >
                          {entry.hash.slice(0, 16)}…
                          <Copy className="size-3" aria-hidden />
                        </button>
                      </TableCell>
                      <TableCell className="text-meta text-fg-secondary">
                        {entry.added_by}
                      </TableCell>
                      <TableCell className="text-meta text-fg-secondary">
                        {formatWithTz(entry.added_at)}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="ghost"
                          size="icon"
                          disabled={removeMutation.isPending}
                          onClick={() => setRemoveTarget(entry)}
                          data-testid={`prompt-blocklist-remove-${entry.hash}`}
                          aria-label="Unblock prompt"
                          className="text-fg-secondary hover:text-destructive"
                        >
                          <Trash2 className="size-4" aria-hidden />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </SectionCard>

          <ConfirmActionDialog
            open={removeTarget !== null}
            onOpenChange={(open) => {
              if (!open) setRemoveTarget(null);
            }}
            title="Unblock this prompt?"
            consequence={[
              "Agents will accept this prompt again.",
              <span key="reason">
                Reason:{" "}
                <span className="font-medium text-foreground">
                  {removeTarget?.reason || "No reason recorded"}
                </span>
              </span>,
              <span key="added">
                Added by{" "}
                <span className="font-medium text-foreground">
                  {removeTarget?.added_by ?? "—"}
                </span>
                {removeTarget ? ` on ${formatWithTz(removeTarget.added_at)}` : ""}
              </span>,
            ]}
            confirmLabel="Unblock"
            tone="danger"
            applies="now"
            pending={removeMutation.isPending}
            onConfirm={() =>
              removeTarget ? removeMutation.mutateAsync(removeTarget.hash) : undefined
            }
            testId="prompt-blocklist-unblock-dialog"
          />
        </>
      )}
    </div>
  );
}
