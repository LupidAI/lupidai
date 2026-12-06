"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, X } from "lucide-react";
import { toast } from "sonner";

import { EmptyState } from "@/components/empty-state";
import { PageHeader } from "@/components/page-header";
import { PageSkeleton } from "@/components/page-skeleton";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";

const TITLE = "End-user tiers";
const DESCRIPTION = "Plans or tiers your customers' end users belong to.";

function TiersHeader() {
  return (
    <PageHeader
      icon={ENTITY_ICONS.end_user}
      eyebrow="Tenant admin"
      title={TITLE}
      description={DESCRIPTION}
      testId="user-tiers-header"
    />
  );
}

/**
 * SURF-6 — End-user tier vocabulary editor (B2B2B taxonomy).
 *
 * The tenant's end-user tier vocabulary (e.g. free / paying / enterprise) is
 * the taxonomy the GOV-3 customer-tier picker and identity resolution draw on.
 * The GET/PUT backend existed with no UI. Admin-gated; the PUT applies live
 * (TenantSettingsWrite, not two-person gated) so a normal toast + invalidate
 * is correct.
 *
 * UX-17: the page waits for `useAuth().isLoading` before deciding `isAdmin`,
 * so an Admin never sees a flash of the "requires Admin" message while the
 * session resolves.
 */
export default function UserTiersPage() {
  const { user, isAdmin, isLoading: authLoading } = useAuth();
  const tenantId = user?.tenant_id;
  const qc = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ["user-tiers", tenantId],
    queryFn: () => api.userTiers.get(tenantId!),
    enabled: !authLoading && Boolean(tenantId) && isAdmin,
    staleTime: 60_000,
  });

  const [tiers, setTiers] = useState<string[]>([]);
  const [draft, setDraft] = useState("");
  // Seed the editable list whenever a new server value arrives (adjusting
  // state during render, not in an effect).
  const [seededFrom, setSeededFrom] = useState<typeof data>(undefined);
  if (data !== seededFrom) {
    setSeededFrom(data);
    if (data?.user_tier_vocab) setTiers(data.user_tier_vocab);
  }

  const save = useMutation({
    mutationFn: () => api.userTiers.put(tenantId!, tiers),
    onSuccess: (res) => {
      toast.success("End-user tiers saved");
      setTiers(res.user_tier_vocab);
      void qc.invalidateQueries({ queryKey: ["user-tiers", tenantId] });
    },
    onError: (err: Error) => toast.error(err.message),
  });

  if (authLoading) {
    return (
      <div className="flex flex-col gap-6" data-testid="user-tiers-editor">
        <TiersHeader />
        <PageSkeleton variant="content" testId="user-tiers-auth-loading" />
      </div>
    );
  }

  if (!isAdmin) {
    return (
      <div className="flex flex-col gap-6" data-testid="user-tiers-editor">
        <TiersHeader />
        <EmptyState
          tone="locked"
          variant="panel"
          title="Admin access required"
          description="Only a tenant Owner or Admin can edit the end-user tiers. Ask a tenant owner to grant you the Admin role."
          testId="user-tiers-admin-only"
        />
      </div>
    );
  }

  const norm = (s: string) => s.trim().toLowerCase();
  const addTier = () => {
    const v = norm(draft);
    if (!v) return;
    if (tiers.some((t) => norm(t) === v)) {
      toast.error(`"${v}" is already in the list`);
      return;
    }
    setTiers([...tiers, v]);
    setDraft("");
  };
  const removeTier = (t: string) => setTiers(tiers.filter((x) => x !== t));

  const dirty =
    JSON.stringify(tiers) !== JSON.stringify(data?.user_tier_vocab ?? []);

  return (
    <div className="flex flex-col gap-6" data-testid="user-tiers-editor">
      <TiersHeader />
      <p className="text-body text-fg-secondary">
        Each end user is placed in one of these tiers. Policies and the
        per-customer tier picker use them.
      </p>

      {isLoading || !tenantId ? (
        <div className="space-y-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-2/3" />
        </div>
      ) : (
        <div className="space-y-4">
          <ul className="space-y-2" data-testid="user-tiers-list">
            {tiers.map((t) => (
              <li
                key={t}
                className="flex items-center justify-between rounded border border-border bg-card px-3 py-2"
                data-testid={`user-tiers-row-${t}`}
              >
                <span className="text-body capitalize">{t}</span>
                <Button
                  size="icon"
                  variant="ghost"
                  onClick={() => removeTier(t)}
                  aria-label={`Remove ${t}`}
                  data-testid={`user-tiers-remove-${t}`}
                >
                  <X className="size-4" />
                </Button>
              </li>
            ))}
            {tiers.length === 0 && (
              <li className="text-body text-fg-secondary">
                No tiers yet. Add at least one.
              </li>
            )}
          </ul>

          <form
            className="flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              addTier();
            }}
          >
            <Input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Add a tier (e.g. enterprise)"
              data-testid="user-tiers-add-input"
            />
            <Button type="submit" variant="outline" data-testid="user-tiers-add">
              <Plus className="size-4" /> Add
            </Button>
          </form>

          <div className="flex items-center gap-3 pt-2">
            <Button
              onClick={() => save.mutate()}
              disabled={!dirty || tiers.length === 0 || save.isPending}
              data-testid="user-tiers-save"
            >
              {save.isPending ? "Saving…" : "Save tiers"}
            </Button>
            {dirty && (
              <span className="text-meta text-fg-secondary">Unsaved changes</span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
