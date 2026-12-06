"use client";

/**
 * R09/R10 (issues #9, #10) — engine version policy + fleet rollout.
 *
 * The project policy is the default for every device: `target_version`
 * (what devices should run), `min_version` (the floor the devices list
 * flags) and `auto_upgrade` (devices move themselves to the target — the
 * target is signed by central and verified on the device, and a failed
 * upgrade rolls back on its own). A fleet override rolls a version out to
 * one fleet first (e.g. a canary fleet), then the project.
 *
 * UX-40 (W3-T7): the forms live in a `Sheet` ("Engine settings"), opened
 * from the Devices page header or the one-line `<EngineSettingsSummary>`
 * ("Engine 2.1.1 · Auto-upgrade off · Manage"). `<EnginePolicyCard>` is the
 * sheet body — same mutations, same test-ids as before.
 */

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowUpCircle, Loader2 } from "lucide-react";

import { api } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import type { EnginePolicy, EnginePolicyUpdate, Fleet } from "@/lib/types";

const VERSION_RE = /^v?\d+(\.\d+){0,2}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;

/** Exported for unit tests: blank → null, otherwise must look like a version. */
export function normaliseVersionInput(raw: string): {
  value: string | null;
  error?: string;
} {
  const v = raw.trim();
  if (!v) return { value: null };
  if (!VERSION_RE.test(v))
    return { value: null, error: `"${v}" is not a version (e.g. 2.1.0)` };
  return { value: v };
}

const AUTO_UPGRADE_ITEMS = [
  { value: "inherit", label: "Inherit project" },
  { value: "on", label: "On" },
  { value: "off", label: "Off" },
] as const;

const ENGINE_POLICY_KEY = (workspaceId: string, projectId: string) =>
  ["engine-policy", workspaceId, projectId] as const;

/** Shared project engine-policy query (summary row + sheet dedupe on it). */
export function useEnginePolicy(workspaceId: string, projectId: string) {
  return useQuery({
    queryKey: ENGINE_POLICY_KEY(workspaceId, projectId),
    queryFn: () => api.enginePolicy.getProject(workspaceId, projectId),
  });
}

// ─── Summary row ─────────────────────────────────────────────────────────────

interface SummaryProps {
  workspaceId: string;
  projectId: string;
  onManage: () => void;
}

/** One line: "Engine 2.1.1 · Auto-upgrade off · Manage". */
export function EngineSettingsSummary({
  workspaceId,
  projectId,
  onManage,
}: SummaryProps) {
  const policy = useEnginePolicy(workspaceId, projectId);
  const target = policy.data?.target_version;
  const versionText = policy.isLoading
    ? "Loading…"
    : target
      ? `Engine ${target}`
      : "Engine target not set";
  const autoText =
    policy.data == null
      ? null
      : `Auto-upgrade ${policy.data.auto_upgrade ? "on" : "off"}`;
  return (
    <div
      data-testid="engine-settings-summary"
      className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-border bg-card px-3 py-2 text-meta text-fg-secondary"
    >
      <ArrowUpCircle className="size-4 shrink-0 text-fg-tertiary" aria-hidden />
      <span className="font-medium text-foreground">{versionText}</span>
      {autoText && (
        <>
          <span aria-hidden className="text-fg-tertiary">
            ·
          </span>
          <span>{autoText}</span>
        </>
      )}
      {policy.isError && (
        <>
          <span aria-hidden className="text-fg-tertiary">
            ·
          </span>
          <span className="text-status-danger-fg">
            Couldn&apos;t load the engine policy
          </span>
        </>
      )}
      <span aria-hidden className="text-fg-tertiary">
        ·
      </span>
      <Button
        variant="link"
        size="xs"
        className="h-auto p-0 text-meta"
        onClick={onManage}
        data-testid="engine-settings-manage"
      >
        Manage
      </Button>
    </div>
  );
}

// ─── Sheet ───────────────────────────────────────────────────────────────────

interface SheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  workspaceId: string;
  projectId: string;
  fleets: Fleet[];
}

export function EnginePolicySheet({
  open,
  onOpenChange,
  workspaceId,
  projectId,
  fleets,
}: SheetProps) {
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="w-full sm:max-w-lg overflow-y-auto"
        data-testid="engine-settings-sheet"
      >
        <SheetHeader>
          <SheetTitle>Engine settings</SheetTitle>
          <SheetDescription>
            Which engine version devices in this project should run, and whether
            they upgrade themselves.
          </SheetDescription>
        </SheetHeader>
        <div className="px-4 pb-4">
          <EnginePolicyCard
            workspaceId={workspaceId}
            projectId={projectId}
            fleets={fleets}
          />
        </div>
      </SheetContent>
    </Sheet>
  );
}

// ─── Forms ───────────────────────────────────────────────────────────────────

interface Props {
  workspaceId: string;
  projectId: string;
  fleets: Fleet[];
}

export function EnginePolicyCard({ workspaceId, projectId, fleets }: Props) {
  const qc = useQueryClient();
  const key = ENGINE_POLICY_KEY(workspaceId, projectId);
  const policy = useEnginePolicy(workspaceId, projectId);

  const [fleetId, setFleetId] = useState("");
  const [fleetTarget, setFleetTarget] = useState("");
  const [fleetAuto, setFleetAuto] = useState<"inherit" | "on" | "off">(
    "inherit",
  );

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: ["devices"] });
  };

  const saveProject = useMutation({
    mutationFn: (body: EnginePolicyUpdate) =>
      api.enginePolicy.putProject(workspaceId, projectId, body),
    onSuccess: () => {
      toast.success("Engine version policy saved");
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const saveFleet = useMutation({
    mutationFn: (body: EnginePolicyUpdate) =>
      api.enginePolicy.putFleet(workspaceId, projectId, fleetId, body),
    onSuccess: () => {
      toast.success("Fleet rollout saved");
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const submitFleet = () => {
    if (!fleetId) return toast.error("Pick a fleet");
    const t = normaliseVersionInput(fleetTarget);
    if (t.error) return toast.error(t.error);
    saveFleet.mutate({
      target_version: t.value,
      auto_upgrade: fleetAuto === "inherit" ? null : fleetAuto === "on",
    });
  };

  const latest = policy.data?.latest_available ?? {};
  const latestText = Object.entries(latest)
    .map(([p, v]) => `${p}: ${v}`)
    .join(" · ");

  return (
    <section data-testid="engine-policy-card" className="space-y-4">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <h3 className="text-body font-semibold text-foreground">
            Project default
          </h3>
          {policy.isLoading && (
            <Loader2
              className="size-3.5 animate-spin text-fg-tertiary"
              aria-hidden
            />
          )}
        </div>
        <p className="text-meta text-fg-secondary leading-relaxed">
          Devices report their engine version in every heartbeat. With
          auto-upgrade on, devices move to the target themselves (verified, with
          automatic rollback). Published:{" "}
          <span data-testid="engine-latest-available" className="font-mono">
            {latestText || "none on this central"}
          </span>
        </p>
      </div>

      {/* Keyed on the server values so the form re-initialises when they
          change — no setState-in-effect. */}
      <ProjectPolicyForm
        key={JSON.stringify([
          policy.data?.target_version,
          policy.data?.min_version,
          policy.data?.auto_upgrade,
        ])}
        initial={policy.data}
        saving={saveProject.isPending}
        onSave={(body) => saveProject.mutate(body)}
      />

      {fleets.length > 0 && (
        <div className="space-y-3 border-t border-border pt-4">
          <div className="space-y-1">
            <h3 className="text-body font-semibold text-foreground">
              Fleet rollout
            </h3>
            <p className="text-meta text-fg-secondary">
              Roll a version out to one fleet first (for example a canary
              fleet). Blank fields inherit the project default.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1 text-meta text-fg-secondary">
              <span className="block">Fleet</span>
              <Select
                items={fleets.map((f) => ({ value: f.id, label: f.name }))}
                value={fleetId}
                onValueChange={(v) => setFleetId(v ?? "")}
              >
                <SelectTrigger
                  data-testid="engine-fleet-select"
                  className="min-w-40"
                >
                  <SelectValue placeholder="Pick a fleet…" />
                </SelectTrigger>
                <SelectContent>
                  {fleets.map((f) => (
                    <SelectItem key={f.id} value={f.id}>
                      {f.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            <label className="space-y-1 text-meta text-fg-secondary">
              <span className="block">Fleet target</span>
              <Input
                data-testid="engine-fleet-target-input"
                value={fleetTarget}
                onChange={(e) => setFleetTarget(e.target.value)}
                placeholder="Project default"
                className="w-40 font-mono"
              />
            </label>
            <label className="space-y-1 text-meta text-fg-secondary">
              <span className="block">Auto-upgrade</span>
              <Select
                items={AUTO_UPGRADE_ITEMS}
                value={fleetAuto}
                onValueChange={(v) =>
                  setFleetAuto((v ?? "inherit") as "inherit" | "on" | "off")
                }
              >
                <SelectTrigger
                  data-testid="engine-fleet-auto"
                  className="min-w-36"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {AUTO_UPGRADE_ITEMS.map((it) => (
                    <SelectItem key={it.value} value={it.value}>
                      {it.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            <Button
              variant="outline"
              data-testid="engine-fleet-save"
              onClick={submitFleet}
              disabled={saveFleet.isPending}
            >
              Apply to fleet
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}

function ProjectPolicyForm({
  initial,
  saving,
  onSave,
}: {
  initial: EnginePolicy | undefined;
  saving: boolean;
  onSave: (body: EnginePolicyUpdate) => void;
}) {
  const [target, setTarget] = useState(initial?.target_version ?? "");
  const [min, setMin] = useState(initial?.min_version ?? "");
  const [auto, setAuto] = useState(initial?.auto_upgrade ?? false);

  const submit = () => {
    const t = normaliseVersionInput(target);
    const m = normaliseVersionInput(min);
    const err = t.error ?? m.error;
    if (err) return toast.error(err);
    onSave({
      target_version: t.value,
      min_version: m.value,
      auto_upgrade: auto,
    });
  };

  return (
    <div className="flex flex-wrap items-end gap-3">
      <label className="space-y-1 text-meta text-fg-secondary">
        <span className="block">Target version</span>
        <Input
          data-testid="engine-target-input"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="e.g. 2.1.0"
          className="w-36 font-mono"
        />
      </label>
      <label className="space-y-1 text-meta text-fg-secondary">
        <span className="block">Minimum version</span>
        <Input
          data-testid="engine-min-input"
          value={min}
          onChange={(e) => setMin(e.target.value)}
          placeholder="Optional"
          className="w-36 font-mono"
        />
      </label>
      <label className="flex h-8 items-center gap-2 text-meta text-fg-secondary">
        <input
          type="checkbox"
          data-testid="engine-auto-upgrade"
          checked={auto}
          onChange={(e) => setAuto(e.target.checked)}
          className="size-4 accent-primary"
        />
        Auto-upgrade
      </label>
      <Button
        data-testid="engine-policy-save"
        onClick={submit}
        disabled={saving}
      >
        Save
      </Button>
    </div>
  );
}
