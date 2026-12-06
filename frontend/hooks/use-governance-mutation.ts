"use client";

import { useCallback, useState } from "react";
import {
  useMutation,
  type UseMutationOptions,
  type UseMutationResult,
} from "@tanstack/react-query";

import { queuedRevisionId } from "@/lib/governance";

export interface GovernanceMutationExtra {
  /**
   * The `revision_id` when the last successful write was QUEUED (HTTP 202
   * `queued_awaiting_approval`); `null` when it applied live or has not run.
   * Drives `<QueuedForApprovalBanner>` — render it instead of a "Saved" toast.
   */
  queuedRevisionId: string | null;
  clearQueued: () => void;
}

/**
 * Foundation B (Wave 0) — a `useMutation` wrapper for critical, revision-gated
 * writes (posture, DLP, capability toggle, policy, MCP grant, critical tenant
 * settings). It inspects the success payload with
 * {@link import("@/lib/governance").queuedRevisionId}: on a 202 queued envelope
 * it exposes `queuedRevisionId` so the caller can show the two-person banner
 * instead of a false success; on an applied-live write it stays `null`. The
 * caller's own `onSuccess` still runs.
 */
export function useGovernanceMutation<
  TData = unknown,
  TVariables = void,
  TContext = unknown,
>(
  options: UseMutationOptions<TData, Error, TVariables, TContext>,
): UseMutationResult<TData, Error, TVariables, TContext> &
  GovernanceMutationExtra {
  const [queued, setQueued] = useState<string | null>(null);
  const mutation = useMutation<TData, Error, TVariables, TContext>({
    ...options,
    // Forward whatever arity this @tanstack/react-query version passes
    // (v5.80+ added a 4th callback arg); `args[0]` is always `data`.
    onSuccess: (...args) => {
      setQueued(queuedRevisionId(args[0]));
      return options.onSuccess?.(...args);
    },
  });
  const clearQueued = useCallback(() => setQueued(null), []);
  return { ...mutation, queuedRevisionId: queued, clearQueued };
}
