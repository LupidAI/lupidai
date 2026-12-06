"use client";

import { useEffect } from "react";
import Link from "next/link";
import { useQueryClient } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import { isResponseShapeError } from "@/lib/errors";

/**
 * DATA-4 — shared per-scope error boundary.
 *
 * Next route-segment `error.tsx` files render this so a throw deep in a
 * workspace/project/tenant view is caught at that SCOPE rather than unmounting
 * up to the shell boundary (which blanks the whole console). On retry it also
 * clears the React Query cache so the failed queries actually re-run (Next's
 * reset alone re-renders but serves the same cached rejection).
 *
 * A {@link ResponseShapeError} (contract/schema drift, DATA-1) gets a DISTINCT
 * "data format changed" state — a drift must never read as a transient blip.
 */
export function ScopeErrorBoundary({
  error,
  reset,
  scopeLabel,
  homeHref = "/",
  homeLabel = "Back to dashboard home",
}: {
  error: Error & { digest?: string };
  reset: () => void;
  scopeLabel: string;
  homeHref?: string;
  homeLabel?: string;
}) {
  const qc = useQueryClient();
  useEffect(() => {
    console.error(`[${scopeLabel}] uncaught error:`, error);
  }, [error, scopeLabel]);

  const shapeError = isResponseShapeError(error);

  const retry = () => {
    // Invalidate so the failed queries re-run, then let Next re-render.
    void qc.invalidateQueries();
    reset();
  };

  return (
    <div
      className="min-h-[50vh] flex items-center justify-center px-6"
      data-testid="scope-error-boundary"
      data-shape-error={shapeError ? "true" : "false"}
    >
      <div className="w-full max-w-md space-y-6">
        <div className="text-meta font-mono text-muted-foreground">
          {shapeError ? "Data format changed" : `${scopeLabel} error`}
        </div>
        <h2 className="text-xl font-semibold tracking-tight leading-tight">
          {shapeError
            ? "This data didn't match the expected shape."
            : "This view failed to render."}
        </h2>
        <p className="text-sm text-muted-foreground leading-relaxed">
          {shapeError
            ? "The server returned a response the console couldn't safely read — likely a version mismatch between the console and the API. Retrying may help once both are in sync."
            : error.message || "An unexpected error occurred."}
        </p>
        {error.digest && (
          <div className="border border-border bg-card px-3 py-2 font-mono text-meta text-muted-foreground">
            <span className="text-fg-secondary">ref</span>
            <span className="mx-2 text-fg-tertiary">·</span>
            <span className="select-all">{error.digest}</span>
          </div>
        )}
        <div className="flex items-center gap-2 pt-1">
          <Button onClick={retry} variant="outline">
            Retry this view
          </Button>
          <Link
            href={homeHref}
            className="text-sm text-muted-foreground hover:text-foreground transition-colors"
          >
            {homeLabel}
          </Link>
        </div>
      </div>
    </div>
  );
}
