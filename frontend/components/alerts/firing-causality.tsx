"use client"
/**
 * FiringCausality — Causality tab body (stub).
 *
 * The graph backend is out of v1. The Causality tab trigger is rendered
 * as disabled with a tooltip; if a future change ever flips the trigger
 * to enabled, this stub renders the placeholder until the graph view
 * ships.
 */
export function FiringCausality() {
  return (
    <div
      data-testid="firing-causality"
      className="rounded-md border border-dashed border-muted-foreground/30 p-12 text-center"
    >
      <p className="text-sm text-muted-foreground">
        Graph backend pending — see EV-BE-FIRING-GRAPH.
      </p>
    </div>
  )
}
