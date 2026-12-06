"use client"

/**
 * DATA-2 — shared RHF form primitives.
 *
 * Two thin, unopinionated building blocks that standardize the
 * label / control / error-message layout and the submit/cancel action row
 * used across the high-field forms in the console. They intentionally do NOT
 * own the RHF instance or the control element — the caller wires
 * `register(...)` / `<Controller>` / a plain `<Select>` as `children`. That
 * keeps them compatible with every control style already in use (Input,
 * Textarea, Select, checkbox grids, TagInput) without a control-per-primitive
 * abstraction.
 *
 * `<FormField>`   — label + optional hint + control slot + error message,
 *                   with the `htmlFor` / `id` / `aria-describedby` wiring done
 *                   once so it stays consistent (WCAG 2.2 SC 3.3.1).
 * `<FormActions>` — the cancel + submit row. `pending` swaps the submit label
 *                   and disables both buttons; `submitDisabled` gates submit on
 *                   dirtiness/validity without blocking cancel.
 */

import * as React from "react"

import { cn } from "@/lib/utils"
import { Label } from "@/components/ui/label"

interface FormFieldProps {
  /** Field label text. */
  label: React.ReactNode
  /**
   * Stable field id. When set, it's applied to `htmlFor` on the label and
   * exposed to the control slot so the caller can spread it onto the input.
   * Optional because Select/checkbox-grid controls label themselves.
   */
  htmlFor?: string
  /** Secondary helper copy rendered under the label. */
  hint?: React.ReactNode
  /** RHF error message for this field, if any. */
  error?: string
  /** Stable id for the error node (for `aria-describedby` on the control). */
  errorId?: string
  className?: string
  children: React.ReactNode
}

function FormField({
  label,
  htmlFor,
  hint,
  error,
  errorId,
  className,
  children,
}: FormFieldProps) {
  return (
    <div className={cn("space-y-1.5", className)}>
      <Label htmlFor={htmlFor}>{label}</Label>
      {hint && (
        <p className="text-meta text-muted-foreground/55 -mt-1">{hint}</p>
      )}
      {children}
      {error && (
        <p
          id={errorId}
          role="alert"
          className="text-meta text-destructive motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200"
        >
          {error}
        </p>
      )}
    </div>
  )
}

interface FormActionsProps {
  /** Fires when the operator clicks Cancel. */
  onCancel: () => void
  /** True while the submit mutation is in flight. */
  pending?: boolean
  /** Disables submit without disabling cancel (dirtiness / validity gate). */
  submitDisabled?: boolean
  /** Submit button label at rest. */
  submitLabel?: string
  /** Submit button label while `pending`. */
  pendingLabel?: string
  cancelLabel?: string
  /**
   * Tooltip shown on the submit button when it's disabled — mirrors the
   * "No changes to save" hint the raw forms already surface.
   */
  submitTitle?: string
  /** `data-testid` for the submit button. */
  submitTestId?: string
  className?: string
}

function FormActions({
  onCancel,
  pending = false,
  submitDisabled = false,
  submitLabel = "Save Changes",
  pendingLabel = "Saving…",
  cancelLabel = "Cancel",
  submitTitle,
  submitTestId,
  className,
}: FormActionsProps) {
  return (
    <div className={cn("flex gap-2", className)}>
      <button
        type="button"
        onClick={onCancel}
        disabled={pending}
        className="px-3 py-1.5 text-body text-muted-foreground hover:text-foreground hover:bg-muted/15 transition-colors rounded-md border border-border/40 disabled:opacity-40 disabled:cursor-not-allowed"
      >
        {cancelLabel}
      </button>
      <button
        type="submit"
        disabled={pending || submitDisabled}
        title={submitDisabled ? submitTitle : undefined}
        data-testid={submitTestId}
        className="px-4 py-1.5 text-body font-semibold rounded-md bg-primary text-primary-foreground hover:bg-primary/90 transition-all disabled:opacity-40 disabled:cursor-not-allowed"
      >
        {pending ? pendingLabel : submitLabel}
      </button>
    </div>
  )
}

export { FormField, FormActions }
