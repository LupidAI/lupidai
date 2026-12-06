"use client"

/**
 * OptionSelect — a labelled Select over a static `{value, label}` list that
 * shows the option's label (not its raw value) in the trigger. Base UI's
 * `SelectValue` renders the raw value unless given a render function, which
 * is how the compliance window picker used to read "30".
 */

import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

export interface Option<V extends string> {
  value: V
  label: string
}

export function OptionSelect<V extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  disabled,
  className,
  testId,
  displayLabel,
}: {
  value: V
  options: readonly Option<V>[]
  onChange: (v: V) => void
  ariaLabel: string
  disabled?: boolean
  className?: string
  testId?: string
  /** Overrides the trigger text (e.g. a disabled field's fixed value). */
  displayLabel?: string
}) {
  const labelFor = (v: unknown): string =>
    displayLabel ?? options.find((o) => o.value === v)?.label ?? String(v ?? "")
  return (
    <Select
      value={value}
      disabled={disabled}
      onValueChange={(v) => {
        const next = options.find((o) => o.value === v)
        if (next) onChange(next.value)
      }}
    >
      <SelectTrigger className={className} aria-label={ariaLabel} data-testid={testId}>
        <SelectValue>{(v: unknown) => labelFor(v)}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
