"use client"
/**
 * Slider — shadcn/ui-compatible range slider using native input[type=range].
 * Supports single-value and dual-thumb (range) usage via the `value` array prop.
 * For the audit facet rail's sequence-range filter we need at minimum a
 * controlled range component with `onValueChange(values: number[])`.
 */
import * as React from "react"
import { cn } from "@/lib/utils"

interface SliderProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "value" | "onChange"> {
  /** Current value(s). Pass a single-element array for a single thumb. */
  value?: number[]
  /** Called with the new array of values whenever a thumb changes. */
  onValueChange?: (values: number[]) => void
  min?: number
  max?: number
  step?: number
  className?: string
}

/**
 * A basic accessible range slider.
 * When `value` has two elements the component renders two overlapping
 * `input[type=range]` thumbs (lower and upper bound).
 */
export function Slider({
  value = [0],
  onValueChange,
  min = 0,
  max = 100,
  step = 1,
  className,
  ...props
}: SliderProps) {
  const [lo, hi] = value.length >= 2 ? [value[0], value[1]] : [value[0], undefined]
  const isRange = hi !== undefined

  function handleLo(e: React.ChangeEvent<HTMLInputElement>) {
    const next = Number(e.target.value)
    onValueChange?.(isRange ? [Math.min(next, hi!) , hi!] : [next])
  }

  function handleHi(e: React.ChangeEvent<HTMLInputElement>) {
    const next = Number(e.target.value)
    onValueChange?.([lo, Math.max(next, lo)])
  }

  return (
    <div className={cn("relative flex w-full touch-none select-none items-center", className)}>
      <input
        type="range"
        min={min}
        max={max}
        step={step}
        value={lo}
        onChange={handleLo}
        className="w-full cursor-pointer accent-primary"
        aria-label="Lower bound"
        {...props}
      />
      {isRange && (
        <input
          type="range"
          min={min}
          max={max}
          step={step}
          value={hi}
          onChange={handleHi}
          className="absolute w-full cursor-pointer accent-primary opacity-0 pointer-events-none"
          style={{ pointerEvents: "auto" }}
          aria-label="Upper bound"
        />
      )}
    </div>
  )
}
