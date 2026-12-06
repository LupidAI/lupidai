import { mergeProps } from "@base-ui/react/merge-props"
import { useRender } from "@base-ui/react/use-render"
import { cva, type VariantProps } from "class-variance-authority"

import { cn } from "@/lib/utils"
import { INTENT_STYLES, intentClasses } from "@/lib/status"

// Badge — rounded-full, sans, sentence-case pill (UX-01 / UX-08).
//
// The shadcn variant names are kept for every call site and mapped onto the
// status intents in `lib/status.ts`, so a Badge reads the same as a Chip or
// StatusBadge with the same meaning:
//
//   default     → info, soft
//   secondary   → neutral, soft
//   destructive → danger, soft
//   outline     → neutral outline (transparent fill)
//   ghost       → no fill, neutral text
//   link        → interactive (brand) text link
//
// Explicit intent variants (`ok`, `warn`, `danger`, `info`, `neutral`,
// `pending`) are available for new code; prefer `StatusBadge` when the
// value comes from a status domain.
const badgeVariants = cva(
  "group/badge inline-flex h-5 w-fit shrink-0 items-center justify-center gap-1 overflow-hidden rounded-full border border-transparent px-2 py-0.5 font-sans text-meta leading-4 font-medium normal-case tracking-normal whitespace-nowrap transition-all focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&>svg]:pointer-events-none [&>svg]:size-3!",
  {
    variants: {
      variant: {
        default: `${intentClasses("info")} [a]:hover:opacity-90`,
        secondary: `${intentClasses("neutral")} [a]:hover:opacity-90`,
        destructive: `${intentClasses("danger")} focus-visible:ring-destructive/20 dark:focus-visible:ring-destructive/40 [a]:hover:opacity-90`,
        outline: `${INTENT_STYLES.neutral.border} bg-transparent text-foreground [a]:hover:bg-muted`,
        ghost: `${INTENT_STYLES.neutral.fg} hover:bg-muted dark:hover:bg-muted/50`,
        link: "text-primary underline-offset-4 hover:underline",
        ok: intentClasses("ok"),
        warn: intentClasses("warn"),
        danger: intentClasses("danger"),
        info: intentClasses("info"),
        neutral: intentClasses("neutral"),
        pending: intentClasses("pending"),
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function Badge({
  className,
  variant = "default",
  render,
  ...props
}: useRender.ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return useRender({
    defaultTagName: "span",
    props: mergeProps<"span">(
      {
        className: cn(badgeVariants({ variant }), className),
      },
      props
    ),
    render,
    state: {
      slot: "badge",
      variant,
    },
  })
}

export { Badge, badgeVariants }
