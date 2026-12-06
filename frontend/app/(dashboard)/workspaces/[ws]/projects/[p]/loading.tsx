import { Skeleton } from "@/components/ui/skeleton"

/* DATA-4 — route-segment loading fallback. Renders inside the shell so a
   slow/suspending scope shows a skeleton instead of blanking the layout. */
export default function Loading() {
  return (
    <div className="container mx-auto py-6 space-y-4" data-testid="scope-loading">
      <Skeleton className="h-8 w-64" />
      <Skeleton className="h-4 w-96" />
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
      </div>
      <Skeleton className="h-64 w-full" />
    </div>
  )
}
