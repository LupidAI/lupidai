"use client"

/**
 * Project context provider.
 *
 * Loaded server-side in
 * `app/(dashboard)/workspaces/[ws]/projects/[p]/layout.tsx`. Both the
 * `Project` record AND the full `EffectiveAddonsResponse` (with `enabled
 * | source | config` per add-on) are passed in so that:
 *   - the project tab strip can render and gate tabs by
 *     `effectiveAddons.addons[<name>].enabled`.
 *   - the catalog UI can display add-on provenance (`source`) and
 *     configuration (`config`) without a second fetch.
 *
 * Do NOT collapse `effectiveAddons` to a `string[]` of enabled IDs — the
 * downstream consumers need the full triple.
 */

import { createContext, useContext } from "react"
import type { EffectiveAddonsResponse, Project } from "@/lib/types"

interface ProjectContextValue {
  project: Project
  effectiveAddons: EffectiveAddonsResponse
}

const ProjectContext = createContext<ProjectContextValue | null>(null)

export function ProjectContextProvider({
  project,
  effectiveAddons,
  children,
}: {
  project: Project
  effectiveAddons: EffectiveAddonsResponse
  children: React.ReactNode
}) {
  return (
    <ProjectContext.Provider value={{ project, effectiveAddons }}>
      {children}
    </ProjectContext.Provider>
  )
}

export function useProjectContext(): ProjectContextValue {
  const ctx = useContext(ProjectContext)
  if (!ctx) {
    throw new Error(
      "useProjectContext() called outside <ProjectContextProvider>. " +
        "This hook is only valid inside /workspaces/[ws]/projects/[p]/* routes.",
    )
  }
  return ctx
}
