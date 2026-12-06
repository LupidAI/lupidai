"use client"

/**
 * Tenant settings layout (UX-35, UX-25).
 *
 * Every `/tenant/settings/*` page (and, via `<SettingsFrame>`, every
 * `/tenant/platform/*` page) renders inside a two-column frame:
 *
 *   [ left sub-nav, 220px, md+ ]  [ content, PageContainer width="narrow" ]
 *   [ <Select> picker, < md    ]
 *
 * The sub-nav is built from `SETTINGS_NAV` (lib/nav/config.ts) through the
 * shared resolver, so it is role-filtered the same way the sidebar and the
 * command palette are: the Platform group only appears for a platform
 * super-admin, admin-only groups disappear for operators. The current page
 * carries `aria-current="page"`. A "Settings" link at the top is the way
 * back to the index from any sub-page.
 *
 * The outer gutter belongs to the tenant shell's PageContainer, so the
 * inner narrow container drops its own padding.
 */

import * as React from "react"
import Link from "next/link"
import { usePathname, useRouter } from "next/navigation"

import { PageContainer } from "@/components/page-container"
import { EYEBROW_CLASS } from "@/components/page-header"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { useAuth } from "@/hooks/use-auth"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { activeItem, resolveNav } from "@/lib/nav/resolve"
import type { ResolvedNavItem, ResolvedNavSection } from "@/lib/nav/types"
import { cn } from "@/lib/utils"

export const SETTINGS_INDEX_HREF = "/tenant/settings"

/** Sections of the settings sub-nav with hidden items removed (empty groups dropped). */
export function visibleSettingsSections(
  sections: ReadonlyArray<ResolvedNavSection>,
): ResolvedNavSection[] {
  return sections
    .map((s) => ({ ...s, items: s.items.filter((i) => i.state !== "hidden") }))
    .filter((s) => s.items.length > 0)
}

function SubnavSkeleton() {
  return (
    <div className="space-y-5" aria-busy="true" data-testid="tenant-settings-subnav-loading">
      {[3, 4, 1].map((rows, g) => (
        <div key={g} className="space-y-2">
          <Skeleton className="h-2.5 w-16" />
          {Array.from({ length: rows }).map((_, i) => (
            <Skeleton key={i} className="h-7 w-full" />
          ))}
        </div>
      ))}
    </div>
  )
}

function SubnavLink({ item, active }: { item: ResolvedNavItem; active: boolean }) {
  const Icon = item.item.icon
  return (
    <Link
      href={item.href}
      aria-current={active ? "page" : undefined}
      data-testid={`tenant-settings-nav-${item.id}`}
      className={cn(
        "flex h-8 items-center gap-2 rounded-md px-2 text-body transition-colors",
        active
          ? "bg-surface-2 font-medium text-foreground"
          : "text-fg-secondary hover:bg-surface-2 hover:text-foreground",
      )}
    >
      <Icon className="size-4 shrink-0" strokeWidth={1.75} aria-hidden />
      <span className="truncate">{item.item.label}</span>
    </Link>
  )
}

/**
 * The settings sub-nav alone: a desktop `<nav>` and a mobile `<Select>`.
 * Exported so the platform layout can show the same navigation.
 */
export function SettingsSubnav() {
  const pathname = usePathname() ?? ""
  const router = useRouter()
  const { role, isLoading } = useAuth()

  const sections = React.useMemo(
    () => visibleSettingsSections(resolveNav("settings", { actions: undefined, role })),
    [role],
  )
  const active = React.useMemo(() => activeItem(pathname, sections), [pathname, sections])
  const onIndex = pathname.replace(/\/+$/, "") === SETTINGS_INDEX_HREF
  const SettingsIcon = ENTITY_ICONS.settings

  const selectValue = onIndex ? "index" : (active?.item.id ?? "index")
  const hrefById = React.useMemo(() => {
    const m = new Map<string, string>([["index", SETTINGS_INDEX_HREF]])
    for (const s of sections) for (const i of s.items) m.set(i.id, i.href)
    return m
  }, [sections])
  // value → label, so the closed <Select> shows "Governance", not "governance".
  const selectItems = React.useMemo(() => {
    const m: Record<string, string> = { index: "Settings" }
    for (const s of sections) for (const i of s.items) m[i.id] = i.item.label
    return m
  }, [sections])

  return (
    <>
      <aside
        className="hidden w-[220px] shrink-0 md:block"
        data-testid="tenant-settings-subnav"
      >
        <nav aria-label="Settings" className="sticky top-4 space-y-5">
          <Link
            href={SETTINGS_INDEX_HREF}
            aria-current={onIndex ? "page" : undefined}
            data-testid="tenant-settings-nav-index"
            className={cn(
              "flex h-8 items-center gap-2 rounded-md px-2 text-body font-semibold transition-colors",
              onIndex ? "bg-surface-2 text-foreground" : "text-foreground hover:bg-surface-2",
            )}
          >
            <SettingsIcon className="size-4 shrink-0" strokeWidth={1.75} aria-hidden />
            Settings
          </Link>
          {isLoading ? (
            <SubnavSkeleton />
          ) : (
            sections.map((section) => (
              <div key={section.id} data-testid={`tenant-settings-nav-group-${section.id}`}>
                {section.label ? (
                  <p className={cn(EYEBROW_CLASS, "mb-1.5 px-2")}>{section.label}</p>
                ) : null}
                <ul className="space-y-0.5">
                  {section.items.map((item) => (
                    <li key={item.id}>
                      <SubnavLink item={item} active={active?.item.id === item.id} />
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
        </nav>
      </aside>

      <div className="md:hidden" data-testid="tenant-settings-subnav-mobile">
        <Select
          items={selectItems}
          value={selectValue}
          onValueChange={(v) => {
            if (typeof v !== "string") return
            const href = hrefById.get(v)
            if (href && href !== pathname) router.push(href)
          }}
        >
          <SelectTrigger
            className="w-full"
            aria-label="Settings section"
            data-testid="tenant-settings-subnav-select"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="index">Settings</SelectItem>
            {sections.map((section) => (
              <SelectGroup key={section.id}>
                {section.label ? <SelectLabel>{section.label}</SelectLabel> : null}
                {section.items.map((item) => (
                  <SelectItem key={item.id} value={item.id}>
                    {item.item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            ))}
          </SelectContent>
        </Select>
      </div>
    </>
  )
}

/** Sub-nav + narrow content column. Used by this layout and the platform layout. */
export function SettingsFrame({ children }: { children: React.ReactNode }) {
  return (
    <div
      className="flex min-w-0 flex-col gap-5 md:flex-row md:gap-8"
      data-testid="tenant-settings-layout"
    >
      <SettingsSubnav />
      <PageContainer
        width="narrow"
        className="mx-0 min-w-0 flex-1 p-0 md:p-0"
        data-testid="tenant-settings-content"
      >
        {children}
      </PageContainer>
    </div>
  )
}

export default function TenantSettingsLayout({ children }: { children: React.ReactNode }) {
  return <SettingsFrame>{children}</SettingsFrame>
}
