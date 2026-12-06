"use client";

/**
 * Phase 3 Task 3.3 — Grouped devices list.
 *
 * Splits a project's devices into collapsible fleet sections (one per row
 * in `GET /workspaces/:ws/projects/:p/fleets`) plus a final "Individual"
 * section for devices with no `fleet_id`. Each fleet header surfaces the
 * rollup counts (when the workspace posture endpoint has supplied them
 * via `rollups`), links the fleet name to its detail page, and deep-links
 * "Activity" to the project Activity page filtered by `?fleet_id=<id>`.
 * Fleets with no devices collapse into one "N empty fleets" line (UX-40).
 * "Empty" is judged from `allDevices` (the unfiltered list) so a `?state=`
 * filter never files a populated fleet as empty; a populated fleet with no
 * matching device instead reads "No <state> devices in this fleet".
 *
 * Pure component — caller is responsible for fetching `devices` and
 * `fleets` (and, optionally, `rollups` from the workspace posture
 * payload). This keeps the unit tests in `__tests__/` zero-mocking-cost.
 *
 * Degenerate-input handling (see `__tests__/devices-grouped-list.test.tsx`):
 *   - `devices.length === 0` → renders the existing `<EmptyState>`.
 *   - `fleets.length === 0` AND every device has no `fleet_id` → renders
 *     the flat table (no "Individual" header), so single-device /
 *     not-yet-fleeted projects stay clean.
 *   - Otherwise: a `<details>` block per fleet (collapsible via the
 *     native disclosure widget; `aria-expanded` is read off the toggle
 *     button), followed by an "Individual" section iff there are
 *     unfleeted devices.
 *
 * Note on `Device.fleet_id`: as of VG-16 (backend commit `1100966d`) the
 * device list/get routes serialise `fleet_id` (+ joined `fleet_name`), so
 * fleeted devices now render under their fleet section here rather than
 * always falling through to "Individual". The section header text still
 * comes from the `fleets` list (`fleet.name`); `fleet_name` on the device
 * row is used by the per-row "Move to fleet" control's current-fleet label.
 */

import { useMemo, useState } from "react";
import Link from "next/link";
import { ChevronRight } from "lucide-react";

import { EmptyState } from "@/components/empty-state";
import { DevicesFlatList } from "@/components/devices/devices-list";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import type { DeviceCoverage } from "@/lib/endpoint-coverage";
import type { Device, Fleet, FleetRollup } from "@/lib/types";

export interface DevicesGroupedListProps {
  workspaceId: string;
  projectId: string;
  /** Devices to render — may already be narrowed by a `?state=` filter. */
  devices: Device[];
  /**
   * The UNFILTERED project device list. Populated-vs-empty for each fleet
   * is decided from this, so a fleet whose devices merely don't match the
   * active filter is never reported as "empty". Defaults to `devices`.
   */
  allDevices?: Device[];
  /**
   * Human label of the active state filter ("Silent", "Active"…). When
   * set, a populated fleet with no matching device shows
   * "No silent devices in this fleet" instead of being hidden.
   */
  filterLabel?: string;
  /** Lightweight fleet rows from `api.fleets.list`. */
  fleets: Fleet[];
  /**
   * Optional per-fleet counts surfaced by `GET /workspaces/:ws/posture`.
   * When absent the header degrades to showing only the in-list device
   * count.
   */
  rollups?: FleetRollup[];
  /** Coverage badge index keyed by device_id (same shape as the flat list). */
  coverageIndex?: Map<string, DeviceCoverage>;
  /** Testability hook — passed through to `<DevicesFlatList>`. */
  now?: Date;
}

// `Device.fleet_id` is the FK string when assigned, `null` when explicitly
// unfleeted, and `undefined` when the server hasn't serialised the field
// yet (Phase-3 forward compat). All three of `null`/`undefined`/missing
// land in the "Individual" bucket.
function fleetIdOf(d: Device): string | null {
  return d.fleet_id ?? null;
}

export function DevicesGroupedList({
  workspaceId,
  projectId,
  devices,
  allDevices,
  filterLabel,
  fleets,
  rollups,
  coverageIndex,
  now,
}: DevicesGroupedListProps): React.JSX.Element {
  // Group up-front so the render path is a single pass.
  const groups = useMemo(
    () => groupDevicesByFleet(devices, fleets),
    [devices, fleets],
  );
  // Per-fleet totals from the unfiltered list (falls back to the rendered
  // list when the caller has no filter).
  const totalByFleet = useMemo(
    () => groupDevicesByFleet(allDevices ?? devices, fleets).byFleet,
    [allDevices, devices, fleets],
  );
  const rollupIndex = useMemo(() => {
    const idx = new Map<string, FleetRollup>();
    for (const r of rollups ?? []) idx.set(r.fleet_id, r);
    return idx;
  }, [rollups]);

  // Empty state — keep parity with the flat-list path so the page never
  // shows an empty group skeleton.
  if (devices.length === 0) {
    return (
      <EmptyState
        icon={ENTITY_ICONS.device}
        title="No devices enrolled yet"
        description="Enroll a device to populate this project's fleet."
      />
    );
  }

  // Degenerate "no fleets at all + nothing is fleeted" path: render flat
  // (the spec calls this "single-device project stays clean"). We don't
  // emit fleet section chrome that would never be useful.
  const noFleetsAtAll =
    fleets.length === 0 && groups.individuals.length === devices.length;

  if (noFleetsAtAll) {
    return (
      <DevicesFlatList
        workspaceId={workspaceId}
        projectId={projectId}
        devices={groups.individuals}
        coverageIndex={coverageIndex ?? new Map()}
        fleets={fleets}
        now={now}
      />
    );
  }

  // Fleets with no devices AT ALL (unfiltered) collapse into one line so
  // the populated sections stay in the first viewport. A fleet that has
  // devices but none matching the active filter stays a section and says
  // so ("No silent devices in this fleet") — it is not empty.
  const populated = fleets.filter(
    (f) => (totalByFleet.get(f.id) ?? []).length > 0,
  );
  const empty = fleets.filter(
    (f) => (totalByFleet.get(f.id) ?? []).length === 0,
  );

  return (
    <div data-testid="devices-grouped-list" className="flex flex-col gap-3">
      {populated.map((fleet) => {
        const fleetDevices = groups.byFleet.get(fleet.id) ?? [];
        const rollup = rollupIndex.get(fleet.id);
        return (
          <FleetSection
            key={fleet.id}
            workspaceId={workspaceId}
            projectId={projectId}
            fleet={fleet}
            fleets={fleets}
            devices={fleetDevices}
            totalCount={(totalByFleet.get(fleet.id) ?? []).length}
            filterLabel={filterLabel}
            rollup={rollup}
            coverageIndex={coverageIndex}
            now={now}
          />
        );
      })}

      {groups.individuals.length > 0 && (
        <IndividualSection
          workspaceId={workspaceId}
          projectId={projectId}
          fleets={fleets}
          devices={groups.individuals}
          coverageIndex={coverageIndex}
          now={now}
        />
      )}

      {empty.length > 0 && (
        <EmptyFleetsLine
          workspaceId={workspaceId}
          projectId={projectId}
          fleets={empty}
          rollupIndex={rollupIndex}
        />
      )}
    </div>
  );
}

function fleetHref(
  workspaceId: string,
  projectId: string,
  fleetId: string,
): string {
  return (
    `/workspaces/${encodeURIComponent(workspaceId)}` +
    `/projects/${encodeURIComponent(projectId)}` +
    `/fleets/${encodeURIComponent(fleetId)}`
  );
}

/** Activity page, narrowed to the fleet (`filtersFromSearchParams` reads `fleet_id`). */
function fleetActivityHref(
  workspaceId: string,
  projectId: string,
  fleetId: string,
): string {
  return (
    `/workspaces/${encodeURIComponent(workspaceId)}` +
    `/projects/${encodeURIComponent(projectId)}` +
    `/audit?fleet_id=${encodeURIComponent(fleetId)}`
  );
}

// ─── Empty fleets ───────────────────────────────────────────────────────────

interface EmptyFleetsLineProps {
  workspaceId: string;
  projectId: string;
  fleets: Fleet[];
  rollupIndex: Map<string, FleetRollup>;
}

function EmptyFleetsLine({
  workspaceId,
  projectId,
  fleets,
  rollupIndex,
}: EmptyFleetsLineProps): React.JSX.Element {
  const [open, setOpen] = useState(false);
  const n = fleets.length;
  return (
    <section
      data-testid="fleet-sections-empty"
      data-count={n}
      className="rounded-md border border-dashed border-border"
    >
      <button
        type="button"
        data-testid="fleet-sections-empty-toggle"
        aria-expanded={open}
        aria-controls="fleet-sections-empty-body"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left text-meta text-fg-secondary hover:text-foreground"
      >
        <ChevronRight
          className={`size-3.5 shrink-0 transition-transform ${open ? "rotate-90" : ""}`}
          aria-hidden
        />
        <span>
          {n} empty {n === 1 ? "fleet" : "fleets"}
        </span>
      </button>
      {open && (
        <ul
          id="fleet-sections-empty-body"
          className="border-t border-border px-3 py-2"
        >
          {fleets.map((fleet) => {
            const rollup = rollupIndex.get(fleet.id);
            return (
              <li
                key={fleet.id}
                data-testid={`fleet-section-${fleet.id}`}
                className="flex items-center justify-between gap-3 py-1 text-meta"
              >
                <Link
                  href={fleetHref(workspaceId, projectId, fleet.id)}
                  data-testid={`fleet-section-${fleet.id}-link`}
                  className="font-medium text-foreground hover:underline"
                >
                  {fleet.name}
                </Link>
                <span className="text-fg-tertiary">
                  {rollup?.device_count
                    ? `${rollup.device_count} devices elsewhere`
                    : "No devices in this fleet yet"}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

// ─── Grouping ────────────────────────────────────────────────────────────────

interface GroupedDevices {
  /** Map from `fleet.id` → devices whose `fleet_id` matches. */
  byFleet: Map<string, Device[]>;
  /** Devices whose `fleet_id` is `null`/`undefined` (or points to a
   *  fleet that isn't in the `fleets` list — defensive against drift). */
  individuals: Device[];
}

export function groupDevicesByFleet(
  devices: Device[],
  fleets: Fleet[],
): GroupedDevices {
  const known = new Set(fleets.map((f) => f.id));
  const byFleet = new Map<string, Device[]>();
  for (const f of fleets) byFleet.set(f.id, []);
  const individuals: Device[] = [];
  for (const d of devices) {
    const fid = fleetIdOf(d);
    if (fid && known.has(fid)) {
      byFleet.get(fid)!.push(d);
    } else {
      individuals.push(d);
    }
  }
  return { byFleet, individuals };
}

// ─── Fleet section ───────────────────────────────────────────────────────────

interface FleetSectionProps {
  workspaceId: string;
  projectId: string;
  fleet: Fleet;
  /** All project fleets — threaded to the per-row "Move to fleet" control. */
  fleets: Fleet[];
  /** Devices to render (post-filter). */
  devices: Device[];
  /** Unfiltered device count for this fleet (header count fallback). */
  totalCount: number;
  /** Active state-filter label; see `DevicesGroupedListProps.filterLabel`. */
  filterLabel?: string;
  rollup: FleetRollup | undefined;
  coverageIndex: Map<string, DeviceCoverage> | undefined;
  now?: Date;
}

function FleetSection({
  workspaceId,
  projectId,
  fleet,
  fleets,
  devices,
  totalCount,
  filterLabel,
  rollup,
  coverageIndex,
  now,
}: FleetSectionProps): React.JSX.Element {
  const [open, setOpen] = useState(true);
  const deviceCount = rollup?.device_count ?? totalCount;
  const degradedCount = rollup?.degraded_count ?? 0;
  const activityHref = fleetActivityHref(workspaceId, projectId, fleet.id);

  return (
    <section
      data-testid={`fleet-section-${fleet.id}`}
      className="rounded-md border border-border overflow-hidden"
    >
      <header className="flex items-center justify-between gap-3 bg-muted/20 px-3 py-2 border-b border-border">
        <div className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            data-testid={`fleet-section-${fleet.id}-toggle`}
            aria-expanded={open}
            aria-controls={`fleet-section-${fleet.id}-body`}
            aria-label={`${open ? "Collapse" : "Expand"} ${fleet.name}`}
            onClick={() => setOpen((v) => !v)}
            className="flex shrink-0 items-center rounded-sm p-0.5 text-fg-secondary hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ChevronRight
              className={`size-3.5 shrink-0 transition-transform ${
                open ? "rotate-90" : ""
              }`}
              aria-hidden
            />
          </button>
          <Link
            href={fleetHref(workspaceId, projectId, fleet.id)}
            data-testid={`fleet-section-${fleet.id}-link`}
            className="min-w-0 truncate text-body font-semibold text-foreground hover:underline focus:underline focus:outline-none"
          >
            {fleet.name}
          </Link>
          <span
            data-testid={`fleet-section-${fleet.id}-counts`}
            className="text-meta text-fg-secondary tabular-nums whitespace-nowrap"
          >
            {deviceCount} {deviceCount === 1 ? "device" : "devices"}
            {degradedCount > 0 ? ` · ${degradedCount} degraded` : ""}
          </span>
        </div>
        <Link
          href={activityHref}
          data-testid={`fleet-section-${fleet.id}-activity-link`}
          className="text-meta text-fg-secondary hover:text-foreground hover:underline focus:underline focus:outline-none whitespace-nowrap"
        >
          Activity →
        </Link>
      </header>
      {open && (
        <div id={`fleet-section-${fleet.id}-body`}>
          {devices.length === 0 ? (
            <p
              className="text-meta text-fg-secondary px-3 py-3"
              data-testid={`fleet-section-${fleet.id}-no-match`}
            >
              {filterLabel
                ? `No ${filterLabel.toLowerCase()} devices in this fleet.`
                : "No devices in this fleet yet."}
            </p>
          ) : (
            <DevicesFlatList
              workspaceId={workspaceId}
              projectId={projectId}
              devices={devices}
              coverageIndex={coverageIndex ?? new Map()}
              fleets={fleets}
              now={now}
            />
          )}
        </div>
      )}
    </section>
  );
}

// ─── Individual section ──────────────────────────────────────────────────────

interface IndividualSectionProps {
  workspaceId: string;
  projectId: string;
  /** All project fleets — threaded to the per-row "Move to fleet" control. */
  fleets: Fleet[];
  devices: Device[];
  coverageIndex: Map<string, DeviceCoverage> | undefined;
  now?: Date;
}

function IndividualSection({
  workspaceId,
  projectId,
  fleets,
  devices,
  coverageIndex,
  now,
}: IndividualSectionProps): React.JSX.Element {
  const [open, setOpen] = useState(true);
  return (
    <section
      data-testid="fleet-section-individual"
      className="rounded-md border border-border overflow-hidden"
    >
      <header className="flex items-center justify-between gap-3 bg-muted/20 px-3 py-2 border-b border-border">
        <button
          type="button"
          data-testid="fleet-section-individual-toggle"
          aria-expanded={open}
          aria-controls="fleet-section-individual-body"
          onClick={() => setOpen((v) => !v)}
          className="flex min-w-0 items-center gap-2 text-left"
        >
          <ChevronRight
            className={`size-3.5 shrink-0 transition-transform ${
              open ? "rotate-90" : ""
            }`}
            aria-hidden
          />
          <span className="text-body font-semibold text-foreground truncate">
            Individual
          </span>
          <span className="text-meta text-fg-secondary tabular-nums">
            {devices.length} {devices.length === 1 ? "device" : "devices"}
          </span>
        </button>
      </header>
      {open && (
        <div id="fleet-section-individual-body">
          <DevicesFlatList
            workspaceId={workspaceId}
            projectId={projectId}
            devices={devices}
            coverageIndex={coverageIndex ?? new Map()}
            fleets={fleets}
            now={now}
          />
        </div>
      )}
    </section>
  );
}
