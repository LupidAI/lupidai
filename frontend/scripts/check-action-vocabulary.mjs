#!/usr/bin/env node
/**
 * WS-FE-IA Section A — action vocabulary drift check.
 *
 * Compares `frontend/lib/actions.ts` `ALL_ACTIONS` against the checked-in
 * snapshot at `frontend/lib/__fixtures__/action-vocabulary.json` (which is
 * a captured copy of `GET /api/v1/_meta/actions`).
 *
 * Runs as part of `npm run lint` before eslint. Exits non-zero on drift.
 *
 * Refresh procedure when the Rust enum changes:
 *   1. Boot the stack and run `curl http://localhost:3000/api/v1/_meta/actions`.
 *   2. Save the response (pretty-printed) to `lib/__fixtures__/action-vocabulary.json`.
 *   3. Edit `lib/actions.ts` ALL_ACTIONS + Action union to match.
 *   4. Re-run `npm run lint`.
 *
 * Implementation note: we parse the .ts file with a regex rather than spin
 * up ts-node / tsc here. The regex matches the body of the `ALL_ACTIONS`
 * const declaration (a literal array of string literals); any restructure
 * of that declaration must update the regex too.
 */

import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { dirname, resolve } from "node:path"

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)

const ACTIONS_TS = resolve(__dirname, "..", "lib", "actions.ts")
const FIXTURE_JSON = resolve(__dirname, "..", "lib", "__fixtures__", "action-vocabulary.json")

function fail(msg) {
  console.error(`[check-action-vocabulary] ${msg}`)
  process.exit(1)
}

function loadTsActions() {
  let src
  try {
    src = readFileSync(ACTIONS_TS, "utf8")
  } catch (e) {
    fail(`cannot read ${ACTIONS_TS}: ${e.message}`)
  }
  // Match the body of `export const ALL_ACTIONS: ... = [ ... ] as const`
  const m = src.match(
    /export const ALL_ACTIONS[^=]*=\s*\[([\s\S]*?)\]\s*as\s*const/,
  )
  if (!m) {
    fail(
      `could not locate "export const ALL_ACTIONS = [...] as const" in ${ACTIONS_TS} — ` +
        `if you restructured the declaration, update the regex in this script.`,
    )
  }
  // Extract every quoted string literal from the array body.
  const body = m[1]
  const strings = []
  const re = /"([^"\\]*)"/g
  let mm
  while ((mm = re.exec(body)) !== null) {
    strings.push(mm[1])
  }
  if (strings.length === 0) {
    fail(`ALL_ACTIONS array appears empty in ${ACTIONS_TS}`)
  }
  return strings
}

function loadFixtureActions() {
  let raw
  try {
    raw = readFileSync(FIXTURE_JSON, "utf8")
  } catch (e) {
    fail(`cannot read ${FIXTURE_JSON}: ${e.message}`)
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (e) {
    fail(`fixture ${FIXTURE_JSON} is not valid JSON: ${e.message}`)
  }
  if (!Array.isArray(parsed)) {
    fail(`fixture must be a JSON array of {action, plane} descriptors`)
  }
  const actions = []
  for (let i = 0; i < parsed.length; i++) {
    const entry = parsed[i]
    if (
      !entry ||
      typeof entry !== "object" ||
      typeof entry.action !== "string" ||
      typeof entry.plane !== "string"
    ) {
      fail(`fixture entry [${i}] is malformed: ${JSON.stringify(entry)}`)
    }
    if (!["tenant", "workspace", "project"].includes(entry.plane)) {
      fail(`fixture entry [${i}] has unknown plane="${entry.plane}"`)
    }
    actions.push(entry.action)
  }
  return actions
}

function planeFromName(name) {
  if (name.startsWith("Tenant")) return "tenant"
  if (name.startsWith("Workspace")) return "workspace"
  return "project"
}

function main() {
  const ts = loadTsActions()
  const fixture = loadFixtureActions()
  const fixtureRaw = JSON.parse(readFileSync(FIXTURE_JSON, "utf8"))

  // Length check
  if (ts.length !== fixture.length) {
    fail(
      `length mismatch: lib/actions.ts ALL_ACTIONS has ${ts.length} entries, ` +
        `fixture has ${fixture.length}`,
    )
  }

  // Order-sensitive equality (the Rust ALL_ACTIONS const is ordered; TS must match).
  for (let i = 0; i < ts.length; i++) {
    if (ts[i] !== fixture[i]) {
      fail(
        `entry [${i}] mismatch: TS="${ts[i]}" vs fixture="${fixture[i]}". ` +
          `Either the Rust enum changed (refresh the fixture) or the TS file drifted.`,
      )
    }
  }

  // Verify each fixture entry's plane field is consistent with the name prefix.
  for (let i = 0; i < fixtureRaw.length; i++) {
    const expected = planeFromName(fixtureRaw[i].action)
    if (fixtureRaw[i].plane !== expected) {
      fail(
        `fixture entry [${i}] plane="${fixtureRaw[i].plane}" disagrees with the ` +
          `name prefix of "${fixtureRaw[i].action}" (expected "${expected}")`,
      )
    }
  }

  // Quick sanity: 79 known variants per scope_access.rs. WS-35 added
  // ProjectHitlView (project plane); WS-36 added ProjectEndpointAuditRead
  // (project plane); WS-MC-09 added WorkspaceProjectEnrol; WS-V2-05 added
  // Workspace/Project AccessRead; WS-MC-11/12 added Project Devices
  // Read/Write (union → 75). S1-FE-CUSTOMERS-TAB then added
  // ProjectScopesRead (project plane), matching the Rust
  // `Action::ProjectScopesRead` (+1 → 76; see scope_access.rs counter
  // test). R55 then added ProjectCapabilityRead + ProjectCapabilityToggle
  // (dedicated capability ACL, replacing R53's reuse of ProjectScopesRead /
  // ProjectPoliciesWrite) and ProjectKeyManage (project-scoped api-key
  // routes) — all project plane (+3 → 79; see scope_access.rs counter
  // test). The check fails on drift in any direction, but the explicit
  // assertion makes the intent unmissable in code review.
  if (ts.length !== 79) {
    fail(
      `expected 79 actions; found ${ts.length}. If you added a variant intentionally, ` +
        `update this assertion and the corresponding Rust ALL_ACTIONS counter test ` +
        `(scope_access.rs::all_variants_total_matches_const).`,
    )
  }

  console.log(
    `[check-action-vocabulary] OK — ${ts.length} actions match fixture`,
  )
}

main()
