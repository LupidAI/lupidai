# ADR-0017: PDP is opt-in via `AGENTUM_PDP_URL`

**Status:** Accepted (2026-05-19) — facts verified against codebase HEAD on the same date
**Deciders:** Backend (Rust), TS SDK, Operability
**Supersedes:** none
**Related:** ADR-0010 (enforcement plane taxonomy), ADR-0012 (agent-scoped API keys default), L01 (local-PDP wiring — shipped), L08 (UDS + peer-credential auth — shipped)
**Blocks:** the manifest/revisions work, which needs one canonical PDP default. The TS SDK default flip is the code path that realizes this ADR.

---

## Context — verified codebase state

### The only live PDP toggle

`sdk/typescript/src/init.ts:222`:

```ts
const pdpUrlRaw = opts.pdpUrl ?? env["AGENTUM_PDP_URL"] ?? "http://127.0.0.1:7080";
let pdpUrl = pdpUrlRaw === "" ? undefined : pdpUrlRaw;
```

This is the **only** point in the entire repository where a runtime decision is made about whether the SDK uses a PDP. The default value is `"http://127.0.0.1:7080"` — meaning every SDK process probes loopback once per discovery window, whether or not the operator deployed a PDP. Empty string → `pdpUrl = undefined` → every downstream PDP code path short-circuits (`cedar-client.ts:364, 448`).

### `AGENTUM_PDP_ENABLED` is a phantom env var

Verified at HEAD on `chore/claude-config` 2026-05-19:

```
$ grep -rn 'AGENTUM_PDP_ENABLED' --include='*.rs' --include='*.ts'
# zero hits
```

The string appears only in design prose, not in code. **No production code reads it.** There is no backward-compat surface to preserve.

### No deployment artifacts gate PDP routing

```
$ grep -rn 'AGENTUM_PDP' --include='*.yaml' --include='*.yml' --include='Dockerfile*' --include='docker-compose*' --include='*.tf'
# zero hits
```

No Helm chart, Dockerfile, docker-compose, or Terraform file references any `AGENTUM_PDP*` env var. The SDK's `init.ts` resolver is the sole authority.

### Three unshipped specs disagree (the surface this ADR closes)

- **D14** proposes an explicit `AGENTUM_PDP_ENABLED=false` boolean flag, defaulting to `false`. Five live mentions, all assertive about behavior that does not yet exist.
- **L01** (already shipped) wired the loopback `http://127.0.0.1:7080` default into `init.ts:222` as a transitional step toward sidecar adoption.
- **An earlier internal proposal** proposed flipping the `init.ts:222` default to `""` (opt-in via URL presence). A3 is unshipped.


---

## Decision

The PDP is **opt-in**, controlled by a single env var: `AGENTUM_PDP_URL`. The URL's presence is the toggle.

| `AGENTUM_PDP_URL` | Behavior | Auth requirement |
|---|---|---|
| unset or empty (`""`) | No PDP. All decisions go to central (Mode A). | n/a |
| `http://127.0.0.1:7080` (or other TCP URL) | Loopback / TCP PDP (Mode B, TCP). | `AGENTUM_PDP_SERVICE_TOKEN` required (per L01 auth middleware) |
| `unix:///run/agentum/pdp.sock` (or other absolute UDS path) | UDS PDP (Mode B, UDS, L08). | peer-credential auth; service token ignored |

**No separate `AGENTUM_PDP_ENABLED` flag is introduced or will be introduced.** Two flags for one decision invites a bug class where they disagree; the URL's presence is unambiguous.

The TS SDK is the sole consumer of this env var. No Rust binary participates in PDP-routing resolution; the gateway is itself "central," and the PDP sidecar (which has its own `crates/agentum-pdp/src/config.rs`) reads upstream-API config, not a "should I exist" flag.

---

## Consequences

- **TS SDK `init.ts:222` default flips** from `"http://127.0.0.1:7080"` to `""`. This change is owned by spec **A3** (`A3-pdp-onboarding-mode-flexibility.md`); this ADR makes A3 a Spec-2 hard-prereq.
- **D14's `AGENTUM_PDP_ENABLED=false` prose is rewritten** to use the URL-presence model. D14 is annotated with a top-of-file callout pointing here.
- **Operators get a discoverable surface**: commented `# AGENTUM_PDP_URL=` / `# AGENTUM_PDP_SERVICE_TOKEN=` entries in `.env.example` and `agentum.example.yaml`, both pointing to this ADR.
- **The spurious "service token missing" warn at `init.ts:262`** disappears for operators who never wanted PDP, because the warn is gated on `pdpUrl && !pdpServiceToken && !pdpUrl.startsWith("unix://")` and `pdpUrl` is `undefined` in the new default.
- **Mode-B operators must set the URL explicitly** going forward. A3's CHANGELOG entry covers this; PRE-S2-07's `.env.example` / `agentum.example.yaml` updates make the opt-in self-discoverable.

---

## Alternatives considered

- **Keep loopback (`http://127.0.0.1:7080`) as the default.** Rejected. Operators who never deploy a sidecar pay a 50ms probe per discovery window plus an init-time `console.warn` about a missing service token, with no positive value. The signal-to-noise of the warn is terrible — Mode-A customers get a warning about a feature they never opted into.
- **Introduce `AGENTUM_PDP_ENABLED` for symmetry with other tier/feature flags.** Rejected. Two flags for one decision invites the bug class where they disagree (`ENABLED=true, URL=""` vs `ENABLED=false, URL="http://..."` — what is the resolution rule?). URL presence is the canonical truth and is what callers actually need to know.
- **Make Rust services participate in env-var resolution** (e.g., add `pdp_enabled()` to `agentum-cli/src/config.rs`). Rejected. No Rust binary makes a PDP-routing decision today. The TS SDK is the sole client. Adding Rust resolution would be vestigial code.
- **Auto-detect a PDP via loopback health probe and self-enable.** Rejected. This is what HEAD effectively does today, and it is the failure mode being closed: operators get behavior they never asked for, and ambient localhost probing leaks deployment intent.

---

## How to apply

- **Operators** wanting PDP set `AGENTUM_PDP_URL` (and `AGENTUM_PDP_SERVICE_TOKEN` if TCP).
- **Implementers** adding a new SDK or runtime touching PDP routing must read `AGENTUM_PDP_URL` and treat unset/empty as "PDP disabled." They must **not** introduce a parallel boolean flag.
- **Spec authors** referencing "the canonical PDP default" cite this ADR.

