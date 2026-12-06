# Policy distribution — local PDP + signed bundle + push

**TL;DR** — Shield's decisioning (Gates 1/2/3, see [LLM_INTERCEPTION.md](LLM_INTERCEPTION.md)) runs locally on the endpoint, not over RPC to central. D.1a made the local PDP identity-mode work — `/etc/machine-id` synthesises the per-request identity that a cloud gateway would get from an API key — so daemon-mode interception works even when the intercepted agent has no credentials. O.7 built the delivery channel for policies: a content-addressed bundle store, an ETag-polled manifest, and an SSE push for urgent changes. Hybrid latency: 300 s poll steady-state, <2 s p99 urgent propagation. Three separate keys (publisher, device, transport) keep trust roles crisp.

## Why local-PDP

The pre-D.1a gateway evaluated policy on the central control plane: every `connect()` from Shield called back to central to get a decision. Two problems:

1. **Latency.** Round-trip from endpoint to central on every tool_use evaluation is unacceptable in an enforcement hot path. Even a 50 ms RTT compounds to user-visible lag when an agent makes a dozen tool calls per turn.
2. **Blocker on daemon-mode.** Shield installed as a transparent daemon intercepts agents that have no awareness of Shield (Claude Code, Codex, internal agents). Those agents have no Agentum API key, so a per-request-authenticated gateway returned 401 on every call. Enforcement died before it started.

Local-PDP solves both: policies are pulled to the endpoint (Cedar bundle, declared_tools set, Gate 3 rules), evaluated in-process, and central is never on the hot path. Central outages don't stop enforcement; agents without API keys still get policy-evaluated.

## D.1a — local-device identity mode

The identity-synthesis design:

```rust
enum EnforcerIdentityMode {
    RequireAuth,                                             // cloud-gateway behavior
    LocalDevice { device_id, tenant_id, trust_level },       // endpoint daemon mode
}
```

When mode is `LocalDevice` and the intercepted client has no credentials, the enforcer synthesises a `ProxyToken` — `agent_id = "device:<machine-id>"`, `session = "device-session:<machine-id>"` — and the rest of the evaluation pipeline runs unchanged. **This is identity synthesis, not policy bypass.** Cedar still runs, declared_tools still checks, Gate 3 still regex-matches. Only *where identity comes from* changes.

Four deliberate decisions:

1. **`/etc/machine-id` as device identity.** Stable across reboots, unique per host, already present on every systemd distro. Acceptable for policy targeting; *not* a security claim in itself. Trusted device identity requires enrollment signing, which lands later (D.1c, deferred).
2. **Default remains `RequireAuth`.** Cloud gateway behavior unchanged. LocalDevice is explicit opt-in via `AGENTUM__ENFORCER_IDENTITY_MODE=local_device`. `scripts/intercept.sh` auto-exports this whenever Tier 1 eBPF is active.
3. **Policy *fetch* still authenticates.** Per-request auth was removed; control-plane traffic (Shield pulling bundles from central) retains its `X-API-Key` header. This split is load-bearing: Shield-to-central is authenticated, client-to-Shield is not.
4. **Identical gate semantics across modes.** Gate 1/2/3 code paths are not mode-aware. Same evaluator in cloud and on-endpoint; only identity source differs. Regression-guarded by `local_device_mode_bypasses_auth_on_missing_creds` + `require_auth_mode_still_denies_on_missing_creds`.

Commit `01519ad`.

## O.7 — how policies actually reach the endpoint

Local-PDP is only useful if the endpoint actually *has* policies. O.7 is the distribution channel.

The design target: <2 s p99 urgent propagation, cheap steady state. A pure-poll design fails the first constraint — a 60 s poll cadence means up to 60 s of lag before an emergency deny rule reaches the fleet, which is a real security gap. A pure-push design fails the second — persistent connections from 10k Shields cost central-side resources and don't gracefully degrade under central outage. The hybrid answer:

```
Shield                               Central
  │                                    │
  │  GET /policy/manifest (If-None-Match)
  │ ─────────────────────────────────▶ │
  │ ◀───────── 304 Not Modified ────── │   ← steady state (300 s poll)
  │                                    │
  │  GET /policy/stream (SSE)          │
  │ ─────────────────────────────────▶ │
  │ ◀───── event: policy {urgent} ──── │   ← push channel (best-effort)
  │                                    │
  │  GET /policy/manifest              │
  │ ─────────────────────────────────▶ │
  │ ◀─── 200 {version, bundle_hash, sig}│
  │                                    │
  │  GET /policy/bundle/:blake3_hash   │
  │ ─────────────────────────────────▶ │
  │ ◀───── 200 (immutable, cacheable) ──│
  │                                    │
  │ [verify sig over manifest,         │
  │  verify blake3(bundle)==hash,      │
  │  atomic swap local bundle]         │
```

### Architectural decisions

- **Manifest + content-addressed bundle, not a monolithic `GET /policy/current`.** Mirrors the OPA / TUF / Sigstore pattern. The bundle URL is `GET /policy/bundle/:blake3hash` — every version is an immutable URL, served with `Cache-Control: public, max-age=31536000, immutable`. Any HTTP cache in the path pins it forever. Rejected `/policy/current` — forces central to serve bundle bytes on every poll and prevents caching.
- **Ed25519 signature over `(version‖bundle_hash‖poll_interval‖published_at)`.** Same canonical byte-layout style as audit segment manifests (O.2), keeping verifier code symmetrical on both sides. `bundle_hash` is blake3 of the bundle bytes, so the signature transitively covers the bundle.
- **SSE push is best-effort; poll is authoritative.** Shield must fall back to manifest polling if SSE drops (flaky network, central restart). Urgent events carry both `version` and `bundle_hash`, so a Shield that missed SSE and is still on an old poll cycle re-fetches the manifest deterministically on next tick.
- **Poll interval is carried in the manifest, not hard-coded.** Operators can slow or speed up the fleet by republishing with a new interval; Shields pick it up on the next manifest.
- **Publisher key ≠ device key ≠ transport key.** Three distinct trust roles; one key per role, no reuse.

### Three-key model

| Key | Owns the right to | Where it lives | Granted how |
|---|---|---|---|
| **Publisher** (Ed25519) | Publish policy manifests | `AGENTUM_POLICY_PUBLISHER_KEY_HEX` (central env), pinned on Shield | Out-of-band bootstrap |
| **Device** (Ed25519) | Sign audit segments from this endpoint (see [OBSERVABILITY.md](OBSERVABILITY.md)) | `/var/lib/agentum/keys/device.ed25519` on the endpoint | TOFU-registered at central on first segment |
| **Transport** (mTLS, future) | Identify the channel endpoint↔central | System keystore (future) | Per-tenant CA (future) |

Reuse would confuse the trust model. A compromised transport cert shouldn't imply authority to publish policy; a compromised device key shouldn't imply authority over another device's audit stream; etc.

### Latency accounting

| Path | Budget | Measured / reasoning |
|---|---|---|
| Manifest 304 hit | <1 ms | in-memory read + hex string compare |
| Manifest 200 hit | <2 ms | in-memory clone + JSON serialize (~300 B) |
| Bundle fetch | network-bound | zero-copy `Bytes` clone from HashMap |
| Urgent push end-to-end | **<1 s p50, <2 s p99** | broadcast µs + SSE frame ms + Shield poll+verify+swap 100–200 ms |
| Steady-state at 10k Shields @ 300 s poll | ~33 req/s manifest traffic | overwhelmingly 304s, ~200 B each — negligible |

The latency line is the explicit answer to the memory-note constraint that a slow-to-propagate deny rule is a security gap, not an optimization problem.

## Escape hatches preserved for the future

O.7's choices were made with awareness of what production-grade policy distribution eventually needs:

- **TUF vocabulary.** Today's single publisher key will rotate into a TUF-style root-of-trust with multi-signer key rotation and signed metadata. The `version` + `published_at` + signed manifest already matches TUF's target-metadata shape; migration is a key-role extension, not a redesign.
- **Transparency log.** Signed manifests can publish to a Sigstore-style transparency log so a fleet can prove no "silent republish" ever happened. Not in O.7's scope, but the content-addressed model is compatible.
- **S3 / CDN bundle blob.** `GET /policy/bundle/:hash` is already HTTP-cache-shaped. The blob store can become an S3-fronted URL without changing the manifest protocol — the hash is the authority, not the serving origin.
- **Per-tenant manifests.** Today's manifest is fleet-global. Per-tenant shards can be added as a path prefix without changing the signature layout.

These aren't promises to ship, just the shape of options that O.7's design deliberately leaves open.

## Deferred / production-blocking

Open items:

- **Shield-side puller (O.7b)** — `agentum-shield` background task that polls, subscribes, verifies, fetches, blake3-checks, atomically swaps, emits `PolicyBundleApplied` audit event. Central side is complete; endpoint pull is the next build.
- **Auth on `POST /policy/publish`** — admin endpoint today has no auth. Must be behind `api_key_middleware` before any public deploy.
- **Persistent publisher-key storage** — env-var only today; ephemeral fallback logs a loud warning on auto-generate. Production MUST pin.
- **Offline / airgapped bootstrap** — fresh endpoints cannot enroll without central reachable. Pre-shared enrollment token + bundle handoff for airgapped fleets.
- **Policy-bundle signing beyond the manifest** — today's signature chains manifest → blake3(bundle); a compromised central could still push a permissive policy under a new version. Planned mitigation: `--pin-policy-hash <sha256>` flag or bundle-root signed by a separate key pinned at each endpoint.
- **D.1c — enrollment-bound device identity.** Replaces TOFU-on-first-segment with enrollment-verified pubkey.

## Cross-references

- Adjacent: [LLM_INTERCEPTION.md](LLM_INTERCEPTION.md) (consumer of the distributed policy), [OBSERVABILITY.md](OBSERVABILITY.md) (uses the same signed-manifest byte-layout pattern for audit segments), [SHIELD.md](SHIELD.md) (runs the local PDP process).
