# macOS WWDC Regression Runbook

**Audience:** Agentum ops + Shield helper maintainers.
**Scope:** Regression testing ritual for the `agentum-shield-tunnel` helper on macOS beta seeds, driven by Apple's annual WWDC cycle.

## Why this exists

The `agentum-shield-tunnel` macOS helper is a `NETransparentProxyProvider` system extension (SE). Apple has a documented history of breaking SE activation in early macOS betas each year:

- macOS 14 (Sonoma) betas: multiple reports of SEs failing to load pre-release.
- macOS 15 (Sequoia) betas: `systemextensionsctl activate` failures tracked in a cluster of OSS projects.
- macOS 26 ("Tahoe") early betas: [LuLu #825](https://github.com/objective-see/LuLu/issues/825) and [mitmproxy #7555](https://github.com/mitmproxy/mitmproxy/issues/7555) both document SE activation regressions. LuLu's maintainer has called out the pattern explicitly.

If we wait until customers hit these regressions the window to file FB (Feedback) reports with Apple has closed and we ship broken for weeks. The ritual below closes that window.

## The ritual — six checkpoints per WWDC cycle

> **Trigger dates.** Apple ships betas on a fixed cadence: developer beta (WWDC week, June), public beta (July), GM (late September), general release (late October). Align the checks to each drop.

### Checkpoint 1 — WWDC keynote week (Monday, June)

**Owner:** Shield helper tech lead.

1. Seed a dedicated regression laptop with the developer beta within 48 hours of the keynote.
2. Install the latest stable `agentum-shield-tunnel` build.
3. Run the sanity matrix:
   - `systemextensionsctl list` — SE must show `activated enabled`.
   - `networksetup -getproxywebserver Wi-Fi` — PAC / proxy bypass untouched (the helper should not need the system proxy on macOS).
   - TLS interception smoke: `curl https://api.openai.com` through a simulated agent — verify policy_allow / policy_deny events land at the launcher.
   - Log in `log stream --predicate 'subsystem == "com.agentum.shield-tunnel"'`.
4. File FB with Apple the **same day** if any check fails. Attach `systemextensionsctl developer` output + `log show --style syslog --last 10m` minus PII.
5. Open a tracking issue in the internal repo pinned to the macOS version string returned by `sw_vers -productVersion`.

### Checkpoint 2 — Each developer-beta drop (weekly, June–August)

**Owner:** Shield helper on-call.

- Re-run the sanity matrix on the updated seed within 24 hours of each beta.
- Diff the result against Checkpoint 1's baseline. Any new failure → new FB + bump the internal tracking issue.

### Checkpoint 3 — Public beta (early July)

**Owner:** Shield helper tech lead + product.

- Public beta gets the same sanity matrix PLUS a full `cargo test --workspace` in CI targeting a macos-latest runner pinned to the public beta. CI must pass to unblock customer-facing beta-testing comms.
- If any regression is present at public beta and Apple has not acknowledged our FB, escalate through Apple Developer Relations — a named DTS contact is helpful here (budget: one DTS incident per unresolved beta regression).

### Checkpoint 4 — GM seed (late September)

**Owner:** Shield helper tech lead.

- Full matrix re-run on the GM build within 24 hours.
- If any regression still present at GM: ship the fallback (§ "Fail-soft degradation" below) as the default on the next Agentum Shield release. Do not ship a release claiming macOS N support while SE activation is broken on N.

### Checkpoint 5 — General availability (late October)

**Owner:** Shield helper tech lead + release captain.

- Sanity matrix on GA the day it drops.
- If clean: mark the new macOS version as supported in `docs/deployment/endpoint-matrix.md`.
- If regressed: post a banner in the customer comms repo, push the fallback as the default, and keep the FB escalation open.

### Checkpoint 6 — Quarterly bit-rot check

**Owner:** Shield helper on-call.

- Once a quarter, even outside WWDC cycle, re-run the matrix on the latest stable macOS. Catches late-cycle point-release regressions (e.g., macOS 14.5 → 14.6 once broke an unrelated networkd pref for three weeks).

## First-run detection of SE activation failure

The helper reports SE load status on its first heartbeat to the launcher. The launcher should:

1. On first heartbeat after helper start, check `HealthCheckResult.healthy` and `HealthCheckResult.reason`.
2. If `healthy == false`:
   - Emit audit event `device_enrolled` with `outcome="degraded"` and `detail.reason` = the health check reason.
   - Surface a persistent banner in the Agentum dashboard ("Shield degraded: SE not activated").
   - Auto-engage the fallback (§ below).
3. If `healthy == true` but `flow_count == 0` after 10 min of any observed agent activity — treat as soft-broken, open a diagnostic.

This detection logic lives in `crates/agentum-shield/src/gateway_supervisor.rs` → helper health-check poll. Instrumentation is platform-agnostic; the SE-specific reason strings come from the helper.

## Fail-soft degradation

When `agentum-shield-tunnel` cannot load its SE on macOS, the helper does not silently pass traffic — it exits non-zero so the launcher's supervisor treats it as a hard failure. The launcher then:

1. Logs a prominent `warn!` with the macOS version + helper version.
2. Falls back to the **`intercept.sh`-class user-mode enforcement**: system proxy (`networksetup`) + trusted CA + LOCAL_USER iptables-equivalent on the launcher process. This is Linux-Tier-2-grade enforcement on macOS, preserving the governance contract at reduced confidence (processes that ignore system proxy env vars are not intercepted).
3. Sets the device's `trust_level` to `degraded` in the control plane so policy authors can apply tighter Cedar rules (e.g., disallow LLM calls from `degraded` devices).

This path must remain compilable; the regression test suite CI runs `cargo check` with `--features macos-user-mode-fallback` on every commit.

## Re-engaging SE after Apple ships a fix

When Apple fixes the SE regression (usually in `.1` / `.2` point release):

1. Checkpoint 1 matrix passes → close the tracking issue.
2. Ship a new Agentum release that flips the default back to SE mode (fallback stays compilable for the historical record + future regression insurance).
3. Update `docs/deployment/endpoint-matrix.md` with the supported macOS version range.

## References

- Apple: [System Extensions overview](https://developer.apple.com/documentation/systemextensions)
- Apple: [NETransparentProxyProvider](https://developer.apple.com/documentation/networkextension/netransparentproxyprovider)
- LuLu issue tracking macOS 26 SE breakage: <https://github.com/objective-see/LuLu/issues/825>
- mitmproxy issue tracking macOS 26 SE breakage: <https://github.com/mitmproxy/mitmproxy/issues/7555>
- Internal: `REVIEW.md` ISS-039e (this runbook).
- Internal: `docs/deployment/endpoint-matrix.md` for the current tier per OS.
