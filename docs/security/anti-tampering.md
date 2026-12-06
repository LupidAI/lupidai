# Agentum Shield Helper Anti-Tampering Guarantees

**Audience:** Security reviewers, compliance auditors, customer security teams.
**Scope:** The `agentum-shield-tunnel` helper and the `agentum-shield` supervisor on macOS and Windows.

Linux uses `intercept.sh`/`install-shield.sh` and derives anti-tamper guarantees from systemd + root-only file perms; this doc is primarily about the helper-based tiers on macOS + Windows where the helper holds kernel-adjacent enforcement capability.

## Threat model

We defend against these classes of attacker:

1. **Non-admin local process** trying to kill, replace, or silence the helper so its traffic stops being governed.
2. **Admin-but-not-SYSTEM process** trying to bypass the helper (e.g., stop its service, patch its binary on disk, or replace its signing cert).
3. **Malware with code-signing capability** trying to impersonate the helper over its IPC channel.

We do NOT defend against:
- A kernel-level attacker on a rooted / jailbroken host — this class has equivalent privileges to our own enforcement and is out of scope. We log + alert ("fail-visible"), we do not attempt to play the detection arms-race.

## Guarantees at a glance

| Tier | Platform | Binary integrity | Runtime integrity | IPC peer-auth |
|------|----------|------------------|-------------------|---------------|
| 1 | macOS | Developer-ID code-sign + notarization + SIP | LaunchDaemon `KeepAlive=true` | `NSXPCConnection.setCodeSigningRequirement:` OR `SecCodeCheckValidity` on audit_token |
| 1 | Windows | EV code-sign + WHQL attestation | Service as Protected Process Light; ACL denies `SERVICE_STOP` to non-SYSTEM | `WinVerifyTrust` on peer's binary + SID check after impersonation |

## macOS

### Binary integrity

- **Code signing.** The helper (`agentum-shield-tunnel.app` + embedded SE bundle) ships signed with a Developer-ID certificate owned by Agentum. Unsigned or re-signed copies are refused by `systemextensionsctl activate`.
- **Notarization.** Apple notarization staples a ticket to the bundle; macOS Gatekeeper refuses to run SEs whose staple is missing or invalid. This is an independent layer from code-signing — a stolen Developer-ID key alone is not enough to ship a malicious helper to an end user with default Gatekeeper on.
- **System Integrity Protection (SIP).** The helper is installed under `/Library/SystemExtensions/` (SIP-protected on macOS 11+). Even root cannot modify files in that path; replacing the helper binary requires booting to Recovery Mode and disabling SIP first — a deliberate, logged, user-interactive action.

### Runtime integrity

- **LaunchDaemon `KeepAlive=true`.** The host-side launcher process runs via LaunchDaemon with `KeepAlive=<true/>`. launchd auto-restarts on crash in ~10 s (default throttling). A non-root process cannot mask a crash — it doesn't have permissions to alter the plist.
- **SE lifecycle.** The embedded System Extension is owned by launchd itself, not by the host `.app`. Killing the host app does not unload the SE; `systemextensionsctl deactivate` is the only supported unload path and requires admin.

### IPC peer authentication

- **Contract.** Every XPC/UDS accept on the helper side calls either:
  - `NSXPCConnection.setCodeSigningRequirement:` with a requirement string pinning Agentum's Team ID and the launcher binary's Designated Requirement (macOS 13+).
  - Or (older macOS): `SecCodeCopyGuestWithAttributes` on the peer's `audit_token_t` → `SecCodeCheckValidity` against the expected requirement.
- **Never PID-based.** `audit_token_t` is TOCTOU-safe (the kernel snapshots it at connect time); `pid_t` is not — Project Zero's `P0 1811` documents PID-spoofing races on Darwin. The helper's peer-auth trait implementation (`crates/agentum-shield-tunnel-protocol::PeerAuth`) explicitly refuses any `pid_t`-only scheme with a compile-time comment.
- **Mutual authentication.** The launcher verifies the helper's signing identity with the same machinery on its side of the channel. A MitM process signed with a different Team ID cannot complete the handshake.

## Windows

### Binary integrity

- **EV code-signing.** Helper binaries (`.exe` + WFP callout `.sys`) are signed with an Extended Validation certificate issued by a public CA. EV certs are hardware-rooted (HSM or token); a stolen key cannot be used without physical possession. The driver `.sys` is additionally WHQL-attestation-signed; Windows 10+ refuses to load kernel drivers without this signature.
- **`.sys` in a protected directory.** The driver installs under `%SystemRoot%\System32\drivers\` which is owned by TrustedInstaller; replacing it requires either a SYSTEM token or disabling Windows File Protection, both of which require admin + are audited.
- **CA/B Forum 1-year cert lifetime (effective Feb 15, 2026).** The cert renews annually, so revocation propagates quickly if a cert is ever compromised. The launcher pins the cert fingerprint, not just the CA chain — a re-issued valid cert from the same CA but different fingerprint would be rejected by IPC peer-auth (see below).

### Runtime integrity

- **Service as Protected Process Light (PPL).** The helper's user-mode service registers with `SERVICE_START_TYPE = SERVICE_AUTO_START` and `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`. PPL is the same protection class Windows Defender uses; non-PPL processes (even SYSTEM) cannot debug, inject, or kill a PPL process.
  - **Precedent:** CrowdStrike Falcon has used PPL since 2017 ([Microsoft docs on PPL](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)).
- **ACL denies `SERVICE_STOP` to non-SYSTEM.** The service's SECURITY_DESCRIPTOR grants `SERVICE_QUERY_STATUS` to authenticated users but `SERVICE_STOP` only to `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`. Even an admin who runs `sc stop AgentumShieldTunnel` gets ACCESS_DENIED unless elevated to SYSTEM. PsExec-style escalation requires SeDebugPrivilege which is audited by default.
- **Watchdog.** The launcher restarts the service on unexpected exit via `SERVICE_ERROR_NORMAL` + its own supervisor in `crates/agentum-shield/src/gateway_supervisor.rs`.

### IPC peer authentication

- **Contract.** Every accept on the named pipe calls:
  1. `ImpersonateNamedPipeClient` (captures the caller's access token).
  2. `OpenThreadToken` → extract SID → verify SID belongs to an account that is allowed to talk to the helper (typically the launcher's service account or a specific user SID enrolled via `enroll`).
  3. `WinVerifyTrust` against the peer binary path retrieved via `QueryFullProcessImageNameW` — pins to the expected Authenticode chain fingerprint + subject.
- **Never PID-based.** `GetNamedPipeClientProcessId` is **not** used. Project Zero has documented multiple PID-spoof races on Windows named pipes; the pattern "accept → GetNamedPipeClientProcessId → trust the PID" is known-broken ([Windows Installer repair EoP disclosure](https://github.com/google/security-research/blob/master/pocs/windows/msi_ceip/README.md) is one public example; the class is generic).
- **Impersonate-then-revert discipline.** Every peer-auth check goes through `ImpersonateNamedPipeClient` / `RevertToSelf` bracketing. Long-lived impersonation is not allowed — the helper reverts before any privileged action, to prevent confused-deputy attacks.

## Defense-in-depth: audit trail

Every tamper-relevant event emits an audit event into the pipeline:

- `device_enrolled`, `outcome="degraded"` — helper started but SE/callout failed to load.
- `emergency_revocation` — helper was forcibly stopped (supervisor detected exit, restart exceeded backoff cap).
- `policy_updated` — helper received a new policy (from the launcher's `apply_policy` over IPC).
- `auth_failed`, `tool="peer_auth"` — IPC peer authentication failed at the helper (unknown caller tried to send an IPC frame).

Operators see these in the existing audit dashboard (`frontend/app/(dashboard)/audit/page.tsx`). A consistent pattern of `peer_auth` failures on a given host is a strong signal of an active attack attempt.

## Change management

- Any change to the helper's code-signing identity (new cert, new Team ID, new EV cert issuer) **must** also update the fingerprint pins in:
  - `agentum-shield-tunnel-protocol` PeerAuth implementations (macOS + Windows).
  - The launcher's mutual-auth pin list.
- Cert rotations follow the runbook in `docs/runbooks/cert-rotation.md` (TBD — track under a future ISS).

## References

- Apple XPC / Code Requirements: <https://developer.apple.com/documentation/security/code_signing_services>
- Apple `NSXPCConnection.setCodeSigningRequirement:` (macOS 13+): <https://developer.apple.com/documentation/foundation/nsxpcconnection/4010617-setcodesigningrequirement>
- Project Zero Darwin PID races: search P0 tracker for "audit_token pid" — the class.
- Microsoft Protected Process Light: <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware>
- Microsoft WFP: <https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page>
- CA/Browser Forum Baseline Requirements 2.0.4 (1-year cert lifetime effective 2026): <https://cabforum.org/baseline-requirements-documents/>
- Internal: `REVIEW.md` ISS-039f.
- Internal: `crates/agentum-shield-tunnel-protocol::PeerAuth` trait for the peer-auth contract.
