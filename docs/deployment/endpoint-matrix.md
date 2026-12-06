# Endpoint Enforcement Matrix

> Which Agentum enforcement layers are available on which operating system,
> what the deployment unit is, and what's missing.

Agentum's "endpoint" is any developer machine, CI runner, or service host
where an AI agent runs. The endpoint MUST route the agent's outbound HTTPS
through Agentum so tool-call governance can fire. There are several layers
that can do this; not all of them are available on every OS.

---

## TL;DR per OS

| OS      | Production install | Tier 1 (unbypassable) | Tier 2 (pragmatic) | Status |
|---------|--------------------|------------------------|---------------------|--------|
| Linux   | `crates/agentum-shield/service/install-shield.sh` (systemd) + `agentum-shield shield` auto-supervises `scripts/intercept.sh` | eBPF cgroup/connect4+connect6 — **only with the `agentum-gateway --features ebpf` data plane** | nft/iptables `OUTPUT REDIRECT` → `agentum-shield-proxy` :7073 + `UDP:443 DROP` (blocks QUIC) — **the default** | **Production-ready (Tier 2 by default)** |
| macOS   | `crates/agentum-shield/service/install-shield.sh` (launchd) — Shield only | _none today (see ISS-039)_ | macOS `networksetup` HTTPS proxy + `security` CA install via Shield | **Partial** — Shield runs (enrollment, CA, MCP, PDP, heartbeat, audit) but the local TLS MITM listener is not provided yet |
| Windows | `crates/agentum-shield/service/install-shield.ps1` (Windows Service) — Shield only | _none today (see ISS-039)_ | Registry `ProxyServer`/`ProxyEnable` + `certutil -addstore` CA via Shield | **Partial** — same as macOS |

**Phase 7.3** (REVIEW.md ISS-039) brings real Tier 1 to macOS (`NETransparentProxy`)
and Windows (`WinDivert` user-mode driver or `WFP` kernel callout). Until
then, the macOS/Windows pragmatic story is "system proxy + trusted CA + agent
SDKs route through Agentum at the application layer".

---

## Deployment unit

A single binary on every endpoint: **`agentum-shield`**. Subcommands:

- `agentum-shield shield`  — long-lived governance daemon (this is what the
  systemd / launchd / Windows-service unit runs)
- `agentum-shield run …`   — spawn one agent under Cedar enforcement
- `agentum-shield launch …` — fan-out parallel agents

The launcher binary contains the endpoint-side PDP (`agentum_pdp::LocalEngine`),
the durable audit buffer that ships to `/api/v1/audit/ingest/batch`, the
heartbeat client that triggers immediate policy resync on version change, and
(on Linux) the supervisor that runs `scripts/intercept.sh start <tier>` to
bring up the actual TLS-MITM listener.

The Linux **data plane** is a separate binary that `intercept.sh` launches:

| Data plane | Selected | Tiers | Needs |
|---|---|---|---|
| **`agentum-shield-proxy`** (default) | preferred whenever installed | **Tier 2 only** — no BPF code; recovers the original destination via `SO_ORIGINAL_DST` (netfilter REDIRECT). Also accepts explicit `CONNECT`. Listens on `:7073`. | nothing: no Postgres, no DB, no JWT verifier |
| `agentum-gateway` (legacy fallback) | when shield-proxy is absent, or `AGENTUM_DATA_PLANE=gateway` | Tier 1 when built `--features ebpf` (embeds the connect4 program), else Tier 2 | Postgres/ClickHouse/Scylla env (intercept.sh wires it) |

The daemon and `intercept.sh` apply the same rule (H1): with shield-proxy,
`auto` selects **Tier 2** even on a Tier-1-capable host, and a forced
`--intercept-tier ebpf` / `intercept.sh start ebpf` is refused at startup
with a clear error instead of half-starting. The preflight log line
`preflight complete host_max_tier=…` is the host ceiling; the daemon logs the
tier it actually runs as `effective enforcement tier`.

With a transparent tier active the daemon does **not** write a system-wide
`HTTPS_PROXY` (it would be redundant) and removes stale entries older
releases wrote (e.g. `http://127.0.0.1:7070`, where nothing listens). An env
proxy is written only in the explicit-proxy fallback (`--no-intercept` with a
listener verified on `:7073`).

---

## Linux — Tier 1: eBPF cgroup hooks (gateway data plane only)

> Not available with the default `agentum-shield-proxy` data plane. Run
> `AGENTUM_DATA_PLANE=gateway` with an `agentum-gateway` built
> `--features ebpf` to get it.

```text
agent process (in cgroup /sys/fs/cgroup/agentum)
       │
       │  connect(2) syscall to api.openai.com:443
       ▼
   eBPF cgroup/connect4 hook  ──→  redirect to 127.0.0.1:7073
       │
       ▼
   agentum-gateway transparent-proxy listener (peeks SNI, MITM iff LLM domain)
       │
       ├── tool_filter.rs   (request-side schema strip)
       ├── credential_resolver.rs (vault placeholder → real key)
       ├── enforcer.rs     (Cedar authz)
       ├── llm_filter      (response-side SSE accumulator + rewriter)
       └── flight_recorder + DbAuditStore
```

Properties:
- **Unbypassable** — operates at syscall layer; setting `HTTPS_PROXY=`, using
  custom DNS resolvers, hardcoding IPs all still hit the eBPF hook.
- **No process-UID dependency** — selection is by cgroup membership, not UID,
  so any user can be governed without giving up shell to a service account.
- **Coexists with EDR/DLP** — eBPF cgroup hooks don't conflict with
  CrowdStrike, SentinelOne, Carbon Black, Zscaler, Netskope, Palo Alto,
  Defender, etc. (intercept.sh banner enumerates these explicitly.)
- Requires Linux ≥ 4.18 with cgroup v2 mounted, eBPF compiled (`cargo build
  --target bpfel-unknown-none -Z build-std=core -p agentum-ebpf`), `bpf-linker`.

Activation:

```bash
AGENTUM_DATA_PLANE=gateway sudo -E bash scripts/intercept.sh start ebpf   # force eBPF (gateway only)
sudo bash scripts/intercept.sh start        # auto: shield-proxy → iptables; gateway → eBPF if available
sudo bash scripts/intercept.sh status       # show enforcement tier + rule count
sudo bash scripts/intercept.sh stop         # full cleanup (rules, cgroup, CA)
```

## Linux — Tier 2: nft/iptables REDIRECT (default)

Rules are installed by `agentum-shield netfilter install` into Shield's own
namespace (`table inet agentum_shield` / `AGENTUM_SHIELD` chain) and journaled
for LIFO rollback. Under the daemon the scope is "every UID except the
proxy's own"; the legacy per-UID form is equivalent to:

```bash
iptables  -t nat -A OUTPUT -m owner --uid-owner $AGENT_UID -p tcp --dport 443 \
          -j REDIRECT --to-ports 7073
ip6tables -t nat -A OUTPUT -m owner --uid-owner $AGENT_UID -p tcp --dport 443 \
          -j REDIRECT --to-ports 7073
iptables  -A OUTPUT -m owner --uid-owner $AGENT_UID -p udp --dport 443 -j DROP
ip6tables -A OUTPUT -m owner --uid-owner $AGENT_UID -p udp --dport 443 -j DROP
```

Properties:
- Uses `--uid-owner` so only the chosen UID's traffic is redirected; the
  agentum daemon itself runs as a separate `agentum` system user whose
  outbound traffic is NOT redirected (avoids recursion).
- The two `UDP DROP` rules block QUIC/HTTP3 — without them, a chrome-based
  agent could negotiate HTTP/3 over UDP:443 and bypass the TCP REDIRECT.
- iptables is universally available; useful as a fallback when eBPF or
  cgroup v2 are not present.

`scripts/intercept.sh` selects this tier automatically with the
shield-proxy data plane (and with the gateway when eBPF is unavailable);
it's also forceable via `start iptables`.

---

## Linux — Production install path

1. Build the release bundle on a build host (no compiler needed on endpoints):
   ```bash
   ./scripts/build-shield-artifacts.sh          # → dist/agentum-shield-<v>-linux-x86_64.tar.gz
   ```
2. On the endpoint:
   ```bash
   tar xzf agentum-shield-<v>-linux-x86_64.tar.gz && sudo ./install.sh
   sudo /usr/local/share/agentum/install-shield.sh \
       --gateway https://agentum.your-corp.com:7071 \
       --api-key <enrolment-token> \
       --service-secret <central's AGENTUM_SERVICE_SECRET_HEX, 64 hex> \
       [--project-id <uuid> --workspace-id <uuid>]
   ```
   `--service-secret` may also be supplied as the `AGENTUM_SERVICE_SECRET_HEX`
   environment variable of the installer. It is validated (exactly 64 hex
   chars), written to `/etc/default/agentum-shield`, and preserved across
   re-runs like the KEK. **Without it the installer prints a WARNING: audit
   shipping to central (`/api/v1/logs` requires the service HMAC) and the
   service-authenticated policy pull are unavailable**, and the daemon /
   shield-proxy stay on the API-key policy path.
   Installed layout: binaries in `/usr/local/bin`, eBPF objects in
   `/usr/local/lib/agentum/`, `intercept.sh` + unit template + installer in
   `/usr/local/share/agentum/`. `intercept.sh` and the daemon's
   intercept-script discovery search exactly these paths (plus the repo
   `target/` dirs in a dev checkout). From a repo checkout,
   `crates/agentum-shield/service/install-shield.sh` works the same way.
3. Verify:
   ```bash
   systemctl status agentum-shield
   sudo journalctl -u agentum-shield | grep 'effective enforcement tier'
   sudo bash /usr/local/share/agentum/intercept.sh status
   ```

The API key, `AGENTUM_SERVICE_SECRET_HEX`, `AGENTUM__PROJECT_ID`,
`AGENTUM__WORKSPACE_ID` and the at-rest KEK are written to
`/etc/default/agentum-shield` (mode 0600) and loaded via `EnvironmentFile=`
— never on the `ExecStart` command line. The unit caps
restarts at 5 per 60 s (`StartLimitIntervalSec`/`StartLimitBurst` in
`[Unit]`).

**Single-use enrolment tokens.** The first start enrols and persists the
device identity (`/var/lib/agentum/.agentum/identity.json`) and the
enrolment credential (`/var/lib/agentum/.agentum/enrollment.json`, 0600).
Central revokes a single-device token after first use; later starts get a
401 on re-enrolment, log it loudly, and continue on the persisted identity
instead of crash-looping. Policy pulls then need the service-principal path
(`AGENTUM_SERVICE_SECRET_HEX` in the env file; the tenant comes from the
device identity).

**Durable device credential (N1).** When central returns `device_api_key`
(+ `device_api_key_expires_at`) from `/device/enroll`, the daemon persists it
to `/var/lib/agentum/.agentum/device_key.json` (0600) and uses it — in
preference to `--api-key` — for every call made *after* enrol: heartbeat,
the SSE subscriber, the PDP legacy policy pull, and the `AGENTUM__API_KEY`
handed to shield-proxy. The enrol calls themselves keep using `--api-key`.
The journal logs the credential class in use (`credential=device_api_key`
or `operator_api_key`), never the value. An expired key falls back to the
operator key with a warning. Older centrals that omit the fields keep the
previous behaviour.

**Enrolment timeouts + retries (N12).** Every startup call to central
(launcher enrol, device enrol, heartbeat, policy pull; SSE connect) has a
10 s connect and 30 s total request deadline. Launcher enrol retries
transport / 5xx / 408 / 429 failures with exponential backoff (2 s → 30 s)
for up to 5 minutes, logging a WARN per attempt (`attempt=`, `retry_in_secs=`,
`error=`); device enrol gets a 60 s budget. 401/403 and other 4xx are not
retried. When the budget is exhausted the H3 fallback above applies; with
no persisted identity or enrolment cache the daemon exits non-zero with an
`ENROLLMENT FAILED after N attempt(s) …` message instead of sitting in
`Enrolling device …` forever while `systemctl is-active` reports `active`.

**Who can mint the enrolment token (N5).** `--api-key` is a *Launcher*
(`launcher_enrol`-purpose) key minted from the project's **API Keys** page
or `POST /api/v1/workspaces/:ws/projects/:p/api-keys` with `"use_case": "launcher"`.
Minting one requires
the **`WorkspaceProjectEnrol`** action on the project — the same bar as
`POST /launcher/enrol-token` — **not** just `ProjectKeyManage`. In practice:
WorkspaceOwner / WorkspaceAdmin / WorkspaceEditor (and tenant admins, via
cascade) can mint a Launcher key; a user who is *only* **ProjectAdmin** or
**ProjectEditor** still holds `ProjectKeyManage` (agent-scoped keys work)
but gets **403 `workspace.project.enrol on project <id>`** for the Launcher
kind. This is intentional: an unscoped launcher key can address every agent
in the tenant. See [`docs/security/authorization.md`](../security/authorization.md).

**Heartbeat sequence across restarts (N29).** Central rejects a heartbeat
whose `seq` is not strictly greater than the last one it stored for the
session (`409 stale heartbeat seq`). Because a restart on the cached
enrolment reuses the same `session_id`, the daemon (a) sends
`daemon_started_at` (RFC 3339 process start time, captured once at startup)
in every heartbeat so central can accept an epoch reset, and (b) persists
the last sent `seq` per session to
`/var/lib/agentum/.agentum/heartbeat_seq.json` (0600) and resumes from
`last + 1`. The journal logs `heartbeat seq resumed from the persisted
record resume_from=N` when (b) kicks in. A fresh enrolment (new session id)
starts at 1 again. The startup line `Agentum Shield starting... pid=…
daemon_started_at=…` and `Device enrolled (launcher) … pid=…` carry the pid,
so two "Device enrolled" lines in the journal identify two daemon processes
(e.g. a `systemctl restart`) rather than a double enrol — the daemon makes
exactly one `/launcher/enroll` call per process.

`agentum-shield shield`'s built-in supervisor (closes ISS-026 / ISS-034)
starts `intercept.sh start <tier>` (the concrete tier chosen by the daemon)
**before** waiting for the proxy CA — shield-proxy is what writes
`/var/lib/agentum/certs/ca.crt` — and runs `intercept.sh stop` on shutdown.
It forwards the proxy's policy-sync config (`AGENTUM__GATEWAY_URL`,
`AGENTUM__API_KEY`, and `AGENTUM__AGENT_ID` when central returns the
project-bound device agent). To opt out (e.g. you manage netfilter via your
own unit), pass `--no-intercept`.

---

## Linux — Corporate networks

Checklist for a managed corporate fleet. Every installer flag below is
non-interactive, so the same command works from Ansible, Puppet, an MDM
script, or a golden image.

**Egress proxy (`--upstream-proxy`).** Where direct outbound 443 is blocked
and traffic must leave through an explicit proxy, install with:

```bash
sudo /usr/local/share/agentum/install-shield.sh \
    --gateway https://agentum.corp.internal:7071 --api-key <enrol-token> \
    --service-secret <64-hex> --project-id <uuid> \
    --upstream-proxy http://proxy.corp.internal:3128 \
    --no-proxy .corp.internal,10.0.0.0/8
```

This writes `AGENTUM__UPSTREAM_PROXY`, `AGENTUM__UPSTREAM_NO_PROXY`,
`HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` to `/etc/default/agentum-shield`
(loopback is always in `NO_PROXY`). The effect:

- shield-proxy dials every upstream through the proxy with an HTTP
  `CONNECT`, using the client's SNI hostname on the CONNECT line so the
  proxy's URL policy applies by name. NO_PROXY entries (exact host, domain
  suffix, IP, CIDR, `*`) are dialed directly.
- Apps that are themselves configured with `HTTPS_PROXY` send their CONNECT
  to the proxy port, not 443. `intercept.sh` resolves the proxy host and adds
  a REDIRECT rule for each `ip:port`, so those connections reach shield-proxy
  too and are governed like direct 443 traffic. The proxy's own outbound
  CONNECTs run as root and are excluded, so there is no loop.
- Plain `http://` requests that apps send to the proxy are spliced to it
  unchanged (there is no TLS to inspect).
- The daemon's calls to central (enrol, heartbeat, policy, audit) follow
  `HTTPS_PROXY` / `NO_PROXY`. Put central's host in `--no-proxy` when it is
  internal.

Proxy authentication: credentials in the URL
(`http://svc-user:pass@proxy:3128`, percent-encode special characters) are
sent as Basic auth. Without them, a client's own `Proxy-Authorization`
header (Basic, or single-round-trip Negotiate/Kerberos) is relayed. Multi-leg
NTLM cannot be relayed; run a local helper such as cntlm or px and point
`--upstream-proxy` at it (`http://127.0.0.1:3128` is supported), or
allow-list the endpoints on the proxy by IP. `https://` proxy URLs (TLS to
the proxy itself) are rejected. The proxy host is resolved when the data
plane starts; restart the service if its addresses change. Remove the
setting with `--upstream-proxy none`.

**TLS-inspecting gateways (Zscaler, Netskope, Palo Alto, Blue Coat).**
shield-proxy verifies upstream certificates against the OS trust store plus
the Mozilla roots. Install the corporate inspection root into the OS store
(`/usr/local/share/ca-certificates/` + `update-ca-certificates`, or
`/etc/pki/ca-trust/source/anchors/` + `update-ca-trust`) before installing
Agentum, and chained inspection works. The same applies when central is
served with a private CA.

**Inspection scope (`--inspection-mode`, `--mitm-hosts`).** The default
decrypts every hostname SNI (see the next section). Where works-council,
privacy or pinned-app constraints require a narrower scope, install with
`--inspection-mode optin_mitm --mitm-hosts openai.com,anthropic.com,...`;
only the listed suffixes are decrypted and governed, everything else is
spliced. Choose this deliberately: an LLM endpoint that is not listed is
not governed.

**Network requirements.** Each endpoint needs outbound HTTPS to central
(`--gateway`, default port 7071) directly or through the proxy, and the
usual access to the LLM providers. Nothing listens on a non-loopback
address; shield-proxy binds `127.0.0.1:7073` and `[::1]:7073` only.

**Logs.** Under systemd the daemon and shield-proxy both log to the journal
(`journalctl -u agentum-shield`), so journald's size limits and rotation
apply. Set `AGENTUM_INTERCEPT_LOG=/path` in the env file to force a file
instead. The local audit spool is capped at 256 MiB; the oldest segments
are evicted first if central is unreachable for long periods.

**Upgrades.** Unpack the new bundle and run `sudo ./install.sh`; it verifies
`SHA256SUMS` and refuses a modified bundle. Then re-run
`sudo /usr/local/share/agentum/install-shield.sh` with no arguments. It
reuses the gateway, API key, project, service secret, KEK and proxy settings
of the existing installation, re-renders the unit and restarts the service.
The device identity under `/var/lib/agentum/.agentum/` is kept, so the
endpoint does not re-enrol.

**Removal.** `install-shield.sh --uninstall` stops the service and removes
the unit, rules and CA trust. Add `--purge` to also delete
`/var/lib/agentum` and `/etc/default/agentum-shield`.

---

## Linux — What shield-proxy decrypts (MITM by default)

Read this before promising anyone "Agentum only looks at LLM traffic". With
the default Tier-2 data plane the endpoint **decrypts every TLS connection
to a hostname, from every non-root process**, and only then decides whether
it is LLM traffic. This is a deliberate product decision (universal
interception: the LLM vendor long tail — OpenRouter, Groq, Together,
self-hosted vLLM / LiteLLM, Bedrock custom endpoints, corporate FQDNs in
front of them — cannot be enumerated in a static host list), but it has
privacy and compatibility consequences operators must know and, where
required, disclose.

**What is redirected.** Under systemd (`AGENTUM_SHIELD_INTERCEPT_MODE=exclude`,
the default) the nft/iptables rules redirect **all TCP:443 from every UID
except the proxy's own uid** (uid 0 under the shipped unit — `meta skuid != 0`)
to shield-proxy on `:7073`, and drop UDP:443 (QUIC/HTTP-3) so it cannot
bypass the redirect. Consequences: processes running as **root are not
intercepted** (that includes the daemon, shield-proxy and anything an
operator runs with `sudo`); every unprivileged user on the host is. An
interactive `intercept.sh start` from a terminal uses the legacy
single-UID scope (`--agent-uid`) instead.

**What is decrypted.** For each redirected connection shield-proxy peeks the
TLS ClientHello for the SNI and applies `AGENTUM__INSPECTION_MODE`
(shield-proxy env; default **`mitm`**, also used for any unrecognised value):

| SNI | `mitm` (default) | `optin_mitm` | `passthrough` |
|---|---|---|---|
| hostname in `AGENTUM__INSPECTION_MITM_HOSTS` (exact or suffix match, e.g. `openai.com` ⊇ `api.openai.com`) | decrypt | decrypt | decrypt |
| any other hostname | **decrypt** | splice (no decrypt) | splice |
| bare IP / no SNI | splice | splice | splice (decrypt only if the literal IP is in `MITM_HOSTS`) |

"Decrypt" means shield-proxy terminates TLS with a leaf cert minted by the
endpoint CA (`/var/lib/agentum/certs/`, trusted system-wide by the daemon),
opens its own TLS session to the real upstream, and streams the plaintext
through `agentum-mitm-core` / `agentum-llm-filter`, which **classify by body
shape** (`/v1/chat/completions`, `/v1/messages`, SSE `event: message_*`,
MCP framing, …). Traffic that does not look like an LLM / MCP exchange is
forwarded unmodified — but it *was* decrypted inside the proxy process.
Hostname SNIs are the deciding input: the proxy never consults a host
catalogue to decide whether to decrypt.

**Bare-IP SNIs pass through.** Connecting by IP almost always means the
client carries its own trust store or pins certificates (Codex OAuth via
Cloudflare IPs, browser-pinned chains); MITM would just break the handshake.
Those connections are spliced end-to-end and are **not inspected**. Note the
SNI is attacker-controlled: a process that deliberately connects by IP (or
sends no SNI) escapes inspection — this is a known, documented gap, not an
accident.

**Cert-pinned / bundled-trust-store apps.** In the default `mitm` mode a
client that rejects the Agentum CA (pinned mobile-style apps, Go/rustls
binaries with an embedded root set, Electron apps that ignore the system
store) fails its TLS handshake; the proxy logs `MITM failed — connection
dropped` with the SNI and the connection is **dropped, not retried in
passthrough**. `optin_mitm` today behaves as passthrough for everything
outside `MITM_HOSTS` (the automatic "try MITM, fall back on reject" is not
implemented — see `crates/agentum-shield-proxy/src/main.rs`). Operator
controls, in order of preference:

1. Keep `mitm` and add the breaking host to nothing — fix trust on the
   client (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
   `GIT_SSL_CAINFO` …) so it accepts the endpoint CA.
2. `AGENTUM__INSPECTION_MODE=optin_mitm` + `AGENTUM__INSPECTION_MITM_HOSTS=<llm hosts you want governed>`:
   decrypt only the listed suffixes, splice everything else. Narrows the
   privacy surface to known LLM hosts at the cost of the long-tail coverage
   described above (an unlisted LLM endpoint is **not governed**).
3. `AGENTUM__INSPECTION_MODE=passthrough` (+ `MITM_HOSTS` for exceptions):
   observe-only SNI logging for everything not listed.

Set these in `/etc/default/agentum-shield` (the daemon forwards the
`AGENTUM__*` environment to the shield-proxy child); they are per-endpoint
and not pushed from central.

**Audit implications.**
- Every spliced connection emits a `TlsPassthroughAllowed` audit event
  (SNI, upstream IP:port, `reason=default_passthrough` /
  `optin_mitm_fallthrough_to_passthrough`) — so the audit store records
  *which hosts* non-root processes reached even when nothing was decrypted.
- Every decrypted connection logs `MITM interception` / `MITM finished` to
  the journal with peer, SNI, upstream and byte counts (at
  `agentum_shield_proxy=info`, which the shipped unit enables). Request and
  response **bodies are not written to the journal**; LLM / MCP / DLP
  findings are emitted as structured audit events (tool call allowed /
  denied, DLP match, prompt and tool metadata per the active policy) with
  the resolved process identity (exe path/hash, pid) when `/proc` attribution
  succeeds.
- Because non-LLM HTTPS (SaaS logins, mail, banking from a developer
  laptop) is decrypted in-process under the default mode, treat the endpoint
  as a TLS-inspecting proxy for policy, consent and regulatory purposes
  (works-council / employee notification where applicable). Nothing from
  those sessions is stored unless a configured rule fires, but the
  capability exists and the CA is trusted system-wide.
- Root processes and bare-IP connections produce no MITM events at all;
  absence of events is not evidence of absence of traffic.

---

## macOS — what works today

`install-shield.sh` writes a launchd plist and runs `agentum-shield shield`
as a LaunchDaemon. Shield does:

- Enrollment (`POST /api/v1/launcher/enroll`)
- CA fetch + install via `security add-trusted-cert -d -r trustRoot
  -k /Library/Keychains/System.keychain certs/ca.crt`
- System HTTPS_PROXY via `networksetup -setwebproxy` /
  `-setsecurewebproxy` per active network service
- MCP auto-config writes `~/.claude/settings.managed.json`,
  `~/.cursor/mcp.json`, etc.
- Embedded Cedar PDP (`agentum_pdp::LocalEngine`) for local enforcement
  decisions; policies pulled from the central API every 30 s, hot-reloaded
- Heartbeat to `POST /api/v1/sessions/:id/heartbeat`; server-side
  `policy_version` mismatch wakes the PDP sync immediately
- Local audit buffer that ships events in batches to `POST /api/v1/audit/ingest/batch`

**What does NOT work yet on macOS:** there is no kernel-level transparent
proxy. SDK-routed traffic (Python `agentum_sdk`, TypeScript `@lupid/agentum-sdk`,
Go `github.com/agentum/sdk-go`) DOES route through Agentum because the SDKs
read `HTTPS_PROXY`/`NODE_EXTRA_CA_CERTS` that Shield set. But agents that
hard-code `https://api.openai.com` and ignore the env vars escape governance.

**Workaround until ISS-039:** require all agents to use an Agentum SDK, or
run them inside a Linux VM/container where intercept.sh applies.

---

## Windows — what works today

`install-shield.ps1` registers `agentum-shield` as a Windows Service via
`sc.exe create` and runs `agentum-shield.exe shield`. Shield does the
same logical work as macOS but with Windows primitives:

- **CA install:** `certutil -addstore Root <ca.crt>` writes the Agentum CA
  to the Trusted Root cert store (machine scope; requires Administrator).
- **NODE_EXTRA_CA_CERTS:** set system-wide via `setx /M` so Node-based agents
  (Claude Code, Cursor, Codex, the Vercel AI SDK, axios, undici) accept the
  intercepted TLS — Node ignores the OS trust store by default. Closes the
  same gap that `intercept.sh` covers on Linux via `/tmp/agentum-intercept.env`.
- **System proxy — env vars:** `setx /M HTTPS_PROXY/HTTP_PROXY/NO_PROXY`
  picked up by Node, Python, Go, curl, most cross-platform agent runtimes.
- **System proxy — WinINet/WinHTTP registry:** `reg add HKCU\Software\Microsoft
  \Windows\CurrentVersion\Internet Settings` writes `ProxyServer`,
  `ProxyEnable`, `ProxyOverride` (NO_PROXY) — picked up by Edge, Chromium-based
  Electron apps (Cursor, VS Code), Outlook, native .NET apps, anything that
  uses the Windows networking stack rather than its own.
- **MCP auto-config:** writes `%APPDATA%\Claude\settings.managed.json`,
  `%APPDATA%\Cursor\mcp.json`, etc.

**Uninstall** via `uninstall-shield.ps1` reverts all of the above with
conservative match-then-revert logic (only clears proxy settings that point
at `127.0.0.1`; only clears `NODE_EXTRA_CA_CERTS` if the value contains
"agentum") — safe to run on any machine.

**What does NOT work yet on Windows:** kernel-level transparent proxy. The
above is solid Tier 2 (covers Node + Python + Go + Edge + .NET — most agents
in practice). For unbypassable Tier 1, agents that hard-code their own HTTP
client + ignore env vars + ignore the WinINet registry escape governance.
WinDivert (signed user-mode driver) and WFP (kernel callout, requires WHQL/
EV signing) are the production paths; tracked under ISS-039 / Phase 7.3.

---

## Decision tree

```text
Is the endpoint Linux?
├── YES  →  Use install-shield.sh.  Shield supervises intercept.sh →
│           shield-proxy + nft/iptables REDIRECT (Tier 2, kernel-level).
│           Tier 1 eBPF only with AGENTUM_DATA_PLANE=gateway.  Production-ready.
└── NO   →  Use install-shield.{sh,ps1} for the OS.  Shield handles
            enrollment + CA + system-proxy + MCP + PDP + heartbeat + audit.
            Agents that route via Agentum SDKs OR honor system HTTPS_PROXY
            are governed.  Hard-coded LLM clients escape — track via ISS-039.
```

---

## See also

- [`docs/components/gateway.md`](../components/gateway.md) — full MITM proxy internals
- [`docs/components/llm-filter.md`](../components/llm-filter.md) — LLM-aware response parser
- [`docs/components/pdp.md`](../components/pdp.md) — local Cedar PDP semantics
- [`docs/getting-started/installation.md`](../getting-started/installation.md) — step-by-step install
- [`docs/deployment/environment-variables.md`](environment-variables.md) — full env var reference
- REVIEW.md `ISS-039` — Phase 7.3 cross-OS endpoint MITM tracker
- REVIEW.md `ISS-034` (closed) — Shield ↔ intercept.sh supervision
