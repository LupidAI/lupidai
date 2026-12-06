# SHIELD — endpoint enforcement subsystem

**TL;DR** — Shield is Agentum's Linux-endpoint enforcement surface. Its promise: every outbound LLM-bound flow and every tool invocation from an AI agent on that host is either routed through Agentum's decisioning gates or dropped, without requiring per-agent SDK integration, and unbypassable by the agent. Delivered as a tiered model (eBPF cgroup-connect-redirect → netfilter → refuse-to-enforce), wrapped in a transactional install journal, hardened under a systemd unit with ambient caps, and designed from day one to coexist with EDR / DLP / SIG products already on the host. Sprints B.1–B.8 built this layer; B.2.x was the twelve-commit eBPF-attach saga that made Tier 1 actually work.

## Why Shield exists

Competing approaches to AI-agent governance fall into two camps: (1) SDK integration — agent vendors import a policy library and call into it before tool use — and (2) network-level proxying — run an egress proxy and hope the agent uses it. Both fail in different ways. SDK integration requires every agent vendor to cooperate, which will never happen uniformly. Proxy-only deployments are trivially bypassed: any agent that issues `curl --resolve api.openai.com:443:a.b.c.d` routes around the proxy entirely.

Shield's thesis is that the kernel is the only layer where *the host* rather than the *agent* decides network routing. An outbound `connect(2)` from a process inside Shield's cgroup is rewritten to Shield's loopback proxy port before the agent's userspace code knows what IP it's dialing. An agent cannot both (a) reach the network at all and (b) avoid that rewrite, because the rewrite is attached to the kernel system call itself.

That guarantee depends on actually reaching the kernel — which depends on the host supporting the BPF primitives, cgroup v2 being unified, the lockdown mode not disabling `bpf()`, and a dozen other host-state preconditions. Most of B.1–B.8 is the machinery to (a) detect whether the kernel will deliver the guarantee, (b) choose the best tier that it can, (c) never pretend to be enforcing when it isn't, and (d) roll back cleanly if install fails.

## The tiered model

Shield picks **one** of three enforcement tiers at launcher startup:

| Tier | Primitive | Used when |
|---|---|---|
| **Tier 1** — eBPF cgroup connect-redirect | `cgroup/connect4` + `cgroup/connect6` BPF programs rewrite the destination socket address at syscall time | Kernel ≥ 5.10, BTF present, cgroup v2 unified, `CAP_BPF`/`CAP_SYS_ADMIN` available, `bpf()` not disabled by lockdown |
| **Tier 2** — Netfilter NAT | iptables-legacy REDIRECT or nftables `table inet agentum_shield` (preferred) | BPF unavailable but netfilter writable |
| **Tier 3** — DirectProxy | Hope the agent honors `HTTPS_PROXY`; no kernel enforcement | Neither BPF nor netfilter available |

Tier 1 is enforcement that the agent cannot bypass. Tier 3 is best-effort the agent can trivially route around. Tier 2 is intermediate: the kernel will NAT the packets, but a process outside the UID/cgroup scope isn't intercepted.

**The tier chooser is not a silent degradation.** This is load-bearing in Shield's design. Preflight (B.1) hard-fails when *no* tier is available; the operator never gets a "Shield is running" log line while the kernel is letting everything through. When downgrading to Tier 3, the log makes it explicit and operators have to accept the posture with eyes open. Rejected alternative: "best-effort mode" — the silent-failure antipattern that erodes the trust contract Shield exists to deliver.

```
agentum-shield shield
    ├── run_preflight()         — B.1: reject incompatible hosts
    │     └── coexistence scan  — B.2: detect EDR/DLP/SIG peers
    ├── choose_tier()           — B.1 tier model
    ├── install_tier(...)       — B.6 netfilter, B.2.x eBPF
    │     └── ShieldState       — B.3 transactional journal
    ├── run_gateway(...)        — MITM proxy w/ L.1–T.1 gates
    └── on SIGTERM: LIFO rollback via ShieldState
```

## B.2.x — the eBPF attach saga

The single largest debugging arc in Shield's history is B.2.x, twelve commits across multiple layers of failure in the BPF load → verify → attach → enforce pipeline. The saga's lesson is what's architecturally important, not the specific bugs. Here's what any future contributor needs to know going in:

- **`.ok()?` is banned in the BPF loader.** The root cause of most failure layers was silent-failure from `.ok()?` chains. Every aya call site must explicitly match `Result` and log a named, actionable error. Operators debugging a silent attach are in the worst possible position — Shield says "listening" and the kernel is letting everything through. (`cae7114` — the loud-errors rewrite.)
- **The embedded ELF must be ≥8-byte aligned.** `include_bytes!` returns a 1-byte-aligned slice; aya's parser casts leading bytes to ELF structs needing ≥8. Use `include_bytes_aligned!(32, ...)`. (`cac7cc9`.)
- **Kernel truncates BPF program names to 15 chars.** `agentum_connect4` and `agentum_connect6` both land as `agentum_connect`. Any regex over bpftool output must handle the truncation, and must probe all of `cgroup show`, `link show`, and `prog show` because aya-0.13 link-attached programs may not appear in the first. (`a64a184`, `91f4c14`.)
- **Verifier-legal ctx writes require volatile.** `user_ip6` is a `[u32; 4]` slice whose element writes must each hit a recognized `bpf_sock_addr` field offset. LLVM will otherwise coalesce them into 64-bit stores that the verifier rejects. Wrap every read/write in `core::ptr::{read,write}_volatile`. (`ad2b819`.)
- **UDP:443 DROP on Tier 1 is cgroup-scoped, not UID-scoped.** A UID-scoped DROP doesn't match when sudo-run tests execute as root; the DROP must match the same scope as the connect4 hook or QUIC bypass is trivial. (`23b1a22`.)

"Loud by default" is now a Shield-wide principle; it was forged in this arc.

## Coexistence as a primary design constraint

Agentum is deployed onto hosts already running other security products. B.2 catalogued the real-world set: CrowdStrike Falcon, SentinelOne, Elastic Agent, Tanium, Microsoft Defender for Endpoint, Zscaler, Netskope, Fortinet, OpenVPN, kube-proxy. A Shield that silently conflicts with any of these breaks the operator's production environment — which is a worse outcome than not installing Shield at all.

Three architectural invariants keep coexistence robust:

1. **Named namespaces everywhere.** Shield writes into `table inet agentum_shield` (nftables), chain `AGENTUM_SHIELD` (iptables-legacy), cgroup `/sys/fs/cgroup/system.slice/agentum-shield.service/` (under delegated systemd slice). Peer products own their own namespaces; uninstall is a single `nft delete table` / `iptables -F` per namespace. There is no sweep of `OUTPUT` for rules that look like Shield's. (B.6.)
2. **`BPF_F_ALLOW_MULTI` — no global singletons.** Multiple BPF programs can attach to the same cgroup hook; Shield does not replace peer attachments.
3. **Ordered priority for NAT coexistence.** `table inet agentum_shield` nat chain uses priority **-100**, which fires before kube-proxy's `KUBE-SERVICES` (also -100) via tie-breaking, so Shield's REDIRECT hits before service-VIP rewrite on k8s. This is regression-locked by `nft_priority_ordering_is_right_for_kube_proxy_coexistence`. (`9927b6d`.)

The coexistence preflight (B.2) actively enumerates peer products — by process name, proxy env var, kernel lockdown state, running BPF attachments, pre-existing REDIRECT rules — and emits `Compatible | DegradesTier | Conflicts | Blocks` findings. The `DegradesTier` on `HTTPS_PROXY` is the signal B.5 consumed to implement upstream-proxy passthrough. The `Blocks` on `kernel.lockdown=integrity` is what forces the tier chooser away from Tier 1.

The automated coexistence test (B.8) regression-locks the core promise: install → peer hash unchanged; uninstall → peer hash unchanged; Shield's own rules present between.

## Transactional install state

Every reversible side effect of Shield's attach is a recorded `Action` in `/var/lib/agentum/shield-state.json` (B.3):

- `CaInstall { path, distro_tool }`
- `EnvFileAppend { file, marker }`
- `IptablesRule { binary, args }`
- `CgroupCreate { path }`
- `SystemdUnit { name }`
- `BpfAttach { cgroup_path, program }`
- `NftTable { family, name }` (added in B.6)

On SIGTERM or crash, `ShieldState` walks the journal LIFO and reverses every action. Writes are atomic tempfile + `rename(2)` + `fsync`. Two deliberate conservatisms: rollback refuses to `rmdir` a cgroup whose `cgroup.procs` is non-empty (orphaning live processes is exactly the disruption the journal exists to prevent), and env-file cleanup is marker-based so unrelated operator edits to `/etc/environment` survive.

Architecturally, the journal's value is that install and uninstall *share* the same primitive list. There is no parallel "uninstall script" that maintainers must keep in sync; uninstall is install's inverse, derived from the same record. B.6e closed the last gap here by folding `intercept.sh`'s inline iptables calls into `agentum-shield netfilter install/uninstall`, so a single `ShieldState` journal now covers both the dev shell path and the prod systemd path.

## Systemd integration as the production surface

B.7 promoted Shield from "a binary you run under sudo" to "a systemd unit that drops privileges you don't need, sandboxes the filesystem, and owns its cgroup the way systemd expects." Three invariants matter:

1. **`Delegate=yes`** grants Shield write access to `/sys/fs/cgroup/system.slice/agentum-shield.service/`, the supported primitive for co-owning cgroup state with systemd. The legacy layout (Shield writes `/sys/fs/cgroup/agentum` directly) still works for dev / `intercept.sh`, but loses on real hosts that also run other systemd-managed services and on LXC / nspawn / k8s. The runtime `shield_cgroup_path()` resolves the four-step precedence (env override → delegated path → `/proc/self/cgroup` → legacy).
2. **Exactly three ambient caps** — `CAP_BPF` (BPF program load), `CAP_SYS_ADMIN` (BPF map creation on older kernels), `CAP_NET_ADMIN` (netfilter). `NoNewPrivileges=yes` locks the set. Every other capability is dropped; a compromised gateway process cannot escalate.
3. **`ProtectSystem=strict` + enumerated `ReadWritePaths`** — default-deny the filesystem, then enumerate the five writable paths (CA store, `/sys/fs/bpf`, `/sys/fs/cgroup`, `/etc/environment`, `/var/lib/agentum`). `systemd-analyze security` score is printed at install time so a future hardening regression fires in review.

Shield's B.2.x regression to "runs as root" was accepted temporarily because enforcement-that-works beats unprivileged-enforcement-that-doesn't. B.7 paid that debt back with a cleaner posture than the pre-regression baseline.

## Diagnostic surfaces

Three operator-facing tools complement Shield's attach path:

- `agentum-shield shield` — installs and runs Shield (production path via systemd).
- `scripts/shield-validate.sh` — bash-level validator; preflight + attach + **bypass** (four real bypass attempts from inside the cgroup) + cleanup. Parallel to the Rust preflight on purpose — operators debug on production boxes where the Rust binary may not build.
- `scripts/shield-diagnose.sh` — read-only live-state probe when attach silently fails. Attributes the failure to a layer (B.4).

A recurring Shield principle: the remedy is the product surface, not the error. Every preflight failure carries a `remedy` field ("enable cgroup v2 via `systemd.unified_cgroup_hierarchy=1` on the kernel cmdline"). Operators see what to do, not a stack trace.

## Deferred / production-blockers

- **Ambient-caps `setpriv --reuid agentum`** — drop back to a dedicated user with just the three caps (reverses the B.2.x root regression at the user level; systemd posture already restricts).
- **Windows / macOS equivalents** — Shield is Linux-only today. `nssm` (Windows), `launchd` (macOS).
- **Policy-bundle signing** — separate from Shield itself but blocks production-grade local-PDP.

## Cross-references

- Adjacent subsystems: [LLM_INTERCEPTION.md](LLM_INTERCEPTION.md) (the MITM that Shield routes traffic to), [POLICY_DISTRIBUTION.md](POLICY_DISTRIBUTION.md) (the policies Shield enforces).
