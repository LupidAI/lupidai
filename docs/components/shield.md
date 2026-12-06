# Agentum Shield — Local Agent Documentation

> **What:** The endpoint governance daemon that intercepts, audits, and enforces policy on every AI agent running on a developer machine, CI runner, or agent host — without any code changes to the agent itself.
> **Last updated:** 2026-04-17

---

## Table of Contents

1. [What Shield Is](#1-what-shield-is)
2. [Why It Exists](#2-why-it-exists)
3. [Component Topology](#3-component-topology)
4. [Bootstrap Sequence](#4-bootstrap-sequence)
5. [TLS Interception: eBPF Uprobe Pipeline](#5-tls-interception-ebpf-uprobe-pipeline)
6. [Exec Observation: Process Enforcement (V.2 Track)](#6-exec-observation-process-enforcement-v2-track)
7. [Policy Distribution: Signed Manifests](#7-policy-distribution-signed-manifests)
8. [Audit Pipeline: Endpoint Side](#8-audit-pipeline-endpoint-side)
9. [MITM Proxy Subprocess](#9-mitm-proxy-subprocess)
10. [Local CA and OS Trust Store](#10-local-ca-and-os-trust-store)
11. [Embedded Local PDP](#11-embedded-local-pdp)
12. [System Proxy and MCP Auto-Config](#12-system-proxy-and-mcp-auto-config)
13. [LIFO Rollback: Clean Shutdown](#13-lifo-rollback-clean-shutdown)
14. [Crate Inventory](#14-crate-inventory)
15. [Configuration Reference](#15-configuration-reference)
16. [Installation and Uninstall](#16-installation-and-uninstall)
17. [CLI Commands](#17-cli-commands)

---

## 1. What Shield Is

`agentum-shield` is the **endpoint governance daemon** — a single long-lived binary that runs as a system service (`systemd` / `launchd` / Windows Service) on every machine that runs AI agents. It is one half of the Agentum architecture; the other half is the cloud control plane (`agentum-gateway`, `agentum-api`, `agentum-mcp`).

Shield intercepts AI agent traffic at the **TLS plaintext layer** — hooking directly into the OpenSSL and rustls library instances inside the agent process via Linux eBPF uprobes. This means:

- No proxy hop added to agent latency for inspection-only traffic.
- Works against any framework (LangChain, CrewAI, AutoGen, Claude Code, Codex, raw `requests`/`httpx`).
- Works regardless of certificate pinning in the agent SDK.
- Works even for agents that bypass `HTTPS_PROXY`.

When `CAP_BPF` is unavailable (e.g., macOS, Windows, constrained CI), Shield falls back to the MITM proxy subprocess (`agentum-shield-proxy`) which intercepts at the TLS handshake layer via the system-proxy mechanism.

---

## 2. Why It Exists

The cloud MITM gateway (`agentum-gateway :7070`) covers agents that route through an explicit proxy. Shield covers the cases that gateway cannot:

| Scenario | Gateway covers? | Shield covers? |
|---|---|---|
| Agent respects `HTTPS_PROXY` | Yes | Yes (sets the proxy) |
| Agent has certificate pinning | No | Yes (uprobe, below TLS) |
| Agent ignores proxy env vars | No | Yes (uprobe + iptables redirect) |
| Offline / air-gapped host | No | Yes (local Cedar PDP) |
| Exec policy (block `bash`, `curl`) | No | Yes (V.2 exec track) |
| On-device audit without round-trip | No | Yes (batch ship) |

The **universal interception principle** (memory `feedback_universal_interception_principle`) mandates that we hook TLS libraries, not individual agent frameworks. Per-vendor workarounds are rejected as a strategic approach.

---

## 3. Component Topology

```
┌─────────────────────── Developer Machine / CI Runner ───────────────────────────┐
│                                                                                   │
│  ┌──────────────────────── agentum-shield (daemon) ──────────────────────────┐   │
│  │                                                                            │   │
│  │  bootstrap (run.rs)                                                        │   │
│  │    │                                                                       │   │
│  │    ├─ init_audit_pipeline() ──────────────────────────────────┐            │   │
│  │    │                                                           │            │   │
│  │    ├─ bootstrap_uprobe_pipeline()                             │            │   │
│  │    │    ├─ AyaAttacher (aya::Ebpf)                           │            │   │
│  │    │    ├─ UprobeConsumer  ──► reassembler ──► UprobePipeline─┤            │   │
│  │    │    └─ ExecConsumer    ──► ProcessRule eval              │            │   │
│  │    │                                                           │            │   │
│  │    ├─ LocalPDP (agentum-pdp in-process)                      │            │   │
│  │    ├─ PolicyPuller (signed manifest, 60 s)                   │            │   │
│  │    ├─ GatewaySupervisor ──► agentum-shield-proxy (subprocess) ─┤           │   │
│  │    ├─ system_proxy (HTTPS_PROXY env)                         │            │   │
│  │    ├─ mcp_autoconfig (~/.claude/settings.managed.json)       │            │   │
│  │    └─ heartbeat (30 s session keep-alive)                    │            │   │
│  │                                                                ▼            │   │
│  │                                                     AuditPipeline          │   │
│  │                                                     (OnceLock)             │   │
│  └────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                   │
│  ┌────── Agent Process ─────────────────────────────────────────────────────┐    │
│  │                                                                            │    │
│  │   Python / Node / Rust agent                                               │    │
│  │     └─ libssl.so / libssl3.so / librustls.so                               │    │
│  │            ▲   ▲   (uprobes attached at SSL_write/read + _ex variants)     │    │
│  │   BPF uprobes capture TLS plaintext BEFORE encryption / AFTER decryption  │    │
│  └────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                   │
│  ┌────── agentum-ebpf-uprobe (BPF programs, bpfel-unknown-none) ────────────┐    │
│  │  ssl_write_enter/exit    ssl_read_enter/exit                              │    │
│  │  ssl_write_ex_enter/exit  ssl_read_ex_enter/exit                          │    │
│  │  rustls_buffer_plaintext                                                   │    │
│  │  sched_process_exec  ──────────► PROCESS_EXEC_EVENTS RingBuf              │    │
│  │  ──────────────────────────────► EVENTS RingBuf (TLS plaintext)            │    │
│  └────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘
                                           │  batch HTTP audit ship
                                           ▼
                              ┌── Cloud Control Plane ──┐
                              │  agentum-api :7071       │
                              │  agentum-gateway :7070   │
                              │  PostgreSQL / ClickHouse │
                              └──────────────────────────┘
```

---

## 4. Bootstrap Sequence

**Source:** `crates/agentum-shield/src/shield/run.rs:run_shield()`

Shield boots in a strict phase sequence. Each phase that has side-effects records an `Action` token in `ShieldState`; SIGTERM unwinds them in reverse order (LIFO).

```
run_shield()
│
├─ Phase 0: preflight checks
│   ├─ OS version / kernel version gate
│   └─ coexistence check (detect_running_shield → error if already running)
│
├─ Phase 1: audit pipeline (non-reversible; must come first)
│   └─ init_audit_pipeline()
│       └─ installs OnceLock<AuditPipeline> used by all subsequent phases
│
├─ Phase 2: eBPF uprobe pipeline (best-effort; daemon continues if unavailable)
│   └─ bootstrap_uprobe_pipeline()
│       ├─ locate BPF ELF (bpfel-unknown-none cross-compiled artifact)
│       ├─ AyaAttacher::from_bytes(elf_bytes)  — loads BPF into kernel
│       ├─ take EVENTS ringbuf (TLS events, 4 MiB)
│       ├─ take PROCESS_EXEC_EVENTS ringbuf (exec events, 1 MiB)
│       ├─ spawn UprobeConsumer tokio task (drains EVENTS → flume channel)
│       ├─ spawn ExecConsumer tokio task (drains PROCESS_EXEC_EVENTS)
│       ├─ seed SharedProcessRules from YAML if AGENTUM_PROCESS_RULES_FILE set
│       ├─ build UprobePipeline (reassembler + dlp_wire)
│       ├─ start periodic process scanner (llm_discover → attach_for_pid per pid)
│       └─ return UprobePipelineGuard (drop guard = BPF cleanup)
│
├─ Phase 3: enrollment
│   └─ register::enroll() → POST /api/v1/launcher/enroll
│
├─ Phase 4: CA fetch + OS trust store install
│   ├─ ca::fetch_ca_cert() — GET /api/v1/ca/cert
│   └─ ca_install::install() — OS-specific trust store write (see §10)
│
├─ Phase 5: MITM proxy subprocess
│   └─ GatewaySupervisor::start() — spawns agentum-shield-proxy
│
├─ Phase 6: system proxy
│   └─ system_proxy::configure() — sets HTTPS_PROXY system-wide (see §12)
│
├─ Phase 7: MCP auto-config
│   └─ mcp_autoconfig::configure() — writes agent-tool MCP settings (see §12)
│
├─ Phase 8: local Cedar PDP
│   └─ pdp::start_local() — starts agentum-pdp LocalEngine in-process
│
├─ Phase 9: policy puller
│   └─ PolicyPuller::new() — signed manifest pull every 60 s (see §7)
│
├─ Phase 10: heartbeat
│   └─ heartbeat::start() — POST session keep-alive every 30 s
│       (if policy_version mismatch detected → immediate resync)
│
└─ Phase 11: signal wait
    └─ tokio::signal::ctrl_c() / SIGTERM
        └─ LIFO rollback of all recorded ShieldState actions
```

---

## 5. TLS Interception: eBPF Uprobe Pipeline

This is Shield's primary interception mechanism. It captures TLS plaintext inside the agent process, below the TLS layer, so certificate pinning, proxy bypass, and custom TLS stacks are all irrelevant.

### 5.1 Architecture

```
Agent Process Memory                   Kernel BPF Space
┌──────────────────────────┐          ┌───────────────────────────────┐
│  libssl.so               │          │  BPF Programs                  │
│  ┌──────────────────┐    │          │  (cross-compiled to            │
│  │ SSL_write()      │◄───┼─uprobe───│   bpfel-unknown-none)          │
│  │ SSL_write_ex()   │    │          │                                 │
│  │ SSL_read()       │◄───┼─uprobe───│  ssl_write_enter  → read buf   │
│  │ SSL_read_ex()    │    │          │  ssl_write_exit   → emit event │
│  └──────────────────┘    │          │  ssl_read_enter   → stash ctx  │
│                           │          │  ssl_read_exit    → emit event │
│  rustls (static)         │          │  ssl_write_ex_*  (OpenSSL 3+) │
│  ┌──────────────────┐    │          │  ssl_read_ex_*   (OpenSSL 3+) │
│  │ CommonState::    │◄───┼─uprobe───│  rustls_buffer_plaintext       │
│  │ buffer_plaintext │    │          │  sched_process_exec (tracepoint│
│  └──────────────────┘    │          └───────────┬───────────────────┘
└──────────────────────────┘                      │
                                       ┌──────────▼──────────┐
                                       │ EVENTS RingBuf 4MiB  │
                                       │ PROCESS_EXEC_EVENTS  │
                                       │ RingBuf 1MiB         │
                                       └──────────┬──────────┘
                                                  │ aya drain
                                       ┌──────────▼──────────┐
                          Userspace    │ UprobeConsumer       │
                                       │ (tokio task)         │
                                       └──────────┬──────────┘
                                                  │ flume channel
                                       ┌──────────▼──────────┐
                                       │ Reassembler          │
                                       │ key: (pid, ssl_ptr)  │
                                       │ chunks → HTTP message│
                                       └──────────┬──────────┘
                                                  │
                                       ┌──────────▼──────────┐
                                       │ UprobePipeline       │
                                       │ (dlp_wire.rs)        │
                                       │  body_filter()       │
                                       │  Gate-1: tool list   │
                                       │  Gate-2: Cedar PDP   │
                                       │  Gate-3: ArgRules    │
                                       │  DLP scanner         │
                                       └──────────┬──────────┘
                                                  │
                                       ┌──────────▼──────────┐
                                       │ UprobeMitmCtx        │
                                       │ emit_*() methods     │
                                       │ → try_emit(AuditEvent│
                                       └─────────────────────┘
```

### 5.2 BPF Events: TlsPlaintextEvent

**Source:** `crates/agentum-ebpf-uprobe-common/src/lib.rs`

```
TlsPlaintextEvent (repr(C), 16.4 KiB per event)
├─ pid: u32               — agent process ID
├─ tid: u32               — thread ID
├─ cgroup_id: u64         — cgroup for Shield self-interception guard
├─ timestamp_ns: u64      — kernel monotonic clock
├─ ssl_ptr: u64           — SSL* or equivalent (stream identity key)
├─ data_len: u32          — actual bytes captured (≤ MAX_CHUNK_BYTES)
├─ direction: Direction   — Write (agent→LLM) | Read (LLM→agent)
└─ data: [u8; 16384]      — plaintext bytes (MAX_CHUNK_BYTES = 16 KiB)
```

### 5.3 Symbol Resolution

**Source:** `crates/agentum-tls-probe-resolver/src/lib.rs`

Before uprobes can be attached, the file offsets of the target functions must be resolved from the ELF on disk. `agentum-tls-probe-resolver` handles this without any kernel interaction:

```
resolve_libssl_for_pid(pid)
  │
  ├─ reads /proc/<pid>/maps
  ├─ finds libssl*.so* mapping
  ├─ calls resolve_libssl_at_path(path)
  │   ├─ parses ELF dynamic symbol table (object crate)
  │   ├─ validates offsets are in .text section
  │   ├─ detects BoringSSL via BORINGSSL_* sentinel symbols
  │   └─ returns LibsslSymbols { ssl_write, ssl_read, ssl_write_ex, ssl_read_ex }
  └─ returns LibsslSymbols + flavor (OpenSsl | BoringSsl) + path
```

For rustls (statically linked, no dynamic symbol table), the resolver uses:
1. Symtab lookup (debug builds)
2. Pattern-fingerprint matching (stripped binaries)

**Why both classic and `_ex` variants:** Modern callers (Python 3.9+, Node 20+) import only `SSL_write_ex` / `SSL_read_ex`. Any OpenSSL interception must hook both pairs. (See memory `project_openssl_ex_variants_are_required`.)

### 5.4 Uprobe Attach

**Source:** `crates/agentum-shield/src/uprobe/attach.rs`

```
UprobeManager::attach_for_pid(pid)
  │
  ├─ ProcCgroupMembership::is_in_governed_cgroup(pid)
  │   └─ reads /proc/<pid>/cgroup — skips Shield's own process (self-interception guard)
  │
  ├─ resolve_libssl_for_pid(pid) → LibsslSymbols
  │
  └─ for program in UprobeProgram::all():
      ├─ SslWriteEnter / SslWriteExit
      ├─ SslReadEnter / SslReadExit
      ├─ SslWriteExEnter / SslWriteExExit  (OpenSSL 3+ / BoringSSL)
      ├─ SslReadExEnter / SslReadExExit
      └─ RustlsBufferPlaintext
          │
          └─ AyaAttacher::attach(program, path, offset, pid)
              └─ aya::UProbe::attach(target_lib=None, offset, Some(pid))
```

Attach is wrapped in LIFO rollback: if program N fails to attach, programs 0…N-1 are detached before the error propagates.

**`UprobeAttacher` trait** enables unit testing without kernel:
- Real: `AyaAttacher` (wraps `aya::Ebpf`)
- Test: `MockAttacher` (records calls, no BPF)

### 5.5 Reassembler

**Source:** `crates/agentum-shield/src/uprobe/reassembler.rs`

The BPF ringbuf emits 16 KiB chunks. HTTP/1.1 responses and HTTP/2 frames can span multiple chunks. The reassembler:

- Maintains a `HashMap<(pid, ssl_ptr), Buffer>` — one buffer per TLS stream
- Appends incoming `TlsPlaintextEvent.data[..data_len]` to the stream buffer
- Emits complete HTTP messages when `Content-Length` is satisfied or chunked encoding is complete
- Handles both HTTP/1.1 and HTTP/2 frames

### 5.6 MitmContext Trait

**Source:** `crates/agentum-mitm-core/src/lib.rs`

`MitmContext` is the narrow seam between the generic body parser and deployment-specific state. The same body filter logic runs in both the cloud MITM gateway and the endpoint uprobe path — the only difference is which impl is injected.

```rust
pub trait MitmContext: Send + Sync {
    fn local_ca(&self) -> &LocalCa;
    fn arg_rules(&self) -> &[ArgumentRule];
    fn llm_domain_extras(&self) -> &LlmDomainExtras;
    fn gateway_mode(&self) -> GatewayMode;          // Observe | Enforce
    fn device_tool_policy(&self) -> &DeviceToolPolicy;
    fn emit_arg_redaction(&self, e: ArgRedactionEvent<'_>);
    fn emit_tool_call_observed(&self, e: ToolCallObserved<'_>);
    fn emit_tool_call_decision(&self, e: ToolCallDecisionEvent<'_>);
}
```

**Shield's impl:** `UprobeMitmCtx` in `crates/agentum-shield/src/lib.rs:62`  
**Shield-proxy impl:** `EndpointMitmContext` in `crates/agentum-shield-proxy/src/endpoint_ctx.rs`  
**Cloud gateway impl:** `GatewayState` in `crates/agentum-gateway/`

`UprobeMitmCtx::emit_*` routes through `agentum_audit::endpoint::try_emit()` into the globally-installed `OnceLock<AuditPipeline>`.

---

## 6. Exec Observation: Process Enforcement (V.2 Track)

Shield's V.2 track adds a second interception plane: **process execution**. Every `execve(2)` system call on the host fires the `sched:sched_process_exec` tracepoint, captured by the same BPF ELF as the TLS uprobes.

### 6.1 Architecture

```
Agent spawns subprocess (bash, curl, git, python -c ...)
             │
             ▼ execve(2) system call
┌────────────────────────────────────────┐
│  BPF tracepoint: sched_process_exec    │
│  → fills ProcessExecEvent              │
│    (pid, ppid, uid, gid, cgroup_id,    │
│     timestamp_ns, exe_path, argv_len)  │
│  → PROCESS_EXEC_EVENTS RingBuf (1 MiB) │
└────────────────────┬───────────────────┘
                     │ aya drain
                     ▼
         ExecConsumer (tokio task)
           ├─ reads /proc/<pid>/cmdline  (post-event argv fill)
           ├─ loads SharedProcessRules.load()  (lock-free ArcSwap read)
           └─ for rule in rules:
               ├─ match exe_pattern (glob) against exe_path
               ├─ match argv_pattern (regex) against argv string
               └─ on match:
                   ├─ Warn → emit AuditEvent::ExecObserved
                   ├─ Block → kill_pid(SIGKILL) + emit AuditEvent::ExecBlocked
                   └─ BlockAndAlert → kill + alert + emit
```

### 6.2 ProcessExecEvent

**Source:** `crates/agentum-ebpf-uprobe-common/src/lib.rs`

```
ProcessExecEvent (repr(C), 1328 bytes)
├─ pid: u32
├─ ppid: u32
├─ uid: u32
├─ gid: u32
├─ cgroup_id: u64
├─ timestamp_ns: u64
├─ exe_path: [u8; 256]     — absolute path to the executed binary
├─ argv_len: u32
└─ argv_truncated: bool     — true if argv exceeded kernel stack limit
```

### 6.3 Process Rules

**Source:** `crates/agentum-shield/src/exec/rule.rs`, `crates/agentum-shield/src/exec/rule_loader.rs`

A `ProcessRule` is a compiled (exe_pattern glob + argv_pattern regex) + severity pair:

```
ProcessRule {
    exe_pattern: glob::Pattern   — e.g. "*/bash", "/usr/bin/curl"
    argv_pattern: Regex          — e.g. r"\bpwd\b", r"--upload-file"
    severity: RuleSeverity       — Warn | Block | BlockAndAlert
    alert_label: String          — tag for audit events
}
```

Rules are distributed from central via signed manifests (see §7) and stored in `Arc<ArcSwap<Vec<ProcessRule>>>` (`SharedProcessRules`). Lock-free read: `ArcSwap::load()` is a single atomic pointer read.

### 6.4 V.2 Sprint History

| Sprint | What landed |
|---|---|
| V.2a | `sched_process_exec` BPF tracepoint + `ExecConsumer` observation (no enforcement) |
| V.2b | `ProcessRule` schema + YAML loader + `ExecConsumer` enforcement (SIGKILL on block) |
| V.2c | Signed manifest distribution: central `device_process_rules` DB → signed bundle → `PolicyPuller` → `ArcSwap` hot-swap on endpoint |

---

## 7. Policy Distribution: Signed Manifests

Shield pulls policies from the central control plane via a signed ed25519 manifest. The same pipe carries Cedar policies (Gate-2 authz), Gate-3 argument rules, and V.2c process rules.

### 7.1 Flow

```
Cloud (agentum-api)                         Endpoint (agentum-shield)
                                                        │
POST /api/v1/policy/publish_process_rules               │
  └─ load_all_process_rules() from DB                   │
  └─ JSON serialize into PolicyBundleBody               │
  └─ ed25519 sign bundle bytes                          │
  └─ content-address by blake3 hash                     │
  └─ store manifest (version N, hash H)                 │
                                                        │
                                       ◄── PolicyPuller tick (every 60 s) ──
GET /api/v1/policy/manifest            ──────────────────────────────────►
  └─ returns {version, bundle_hash_hex, publisher_pubkey_hex, sig_hex}   │
                                                        │
                              version > applied_version?│
                              ├─ No → skip              │
                              └─ Yes:                   │
GET /api/v1/policy/bundle/{hash}       ──────────────────────────────────►
  └─ returns PolicyBundleBody JSON bytes                │
                                                        │
                              verify ed25519 sig        │
                              verify blake3 hash        │
                              parse PolicyBundleBody     │
                                ├─ cedar_bundle_b64?    │
                                │   └─ swap PolicySet   │
                                └─ process_rules?       │
                                    └─ compile_many()   │
                                       SharedProcessRules.store(Arc::new(rules))
                                       (ArcSwap atomic swap — ExecConsumer
                                        reads new rules on next execve event)
```

### 7.2 Security Properties

| Threat | Mitigation |
|---|---|
| Rule tampering in transit | ed25519 signature over entire bundle bytes; endpoint verifies before parse |
| Replay of older manifest | Monotonic `version` field; puller rejects `version ≤ applied_version` |
| Malformed regex from central | `compile_many` skips bad rules individually; logs warn; remaining rules install |
| Unknown mode string | `parse_mode_string` falls back to `Warn` (never auto-escalates to `Block`) |
| Opaque cedar bundle mis-parsed | `serde_json::from_slice::<PolicyBundleBody>` errors → debug log, handle unchanged |
| Publisher key swap | Pinned pubkey at `PolicyPuller::new()` construction; manifest pubkey checked byte-for-byte |

### 7.3 YAML Fallback

For air-gapped or offline endpoints, rules can be seeded from a local YAML file:

```bash
AGENTUM_PROCESS_RULES_FILE=/etc/agentum/process_rules.yaml
```

**Precedence:**
1. Bootstrap reads YAML → seeds `SharedProcessRules` handle.
2. On first successful manifest pull, manifest rules overwrite YAML seed (ArcSwap).
3. If manifest is unreachable, YAML seed remains in force indefinitely.

---

## 8. Audit Pipeline: Endpoint Side

**Source:** `crates/agentum-audit/src/endpoint/global.rs` (`try_emit`, `EventKind`), `crates/agentum-audit/src/endpoint/pipeline.rs`, `crates/agentum-shield/src/shield/audit.rs`

The endpoint audit pipeline is intentionally separate from the cloud `FlightRecorder`. It batches events locally and ships them via HTTP to central.

```
Any Shield subsystem calls:
  agentum_audit::endpoint::try_emit(AuditEvent)
               │
               ▼
  OnceLock<AuditPipeline>
  (installed once by init_audit_pipeline() at daemon startup)
               │
               ▼
  Bounded channel (drop-oldest under backpressure)
               │
               ▼
  Background tokio task
  ├─ batch up to AGENTUM_AUDIT_BATCH_SIZE events
  ├─ flush every AGENTUM_AUDIT_FLUSH_INTERVAL_MS ms
  └─ POST /api/v1/audit/ingest/batch → central
```

**AuditEvent kinds from Shield:**

| EventKind | Source | Trigger |
|---|---|---|
| `ArgRedaction` | uprobe/dlp_wire | Gate-3 argument blocklist match |
| `ToolCallObserved` | uprobe/dlp_wire | Every LLM tool call extracted from response |
| `DecisionEmitted` | uprobe/dlp_wire | Per-tool call Cedar + Gate-3 verdict |
| `ExecObserved` | exec/consumer | Warn-severity process rule match |
| `ExecBlocked` | exec/consumer | Block-severity process rule match → SIGKILL sent |
| `AuditGap` | exec/consumer | SIGKILL failed (EPERM) — gap recorded, not silently dropped |
| `PolicyBundleApplied` | policy_puller | Manifest version swap succeeded |

**`device_context()`** returns the globally-installed `OnceLock<DeviceContext>` containing the device ID, host info, and OS details that are stamped on every endpoint audit event.

---

## 9. MITM Proxy Subprocess

**Source:** `crates/agentum-shield-proxy/`

On platforms without `CAP_BPF` (or when the BPF ELF is absent), Shield falls back to the MITM proxy. The proxy is a separate binary supervised by `GatewaySupervisor`.

```
Agent process
  │  HTTPS CONNECT (via HTTPS_PROXY set by shield/system_proxy.rs)
  ▼
agentum-shield-proxy (subprocess, :7073)
  │
  ├─ peek_tls_sni()        — read ClientHello without consuming stream
  ├─ InspectionPolicy      — should we MITM or passthrough this SNI?
  │   └─ LlmDomains::is_llm(sni) → MITM  |  other → transparent_passthrough
  │
  ├─ MITM path:
  │   ├─ LocalCa::issue_for_host(sni)  — dynamic leaf cert (DashMap cache)
  │   ├─ TLS terminate with agent using leaf cert
  │   ├─ TLS connect to upstream using real cert
  │   └─ handle_mitm_connection() → EndpointMitmContext
  │       └─ body_filter() (same MitmContext pipeline as cloud gateway)
  │
  └─ Passthrough path:
      └─ transparent_passthrough() — bidirectional copy, no inspection
```

`EndpointMitmContext` implements `MitmContext` and routes `emit_*` calls through the same `try_emit()` endpoint pipeline as the uprobe path. Both paths write to the same `OnceLock<AuditPipeline>`.

---

## 10. Local CA and OS Trust Store

**Source:** `crates/agentum-local-ca/src/lib.rs`, `crates/agentum-shield/src/ca.rs`, `crates/agentum-shield/src/ca_install.rs`, `crates/agentum-shield/src/platform/linux/ca.rs`

The MITM proxy needs the agent to trust its forged leaf certs. Shield fetches the Agentum CA from central (`GET /api/v1/ca/cert`) and installs it into the OS trust store at startup. The fetched cert is written to `$HOME/.agentum/` (`HOME=/var/lib/agentum` when running under systemd — see §16).

```
LocalCa
├─ CA keypair (rcgen, ECDSA P-256)
├─ DashMap<hostname, Arc<HostCert>>  — cert cache (~200 ns lookup)
└─ issue_for_host(hostname) → HostCert
    ├─ cache hit → return cached cert (avoids 2-8 ms ECDSA keygen)
    └─ cache miss → rcgen::generate() → insert → return
```

### 10.1 Linux CA Install

**Source:** `crates/agentum-shield/src/platform/linux/ca.rs`

Linux CA install writes the PEM to all known anchor directories (`ANCHOR_DIRS`) and then calls each available refresh tool (`REFRESH_TOOLS`) until one succeeds:

```
ANCHOR_DIRS (tried in order, write to all that exist):
  /usr/local/share/ca-certificates/   — Debian / Ubuntu family
  /etc/pki/ca-trust/source/anchors/   — RHEL / Fedora family
  /etc/ca-certificates/trust-source/anchors/  — Arch family

REFRESH_TOOLS (first one found on PATH wins):
  update-ca-certificates              — Debian / Ubuntu
  update-ca-trust                     — RHEL / Fedora
  trust anchor --store                — Arch (p11-kit)
```

No `match distro {}` branches — the code probes what exists at runtime. This works universally regardless of Linux distribution. (See memory `feedback_no_distro_specific_branches`.)

### 10.2 macOS and Windows CA Install

**Source:** `crates/agentum-shield/src/platform/macos.rs`, `crates/agentum-shield/src/platform/windows.rs`

macOS and Windows CA install are **compile-as-stubs today**. The source files contain placeholder implementations that log a warning and return `Ok(())`. ISS-039 in `REVIEW.md` tracks the revisit. Do not treat these as working implementations.

### 10.3 CA Env Vars

**Source:** `crates/agentum-shield/src/platform/linux/proxy.rs` (env var write), `crates/agentum-shield/src/platform/linux/ca.rs` (CA-specific vars)

Shield writes 12 env vars total. The proxy vars and CA vars are written separately but both go through the same `append_to_etc_environment()` function, which performs an **atomic write-to-tmp + rename(2)** — the file is written to a temp path alongside `/etc/environment` then renamed over it, so no reader ever sees a partial write.

**Proxy env vars** (6 vars written to `/etc/environment`):

| Var | Semantics |
|---|---|
| `HTTPS_PROXY` | Replace — points to shield-proxy :7073 |
| `HTTP_PROXY` | Replace — same |
| `https_proxy` | Replace — lowercase alias (many SDKs read lowercase) |
| `http_proxy` | Replace — lowercase alias |
| `NO_PROXY` | Replace — exclusion list |
| `no_proxy` | Replace — lowercase alias |

**CA trust env vars** (6 vars; see memory `project_ca_env_var_semantics`):

| Var | Semantics |
|---|---|
| `SSL_CERT_FILE` | Replace — absolute path to CA bundle |
| `SSL_CERT_DIR` | Replace — directory of CA certs |
| `NODE_EXTRA_CA_CERTS` | Replace — Node.js specific |
| `REQUESTS_CA_BUNDLE` | Replace — Python requests |
| `CURL_CA_BUNDLE` | Replace — curl |
| `GIT_SSL_CAPATH` | Append — git (appends to existing colon-separated list) |

All 12 vars are universal — they work regardless of Linux distribution and without any distro-specific branches.

### 10.4 CA Removal on Uninstall

CA removal is part of the LIFO rollback (see §13). `uninstall_linux()` calls `remove_system_ca()`, which deletes the `agentum-ca.crt` file from every anchor directory where it was written (`ANCHOR_DIRS`) and re-runs the same `REFRESH_TOOLS` to rebuild the system trust store. On macOS the stub will call `security delete-certificate` from the System keychain (not yet implemented; ISS-039). On Windows, `uninstall-shield.ps1` runs `certutil -delstore -f Root "Agentum Local CA"`. The CA is **always removed** on uninstall — it is not left in the OS trust store.

---

## 11. Embedded Local PDP

**Source:** `crates/agentum-pdp/src/engine.rs`, `crates/agentum-shield/src/pdp.rs`

Shield embeds `agentum-pdp`'s `LocalEngine` in-process — **no HTTP server, no TCP listener**. Cedar policy decisions are made locally (< 1 ms) with a direct in-process function call. This is distinct from the standalone `agentum-pdp` sidecar binary (see `docs/components/pdp.md`) which does expose `:7080`.

```
LocalEngine (in-process embed)
├─ ArcSwap<PolicySet>   — atomic Cedar PolicySet swap (lock-free reads)
└─ PolicyPuller         — X-Api-Key fetch from /api/v1/policies/:id every 60 s
                          (same X-Api-Key auth as other Shield API calls;
                           HMAC-signed fetch belongs to the standalone sidecar)
```

**Fail-safe:** deny-all before the first successful policy sync. Zero-downtime policy updates via `ArcSwap::store()` — readers never block.

The uprobe pipeline (`Gate-2`) calls into the local PDP in-process via `LocalEngine::authorize()`. No TCP round-trip; Cedar evaluation happens in the same thread as the plaintext event processing.

---

## 12. System Proxy and MCP Auto-Config

### System Proxy

**Source:** `crates/agentum-shield/src/system_proxy.rs`

Shield sets `HTTPS_PROXY` / `HTTP_PROXY` system-wide so agent SDKs that respect the standard env vars automatically route through the MITM proxy:

| Platform | Method |
|---|---|
| Linux | Writes to `/etc/environment` |
| macOS | `networksetup -setsecurewebproxy` per active network service |
| Windows | Registry `HKCU\...\Internet Settings` + `setx /M HTTPS_PROXY` |

Agents that ignore these vars fall through to the uprobe TLS interception path.

### MCP Auto-Config

**Source:** `crates/agentum-shield/src/mcp_autoconfig.rs`

Shield writes MCP proxy settings into known agent tool config locations:

| Tool | File written |
|---|---|
| Claude Code | `~/.claude/settings.managed.json` |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

These entries redirect all MCP traffic through `agentum-mcp :7072` for tool-call enforcement.

---

## 13. LIFO Rollback: Clean Shutdown

**Source:** `crates/agentum-shield/src/shield_state.rs`

### 13.1 Transactional Action Journal

Every reversible side-effect in `run_shield()` writes a token to `/var/lib/agentum/shield-state.json` **atomically** (write-to-tmp + rename(2)) before the side-effect executes. The file is a JSON array of `ShieldAction` records, each containing:

- A UUID token uniquely identifying the action
- A kind label string (e.g. `"CaInstalled"`, `"SystemProxySet"`)
- Undo parameters sufficient to reverse the action (cert path, prior env var value, etc.)

The token is written first so that if the process is killed between "write token" and "apply action", the next recovery pass will attempt the undo. This is conservative: a no-op undo on an action that never completed is harmless.

```rust
enum Action {
    CaInstalled { platform: Platform, cert_path: PathBuf },
    SystemProxySet { platform: Platform, prior_value: Option<String> },
    McpConfigWritten { tool: McpTool, path: PathBuf },
    IptablesRulesAdded { table: String, chain: String },
    UprobePipelineAttached,
    // ...
}
```

### 13.2 Clean Shutdown (SIGTERM)

On SIGTERM, `rollback_all()` iterates the action stack in reverse (LIFO) and calls the undo function for each token. Each undo logs either `rollback ✓` (success) or `rollback ✗` (failure) to the journal. Rollback order:

1. BPF cleanup (drop of `UprobePipelineGuard` — detaches all uprobes)
2. iptables / cgroup-connect rule removal
3. MCP config restore (removes Shield's entries from agent tool config files)
4. System proxy restore (restores prior `HTTPS_PROXY` / `/etc/environment` state)
5. CA uninstall (removes cert from all `ANCHOR_DIRS`, re-runs `REFRESH_TOOLS`)

After `rollback_all()` completes, `remove_shield_info()` clears Shield's runtime metadata.

### 13.3 Crash Recovery (SIGKILL / OOM / Power Loss)

On unclean exit, the state file is left on disk. The next invocation of `shield --stop` or `shield --recover` reads `/var/lib/agentum/shield-state.json` and reverses any tokens that remain. This covers:

- SIGKILL from the OOM killer
- Power loss with journal replay
- A failed install that left the machine partially configured

**Failed rollback tokens are not silently dropped.** If a specific undo fails (e.g. `update-ca-certificates` exits non-zero), the token is left in the state file marked with the failure reason so it can be retried or inspected by the operator. Tokens are only removed from the file after their undo succeeds.

---

## 14. Crate Inventory

### Endpoint-only (never imported by cloud crates)

| Crate | Role |
|---|---|
| `agentum-shield` | Daemon, uprobe pipeline, exec enforcement, CA install, system proxy |
| `agentum-shield-proxy` | MITM proxy subprocess, `EndpointMitmContext` |
| `agentum-injector` | Credential injection into spawned agent processes |
| `agentum-shield-tunnel-protocol` | JSON-RPC 2.0 wire protocol for launcher ↔ tunnel-helper IPC (future macOS SE / Windows WFP callout helper binaries, ISS-039). Transport: length-prefixed JSON over UDS / named pipe; peer-auth via `PeerAuth` trait (audit_token on macOS, WinVerifyTrust+SID on Windows). Not used by `agentum-shield-proxy`. |
| `agentum-ebpf-uprobe` | BPF programs (cross-compiled, `bpfel-unknown-none`) |
| `agentum-ebpf-uprobe-common` | Shared `no_std` event types between BPF and userspace |
| `agentum-tls-probe-resolver` | ELF/proc-maps symbol resolver (no kernel interaction) |

### Key source files

| File | Role |
|---|---|
| `crates/agentum-shield/src/shield_state.rs` | Transactional action journal, crash recovery, LIFO rollback engine |
| `crates/agentum-shield/src/platform/linux/ca.rs` | Linux CA anchor install (`ANCHOR_DIRS`, `REFRESH_TOOLS`), `remove_system_ca()` |
| `crates/agentum-shield/src/platform/linux/proxy.rs` | `/etc/environment` atomic write (`append_to_etc_environment`), gsettings proxy |
| `crates/agentum-shield/src/platform/linux/cgroup.rs` | cgroup delegation and cgroup membership check |
| `crates/agentum-shield/src/platform/macos.rs` | macOS stubs — CA install and system proxy (ISS-039, not yet implemented) |
| `crates/agentum-shield/src/platform/windows.rs` | Windows stubs — CA install and system proxy (ISS-039, not yet implemented) |
| `crates/agentum-shield/service/install-shield.sh` | Linux / macOS install script |
| `crates/agentum-shield/service/install-shield.ps1` | Windows install script (run as Administrator) |
| `crates/agentum-shield/service/uninstall-shield.ps1` | Windows uninstall script — separate from install; runs `certutil -delstore -f Root "Agentum Local CA"` |
| `crates/agentum-shield/service/agentum-shield.service` | systemd unit template (capabilities, sandbox, `ConditionKernelVersion`) |
| `crates/agentum-shield/service/com.agentum.shield.plist` | launchd plist template for macOS |
| `scripts/shield-diagnose.sh` | Read-only live state probe — BPF programs, cgroup membership, connect() rewrite, proxy routing, IPv6, QUIC scope |
| `scripts/shield-validate.sh` | Pre-install kernel support validation — attach/detach cycle without going live |
| `scripts/shield-coexist-test.sh` | eBPF coexistence test — verifies Shield operates alongside other eBPF tools on the same machine |

### Cloud-only (never imported by endpoint crates)

| Crate | Role |
|---|---|
| `agentum-gateway` | HTTPS MITM proxy, `EnforcerPipeline`, `GatewayState` |
| `agentum-api` | REST control plane, 58 endpoints |
| `agentum-mcp` | MCP JSON-RPC gateway, `McpEnforcerPipeline` |
| `agentum-ebpf` | TC + cgroup/connect4 BPF (cloud-side) |
| `agentum-ebpf-common` | Shared types for cloud-side BPF (separate from uprobe-common) |

### Neutral (bridging both sides)

| Crate | Role |
|---|---|
| `agentum-mitm-core` | `MitmContext` trait + body_filter generic pipeline |
| `agentum-audit` | `FlightRecorder` (cloud) + `endpoint::try_emit` (endpoint) |
| `agentum-local-ca` | `LocalCa`, `HostCert`, DashMap cert cache |
| `agentum-llm-domains` | Canonical + operator-extended LLM domain matcher |
| `agentum-dlp` | DLP classifier, detector, redact, policy |
| `agentum-llm-filter` | Body parser, Gate-1/2/3 evaluator, SSE parser |
| `agentum-core` | Shared types, `AppConfig`, `AgentumError`, model types |
| `agentum-pdp` | `LocalEngine`, `PolicySyncer`, local Cedar HTTP server |
| `agentum-authz` | Cedar `PolicyEngine`, `DataClassifier`, HITL gate |
| `agentum-authn` | `JwtVerifier`, blocklist, batch Ed25519 verify |
| `agentum-identity` | Agent registry, Ed25519 keypairs |
| `agentum-lifecycle` | State machine, `KillSwitch`, `OrphanDetector` |
| `agentum-vault` | Secret backends (Static, HashiCorp, AWS, Azure) |
| `agentum-cache` | Redis L2 (fred 9.x), JWT revocation propagation |
| `agentum-scylla` | ScyllaDB hot-path store (sessions, leases, agent cache) |
| `agentum-sdk` | Rust Tower middleware + Python SDK (LangChain/CrewAI/AutoGen) |

**Invariant:** Zero code sharing between endpoint and cloud at the crate level. Only the neutral crates listed above bridge both.

---

## 15. Configuration Reference

| Env Var | Default | Description |
|---|---|---|
| `AGENTUM_GATEWAY` | `http://localhost:7071` | Central API URL (`--gateway` CLI flag) |
| `AGENTUM_API_KEY` | — | API key for gateway authentication |
| `AGENTUM_AGENT_JWT` | — | JWT (alternative to API key) |
| `AGENTUM_POLICIES_DIR` | `./policies/cedar` | Local Cedar policy directory |
| `AGENTUM_CERTS_DIR` | `./certs` | CA certificate directory |
| `AGENTUM_AUDIT_BATCH_SIZE` | `100` | Events per batch to gateway |
| `AGENTUM_AUDIT_FLUSH_INTERVAL_MS` | `5000` | Audit flush interval in ms |
| `AGENTUM_POLICY_SYNC_INTERVAL_S` | `60` | Policy manifest pull interval in seconds |
| `AGENTUM_PROCESS_RULES_FILE` | — | YAML file for offline process rules |
| `AGENTUM_NO_INTERCEPT` | `false` | Disable the endpoint MITM supervisor subprocess (`agentum-shield-proxy`). The eBPF uprobe pipeline continues to run. Use when running `agentum-gateway` separately (e.g. via `intercept.sh` in another shell). Pass as `--no-intercept` CLI flag — env-var binding not wired in clap. |
| `AGENTUM__LLM_DOMAINS_EXTRA` | — | Additional LLM domains for MITM selector (comma-separated) |
| `AGENTUM__GATEWAY_MODE` | `Observe` | `Observe` (audit only) or `Enforce` (block on policy violation) |

**Enforcement is always operator-configurable.** `AGENTUM__GATEWAY_MODE=Observe` means all violations are audited but traffic is not blocked. This is the default to avoid breaking agents on first install. (See memory `feedback_enforcement_is_operator_configurable`.)

---

## 16. Installation and Uninstall

### 16.1 Kernel and Capability Requirements

Shield requires Linux kernel 5.10 or later. The systemd unit enforces this with `ConditionKernelVersion>=5.10` — the service will refuse to start on older kernels rather than failing partway through bootstrap.

**Required ambient capabilities:**

| Capability | Reason |
|---|---|
| `CAP_BPF` | Load and attach BPF programs |
| `CAP_SYS_ADMIN` | BPF map creation, cgroup delegation |
| `CAP_NET_ADMIN` | TC/cgroup connect hooks |

`CapabilityBoundingSet` drops all other capabilities — no privilege escalation is possible beyond these three. `NoNewPrivileges=yes` locks the capability set for all child processes spawned by the daemon.

Shield runs as root because BPF map creation on most kernels (including 5.10–5.19) requires uid=0 even when `CAP_BPF` is set. `LimitNOFILE=1048576` raises the fd ceiling to 1 M — the default of 1024 caused accept-loop failures under load. `MemoryDenyWriteExecute=no` is required because aya JIT-compiles BPF programs into executable memory.

### 16.2 Pre-install Validation

Run these scripts before installing on a new host:

```bash
# Validate kernel supports all BPF features Shield needs
# (dry-run: attach/detach cycle without going live)
sudo bash scripts/shield-validate.sh

# Check for eBPF coexistence conflicts with other tools on the machine
sudo bash scripts/shield-coexist-test.sh
```

### 16.3 Linux (systemd)

**State directory** — created by the installer before the service starts:

```bash
sudo install -d -m 0750 -o root -g root /var/lib/agentum
```

Shield writes the rollback journal (`shield-state.json`) and the fetched CA cert here. The systemd unit sets `ReadWritePaths=/var/lib/agentum` so writes are allowed under `ProtectSystem=strict`.

**Secrets file** — the systemd unit loads:

```
EnvironmentFile=-/etc/default/agentum-shield
```

The `-` prefix means the file is optional — fresh installs continue without it. The `e2e-demo-install.sh` writes it on first run. Put `AGENTUM_API_KEY=...` and other secrets here instead of in `ExecStart=` args; values in `EnvironmentFile` do not appear in `systemctl show` output or journal metadata.

**`HOME` override** — the unit sets `Environment=HOME=/var/lib/agentum` explicitly. systemd services do not inherit `HOME` from the environment, and `ca.rs` writes the fetched CA cert to `$HOME/.agentum/`.

**Filesystem sandbox** — `ProtectSystem=strict` mounts `/usr`, `/boot`, `/efi`, and `/etc` read-only inside the service mount namespace. Explicit `ReadWritePaths` exceptions:

```
/var/lib/agentum                              — state file + CA cache
/usr/local/share/agentum                      — gateway child process policies/certs
/sys/fs/cgroup                                — cgroup delegation (Delegate=yes)
/sys/fs/bpf                                   — BPF filesystem
-/etc/environment                             — proxy env vars (- prefix: tolerate missing)
-/etc/ca-certificates/trust-source/anchors    — Arch family CA anchor dir
-/usr/local/share/ca-certificates             — Debian/Ubuntu family CA anchor dir
-/etc/pki/ca-trust/source/anchors             — RHEL/Fedora family CA anchor dir
```

**Install:**

```bash
# Build
cargo build --release -p agentum-shield

# Install as systemd service
sudo ./crates/agentum-shield/service/install-shield.sh \
    --gateway https://agentum.your-corp.com:7071 \
    --api-key agentum_key_...
```

**Verify:**

```bash
# Check the service came up active
sleep 2
systemctl is-active --quiet agentum-shield || \
    journalctl -u agentum-shield --no-pager -n 50

# Confirm systemd security score is <= 2.5
systemd-analyze security agentum-shield

# Live probe: BPF programs loaded, cgroup membership,
# connect() rewrite, proxy routing, IPv6, QUIC/UDP:443 scope
sudo bash scripts/shield-diagnose.sh
```

### 16.4 macOS (launchd)

Note: CA install on macOS is a stub today (ISS-039). The launchd plist is provisioned but the `security add-trusted-cert` call is not yet implemented. The uprobe path is also unavailable on macOS — Shield falls back to the MITM proxy path.

```bash
sudo ./crates/agentum-shield/service/install-shield.sh \
    --gateway https://agentum.your-corp.com:7071 \
    --api-key agentum_key_...
```

**Verify:**

```bash
launchctl list | grep agentum
```

### 16.5 Windows (Windows Service)

Note: CA install on Windows is a stub today (ISS-039). The `uninstall-shield.ps1` script does run `certutil -delstore -f Root "Agentum Local CA"` for cleanup, but the install-side `certutil -addstore` call is not yet wired.

```powershell
# Run as Administrator
.\crates\agentum-shield\service\install-shield.ps1 `
    -Gateway https://agentum.your-corp.com:7071 `
    -ApiKey agentum_key_...
```

**Verify:**

```powershell
Get-Service agentum-shield
```

### 16.6 Uninstall

Uninstall triggers the full LIFO rollback (§13): BPF programs detached, iptables rules removed, MCP config entries removed, system proxy settings restored, and the CA cert removed from all OS trust store anchor directories. The machine is left in the same state it was in before install.

```bash
# Linux / macOS
sudo ./crates/agentum-shield/service/install-shield.sh --uninstall

# Windows (run as Administrator) — separate script, not a flag on the install script
.\crates\agentum-shield\service\uninstall-shield.ps1
```

On Linux, uninstall calls `remove_system_ca()` which deletes `agentum-ca.crt` from all `ANCHOR_DIRS` that exist and re-runs `REFRESH_TOOLS` to rebuild the system bundle. On Windows, `uninstall-shield.ps1` runs `certutil -delstore -f Root "Agentum Local CA"`. The CA is not left behind.

---

## 17. CLI Commands

```
agentum-shield
├── shield          Run the long-lived governance daemon
├── run             Spawn one agent under governance (single session)
├── launch          Fan-out: run multiple agents in parallel (agents.yaml)
├── review          Show pending git worktree changes for approval
├── apply           Merge approved worktree changes to main branch
├── discard         Wipe worktree (reject agent changes)
├── template        Generate an agents.yaml template
└── dashboard       Open the TUI multi-agent dashboard
```

### Single Agent

```bash
agentum-shield run \
    --agent-id 550e8400-e29b-41d4-a716-446655440000 \
    --budget-usd 5.00 \
    --allowed-tools "stripe.*,read_file,search" \
    --vault-inject "OPENAI_API_KEY=vault://my-openai-key" \
    --worktree \
    -- claude-code --project /path/to/project
```

| Flag | Description |
|---|---|
| `--agent-id` | UUID of the registered agent |
| `--budget-usd` | Maximum USD spend; agent is SIGTERM'd when exceeded |
| `--budget-tokens` | Maximum total tokens (alternative) |
| `--allowed-tools` | Comma-separated tool allow-list (supports wildcards: `stripe.*`) |
| `--vault-inject` | Inject vault credential as env var |
| `--worktree` | Run in isolated git worktree; changes require `review`/`apply` |
| `--timeout` | Hard wall-clock timeout in seconds |

### Parallel Launch

```yaml
# agents.yaml
agents:
  - name: research-agent
    agent_id: 550e8400-...
    budget_usd: 3.00
    allowed_tools: ["search", "read_file"]
    command: ["python", "research.py"]

  - name: writer-agent
    agent_id: 660e8400-...
    budget_usd: 2.00
    allowed_tools: ["write_file", "search"]
    command: ["python", "writer.py"]
    depends_on: [research-agent]
```

```bash
agentum-shield launch agents.yaml --tui
```

### Git Worktree Workflow

```bash
# Run agent in an isolated worktree
agentum-shield run --worktree --agent-id <uuid> \
    -- claude-code --task "Refactor the authentication module"

# Review changes made by the agent
agentum-shield review

# Approve and merge
agentum-shield apply

# Or reject
agentum-shield discard
```

---

## See Also

- [`docs/architecture/overview.md`](../architecture/overview.md) — system architecture overview
- [`docs/components/gateway.md`](gateway.md) — cloud MITM gateway
- [`docs/components/pdp.md`](pdp.md) — local Cedar PDP semantics
- [`docs/components/llm-filter.md`](llm-filter.md) — Gate-1/2/3 body filter pipeline
- [`docs/deployment/endpoint-matrix.md`](../deployment/endpoint-matrix.md) — per-OS enforcement tiers
