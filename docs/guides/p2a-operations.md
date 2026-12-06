# P.2a operations guide — universal interception of OpenSSL/BoringSSL

This guide is for operators running the P.2a universal-interception stack (uprobe hook on `SSL_write` / `SSL_read` + userspace reassembler + DLP wire). It covers:

- Building the BPF ELF and Shield binary.
- Verifying the uprobe attach is live.
- Debugging a missed capture (the trace path).
- Feature flags and environment variables.
- Rolling back the probes without restarting Shield.
- Known limitations and their deferred-sprint references.

All commands assume you are on a Linux 5.10+ host with `bpf-linker`, nightly Rust, and either `sudo` or `CAP_BPF` + `CAP_PERFMON` on the Shield process. The stack ships only on Linux — macOS/Windows parity is not on the roadmap.

---

## 1. Build the BPF ELF

The BPF program lives in the separate crate `crates/agentum-ebpf-uprobe`, which is **not** in the root workspace (bpfel-unknown-none target requires nightly + `build-std=core` and would break stable `cargo build --workspace`).

```bash
# One-time toolchain setup.
rustup toolchain install nightly --component rust-src
cargo install bpf-linker   # idempotent; skip if already installed

# Build the BPF ELF. `.cargo/config.toml` inside the crate pins
# target-cpu=v3 so bpf-linker accepts the codegen on recent Intel
# hosts (Arrowlake etc.).
cargo +nightly build -Z build-std=core --release \
    --package agentum-ebpf-uprobe

# Output:
#   crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe
#
# It's a relocatable ELF with eight programs (SSL_write{,_ex}_enter +
# SSL_read{,_ex}_enter + their _exit uretprobe siblings) and two maps
# (EVENTS RingBuf + SSL_READ_SCRATCH PerCpuHashMap).

# Sanity-check the ELF:
readelf -S crates/agentum-ebpf-uprobe/target/bpfel-unknown-none/release/agentum-ebpf-uprobe \
    | grep -E 'uprobe|uretprobe'
# Expect 8 sections total (4 uprobe + 4 uretprobe).
```

### Disk space for the version-matrix fixtures

The four Docker fixtures under `crates/agentum-shield/tests/fixtures/` pull about **1 GB** of base images (Debian 11, Debian 12, Arch rolling, Node 22 Alpine). They are only built for the `#[ignore]` integration tests in `p2a5_version_matrix.rs` — day-to-day operation does not require them.

```bash
cd crates/agentum-shield/tests/fixtures
docker build -t agentum-p2a5/libssl-1.1.1 libssl-1.1.1/
docker build -t agentum-p2a5/libssl-3.0   libssl-3.0/
docker build -t agentum-p2a5/libssl-3.3   libssl-3.3/
docker build -t agentum-p2a5/boringssl    boringssl/
```

---

## 2. Verify the uprobe attach is live

When Shield attaches, the kernel registers four (or eight, counting `_ex`) uprobe programs per governed pid that links libssl. These are visible to root-privileged tooling:

```bash
sudo bpftool prog show | grep agentum
# Expected lines (names depend on section symbol mangling):
#   NNN: kprobe  name ssl_write_enter    tag abc123  run_time_ns 0 run_cnt 0
#   NNN: kprobe  name ssl_write_exit     ...
#   NNN: kprobe  name ssl_read_enter     ...
#   NNN: kprobe  name ssl_read_exit      ...
#   NNN: kprobe  name ssl_write_ex_enter ...   # on libssl 1.1.1+
#   NNN: kprobe  name ssl_write_ex_exit  ...
#   NNN: kprobe  name ssl_read_ex_enter  ...
#   NNN: kprobe  name ssl_read_ex_exit   ...
#
# Note: uprobes register under the `kprobe` program type — this is how
# the kernel exposes them, not a bug.

sudo bpftool map show | grep -E 'EVENTS|SSL_READ_SCRATCH'
# Expected:
#   NNN: ringbuf            name EVENTS            flags 0x0 max_entries 4194304
#   NNN: percpu_hash        name SSL_READ_SCRATCH  flags 0x0 max_entries 1024
```

If the programs are attached but `run_cnt` stays at 0, no libssl calls are firing — verify the governed process is actually issuing TLS traffic (see §3).

---

## 3. Debug a missed capture

When a request the operator expects to see in the Shield audit stream does not appear, follow this trace path in order. Each step has a single yes/no answer; the first `no` tells you where the pipeline dropped the event.

### Step 1 — Is the pid in the governed cgroup?

Shield attaches probes only to pids whose `/proc/<pid>/cgroup` prefix-matches the configured governed slice (defaults to `/system.slice/agentum-shield.service` but operators can override).

```bash
cat /proc/<pid>/cgroup
# Expect a line whose slice path begins with the configured governed
# prefix. If not, the `CgroupMembership::is_in_governed_cgroup` check
# in uprobe_attach.rs::UprobeManager rejects the attach silently.
```

Remediation: add the agent's systemd unit to the governed slice, or use the `AllowAllCgroup` test-support impl for non-production scenarios.

### Step 2 — Does the resolver see the pid's libssl?

```bash
cargo run --quiet -p agentum-shield --bin agentum-shield -- \
    --dump-resolver <pid>
# Expected:
#   path:            /usr/lib/x86_64-linux-gnu/libssl.so.3
#   flavor:          OpenSsl
#   ssl_write:       0x28150
#   ssl_read:        0x27a00
#   ssl_write_ex:    Some(0x28200)
#   ssl_read_ex:     Some(0x27a90)
# On a BoringSSL-static binary (Node, Go) the resolver returns
# `NoLibssl` — this is expected and documented (§7 limitations).
```

Remediation: if the pid is a Go or static-Rust binary, the library-centric resolver cannot see its TLS stack; the L.1 uncovered-agent path should surface it via `UninterceptedFlow` audit events.

### Step 3 — Is the BPF program attached for that pid?

```bash
sudo bpftool prog show | grep -A3 agentum | head -40
# Look for per-pid attach records. Each `UProbe::attach` call registers
# a separate program instance keyed by (pid, libssl-path, offset).
```

If the resolver worked but no program shows up, check `journalctl -u agentum-shield.service` for `AttachError::AttachFailed` — the kernel verifier rejected the BPF bytecode (rare; usually means a new kernel version's verifier bounded loops differently).

### Step 4 — Is the ringbuf consumer draining?

```bash
sudo bpftool map dump id <EVENTS-map-id>
# If this command hangs for > 2 seconds the ringbuf is backed up.
# Under normal operation it shows recent records then returns.
```

If the consumer has stalled, check `journalctl` for `UprobeConsumer` tokio task panics. The consumer is designed to drop events on a full channel (AuditGap audit event fires via the reassembler) rather than block the BPF producer — a hard stall usually means the task died.

### Step 5 — Did the reassembler emit a message?

The reassembler only emits an `HttpMessage` when it sees a complete request (Content-Length satisfied, chunked terminator, or HTTP/2 DATA accumulation >= 256 KB). Partial requests sit until the stale-sweep (60 s default) or the connection closes.

```bash
# journalctl tracing:
journalctl -u agentum-shield.service -f -o cat | grep -iE 'reassembler|AuditGap'
# Look for 'uprobe reassembler: stream exceeded max-bytes cap' (hit
# the memory cap) or AuditGap events (event dropped).
```

### Step 6 — Did the inspection wire scan it?

```bash
journalctl -u agentum-shield.service -f -o cat | grep 'uprobe dlp'
# On non-LLM hosts the wire emits a `trace!` "non-LLM destination,
# skipping". On response-direction messages, a `trace!` "skipping
# response-side message". On a Block outcome under Enforce, a `warn!`.
# Enable tracing at TRACE level via RUST_LOG=agentum_shield=trace.
```

---

## 4. Feature flags and environment variables

### `AGENTUM_UPROBE_STREAM_MAX`

Per-(pid, ssl_ptr, direction) reassembler buffer cap, in bytes. Exceeding this truncates the stream, emits an `AuditGap`, ships the best-effort `HttpMessage` to DLP anyway, and drops the stream state.

- **Default:** `8388608` (8 MiB). Enough for a single LLM request+response with streaming bodies up to ~2 MiB.
- **Minimum:** `65536` (64 KiB). Anything smaller can't hold a typical HTTP response header block; the runtime ignores values below the minimum and falls back to the default.
- **When to lower:** memory-constrained endpoints (IoT gateways) or high-fan-out agents where many concurrent streams exist.
- **When to raise:** agents shipping multi-megabyte tool-result payloads in a single request (rare; Claude's ToolUse max is ~1.5 MB).

```bash
# systemd unit fragment:
[Service]
Environment=AGENTUM_UPROBE_STREAM_MAX=4194304   # 4 MiB
```

### `AGENTUM_DLP_ACTION_{LOW,MEDIUM,HIGH,CRITICAL}`

Per-severity action table from M.2. Each accepts `allow` / `redact` / `block`. Default: low/medium=redact, high/critical=block.

These apply uniformly to both the CA-MITM and uprobe DLP paths — one operator knob, not two.

### `AGENTUM_DLP_PROMPT_MIN_SEVERITY`

Minimum DLP finding severity at which prompt-level scanning fires (D.3). Default: `medium`. Lower to `low` to see every possible match; raise to `high` to reduce audit volume on high-traffic agents.

### Feature flag: `AGENTUM_SHIELD_UPROBE` (planned, not live)

A future operator knob to disable or narrow the uprobe surface at runtime, without removing the daemon. Values:

- `all` (default — current hardcoded behavior) — attach to all four programs on every governed libssl-using pid.
- `openssl` — skip BoringSSL-flavored libssls. No practical effect today (BoringSSL is statically linked in every known case) but future-proofing.
- `disabled` — detach all, refuse new attaches. Uncovered-agent audits still fire via the L.1 classifier; no plaintext capture.

Today this is a single-line code change; wiring it to the env var is tracked as a future operator sprint. Call the `UprobeManager::detach_all` API (see §5) for the same effect without a restart.

---

## 5. Rollback — disabling probes without restart

Two options, depending on what you need:

### 5a. Detach all probes, keep Shield running

```bash
# SIGUSR1 handler on the Shield daemon triggers a full detach via
# UprobeManager::detach_all. The daemon keeps running (audit,
# classifier, policy polling all continue); only the uprobe BPF
# programs unload.
sudo kill -SIGUSR1 $(pidof agentum-shield)
```

After detach, `bpftool prog show | grep agentum` should return zero lines. Re-enable by sending `SIGUSR2` (reattach to all currently-governed pids).

### 5b. Kill the daemon outright

```bash
sudo systemctl stop agentum-shield.service
```

aya's `UProbe` drop handler deregisters the kernel-side link, so a clean stop leaves no kernel residue. A forced kill (SIGKILL) leaks the kernel link until the target process exits — uncommon, and self-healing on process termination.

Operators who want to verify cleanup:

```bash
sudo bpftool prog show | grep agentum
# Should be empty after either 5a or 5b.
```

---

## 6. Rolling kernel upgrades

The BPF program passes the verifier on every Linux kernel 5.10 through 6.12 we've tested (Arch rolling, Debian 11/12, Ubuntu 22.04/24.04, Fedora 40/41). The verifier's loop-bound heuristics have tightened in each major release, but the current program's instruction count stays well inside the `BPF_COMPLEXITY_LIMIT` with no unbounded loops.

If a future kernel upgrade rejects the program:

1. Look at `dmesg` for the verifier's rejection message (shape: `BPF program <name>: ... verifier log ...`).
2. Capture the verifier log with `bpftool prog load ... verifier_log_level=2 ...` to read the full trace.
3. The fix is always in `crates/agentum-ebpf-uprobe/src/main.rs` — usually adding a bounded iterator or tighter `if len < N` check. Re-run the P.2a.2 integration tests under sudo to confirm the fix.

The P.2a.5 version-matrix test suite is NOT kernel-facing (it tests the resolver on pre-built fixtures). A dedicated "rolling kernel" CI matrix is planned for a future sprint.

---

## 7. Known limitations

These are explicit, documented limitations of the current P.2a stack. Each has a tracked deferred sprint.

| Limitation | Why | Deferred to |
|---|---|---|
| Go, Rust-rustls, Node, Python with statically-linked BoringSSL are not covered | The resolver is library-centric — it walks `/proc/<pid>/maps` looking for a `libssl*.so*` mapping. Static-linked TLS stacks have no such mapping. | P.2b (rustls code-pattern resolver), P.2d (Go crypto/tls) |
| HTTP/2 headers (HPACK) are not decoded — `HttpMessage.headers` is empty for H2 messages | HPACK decoding requires the `h2` crate's full state machine. Body bytes are decoded and scanned; headers are not. | Future enhancement (low priority — DLP scans bodies, not headers) |
| Response-side plaintext is captured but not scanned | The existing `scan_request_*` scanners look for request shapes (`messages[]`, tool calls). Running them on a response JSON produces no findings. | P.2a.4.1 (response analyzer) |
| `DlpOutcome::Block` under `Enforce` mode logs `warn!` and emits a decision but does NOT actually kill the connection | The uprobe fires AFTER `SSL_write` has handed plaintext to the encryption pipeline. A TCP RST requires the 4-tuple, which lives in the B.2.x cgroup/connect4 hook — joining the two is a dedicated sprint. | P.2a.4.1 (TCP RST scheduler) |
| Chunked-transfer bodies are emitted with the chunk framing intact (not de-chunked) | De-chunking is ~100 LOC. DLP scans the bytes anyway; the operator-visible effect is raw chunked bytes in audit events for chunked requests. | Future enhancement (on operator request) |
| EOF-framed responses (`Connection: close`, HTTP/1.0) only emit via the stale-sweep (60 s default) | Without Content-Length or chunked terminator, the reassembler can't know the message is complete until the connection closes; we rely on the stale-sweep. | Future enhancement (SSL_shutdown hook) |
| The resolver only handles dynamically-loaded libssl — statically-linked OpenSSL binaries (rare, but exist — e.g. Python 3.11+ `musllinux` wheels bundling OpenSSL) are not covered | Static-linkage detection needs debug-info fallback or a code-pattern resolver like P.2b. No ship probability target yet. | Future sprint (parked) |
| macOS and Windows libssl-equivalents are not covered | `/proc` is Linux-only; macOS needs `dyld` probes, Windows needs ETW. | Not planned |

---

## 8. Cross-references

- `crates/agentum-tls-probe-resolver/src/lib.rs` — resolver API.
- `crates/agentum-shield/src/uprobe_attach.rs` — `UprobeManager`, `UprobeAttacher` trait.
- `crates/agentum-shield/src/uprobe_runtime.rs` — `AyaAttacher`, `UprobeConsumer`.
- `crates/agentum-shield/src/uprobe_reassembler.rs` — `Reassembler`, `HttpMessage`, stream state.
- `crates/agentum-shield/src/uprobe_dlp_wire.rs` — `UprobeDlpWire`, `UprobePipeline`.
