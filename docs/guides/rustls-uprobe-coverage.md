# rustls uprobe coverage — operator guide

This guide explains when Agentum Shield can intercept TLS plaintext out of Rust-based agents that statically link rustls (Codex, Claude-Code-alt builds, cargo-distribution agents, etc.), and how to verify coverage on a deployed host.

## TL;DR

Shield's OpenSSL uprobe path (P.2a) catches agents that dynamically link `libssl.so`. Shield's rustls uprobe path (P.2b) catches agents that statically link `rustls` — most Rust-native AI tooling, including **Codex 0.121+**.

If your agent is Rust AND statically links rustls AND runs on x86_64 Linux, Shield sees its TLS plaintext and applies the full DLP + Gate-3 policy pipeline.

## What's covered

| Agent | TLS library | Coverage path | Verified |
|---|---|---|---|
| Codex (`@openai/codex`) 0.121+ | rustls 0.23 (static, stripped musl) | P.2b pattern-fingerprint | ✅ |
| Claude Code (Node) | OpenSSL (`libssl.so.3`) | P.2a dynamic | ✅ |
| Python agents (requests, httpx, anthropic SDK) | OpenSSL (`libssl.so.3`) via `_ssl.so` | P.2a dynamic | ✅ |
| cargo / rustc (not AI tooling, but uses rustls) | rustls 0.23 (static) | P.2b symtab | ✅ |
| curl / wget | OpenSSL or gnutls | P.2a for OpenSSL; gnutls not covered today | ⚠️ |
| Go agents (crypto/tls stdlib) | internal | ❌ not covered (future sprint P.2d) | ❌ |
| BoringSSL static | BoringSSL (same ABI as OpenSSL) | P.2a | ⚠️ (only if dynamically linked) |

## Detecting rustls-linked processes

Shield's scanner runs every 2 seconds and reads up to 4 MB of each process's `/proc/<pid>/exe`. If the byte sequence `rustls-0.` appears anywhere in that window, the pid is flagged as a rustls candidate and the resolver is invoked.

You can run the same check manually:

```bash
# Is pid 12345 a rustls-linked Rust binary?
head -c $((4 * 1024 * 1024)) /proc/12345/exe | grep -c 'rustls-0.'
# → prints 1 if yes, 0 if no
```

## Resolution strategy

Shield resolves `CommonState::buffer_plaintext` (rustls 0.23) or `CommonState::send_some_plaintext` (rustls 0.21/0.22) via two paths, in order:

1. **Symtab path (P.2b.1)** — demangle the `.symtab` entries via `rustc-demangle`, substring-match on the target names. Works on `debug` + `release` + `release+lto-thin` + `release+lto-fat` profiles. ~5 ms on a 40 MB rustls-linked Rust binary.

2. **Pattern-fingerprint path (P.2b.2)** — byte-scan `.text` for the 3-instruction rustls signature (`mov <field>(%rdi), <reg>` + `movabs $0x8000000000000000, %rax` + `mov %rax, <field>(%rdi)`). Invoked when the symtab is stripped. ~3-30 ms depending on binary size. Covers `release + strip = "symbols"`.

## Log signals

When Shield's scanner successfully attaches to a rustls-linked process:

```
INFO agentum_shield::uprobe_boot: uprobe: attached to rustls-linked process pid=12345
```

When resolution fails:

```
DEBUG agentum_shield::uprobe_boot: uprobe: rustls attach skipped pid=12345 error=RustlsResolverFailed { .. source=PatternNotFound { .. } }
```

Common `source=` values:

| source | meaning |
|---|---|
| `NoSymtab` + no pattern match | Stripped binary without the rustls niche pattern. Either not rustls, or a non-0.21/0.22/0.23 rustls version. |
| `NoTarget` | Has symtab but `CommonState::buffer_plaintext`/`send_some_plaintext` not present. Likely not rustls-linked despite matching the scanner substring. |
| `MultipleMatches` | Ambiguous pattern hits; resolver bailed. Report to us with the binary for triage. |
| `PatternNotFound` | Pattern resolver ran; no match. A rustls 0.24+ refactor or an unexpected build profile. |
| `SymbolNotInText` | Defensive rejection — resolved offset lies outside `.text`. Should never fire on real binaries. |

## Verifying coverage end-to-end

### 1. Confirm Shield is running the uprobe pipeline

```bash
journalctl -u agentum-shield --since "5 minutes ago" | grep -E 'uprobe pipeline|attached to rustls'
```

Expected:

```
INFO agentum_shield::shield: uprobe pipeline active — universal interception live bpf_elf=/usr/local/lib/agentum/agentum-ebpf-uprobe
INFO agentum_shield::uprobe_boot: uprobe: attached to rustls-linked process pid=12345
```

### 2. Confirm plaintext is reaching the inspection wire

Every captured `buffer_plaintext` call produces one or more decisions in the logs:

```bash
journalctl -u agentum-shield --since "1 minute ago" | grep 'uprobe decision'
```

You should see `uprobe decision: pass` entries while the agent is active. Trigger a DLP match (e.g. have the agent emit a fake SSN in a prompt) to see `uprobe decision: BLOCK`.

### 3. Confirm no double-coverage

A process should be attached via EITHER libssl OR rustls, not both. The scanner's substring gate + libssl-set exclusion guarantees this. If you suspect double-coverage:

```bash
# List currently-attached pids (requires shield-diagnose binary)
sudo shield-diagnose attached-pids
```

## Latency

| phase | typical |
|---|---|
| scanner substring gate (per non-rust pid) | <1 ms |
| symtab resolver on a 40 MB Rust binary | 5-6 ms |
| pattern resolver on a 40 MB Rust binary | 3-4 ms |
| pattern resolver on Codex (188 MB) | 30-50 ms |
| aya uprobe attach | ~1 ms |
| BPF fire per `buffer_plaintext` call | ~1-2 µs |

Attach costs are one-shot per pid lifetime. The BPF fire cost is the only per-request overhead; bounded at <0.01% of agent CPU at realistic request rates.

## Known limitations

1. **x86_64 Linux only.** ARM64 is not yet supported — the pattern fingerprint uses an x86_64-specific `movabs` instruction that doesn't exist on aarch64. Symtab path is architecture-independent in principle; an ARM64 sprint (P.2b.4+) is needed to confirm.
2. **Debug builds bypass the pattern resolver.** `cargo build` (no `--release`) emits a non-inlined `perhaps_write_key_update` dispatch that doesn't match the fingerprint. The symtab path covers debug builds.
3. **rustls 0.24+ isn't tested.** The resolver constants (`CommonState::buffer_plaintext`, field offset `0x308`) are pinned to rustls 0.21/0.22/0.23 as of April 2026. A future rustls that refactors `CommonState` will require a resolver update.
4. **`OutboundChunks::Multiple` only emits the first chunk.** Hyper-h2 vectored writes with ≥2 chunks lose visibility on the tail chunks. Follow-up deferred.
5. **Response bodies (decryption direction)** are NOT captured. Only outgoing plaintext (request bodies). Same posture as P.2a's SSL_write path; the SSL_read/receive-side is a separate R&D problem.

## Workarounds for unsupported paths

- **Go agents**: use the gateway-side interception tier (`OPENAI_BASE_URL` redirect) until P.2d ships.
- **Rust agent using rustls 0.24**: pin `rustls = "0.23"` in the agent's Cargo.toml, or wait for a resolver update.
- **ARM64**: use the gateway-side tier; endpoint uprobes are x86_64-only until P.2b.4+.
